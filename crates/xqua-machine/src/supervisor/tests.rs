use std::{
    collections::BTreeMap,
    sync::{
        Mutex, MutexGuard, PoisonError,
        atomic::{AtomicI64, Ordering},
    },
};

use serde_json::{Value, json};
use xqua_home::MapEnv;
use xqua_os_sim::SimClock;

use super::*;
use crate::{
    Phase, Trust,
    check::key_path,
    github::{
        fake::{Server, iso, reply, token_reply},
        test_key,
    },
    host::fake::FakeHost,
};

const MINUTE: u64 = 60;
/// The first page of a list that every token gets for its own organization.
const REPOSITORIES: &str = "/installation/repositories?per_page=100&page=1";

struct TestJob {
    org: &'static str,
    private: bool,
    /// Ready-made parts of the answers about its run.
    event: &'static str,
    fork: bool,
    status: &'static str,
    result: Option<&'static str>,
    runner: Option<String>,
    started_at: u64,
    labels: Vec<&'static str>,
}

/// The clock of the machine. Its time of day can be wrong, GitHub's is right.
struct MacClock {
    right: SimClock,
    /// Milliseconds that the time of day is ahead.
    ahead: AtomicI64,
}

impl MacClock {
    fn advance_ms(&self, ms: u64) {
        self.right.advance_ms(ms);
    }

    fn set_ahead(&self, seconds: i64) {
        self.ahead.store(seconds * 1000, Ordering::SeqCst);
    }

    fn github(&self) -> u64 {
        xqua_os::Clock::wall_ms(&self.right) / 1000
    }
}

impl xqua_os::Clock for MacClock {
    fn mono_ns(&self) -> u64 {
        self.right.mono_ns()
    }

    fn wall_ms(&self) -> u64 {
        let right = self.right.wall_ms();
        right.saturating_add_signed(self.ahead.load(Ordering::SeqCst))
    }
}

/// A machine, its GitHub and its clock. It lives until the test process ends.
struct World {
    server: Server,
    clock: MacClock,
    home: Home,
    machine: FakeHost,
    /// By job id, which is also the id of its run.
    jobs: Mutex<BTreeMap<u64, TestJob>>,
    /// Organizations whose tokens GitHub refuses.
    refused: Mutex<Vec<&'static str>>,
    /// The names of all registered runners.
    runners: Mutex<Vec<String>>,
    /// The paths of all requests to remove a runner.
    removed: Mutex<Vec<String>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn config(orgs: &[&str], jobs: usize) -> MachineConfig {
    MachineConfig {
        id: "0a1b2c3d".to_string(),
        name: "m".to_string(),
        pool: "mini".to_string(),
        jobs,
        job_minutes: 120,
        tools: vec!["rust".to_string(), "xcode-27".to_string()],
        github: orgs
            .iter()
            .zip(1..)
            .map(|(org, id)| GithubOrg {
                org: org.to_string(),
                app_id: id,
                installation_id: id,
                group: "Default".to_string(),
                private_group: None,
                public_group: None,
                max_jobs: None,
            })
            .collect(),
    }
}

impl World {
    /// With a job user for every slot, whose homes are not ready yet.
    fn new(tag: &str, orgs: &[&'static str], jobs: usize) -> &'static Self {
        let root = xqua_test_support::home(tag);
        let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
        let real = Host::real();
        let home = Home::resolve(&env, &real).expect("resolve");
        let config = config(orgs, jobs);
        crate::store(&home, &real, &config).expect("config");
        for (org, id) in orgs.iter().zip(1..) {
            let key = key_path(&home, org, id);
            real.fs
                .create_dir_all(key.parent().expect("parent"))
                .expect("dir");
            real.fs
                .write_new(&key, test_key::pem().as_bytes(), xqua_os::FileMode::Private)
                .expect("key");
        }
        let clock = MacClock {
            right: SimClock::new(),
            ahead: AtomicI64::new(0),
        };
        let now = clock.github();
        let program = home.path("machine/program");
        std::fs::create_dir_all(&program).expect("dir");
        let record = json!({"v": 1, "version": "2.1.0", "sha256": "00", "checked_at": now});
        std::fs::write(program.join("program.json"), record.to_string()).expect("record");
        std::fs::write(program.join("00.archive"), "").expect("archive");
        let world = Box::leak(Box::new(Self {
            server: Server::start(),
            clock,
            machine: FakeHost::new(config.users(), jobs, now).with_records(home.path(JOBS)),
            home,
            jobs: Mutex::default(),
            refused: Mutex::default(),
            runners: Mutex::default(),
            removed: Mutex::default(),
        }));
        world.slow("", 0);
        for (org, id) in orgs.iter().zip(1..) {
            world.connect(org, id);
        }
        world.publish();
        world
    }

    fn connect(&self, org: &str, id: u64) {
        let path = format!("/app/installations/{id}/access_tokens");
        let token = token_reply(&format!("secret-{org}"), "2999-01-01T00:00:00Z");
        self.server.set("POST", path, token);
        let group = json!({"id": 1, "name": "Default", "visibility": "all",
                           "allows_public_repositories": true});
        let groups = format!("/orgs/{org}/actions/runner-groups");
        self.server.list(&groups, "runner_groups", json!([group]));
        let runner = json!({"runner": {"id": id}, "encoded_jit_config": "registration"});
        let path = format!("/orgs/{org}/actions/runners/generate-jitconfig");
        self.server.set("POST", path, reply(201, runner));
        self.removal(org, id, 204, false);
    }

    /// Let `seconds` pass whenever GitHub is asked for a path with `part`.
    fn slow(&'static self, part: &'static str, seconds: u64) {
        self.server.hook(Box::new(move |path| {
            if seconds > 0 && path.contains(part) {
                self.clock.advance_ms(seconds * 1000);
            }
            self.clock.github()
        }));
    }

    /// How GitHub answers the request to remove a runner of `org`.
    fn removal(&self, org: &str, id: u64, status: u16, busy: bool) {
        let path = format!("/orgs/{org}/actions/runners/{id}");
        self.server.set("DELETE", &path, reply(status, json!({})));
        let runner = json!({"id": id, "name": "n", "status": "online", "busy": busy, "labels": []});
        self.server.set("GET", path, reply(200, runner));
    }

    fn supervisor(&'static self) -> Supervisor<'static> {
        let host = Box::leak(Box::new(self.host()));
        let github = Box::leak(Box::new(self.server.github(&self.clock)));
        Supervisor::new(&self.home, host, github, &self.machine)
    }

    fn host(&'static self) -> Host<'static> {
        let real = Host::real();
        Host::new(real.fs, &self.clock, real.fp)
    }

    fn now(&self) -> u64 {
        xqua_os::Clock::wall_ms(&self.clock) / 1000
    }

    /// Serve the present jobs.
    fn publish(&self) {
        let config = crate::load(&self.home, &Host::real())
            .expect("config")
            .expect("config");
        let jobs = lock(&self.jobs);
        for org in &config.github {
            let org = org.org.as_str();
            let mut repos = Vec::new();
            for (name, private) in [("private", true), ("public", false)] {
                let repo = format!("{org}/{name}");
                repos
                    .push(json!({"full_name": repo, "private": private, "default_branch": "main"}));
                let path = format!("/repos/{repo}/actions/runs");
                let own = || {
                    jobs.iter()
                        .filter(|(_, job)| job.org == org && job.private == private)
                };
                for status in ["queued", "in_progress"] {
                    let runs: Vec<_> = own()
                        .filter(|(_, job)| job.status == status)
                        .map(|(id, job)| run(*id, job))
                        .collect();
                    let path = format!("{path}?status={status}");
                    self.server.list(&path, "workflow_runs", json!(runs));
                }
                for (id, job) in own() {
                    let value = json!({"id": id, "status": job.status, "labels": job.labels,
                        "created_at": iso(self.clock.github()), "conclusion": job.result,
                        "runner_name": job.runner, "started_at": iso(job.started_at)});
                    let list = format!("{path}/{id}/jobs?filter=latest");
                    self.server.list(&list, "jobs", json!([value.clone()]));
                    let one = format!("/repos/{repo}/actions/jobs/{id}");
                    self.server.set("GET", one, reply(200, value));
                }
            }
            // Repositories of one organization, so that the token decides.
            let refused = lock(&self.refused).contains(&org);
            let status = if refused { 401 } else { 200 };
            let repos = reply(status, json!({"repositories": repos}));
            self.server
                .set_for(&format!("secret-{org}"), REPOSITORIES, repos);
        }
    }

    fn change(&self, id: u64, change: impl FnOnce(&mut TestJob)) {
        change(lock(&self.jobs).get_mut(&id).expect("job"));
        self.publish();
    }

    fn queue(&self, id: u64, org: &'static str, private: bool) {
        let job = TestJob {
            org,
            private,
            event: "push",
            fork: false,
            status: "queued",
            result: None,
            runner: None,
            started_at: 0,
            labels: vec![if private { "mini-private" } else { "mini" }],
        };
        lock(&self.jobs).insert(id, job);
        self.publish();
    }

    /// The runner `runner` takes the job.
    fn take(&self, id: u64, runner: &str) {
        let now = self.clock.github();
        self.change(id, |job| {
            job.status = "in_progress";
            job.runner = Some(runner.to_string());
            job.started_at = now;
        });
    }

    /// The runner of `user` ends, and so does the job.
    fn end(&self, id: u64, user: &str, result: &'static str) {
        self.machine.set_phase(user, Phase::Ended);
        self.change(id, |job| {
            job.status = "completed";
            job.result = Some(result);
        });
    }

    fn tick(&self, supervisor: &mut Supervisor<'_>) -> Report {
        self.machine.state().now = self.now();
        self.machine.state().facts.network_checked_at = Some(self.now());
        let report = supervisor.tick();
        for request in self.server.take_log() {
            if request.path.ends_with("generate-jitconfig") {
                let name = request.body["name"].as_str().expect("name");
                lock(&self.runners).push(name.to_string());
            }
            if request.method == "DELETE" {
                lock(&self.removed).push(request.path);
            }
        }
        report
    }

    /// Let `seconds` pass in steps of 10.
    fn pass(&self, supervisor: &mut Supervisor<'_>, seconds: u64) -> Report {
        let mut report = Report::default();
        for _ in 0..seconds.div_ceil(10) {
            self.clock.advance_ms(10_000);
            report = self.tick(supervisor);
        }
        report
    }

    /// Let `seconds` pass at once.
    fn jump(&self, supervisor: &mut Supervisor<'_>, seconds: u64) -> Report {
        self.clock.advance_ms(seconds * 1000);
        self.tick(supervisor)
    }

    /// Prepare every home.
    fn warm(&self, supervisor: &mut Supervisor<'_>) {
        for _ in 0..50 {
            if self.machine.named(&Phase::Empty).is_empty() {
                return;
            }
            self.pass(supervisor, 10);
        }
        panic!("homes are not prepared");
    }

    fn runner(&self) -> String {
        lock(&self.runners).last().expect("a runner").clone()
    }

    fn alive(&self) -> Vec<String> {
        self.machine.named(&Phase::Alive)
    }

    fn records(&self) -> usize {
        std::fs::read_dir(self.home.path("machine/jobs")).map_or(0, |list| list.count())
    }

    /// Queue the job `id`, start it, and let it pass the check. Returns its user.
    fn run(&self, supervisor: &mut Supervisor<'_>, id: u64, org: &'static str) -> String {
        let before = self.alive();
        self.queue(id, org, true);
        self.pass(supervisor, 10);
        let mut new = self.alive();
        new.retain(|name| !before.contains(name));
        assert_eq!(new.len(), 1, "one runner starts");
        self.take(id, &self.runner());
        self.pass(supervisor, 10);
        assert!(self.machine.state().users[&new[0]].user.allowed);
        new.remove(0)
    }
}

fn run(id: u64, job: &TestJob) -> Value {
    json!({"id": id, "path": ".github/workflows/ci.yml", "event": job.event,
           "head_branch": "main", "repository": {"id": 1},
           "head_repository": {"id": if job.fork { 9 } else { 1 }}})
}

fn states(report: &Report) -> Vec<State> {
    report.jobs.iter().map(|job| job.state).collect()
}

#[test]
fn next_home_is_prepared_before_a_job_waits() {
    let world = World::new("ms-prepare", &["a"], 1);
    let mut supervisor = world.supervisor();
    world.tick(&mut supervisor);
    assert_eq!(world.machine.count("prepare"), 1, "one at a time");
    world.warm(&mut supervisor);
    assert_eq!(world.machine.count("prepare"), 2, "both classes");
    let user = world.run(&mut supervisor, 1, "a");
    world.end(1, &user, "failure");
    world.pass(&mut supervisor, 20);
    assert!(world.machine.named(&Phase::Empty).is_empty());
    assert_eq!(world.machine.count("prepare"), 3);
    // Caches, tools and the runner program are newer after a day.
    world.jump(&mut supervisor, 24 * 60 * MINUTE);
    world.pass(&mut supervisor, 60);
    assert_eq!(world.machine.count("prepare"), 5);
}

#[test]
fn preparing_takes_time_and_blocks_nothing() {
    let world = World::new("ms-slow", &["a"], 2);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    let name = config(&["a"], 2).users()[0].system_name();
    world.machine.set_phase(&name, Phase::Preparing);
    let user = world.run(&mut supervisor, 1, "a");
    assert_ne!(user, name);
    assert_eq!(world.machine.count("clean"), 0);
}

#[test]
fn never_more_jobs_than_slots() {
    let world = World::new("ms-slots", &["a", "b", "c"], 2);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    for (id, org) in (1..).zip(["a", "a", "a", "b", "b", "c"]) {
        world.queue(id, org, true);
    }
    // The fake host fails the test when a third one starts.
    let report = world.pass(&mut supervisor, 10);
    assert_eq!(states(&report), [State::Assigned; 2]);
    let orgs: Vec<_> = world
        .alive()
        .iter()
        .map(|name| world.machine.state().users[name].identity.org.clone())
        .collect();
    assert_ne!(orgs[0], orgs[1], "fair");
    world.pass(&mut supervisor, 60);
    assert_eq!(world.machine.count("start"), 2);
}

#[test]
fn slot_is_cleaned_after_success_failure_cancel_timeout_and_crash() {
    let world = World::new("ms-clean", &["a"], 1);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    for (id, how) in (1..).zip(["success", "failure", "cancelled", "timeout", "crash"]) {
        let user = world.run(&mut supervisor, id, "a");
        match how {
            "timeout" => {
                world.jump(&mut supervisor, 119 * MINUTE);
                assert_eq!(world.alive(), [user.as_str()], "still running");
                world.pass(&mut supervisor, 2 * MINUTE);
            }
            // GitHub does not notice for a long time.
            "crash" => {
                world.machine.set_phase(&user, Phase::Ended);
                world.pass(&mut supervisor, 3 * MINUTE);
            }
            _ => world.end(id, &user, how),
        }
        world.pass(&mut supervisor, 10);
        if how == "success" {
            assert_eq!(world.machine.count("promote"), 1);
            assert_eq!(world.machine.count("clean"), 0, "not while it promotes");
            world.machine.set_phase(&user, Phase::Ended);
            world.pass(&mut supervisor, 10);
        }
        world.pass(&mut supervisor, 10);
        assert_eq!(world.machine.count("clean"), id as usize, "{how}");
        assert_eq!(world.machine.count("promote"), 1, "{how}");
        assert_eq!(world.records(), 0, "{how}");
        lock(&world.jobs).clear();
        world.publish();
        world.warm(&mut supervisor);
    }
}

#[test]
fn pull_request_is_never_promoted() {
    let world = World::new("ms-pr", &["a"], 1);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    world.queue(1, "a", true);
    world.change(1, |job| job.event = "pull_request");
    world.pass(&mut supervisor, 10);
    world.take(1, &world.runner());
    world.pass(&mut supervisor, 10);
    let user = world.alive().remove(0);
    world.end(1, &user, "success");
    world.pass(&mut supervisor, 20);
    assert_eq!(world.machine.count("promote"), 0);
    assert_eq!(world.machine.count("clean"), 1);
}

#[test]
fn a_home_never_serves_two_jobs() {
    let world = World::new("ms-once", &["a"], 1);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    for id in 1..=3 {
        let user = world.run(&mut supervisor, id, "a");
        world.end(id, &user, "failure");
        world.queue(id + 100, "a", true);
        world.pass(&mut supervisor, 30);
        let runners = lock(&world.runners).clone();
        let unique: std::collections::BTreeSet<_> = runners.iter().collect();
        assert_eq!(unique.len(), runners.len(), "every runner has its own name");
        world.machine.set_phase(&user, Phase::Ended);
        lock(&world.jobs).clear();
        world.publish();
        world.pass(&mut supervisor, 30);
        world.warm(&mut supervisor);
    }
    let calls = world.machine.state().calls.clone();
    for user in world.machine.state().users.keys() {
        let own = calls.iter().filter(|call| call.ends_with(user.as_str()));
        let order: Vec<_> = own
            .filter_map(|call| call.split(' ').next())
            .filter(|call| ["prepare", "start", "clean"].contains(call))
            .collect();
        for step in order.windows(2) {
            assert_ne!(step, ["start", "start"], "{order:?}");
            assert_ne!(step, ["start", "prepare"], "{order:?}");
            assert_ne!(step, ["clean", "start"], "{order:?}");
        }
    }
}

#[test]
fn a_user_never_serves_another_org_or_class() {
    let world = World::new("ms-class", &["a", "b"], 4);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    let wanted = [("a", true), ("a", false), ("b", true), ("b", false)];
    for (id, (org, private)) in (1..).zip(wanted) {
        world.queue(id, org, private);
    }
    world.pass(&mut supervisor, 10);
    let state = world.machine.state();
    let mut found: Vec<_> = state
        .users
        .values()
        .filter(|user| user.user.phase == Phase::Alive)
        .map(|user| {
            let private = user.identity.trust == Trust::Private;
            (user.identity.org.as_str(), private)
        })
        .collect();
    found.sort_by_key(|(org, private)| (*org, !private));
    assert_eq!(found, wanted);
}

#[test]
fn runner_gets_labels_of_its_class_and_one_xcode() {
    let world = World::new("ms-labels", &["a"], 1);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    world.queue(1, "a", true);
    world.change(1, |job| job.labels = vec!["mini-private", "XCODE-27"]);
    world.clock.advance_ms(10_000);
    supervisor.tick();
    let log = world.server.take_log();
    let request = log.iter().find(|r| r.path.ends_with("generate-jitconfig"));
    let request = request.expect("registration");
    assert_eq!(request.auth, "Bearer secret-a");
    assert_eq!(
        request.body["labels"],
        json!(["mini-private", "rust", "xcode-27"])
    );
    let user = world.alive().remove(0);
    let xcode = world.machine.state().users[&user].xcode.clone();
    assert_eq!(xcode.as_deref(), Some("xcode-27"));
}

#[test]
fn job_arriving_at_the_5_minute_limit_still_runs() {
    let world = World::new("ms-limit", &["a"], 1);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    world.queue(1, "a", true);
    world.pass(&mut supervisor, 10);
    // Another machine took the job.
    world.take(1, "elsewhere");
    world.pass(&mut supervisor, 280);
    assert_eq!(world.alive().len(), 1, "it waits for 5 minutes");
    // GitHub gives it a job that the lists do not show yet.
    world.removal("a", 1, 422, true);
    let report = world.pass(&mut supervisor, 20);
    assert_eq!(states(&report), [State::Checking]);
    world.queue(2, "a", true);
    world.take(2, &world.runner());
    let report = world.pass(&mut supervisor, 10);
    assert_eq!(states(&report), [State::Running]);
    assert_eq!(world.machine.count("allow"), 1);
    assert_eq!(world.machine.count("clean"), 0);
}

#[test]
fn unused_runner_is_removed_and_its_job_backs_off() {
    let world = World::new("ms-unused", &["a"], 1);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    world.queue(1, "a", true);
    world.pass(&mut supervisor, 10);
    // Not busy, but GitHub refuses at first.
    world.removal("a", 1, 422, false);
    world.pass(&mut supervisor, 5 * MINUTE + 10);
    assert_eq!(world.alive().len(), 1);
    world.removal("a", 1, 204, false);
    world.pass(&mut supervisor, 20);
    assert_eq!(world.machine.count("clean"), 1);
    world.pass(&mut supervisor, 9 * MINUTE);
    assert_eq!(world.machine.count("start"), 1);
    world.pass(&mut supervisor, 2 * MINUTE);
    assert_eq!(world.machine.count("start"), 2);
}

#[test]
fn restart_adopts_running_jobs_and_cleans_the_rest() {
    let world = World::new("ms-restart", &["a"], 4);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    let running = world.run(&mut supervisor, 1, "a");
    let ended = world.run(&mut supervisor, 2, "a");
    world.queue(3, "a", false);
    world.pass(&mut supervisor, 10);
    let waiting = world.runner();
    assert_eq!(world.records(), 3);
    drop(supervisor);

    // While no supervisor runs, a job ends, and a runner without a record appears.
    world.end(2, &ended, "success");
    let ready = world.machine.named(&Phase::Ready(0));
    let foreign = ready.last().expect("ready").clone();
    world.machine.set_phase(&foreign, Phase::Alive);
    // Half a record, as after a full disk.
    std::fs::write(
        world
            .home
            .path("machine/jobs")
            .join(format!("{foreign}.json")),
        "{",
    )
    .expect("write");

    let mut supervisor = world.supervisor();
    world.pass(&mut supervisor, 10);
    let mut cleaned: Vec<_> = world
        .machine
        .state()
        .calls
        .iter()
        .filter_map(|call| call.strip_prefix("clean "))
        .map(String::from)
        .collect();
    cleaned.sort();
    let mut expected = [ended, foreign];
    expected.sort();
    assert_eq!(cleaned, expected);
    assert_eq!(world.machine.count("promote"), 0);
    // Both adopted jobs go on.
    world.take(3, &waiting);
    let report = world.pass(&mut supervisor, 10);
    assert_eq!(states(&report), [State::Running; 2]);
    assert_eq!(world.records(), 2);
    world.end(1, &running, "success");
    world.pass(&mut supervisor, 10);
    assert_eq!(world.machine.count("promote"), 1);
}

#[test]
fn restart_after_each_state_leaves_nothing_behind() {
    for state in [
        State::Creating,
        State::Assigned,
        State::Promoting,
        State::Cleaning,
    ] {
        let world = World::new("ms-states", &["a"], 1);
        let mut supervisor = world.supervisor();
        world.warm(&mut supervisor);
        let user = world.run(&mut supervisor, 1, "a");
        drop(supervisor);
        lock(&world.jobs).clear();
        world.publish();
        let path = world.home.path("machine/jobs").join(format!("{user}.json"));
        let text = std::fs::read(&path).expect("record");
        let mut record: Value = serde_json::from_slice(&text).expect("json");
        assert!(!String::from_utf8_lossy(&text).contains("registration"));
        record["state"] = json!(state);
        std::fs::write(&path, record.to_string()).expect("write");
        let phase = match state {
            State::Creating | State::Assigned => Phase::Ready(0),
            _ => Phase::Ended,
        };
        world.machine.set_phase(&user, phase);
        let mut supervisor = world.supervisor();
        world.pass(&mut supervisor, 30);
        assert_eq!(world.records(), 0, "{state:?}");
        assert_eq!(world.machine.count("clean"), 1, "{state:?}");
        assert_eq!(world.machine.count("promote"), 0, "{state:?}");
        assert_eq!(world.machine.count("start"), 1, "{state:?}");
    }
}

#[test]
fn missing_user_asks_for_setup_and_starts_nothing() {
    let world = World::new("ms-missing", &["a", "b"], 1);
    let missing: Vec<_> = config(&["b"], 1)
        .users()
        .iter()
        .map(|user| user.system_name())
        .collect();
    let mut state = world.machine.state();
    state.users.retain(|name, _| !missing.contains(name));
    drop(state);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    world.queue(1, "b", true);
    let report = world.pass(&mut supervisor, 10);
    let problem = report.problems.join("\n");
    assert!(problem.contains("sudo xqua machine setup"), "{problem}");
    assert!(problem.contains("gh-ci-private--b--slot1"), "{problem}");
    assert!(lock(&world.runners).is_empty(), "nothing is registered");
    // The other organization is not affected.
    world.run(&mut supervisor, 2, "a");
    let calls = world.machine.state().calls.clone();
    assert!(calls.iter().all(|c| missing.iter().all(|m| !c.contains(m))));
}

#[test]
fn failed_cleanup_blocks_the_slot() {
    let world = World::new("ms-blocked", &["a"], 2);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    let user = world.run(&mut supervisor, 1, "a");
    world.machine.state().stuck = Some("delete the home".to_string());
    world.end(1, &user, "failure");
    let report = world.pass(&mut supervisor, 20);
    assert_eq!(states(&report), [State::Blocked]);
    let reason = report.jobs[0].reason.clone().unwrap_or_default();
    assert!(reason.contains("delete the home"), "{reason}");
    assert!(
        reason.contains(&format!("unblock {user}`")),
        "what a person can do: {reason}"
    );
    // The host tries again by itself. The other slot works, one after another.
    world.machine.state().stuck = None;
    let other = world.run(&mut supervisor, 2, "a");
    assert_ne!(other, user);
    world.queue(3, "a", true);
    world.pass(&mut supervisor, 60);
    assert_eq!(world.machine.count("start"), 2);
    assert_eq!(world.machine.count("clean"), 1);
    world.machine.set_phase(&user, Phase::Empty);
    world.pass(&mut supervisor, 20);
    assert_eq!(world.machine.count("start"), 3);
}

#[test]
fn one_broken_org_does_not_stop_the_others() {
    let world = World::new("ms-broken", &["a", "b"], 2);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    world.queue(1, "a", true);
    world.pass(&mut supervisor, 10);
    let path = "/app/installations/1/access_tokens";
    world.server.set("POST", path, reply(401, json!({})));
    lock(&world.refused).push("a");
    world.run(&mut supervisor, 2, "b");
    let report = world.pass(&mut supervisor, 10);
    let problem = |org: &str| {
        let found = report.orgs.iter().find(|o| o.org == org).expect("org");
        found.problem.clone()
    };
    assert!(problem("a").expect("problem").contains("connect a again"));
    assert_eq!(problem("b"), None);
    // The runner of the broken one does not keep its slot forever.
    world.pass(&mut supervisor, 10 * MINUTE);
    world.queue(3, "b", true);
    world.pass(&mut supervisor, 20);
    assert_eq!(world.alive().len(), 2);
    for name in world.alive() {
        assert_eq!(world.machine.state().users[&name].identity.org, "b");
    }
}

#[test]
fn unreachable_github_does_not_stop_running_jobs() {
    let world = World::new("ms-offline", &["a"], 1);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    let user = world.run(&mut supervisor, 1, "a");
    let routes = std::mem::take(&mut *lock(&world.server.routes));
    world.pass(&mut supervisor, 60 * MINUTE);
    assert_eq!(world.alive(), [user.as_str()]);
    assert_eq!(world.machine.count("clean"), 0);
    *lock(&world.server.routes) = routes;
    world.end(1, &user, "failure");
    world.pass(&mut supervisor, 20);
    assert_eq!(world.machine.count("clean"), 1);
    world.pass(&mut supervisor, 10 * MINUTE);
    world.run(&mut supervisor, 2, "a");
}

#[test]
fn failed_registration_starts_nothing_and_backs_off() {
    let world = World::new("ms-register", &["a", "b"], 1);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    let path = "/orgs/a/actions/runners/generate-jitconfig";
    world.server.set("POST", path, reply(403, json!({})));
    world.queue(1, "a", true);
    let report = world.pass(&mut supervisor, 10);
    let problem = report.orgs[0].problem.clone().expect("problem");
    assert!(problem.contains("no permission"), "{problem}");
    world.pass(&mut supervisor, 50);
    assert_eq!(lock(&world.runners).len(), 1, "no new attempt at once");
    assert_eq!(world.records(), 0);
    assert_eq!(world.machine.count("start"), 0);
    assert_eq!(world.machine.count("clean"), 0, "the home is still new");
    world.run(&mut supervisor, 2, "b");
}

#[test]
fn drain_finishes_running_jobs() {
    let world = World::new("ms-drain", &["a"], 2);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    let user = world.run(&mut supervisor, 1, "a");
    world.queue(2, "a", true);
    world.pass(&mut supervisor, 10);
    assert_eq!(world.alive().len(), 2);
    set_drain(&world.home, &Host::real(), true).expect("drain");
    let report = world.pass(&mut supervisor, 20);
    assert!(report.draining);
    assert_eq!(world.alive(), [user.as_str()], "the idle runner is removed");
    world.jump(&mut supervisor, 30 * MINUTE);
    assert_eq!(world.alive(), [user.as_str()]);
    world.end(1, &user, "failure");
    world.pass(&mut supervisor, 60);
    assert_eq!(world.records(), 0);
    assert_eq!(world.machine.count("start"), 2);
    set_drain(&world.home, &Host::real(), false).expect("resume");
    world.pass(&mut supervisor, 20);
    assert_eq!(world.machine.count("start"), 3, "the job did not back off");
}

#[test]
fn low_disk_starts_nothing() {
    let world = World::new("ms-disk", &["a"], 2);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    let user = world.run(&mut supervisor, 1, "a");
    world.machine.state().facts.free_bytes = Some(19 << 30);
    world.queue(2, "a", true);
    let report = world.pass(&mut supervisor, 60);
    assert_eq!(report.blocked[0].code, "machine.low_disk");
    assert_eq!(world.alive(), [user.as_str()]);
    let prepared = world.machine.count("prepare");
    world.end(1, &user, "failure");
    world.pass(&mut supervisor, 20);
    assert_eq!(world.machine.count("clean"), 1, "cleaning frees space");
    assert_eq!(world.machine.count("prepare"), prepared);
    world.machine.state().facts.free_bytes = Some(21 << 30);
    world.pass(&mut supervisor, 20);
    assert_eq!(world.machine.count("start"), 2);
}

#[test]
fn wrong_class_fork_and_unknown_origin_get_no_verdict() {
    type Change = fn(&mut TestJob);
    let cases: [(&str, bool, Change); 4] = [
        ("public code on a private runner", false, |_| ()),
        ("fork", true, |job| job.fork = true),
        ("unknown origin", true, |job| job.event = "workflow_run"),
        ("too late", true, |job| job.started_at -= 110),
    ];
    for (what, private, change) in cases {
        let world = World::new("ms-verdict", &["a"], 1);
        let mut supervisor = world.supervisor();
        world.warm(&mut supervisor);
        world.queue(1, "a", true);
        world.pass(&mut supervisor, 10);
        let runner = world.runner();
        // Another job than the one that was seen.
        lock(&world.jobs).clear();
        world.queue(2, "a", private);
        world.take(2, &runner);
        world.change(2, change);
        world.pass(&mut supervisor, 10);
        let refused = usize::from(what != "too late");
        assert_eq!(world.machine.count("refuse"), refused, "{what}");
        assert_eq!(world.machine.count("clean"), 1 - refused, "{what}");
        // The runner had some time to show the reason.
        let report = world.pass(&mut supervisor, 10);
        assert_eq!(world.machine.count("allow"), 0, "{what}");
        assert_eq!(world.machine.count("clean"), 1, "{what}");
        assert!(!report.notes.is_empty(), "{what}");
    }
}

#[test]
fn job_that_github_does_not_name_gets_no_verdict() {
    let world = World::new("ms-unnamed", &["a"], 1);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    world.queue(1, "a", true);
    world.pass(&mut supervisor, 10);
    world.take(1, "elsewhere");
    world.removal("a", 1, 422, true);
    let report = world.pass(&mut supervisor, 5 * MINUTE);
    assert_eq!(states(&report), [State::Checking]);
    world.pass(&mut supervisor, 2 * MINUTE);
    assert_eq!(world.machine.count("allow"), 0);
    assert_eq!(world.machine.count("clean"), 1);
}

#[test]
fn refused_and_impossible_jobs_are_named() {
    let world = World::new("ms-named", &["a"], 1);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    world.queue(1, "a", true);
    world.change(1, |job| job.fork = true);
    world.queue(2, "a", true);
    world.change(2, |job| job.labels.push("android"));
    let report = world.pass(&mut supervisor, 10);
    let org = &report.orgs[0];
    assert!(org.refused[0].contains("a/private"), "{:?}", org.refused);
    assert!(org.refused[0].contains("GitHub's own runners"));
    assert!(org.missing["android"].contains("a/private"));
    assert_eq!(world.machine.count("start"), 0);
}

#[test]
fn unreachable_helper_is_reported_and_changes_nothing() {
    let world = World::new("ms-helper", &["a"], 1);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    world.run(&mut supervisor, 1, "a");
    world.machine.state().broken = vec!["status"];
    let report = world.pass(&mut supervisor, 60);
    assert!(report.problems[0].contains("status is broken"));
    assert_eq!(world.records(), 1);
    world.machine.state().broken = vec!["clean"];
    world.machine.set_phase(&world.alive()[0], Phase::Ended);
    world.change(1, |job| {
        job.status = "completed";
        job.result = Some("failure");
    });
    let report = world.pass(&mut supervisor, 20);
    assert_eq!(states(&report), [State::Cleaning]);
    world.machine.state().broken.clear();
    world.pass(&mut supervisor, 20);
    assert_eq!(world.records(), 0);
}

#[test]
fn secrets_are_in_no_record_and_no_report() {
    let world = World::new("ms-secret", &["a"], 1);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    let user = world.run(&mut supervisor, 1, "a");
    let report = world.pass(&mut supervisor, 10);
    let path = world.home.path("machine/jobs").join(format!("{user}.json"));
    let texts = [
        std::fs::read_to_string(path).expect("record"),
        serde_json::to_string(&report).expect("report"),
        format!("{report:?}"),
        world.machine.state().calls.concat(),
    ];
    for text in texts {
        assert!(
            !text.contains("registration") && !text.contains("secret-"),
            "{text}"
        );
    }
}

#[test]
fn installed_tools_become_the_labels_of_the_machine() {
    let world = World::new("sv-tools", &["a"], 1);
    let mut supervisor = world.supervisor();
    let tools = || {
        crate::load(&world.home, &Host::real())
            .expect("load")
            .expect("config")
            .tools
    };
    world.machine.state().facts.tools = Some(vec!["rust".to_string(), "xcode-28".to_string()]);
    supervisor.tick();
    assert_eq!(tools(), ["rust", "xcode-28"]);
    // A host that cannot say it changes nothing.
    world.machine.state().facts.tools = None;
    supervisor.tick();
    assert_eq!(tools(), ["rust", "xcode-28"]);
}

/// Queue the job 1 of `a`, and let a runner take it. Returns the name of its user.
fn taken(world: &World, supervisor: &mut Supervisor<'_>) -> String {
    world.warm(supervisor);
    world.queue(1, "a", true);
    world.pass(supervisor, 10);
    world.take(1, &world.runner());
    world.alive().remove(0)
}

#[test]
fn slow_round_gives_no_late_verdict() {
    let world = World::new("ms-late", &["a", "b"], 1);
    let mut supervisor = world.supervisor();
    taken(world, &mut supervisor);
    // GitHub names the job, and then its answer about the next organization takes long.
    world.slow("/repos/b/private/actions/runs?status=queued", 110);
    let report = world.pass(&mut supervisor, 10);
    assert_eq!(world.machine.count("allow"), 0);
    assert_eq!(world.machine.count("clean"), 1);
    assert_eq!(report.refusals.len(), 1);
    assert!(report.refusals[0].reason.contains("late"), "{report:?}");
}

/// A helper that lets `seconds` pass before it answers [`JobHost::allow`].
struct SlowHelper {
    world: &'static World,
    seconds: u64,
}

impl JobHost for SlowHelper {
    fn prepare(&self, user: &UserIdentity) -> Result<()> {
        self.world.machine.prepare(user)
    }

    fn start(&self, name: &str, secret: &crate::Secret, xcode: Option<&str>) -> Result<()> {
        self.world.machine.start(name, secret, xcode)
    }

    fn allow(&self, name: &str) -> Result<()> {
        self.world.clock.advance_ms(self.seconds * 1000);
        self.world.machine.allow(name)
    }

    fn refuse(&self, name: &str, reason: &str) -> Result<()> {
        self.world.machine.refuse(name, reason)
    }

    fn promote(&self, name: &str) -> Result<()> {
        self.world.machine.promote(name)
    }

    fn clean(&self, name: &str) -> Result<()> {
        self.world.machine.clean(name)
    }

    fn status(&self) -> Result<HostStatus> {
        self.world.machine.status()
    }
}

#[test]
fn verdict_that_arrives_late_ends_the_slot() {
    for (seconds, cleaned) in [(5, 0), (115, 1)] {
        let world = World::new("ms-late2", &["a"], 1);
        let mut supervisor = world.supervisor();
        supervisor.machine = Box::leak(Box::new(SlowHelper { world, seconds }));
        taken(world, &mut supervisor);
        world.pass(&mut supervisor, 10);
        assert_eq!(world.machine.count("allow"), 1);
        assert_eq!(world.machine.count("clean"), cleaned, "after {seconds} s");
    }
}

#[test]
fn wrong_clock_changes_no_verdict() {
    // Ten minutes ahead, and ten minutes behind.
    for ahead in [600, -600] {
        for (age, allowed) in [(5, 1), (110, 0)] {
            let world = World::new("ms-clock", &["a"], 1);
            world.clock.set_ahead(ahead);
            let mut supervisor = world.supervisor();
            taken(world, &mut supervisor);
            // GitHub's list shows the job this many seconds after its start.
            world.change(1, |job| job.started_at -= age);
            world.pass(&mut supervisor, 10);
            let what = format!("{ahead} s ahead, {age} s old");
            assert_eq!(world.machine.count("allow"), allowed, "{what}");
            assert_eq!(world.machine.count("clean"), 1 - allowed, "{what}");
        }
    }
}

#[test]
fn clock_that_is_set_back_stops_no_limit() {
    let world = World::new("ms-back", &["a"], 1);
    let mut supervisor = world.supervisor();
    world.warm(&mut supervisor);
    world.queue(1, "a", true);
    world.pass(&mut supervisor, 10);
    world.take(1, "elsewhere");
    world.removal("a", 1, 422, true);
    let report = world.pass(&mut supervisor, 5 * MINUTE);
    assert_eq!(states(&report), [State::Checking]);
    world.clock.set_ahead(-3600);
    world.pass(&mut supervisor, 2 * MINUTE);
    assert_eq!(world.machine.count("clean"), 1);
    // The next job is seen without a delay.
    world.warm(&mut supervisor);
    world.run(&mut supervisor, 2, "a");
}

#[test]
fn verdict_after_a_restart_needs_a_young_job() {
    for (age, allowed) in [(5, 1), (110, 0)] {
        let world = World::new("ms-again", &["a"], 1);
        let mut supervisor = world.supervisor();
        taken(world, &mut supervisor);
        drop(supervisor);
        world.change(1, |job| job.started_at -= age);
        let mut supervisor = world.supervisor();
        world.pass(&mut supervisor, 10);
        assert_eq!(world.machine.count("allow"), allowed, "{age} s old");
        assert_eq!(world.machine.count("clean"), 1 - allowed, "{age} s old");
    }
}

#[test]
fn job_whose_record_cannot_be_written_reaches_the_limit() {
    let world = World::new("ms-full", &["a"], 1);
    let mut supervisor = world.supervisor();
    let user = taken(world, &mut supervisor);
    // Something that no file can replace, like a full disk.
    let record = world.home.path("machine/jobs").join(format!("{user}.json"));
    std::fs::remove_file(&record).expect("remove");
    std::fs::create_dir(&record).expect("dir");
    let report = world.pass(&mut supervisor, 10);
    assert_eq!(states(&report), [State::Checking]);
    assert!(!report.problems.is_empty());
    world.pass(&mut supervisor, 2 * MINUTE);
    assert_eq!(world.machine.count("allow"), 0);
    assert_eq!(world.machine.count("clean"), 1);
}

#[test]
fn refusals_stay_readable_after_the_cleanup() {
    let world = World::new("ms-refusal", &["a"], 1);
    let mut supervisor = world.supervisor();
    for id in 1..=22 {
        world.warm(&mut supervisor);
        world.queue(id, "a", true);
        world.pass(&mut supervisor, 10);
        world.take(id, &world.runner());
        world.change(id, |job| job.fork = true);
        world.pass(&mut supervisor, 20);
        lock(&world.jobs).clear();
        world.publish();
    }
    let report = world.pass(&mut supervisor, 10);
    assert_eq!(states(&report), []);
    let ids: Vec<_> = report.refusals.iter().filter_map(|r| r.job_id).collect();
    assert_eq!(ids, (3..=22).collect::<Vec<_>>(), "the last 20");
    let last = report.refusals.last().expect("refusal");
    assert_eq!(
        (last.org.as_str(), last.repo.as_deref()),
        ("a", Some("a/private"))
    );
    assert!(last.reason.contains("fork"), "{last:?}");
    assert!(world.now() - last.at <= 40, "{last:?}");
}

#[test]
fn repositories_outside_the_group_are_named() {
    let world = World::new("ms-group", &["a"], 1);
    let group = json!({"id": 1, "name": "Default", "visibility": "all",
                       "allows_public_repositories": false});
    let groups = "/orgs/a/actions/runner-groups";
    world.server.list(groups, "runner_groups", json!([group]));
    let report = world.tick(&mut world.supervisor());
    let excluded = &report.orgs[0].excluded;
    let repos: Vec<_> = excluded.values().flatten().collect();
    assert_eq!(repos, ["a/public"]);
}

#[test]
fn left_over_runners_are_removed_at_start_and_every_hour() {
    let world = World::new("ms-left", &["a"], 1);
    let mut supervisor = world.supervisor();
    taken(world, &mut supervisor);
    drop(supervisor);
    let own = |run: &str| format!("m-0a1b2c3d-{run}");
    let hex = "0123456789abcdef";
    let runners = [
        (11, own(hex), "offline", false),
        (12, own(&hex.replace('0', "1")), "online", false),
        (13, own(&hex.replace('0', "2")), "offline", true),
        // It has a record.
        (14, world.runner(), "offline", false),
        // Other machines, one with the same name.
        (15, format!("m-2-0a1b2c3d-{hex}"), "offline", false),
        (16, format!("m-ffffffff-{hex}"), "offline", false),
        (17, format!("m-{hex}"), "offline", false),
        (18, own("0123"), "offline", false),
        (19, own(&format!("{hex}0")), "offline", false),
    ];
    let runners = runners.map(|(id, name, status, busy)| {
        world.removal("a", id, 204, false);
        json!({"id": id, "name": name, "status": status, "busy": busy, "labels": []})
    });
    let path = "/orgs/a/actions/runners";
    world.server.list(path, "runners", json!(runners));
    lock(&world.removed).clear();
    let mut supervisor = world.supervisor();
    world.pass(&mut supervisor, 10);
    let expected = format!("{path}/11");
    assert_eq!(*lock(&world.removed), [expected.as_str()]);
    world.pass(&mut supervisor, 50 * MINUTE);
    assert_eq!(lock(&world.removed).len(), 1);
    world.pass(&mut supervisor, 15 * MINUTE);
    assert_eq!(*lock(&world.removed), [expected.as_str(); 2]);
}

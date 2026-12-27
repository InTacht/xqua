use std::{fs, os::unix::fs::symlink};

use super::*;
use crate::{
    JobHost as _, Secret,
    macos::fake::{FakeMac, Process},
    program::tests::{archive, sha256},
};

const CRATE: &str = ".cargo/registry/cache/index/a-1.0.0.crate";
/// The registration of every test. The fake Mac panics if it sees it in an argument or a
/// property list.
const REGISTRATION: &str = "SECRETregistration==";

struct World {
    /// Has everything below.
    dir: PathBuf,
    mac: FakeMac,
    helper: Arc<Helper>,
    owner: (u32, u32),
}

pub(crate) fn identity(trust: Trust, org: &str, slot: usize) -> UserIdentity {
    UserIdentity {
        source: Source::Gh,
        trust,
        org: org.to_string(),
        slot,
    }
}

pub(crate) fn places(dir: &Path) -> Places {
    Places {
        state: dir.join("state"),
        users: dir.join("Users"),
        temporary: vec![dir.join("tmp")],
        user_folders: dir.join("folders"),
        messages: dir.join("messages"),
        applications: dir.join("Applications"),
        services: dir.join("services"),
        supervisor: dir.join("db/supervisor"),
        ids: dir.join("ids.json"),
    }
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    fs::write(path, text).expect("write");
}

impl World {
    fn new(tag: &str, users: &[UserIdentity]) -> Self {
        let dir = fs::canonicalize(xqua_test_support::scratch(tag)).expect("scratch");
        let meta = fs::metadata(&dir).expect("meta");
        let owner = (meta.uid(), meta.gid());
        for name in ["Users", "tmp", "Applications/Xcode-27.1.app", "supervisor"] {
            fs::create_dir_all(dir.join(name)).expect("dir");
        }
        let run = (tar::EntryType::Regular, "run.sh", "#!/bin/sh\n", 0o755);
        let bytes = archive(&[run]);
        let sha256 = sha256(&bytes);
        let program = dir.join("supervisor");
        fs::write(program.join(format!("{sha256}.archive")), bytes).expect("archive");
        let text = format!(r#"{{"v":1,"version":"2.1.0","sha256":"{sha256}","checked_at":1}}"#);
        fs::write(program.join("program.json"), text).expect("record");
        let mac = FakeMac::new(owner);
        let system = Arc::new(mac.clone());
        let helper =
            Helper::install_with(system, places(&dir), owner.0, &program).expect("install");
        write(&dir.join("state/prepared/.cargo/bin/rustup"), "rustup");
        helper.create_users(users).expect("users");
        // Loads the rules. The checks of the network run on their own.
        helper.keep_firewall();
        Self {
            dir,
            mac,
            helper: Arc::new(helper),
            owner,
        }
    }

    /// The same machine with a new helper.
    fn restart(self) -> Self {
        let Self {
            dir,
            mac,
            helper,
            owner,
        } = self;
        drop(helper);
        let system = Arc::new(mac.clone());
        let helper = Helper::open_with(system, places(&dir)).expect("open");
        helper.keep_firewall();
        Self {
            helper: Arc::new(helper),
            dir,
            mac,
            owner,
        }
    }

    fn home(&self, user: &UserIdentity) -> PathBuf {
        self.dir.join("Users").join(user.system_name())
    }

    /// Do a request and the work after it.
    fn ask(&self, request: Request) -> Result<()> {
        self.helper.do_now(request)
    }

    fn prepare(&self, user: &UserIdentity) -> Result<()> {
        self.ask(Request::Prepare { user: user.clone() })
    }

    fn start(&self, user: &UserIdentity) -> Result<()> {
        self.start_with(user, REGISTRATION, None)
    }

    fn start_with(&self, user: &UserIdentity, text: &str, xcode: Option<&str>) -> Result<()> {
        self.ask(Request::Start {
            name: user.system_name(),
            registration: text.to_string(),
            xcode: xcode.map(String::from),
        })
    }

    fn allow(&self, user: &UserIdentity) -> Result<()> {
        self.ask(Request::Allow {
            name: user.system_name(),
        })
    }

    fn promote(&self, user: &UserIdentity) -> Result<()> {
        self.ask(Request::Promote {
            name: user.system_name(),
        })
    }

    fn clean(&self, user: &UserIdentity) -> Result<()> {
        self.ask(Request::Clean {
            name: user.system_name(),
        })
    }

    fn user(&self, user: &UserIdentity) -> JobUser {
        let status = self.helper.status().expect("status");
        status.users[&user.system_name()].clone()
    }

    fn phase(&self, user: &UserIdentity) -> Phase {
        self.user(user).phase
    }
}

#[test]
fn only_users_in_the_helper_record_are_touched() {
    let own = identity(Trust::Private, "org", 1);
    let world = World::new("mh-record", std::slice::from_ref(&own));
    let other = identity(Trust::Private, "org", 2);
    write(&world.home(&other).join("file"), "kept");
    write(&world.dir.join("Users/person/file"), "kept");
    let calls = world.mac.state().calls.len();
    let names = [
        other.system_name(),
        "person".to_string(),
        "root".to_string(),
        String::new(),
        "../person".to_string(),
        format!("{}/../person", own.system_name()),
        own.label(),
    ];
    for name in names {
        for request in [
            Request::Start {
                name: name.clone(),
                registration: REGISTRATION.to_string(),
                xcode: None,
            },
            Request::Allow { name: name.clone() },
            Request::Refuse {
                name: name.clone(),
                reason: "why".to_string(),
            },
            Request::Promote { name: name.clone() },
            Request::Clean { name: name.clone() },
        ] {
            let error = world.ask(request).expect_err(&name);
            assert_eq!(error.code, "machine.unknown_user", "{name}");
        }
    }
    let bad = [
        other.clone(),
        identity(Trust::Untrusted, "org", 1),
        identity(Trust::Private, "../org", 1),
        identity(Trust::Private, "org", 0),
        UserIdentity {
            source: Source::Gl,
            ..own.clone()
        },
        // Another case is another user.
        identity(Trust::Private, "ORG", 1),
    ];
    for user in bad {
        let error = world.prepare(&user).expect_err("unknown");
        assert_eq!(error.code, "machine.unknown_user", "{user:?}");
    }
    // Only the promotion looked at anything, and it changed nothing.
    let state = world.mac.state();
    let new = &state.calls[calls..];
    assert!(new.iter().all(|call| call == "root /bin/launchctl list"));
    drop(state);
    assert!(world.home(&other).join("file").exists());
    world.prepare(&own).expect("own user");
    world.clean(&own).expect("own user");
    assert!(world.home(&other).join("file").exists());
    assert!(world.dir.join("Users/person/file").exists());
}

#[test]
fn existing_foreign_name_is_refused() {
    let world = World::new("mh-foreign", &[]);
    let user = identity(Trust::Public, "org", 1);
    let name = user.system_name();
    let foreign = BTreeMap::from([("UniqueID".to_string(), "501".to_string())]);
    let mut state = world.mac.state();
    state.users.insert(name.clone(), foreign.clone());
    drop(state);
    let error = world
        .helper
        .create_users(std::slice::from_ref(&user))
        .expect_err("foreign");
    assert_eq!(error.code, "machine.foreign_name");
    assert!(world.helper.users().is_empty());
    world.helper.remove_users().expect("remove");
    assert_eq!(world.mac.state().users[&name], foreign, "it is unchanged");
    assert!(
        world.mac.state().tokens.is_empty(),
        "the firewall is given back"
    );
    assert!(world.mac.state().rules.is_empty());
}

#[test]
fn users_are_removed_with_their_files_and_processes() {
    let users = [
        identity(Trust::Public, "org", 1),
        identity(Trust::Private, "org", 1),
    ];
    let world = World::new("mh-remove", &users);
    world.prepare(&users[0]).expect("prepare");
    world.start(&users[0]).expect("start");
    world.helper.remove_users().expect("remove");
    assert!(world.helper.users().is_empty());
    let state = world.mac.state();
    assert_eq!(state.users.keys().collect::<Vec<_>>(), ["root"]);
    assert!(state.processes.is_empty() && state.jobs.is_empty());
    drop(state);
    assert!(!world.home(&users[0]).exists());
}

#[test]
fn next_job_sees_nothing_of_the_last_home() {
    let user = identity(Trust::Private, "org", 1);
    let world = World::new("mh-next", std::slice::from_ref(&user));
    world.prepare(&user).expect("prepare");
    assert!(matches!(world.phase(&user), Phase::Ready(_)));
    let home = world.home(&user);
    assert!(home.join("actions-runner/run.sh").is_file());
    assert!(home.join(".cargo/bin/rustup").is_file());
    let mode = fs::metadata(&home).expect("meta").mode();
    assert_eq!(mode & 0o777, 0o700);
    world.start(&user).expect("start");
    assert_eq!(world.phase(&user), Phase::Alive);
    assert!(!world.user(&user).allowed);
    world.allow(&user).expect("allow");
    world.allow(&user).expect("again");
    let name = user.system_name();
    let refusal = |reason: &str| {
        world
            .ask(Request::Refuse {
                name: name.clone(),
                reason: reason.to_string(),
            })
            .map(|()| fs::read_to_string(world.helper.job_dir(&name).join(REFUSAL)).expect("text"))
    };
    let text = refusal("no 50%\r\n::set-env::x\u{fc}").expect("refuse");
    assert_eq!(text.lines().count(), 1, "one order for the runner: {text}");
    assert!(
        text.starts_with("::error::") && text.contains("50%25  ::set"),
        "{text}"
    );
    assert!(refusal(&"x".repeat(9000)).expect("refuse").len() < 1000);
    assert!(world.user(&user).allowed);

    // What a job can leave.
    fs::write(home.join(".cargo/bin/rustup"), "changed").expect("change");
    write(&home.join("a/b/left"), "left");
    write(&world.dir.join("tmp/left/file"), "left");
    write(&world.dir.join("folders/zz/abc/T/left"), "left");
    world.start(&user).expect_err("one runner for each home");
    world.prepare(&user).expect_err("it is in use");
    world.promote(&user).expect_err("it still runs");
    world.clean(&user).expect("clean");
    assert_eq!(world.phase(&user), Phase::Empty);
    assert!(!home.exists());
    assert!(!world.dir.join("tmp/left").exists());
    assert!(!world.dir.join("folders/zz/abc/T/left").exists());
    assert!(!world.user(&user).allowed);
    world.allow(&user).expect_err("no job");

    world.prepare(&user).expect("next");
    assert!(!home.join("a").exists());
    let rustup = fs::read_to_string(home.join(".cargo/bin/rustup"));
    assert_eq!(rustup.expect("rustup"), "rustup");
    assert!(!world.user(&user).allowed, "a verdict is for one job");
}

#[test]
fn symlink_in_a_job_home_is_not_followed_on_removal() {
    let user = identity(Trust::Private, "org", 1);
    let world = World::new("mh-link", std::slice::from_ref(&user));
    let kept = world.dir.join("Users/person");
    write(&kept.join("sub/file"), "kept");
    world.prepare(&user).expect("prepare");
    let home = world.home(&user);
    symlink(&kept, home.join("link")).expect("link");
    symlink(kept.join("sub/file"), home.join("file")).expect("link");
    symlink(&kept, world.dir.join("tmp/link")).expect("link");
    world.clean(&user).expect("clean");
    assert!(!home.exists());
    assert!(fs::symlink_metadata(world.dir.join("tmp/link")).is_err());
    assert_eq!(fs::read(kept.join("sub/file")).expect("kept"), b"kept");
}

#[test]
fn registration_is_in_no_argument() {
    let user = identity(Trust::Private, "org", 1);
    let world = World::new("mh-secret", std::slice::from_ref(&user));
    world.prepare(&user).expect("prepare");
    for bad in ["", "SECRET\n", "SECRET$(id)", &"x".repeat(50_000)] {
        let error = world.start_with(&user, bad, None).expect_err("bad");
        assert!(!error.message.contains("SECRET"), "{error}");
    }
    world
        .start_with(&user, REGISTRATION, Some("xcode-26"))
        .expect_err("it is not installed");
    assert!(matches!(world.phase(&user), Phase::Ready(_)));
    world
        .start_with(&user, REGISTRATION, Some("xcode-27"))
        .expect("start");
    let state = world.mac.state();
    let [start] = &state.starts[..] else {
        panic!("one start");
    };
    // The fake Mac looked at the arguments and the property list.
    assert!(!state.calls.concat().contains("SECRET"));
    assert_eq!(start.env["ACTIONS_RUNNER_INPUT_JITCONFIG"], REGISTRATION);
    let home = world.home(&user);
    assert_eq!(Path::new(&start.env["HOME"]), home);
    assert_eq!(start.program, home.join("actions-runner/run.sh"));
    assert!(start.env["DEVELOPER_DIR"].ends_with("Xcode-27.1.app/Contents/Developer"));
    let hook = fs::read_to_string(&start.env["ACTIONS_RUNNER_HOOK_JOB_STARTED"]).expect("hook");
    assert!(hook.contains(&format!("{}/allowed'", user.system_name())));
    drop(state);
    // No file has it any more.
    let left = fs::read_dir(world.dir.join("state/start")).expect("list");
    assert_eq!(left.count(), 0);
    let record = fs::read_to_string(world.dir.join("state/record.json")).expect("record");
    assert!(!record.contains("SECRET"));
}

#[test]
fn failed_start_leaves_no_registration_and_is_cleaned() {
    let user = identity(Trust::Private, "org", 1);
    let world = World::new("mh-start", std::slice::from_ref(&user));
    world.prepare(&user).expect("prepare");
    let mut state = world.mac.state();
    state.fail_bootstrap = true;
    drop(state);
    world.start(&user).expect_err("launchd fails");
    assert_eq!(world.phase(&user), Phase::Ended);
    let left = fs::read_dir(world.dir.join("state/start")).expect("list");
    assert_eq!(left.count(), 0);
    world.start(&user).expect_err("the home counts as used");
    world.clean(&user).expect("clean");
    assert_eq!(world.phase(&user), Phase::Empty);
}

#[test]
fn clean_can_be_repeated() {
    let user = identity(Trust::Public, "org", 1);
    let world = World::new("mh-clean", std::slice::from_ref(&user));
    world.clean(&user).expect("empty");
    world.prepare(&user).expect("prepare");
    for _ in 0..3 {
        world.clean(&user).expect("clean");
        assert_eq!(world.phase(&user), Phase::Empty);
    }
    // The second request comes while the first one is worked on.
    let name = user.system_name();
    let work = world.helper.clean(&name).expect("first");
    assert_eq!(world.phase(&user), Phase::Cleaning);
    assert_eq!(world.helper.clean(&name).expect("second"), None);
    world.helper.run(work.expect("work"));
    assert_eq!(world.phase(&user), Phase::Empty);
}

#[test]
fn clean_during_other_work_happens_after_it() {
    let user = identity(Trust::Public, "org", 1);
    let world = World::new("mh-during", std::slice::from_ref(&user));
    let work = world.helper.prepare(&user).expect("prepare");
    assert_eq!(world.phase(&user), Phase::Preparing);
    world.helper.prepare(&user).expect_err("it is in use");
    let name = user.system_name();
    assert_eq!(world.helper.clean(&name).expect("clean"), None);
    world.helper.run(work.expect("work"));
    assert_eq!(world.phase(&user), Phase::Empty);
    assert!(!world.home(&user).exists());
}

#[test]
fn unstoppable_process_blocks_the_slot_and_is_retried() {
    let user = identity(Trust::Private, "org", 1);
    let world = World::new("mh-blocked", std::slice::from_ref(&user));
    world.prepare(&user).expect("prepare");
    world.start(&user).expect("start");
    let id = world.mac.id(&user.system_name());
    let lives = u32::MAX;
    world
        .mac
        .state()
        .processes
        .push(Process { user: id, lives });
    world.clean(&user).expect("clean");
    assert_eq!(world.phase(&user), Phase::Blocked("processes".to_string()));
    let problem = world.user(&user).problem.expect("problem");
    assert!(problem.contains("still run"), "{problem}");
    // Its files stay as long as it can change them.
    assert!(world.home(&user).exists());
    world.prepare(&user).expect_err("blocked");
    world.start(&user).expect_err("blocked");
    assert!(world.helper.due_retries().is_empty(), "not at once");
    for minutes in [1, 5, 30, 30] {
        world.mac.pass(minutes * 60 - 1);
        assert!(world.helper.due_retries().is_empty(), "{minutes}");
        world.mac.pass(1);
        let works = world.helper.due_retries();
        assert_eq!(works, [Work::Clean(user.system_name())]);
        assert_eq!(world.phase(&user), Phase::Cleaning);
        for work in works {
            world.helper.run(work);
        }
        assert!(matches!(world.phase(&user), Phase::Blocked(_)));
    }
    // A request tries again at once.
    world.mac.state().processes.clear();
    world.clean(&user).expect("clean");
    assert_eq!(world.phase(&user), Phase::Empty);
    assert_eq!(world.user(&user).problem, None);
    world.prepare(&user).expect("free again");
}

#[test]
fn job_runs_on_when_the_helper_restarts() {
    let users = [1, 2, 3].map(|slot| identity(Trust::Private, "org", slot));
    let world = World::new("mh-restart", &users);
    for user in &users[..2] {
        world.prepare(user).expect("prepare");
        world.start(user).expect("start");
        world.allow(user).expect("allow");
    }
    let name = |user: &UserIdentity| user.system_name();
    // The second one ends without a helper, and the third home is half made.
    world.mac.end_job(&name(&users[1]));
    world.helper.prepare(&users[2]).expect("prepare");
    write(&world.home(&users[2]).join("half"), "x");
    let calls = world.mac.state().calls.len();
    let world = world.restart();
    assert!(world.user(&users[0]).allowed);
    assert_eq!(world.phase(&users[0]), Phase::Alive);
    assert_eq!(world.phase(&users[1]), Phase::Ended);
    let works = world.helper.resume();
    assert_eq!(works, [Work::Clean(name(&users[2]))]);
    for work in works {
        world.helper.run(work);
    }
    assert_eq!(world.phase(&users[2]), Phase::Empty);
    assert!(!world.home(&users[2]).exists());
    assert_eq!(world.phase(&users[0]), Phase::Alive);
    let state = world.mac.state();
    let id = format!("{} ", state.users[&name(&users[0])]["UniqueID"]);
    let touched = |call: &&String| call.contains(&name(&users[0])) || call.starts_with(&id);
    assert_eq!(state.calls[calls..].iter().find(touched), None);
    assert_eq!(state.tokens.len(), 1, "one reference to the firewall");
}

#[test]
fn only_one_helper_runs() {
    let world = World::new("mh-one", &[]);
    let system = Arc::new(world.mac.clone());
    let error = Helper::open_with(system, places(&world.dir)).err();
    assert_eq!(error.expect("second").code, "machine.helper_running");
}

#[test]
fn caches_are_kept_only_after_an_allowed_job_and_reach_only_its_class() {
    let private = identity(Trust::Private, "org", 1);
    let public = identity(Trust::Public, "org", 1);
    let world = World::new("mh-cache", &[private.clone(), public.clone()]);
    let found = |user: &UserIdentity| fs::read_to_string(world.home(user).join(CRATE)).ok();
    world.prepare(&private).expect("prepare");
    world.start(&private).expect("start");
    write(&world.home(&private).join(CRATE), "warm");
    world.mac.end_job(&private.system_name());
    world.promote(&private).expect_err("it had no verdict");
    world.allow(&private).expect("allow");
    // A process that the job left would still be able to change its files.
    let id = world.mac.id(&private.system_name());
    let (user, lives) = (id, 3);
    world.mac.state().processes.push(Process { user, lives });
    world.promote(&private).expect("promote");
    assert_eq!(world.phase(&private), Phase::Ended);
    assert_eq!(world.user(&private).problem, None);
    assert!(world.mac.state().processes.is_empty());
    for user in [&private, &public] {
        world.clean(user).expect("clean");
        world.prepare(user).expect("prepare");
    }
    assert_eq!(found(&private).as_deref(), Some("warm"));
    assert_eq!(found(&public), None);
    // The organization left, and can have another owner when it comes back.
    let org = "Org".to_string();
    world.ask(Request::Forget { org }).expect("forget");
    world.clean(&private).expect("clean");
    world.prepare(&private).expect("prepare");
    assert_eq!(found(&private), None);
}

#[test]
fn failed_home_is_removed_and_named() {
    let user = identity(Trust::Private, "org", 1);
    let world = World::new("mh-failed", std::slice::from_ref(&user));
    let archive = fs::read_dir(world.dir.join("supervisor"))
        .expect("list")
        .map(|entry| entry.expect("entry").path())
        .find(|path| path.extension().is_some_and(|e| e == "archive"))
        .expect("archive");
    let good = fs::read(&archive).expect("read");
    let fails = |what: &str| {
        world.prepare(&user).expect("begins");
        assert_eq!(world.phase(&user), Phase::Empty, "{what}");
        assert!(!world.home(&user).exists(), "{what}");
        world.user(&user).problem.expect("problem")
    };
    // The supervisor changed the archive, or put a link to a file of root there.
    fs::write(&archive, "other").expect("change");
    assert!(fails("content").contains("checksum"));
    fs::remove_file(&archive).expect("remove");
    let elsewhere = world.dir.join("elsewhere");
    fs::write(&elsewhere, &good).expect("write");
    symlink(&elsewhere, &archive).expect("link");
    fails("link");
    fs::remove_file(&archive).expect("remove");
    fs::write(&archive, &good).expect("write");
    world.mac.state().more_groups = vec![20];
    assert!(fails("staff").contains("staff"));
    world.mac.state().more_groups.clear();
    world.prepare(&user).expect("begins");
    assert!(matches!(world.phase(&user), Phase::Ready(_)));
    assert_eq!(world.user(&user).problem, None);
}

#[test]
fn nothing_starts_without_firewall_rules() {
    let user = identity(Trust::Private, "org", 1);
    let world = World::new("mh-firewall", std::slice::from_ref(&user));
    let probe = || {
        let (name, id) = world.helper.due_probe()?;
        world.helper.probe(&name, id);
        world
            .helper
            .status()
            .expect("status")
            .facts
            .network_checked_at
    };
    let good = probe().expect("checked");
    assert_eq!(world.helper.due_probe(), None, "not again at once");
    world.prepare(&user).expect("prepare");
    let loads = || {
        let state = world.mac.state();
        let calls = state.calls.iter();
        calls.filter(|call| call.contains("-f -")).count()
    };
    let before = loads();
    world.helper.keep_firewall();
    assert_eq!(loads(), before);
    world.mac.pass(61);
    world.helper.keep_firewall();
    assert_eq!(loads(), before + 1);
    // Somebody turned it off.
    world.mac.state().firewall_on = false;
    world.mac.pass(61);
    world.helper.keep_firewall();
    assert!(world.mac.state().firewall_on);

    world.mac.state().broken = vec!["/sbin/pfctl"];
    world.mac.pass(61);
    world.helper.keep_firewall();
    let facts = || world.helper.status().expect("status").facts;
    assert_eq!(facts().network_checked_at, None);
    let error = world.start(&user).expect_err("no rules");
    assert_eq!(error.code, "machine.network_open");
    assert_eq!(world.helper.due_probe(), None, "there is nothing to check");
    world.mac.state().broken.clear();
    world.helper.keep_firewall();
    assert!(probe().expect("checked again") > good);
    world.mac.state().inside_open = true;
    world.mac.pass(PROBE_AGE);
    world.helper.keep_firewall();
    assert_eq!(probe(), None);
    let facts = facts();
    assert_eq!(facts.tools_read_only, Some(true));
    assert!(facts.free_bytes.is_some());
}

#[test]
fn supervisor_talks_to_the_helper_through_its_socket() {
    let user = identity(Trust::Private, "org", 1);
    let world = World::new("mh-socket", std::slice::from_ref(&user));
    let helper = Arc::clone(&world.helper);
    // It ends with the test process.
    std::thread::spawn(move || helper.serve(&|_| ()));
    let path = socket(&places(&world.dir));
    let client = HelperClient::at(path.clone(), world.owner.0);
    let wait = |wanted: &dyn Fn(&Phase) -> bool| {
        for _ in 0..600 {
            if let Ok(status) = client.status()
                && wanted(&status.users[&user.system_name()].phase)
            {
                return status;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the phase never came");
    };
    let status = wait(&|phase| *phase == Phase::Empty);
    assert_eq!(status.version, env!("CARGO_PKG_VERSION"));
    client.prepare(&user).expect("prepare");
    wait(&|phase| matches!(phase, Phase::Ready(_)));
    let (name, secret) = (user.system_name(), Secret::new(REGISTRATION));
    client.start(&name, &secret, None).expect("start");
    assert_eq!(wait(&|_| true).users[&name].phase, Phase::Alive);
    client.allow(&name).expect("allow");
    assert!(wait(&|_| true).users[&name].allowed);
    client.clean(&name).expect("clean");
    wait(&|phase| *phase == Phase::Empty);
    let error = client.clean("root").expect_err("unknown");
    assert_eq!(error.code, "machine.unknown_user");
    // A server of another user is not believed.
    let other = HelperClient::at(path, world.owner.0 + 1);
    let error = other.start(&name, &secret, None).expect_err("other user");
    assert_eq!(error.code, "machine.helper");
}

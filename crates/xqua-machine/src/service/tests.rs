use std::{
    cell::RefCell,
    fs,
    os::unix::fs::{MetadataExt as _, symlink},
};

use xqua_home::MapEnv;

use super::*;
use crate::{
    GithubOrg, MachineConfig, Phase, Trust, UserIdentity,
    github::fake::Server,
    helper::{
        Helper,
        tests::{identity, places},
    },
    host::fake::FakeHost,
    macos::{
        HELPER_LABEL, SUPERVISOR, SUPERVISOR_LABEL,
        fake::{FakeMac, Process},
    },
    program::tests::{archive, sha256},
};

/// A Mac on which nothing of xqua is installed.
struct World {
    dir: PathBuf,
    mac: FakeMac,
    service: Service,
}

fn config(orgs: &[&str], jobs: usize) -> MachineConfig {
    MachineConfig {
        id: "0a1b2c3d".to_string(),
        name: "m".to_string(),
        pool: "mini".to_string(),
        jobs,
        job_minutes: 120,
        tools: vec!["rust".to_string()],
        github: orgs
            .iter()
            .map(|org| GithubOrg {
                org: org.to_string(),
                app_id: 1,
                installation_id: 1,
                group: "Default".to_string(),
                private_group: None,
                public_group: None,
                max_jobs: None,
            })
            .collect(),
    }
}

fn home_at(root: &Path) -> Home {
    let env = MapEnv::new().with_var("XQUA_HOME", root.to_string_lossy().into_owned());
    Home::resolve(&env, &Host::real()).expect("resolve")
}

impl World {
    fn new(tag: &str) -> Self {
        let dir = fs::canonicalize(xqua_test_support::scratch(tag)).expect("scratch");
        for name in ["Users", "tmp", "Applications", "services", "db"] {
            fs::create_dir_all(dir.join(name)).expect("dir");
        }
        let meta = fs::metadata(&dir).expect("meta");
        let mac = FakeMac::new((meta.uid(), meta.gid()));
        let service = Service::with(Arc::new(mac.clone()), places(&dir));
        Self { dir, mac, service }
    }

    /// The xqua home of the supervisor.
    fn home(&self) -> Home {
        home_at(&self.dir.join("db/supervisor/xqua"))
    }

    /// Set up, with connected organizations.
    fn set_up(&self, orgs: &[&str], jobs: usize) {
        self.service.setup(b"program").expect("first setup");
        crate::store(&self.home(), &Host::real(), &config(orgs, jobs)).expect("config");
        self.service.setup(b"program").expect("second setup");
    }

    fn helper(&self) -> Helper {
        Helper::open_with(Arc::new(self.mac.clone()), places(&self.dir)).expect("helper")
    }

    fn mode(&self, path: &str) -> u32 {
        fs::metadata(self.dir.join(path)).expect(path).mode() & 0o777
    }

    fn names(&self, path: &str) -> Vec<String> {
        let entries = fs::read_dir(self.dir.join(path)).expect("list");
        let mut names: Vec<_> = entries
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .into_string()
                    .expect("name")
            })
            .collect();
        names.sort();
        names
    }

    fn running(&self) -> Vec<String> {
        self.mac.state().services.iter().cloned().collect()
    }
}

#[test]
fn setup_creates_everything_and_can_be_repeated() {
    let world = World::new("se-setup");
    let plan = world.service.setup_plan().expect("plan").join("\n");
    for text in [SUPERVISOR, "xqua-jobs", "61000", "/services", "firewall"] {
        assert!(plan.contains(text), "{text}: {plan}");
    }
    assert!(world.mac.state().users.len() == 1, "a plan changes nothing");
    assert!(!world.dir.join("state").exists());

    world.service.setup(b"one").expect("setup");
    assert_eq!(world.running(), [HELPER_LABEL, SUPERVISOR_LABEL]);
    {
        let state = world.mac.state();
        let supervisor = &state.users[SUPERVISOR];
        assert_eq!(supervisor["UniqueID"], "60990");
        assert_eq!(supervisor["PrimaryGroupID"], "60990");
        assert_eq!(supervisor["Password"], "*");
        assert_eq!(supervisor["UserShell"], "/usr/bin/false");
        assert_eq!(state.groups["xqua-supervisor"], 60990);
        assert_eq!(state.groups["xqua-jobs"], 61000);
        assert_eq!(state.users.len(), 2, "nobody is connected yet");
    }
    // Keys lie below the first folder. Administrators read the second one.
    assert_eq!(world.mode("db/supervisor"), 0o700);
    assert_eq!(world.mode("state/status"), 0o750);
    assert_eq!(world.mode("state/bin/xqua"), 0o755);
    assert_eq!(world.mode("state/helper.log"), 0o600);

    crate::store(&world.home(), &Host::real(), &config(&["ExampleOrg"], 2)).expect("config");
    let plan = world.service.setup_plan().expect("plan").join("\n");
    assert!(plan.contains("gh-ci-private--ExampleOrg--slot2"), "{plan}");
    fs::write(world.dir.join("state/helper.log"), "kept").expect("log");
    world.service.setup(b"two").expect("again");
    assert_eq!(world.running(), [HELPER_LABEL, SUPERVISOR_LABEL]);
    assert_eq!(world.mac.state().users.len(), 6);
    let read = |name: &str| fs::read(world.dir.join(name)).expect("file");
    assert_eq!(read("state/bin/xqua"), b"two");
    assert_eq!(read("state/helper.log"), b"kept");
    let plan = world.service.setup_plan().expect("plan").join("\n");
    assert!(
        !plan.contains("ExampleOrg"),
        "all of its users exist: {plan}"
    );
}

#[test]
fn setup_writes_expected_service_files() {
    let world = World::new("se-files");
    world.service.setup(b"program").expect("setup");
    let read = |label: &str| {
        let path = world.dir.join(format!("services/{label}.plist"));
        let text = fs::read_to_string(path).expect("list");
        text.replace(&world.dir.display().to_string(), "DIR")
    };
    let head = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
"#;
    let helper = r#"  <key>Label</key>
  <string>dev.xqua.machine.helper</string>
  <key>ProgramArguments</key>
  <array>
    <string>DIR/state/bin/xqua</string>
    <string>machine</string>
    <string>helper</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>DIR/state/helper.log</string>
  <key>StandardErrorPath</key>
  <string>DIR/state/helper.log</string>
  <key>SoftResourceLimits</key>
  <dict>
    <key>NumberOfFiles</key>
    <integer>4096</integer>
  </dict>
</dict>
</plist>
"#;
    assert_eq!(read(HELPER_LABEL), format!("{head}{helper}"));
    let supervisor = r#"  <key>Label</key>
  <string>dev.xqua.machine.supervisor</string>
  <key>ProgramArguments</key>
  <array>
    <string>DIR/state/bin/xqua</string>
    <string>machine</string>
    <string>run</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>DIR/db/supervisor/supervisor.log</string>
  <key>StandardErrorPath</key>
  <string>DIR/db/supervisor/supervisor.log</string>
  <key>UserName</key>
  <string>xqua-supervisor</string>
  <key>GroupName</key>
  <string>xqua-supervisor</string>
  <key>Umask</key>
  <integer>63</integer>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key>
    <string>DIR/db/supervisor</string>
    <key>LANG</key>
    <string>en_US.UTF-8</string>
    <key>PATH</key>
    <string>/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>XQUA_HOME</key>
    <string>DIR/db/supervisor/xqua</string>
  </dict>
</dict>
</plist>
"#;
    assert_eq!(read(SUPERVISOR_LABEL), format!("{head}{supervisor}"));
}

#[test]
fn setup_refuses_a_name_or_id_that_others_have() {
    let user =
        |id: &str| std::collections::BTreeMap::from([("UniqueID".to_string(), id.to_string())]);
    for (name, id) in [(SUPERVISOR, "501"), ("somebody", "60990")] {
        let world = World::new("se-foreign");
        world.mac.state().users.insert(name.to_string(), user(id));
        let error = world.service.setup(b"program").expect_err(name);
        assert_eq!(error.code, "machine.foreign_name");
        assert_eq!(world.running(), [""; 0]);
        assert_eq!(world.mac.state().users.len(), 2);
    }
    // An administrator put it into another group.
    let world = World::new("se-staff");
    world.mac.state().more_groups = vec![80];
    let error = world.service.setup(b"program").expect_err("admin");
    assert_eq!(error.code, "machine.job_user");
}

#[test]
fn setup_does_not_follow_what_the_supervisor_put_there() {
    let world = World::new("se-link");
    world.service.setup(b"program").expect("setup");
    fs::create_dir_all(world.dir.join("db/supervisor/xqua/machine")).expect("dir");
    let secret = world.dir.join("secret");
    fs::write(&secret, "root:secret").expect("secret");
    symlink(
        &secret,
        world.dir.join("db/supervisor/xqua/machine/machine.toml"),
    )
    .expect("link");
    let error = world.service.setup_plan().expect_err("a link");
    assert!(!error.to_string().contains("root:secret"), "{error}");
}

#[test]
fn setup_keeps_running_jobs() {
    let world = World::new("se-running");
    world.set_up(&["ExampleOrg"], 1);
    let name = identity(Trust::Private, "ExampleOrg", 1).system_name();
    world.mac.state().jobs.insert(name.clone(), true);
    world.service.setup(b"new").expect("setup");
    assert_eq!(world.mac.state().jobs.get(&name), Some(&true));
}

#[test]
fn remove_undoes_setup() {
    let world = World::new("se-remove");
    let groups = world.mac.state().groups.clone();
    world.set_up(&["ExampleOrg"], 1);
    fs::create_dir_all(world.dir.join("Applications/Xcode-27.3.app")).expect("app");
    world.helper().keep_firewall();
    let name = identity(Trust::Private, "ExampleOrg", 1).system_name();
    let old = world.mac.state().users[&name]["UniqueID"].clone();
    world.mac.state().jobs.insert(name, true);
    let plan = world.service.remove_plan().expect("plan").join("\n");
    assert!(plan.contains("dialog") && plan.contains("GitHub"), "{plan}");

    // macOS did not let it delete a user. Nothing is lost for the next try.
    world.mac.state().broken = vec!["/sbin/pfctl"];
    world.service.remove().expect_err("not complete");
    assert_eq!(world.running(), [""; 0], "it does not begin to work again");
    world.mac.state().broken.clear();
    let removed = world.service.remove().expect("remove");
    assert_eq!(removed.orgs, ["ExampleOrg"]);
    assert_eq!(
        removed.xcodes,
        [world.dir.join("Applications/Xcode-27.3.app")]
    );
    {
        let state = world.mac.state();
        assert_eq!(state.users.keys().collect::<Vec<_>>(), ["root"]);
        assert_eq!(state.groups, groups);
        assert!(state.jobs.is_empty() && !state.firewall_on);
    }
    assert_eq!(world.running(), [""; 0]);
    for (path, left) in [
        ("services", 0),
        ("Users", 0),
        ("db", 0),
        ("Applications", 1),
    ] {
        assert_eq!(world.names(path).len(), left, "{path}");
    }
    assert!(!world.dir.join("state").exists());
    let error = world.service.remove().expect_err("nothing there");
    assert_eq!(error.code, "machine.not_set_up");
    // What a job left somewhere must not belong to another organization later.
    world.set_up(&["OtherOrg", "ExampleOrg"], 1);
    let state = world.mac.state();
    let id = |org| state.users[&identity(Trust::Private, org, 1).system_name()]["UniqueID"].clone();
    assert_eq!(id("ExampleOrg"), old);
    assert!(id("OtherOrg").as_str() > "61002", "a new one");
}

/// Give an account of a person this id, with a program that runs.
fn person_with(world: &World, id: &str) {
    let mut state = world.mac.state();
    let user = BTreeMap::from([("UniqueID".to_string(), id.to_string())]);
    state.users.insert("kim".to_string(), user);
    let user = id.parse().expect("id");
    state.processes.push(Process { user, lives: 0 });
    state.calls.clear();
}

/// Fail if anything was done as, or to, the user with this id.
fn assert_untouched(world: &World, id: &str) {
    let state = world.mac.state();
    let (by, to) = (format!("{id} "), format!("user/{id}"));
    let touched = |call: &&String| call.starts_with(&by) || call.ends_with(&to);
    assert_eq!(state.calls.iter().find(touched), None);
    assert_eq!(state.processes.len(), 1, "it still runs");
    assert_eq!(state.users["kim"]["UniqueID"], id);
}

#[test]
fn a_person_who_got_an_old_id_is_refused_and_left_alone() {
    let world = World::new("se-person");
    world.set_up(&["ExampleOrg"], 1);
    let name = identity(Trust::Private, "ExampleOrg", 1).system_name();
    let id = world.mac.id(&name).to_string();
    world.service.remove().expect("remove");
    person_with(&world, &id);
    world.service.setup(b"program").expect("no users yet");
    crate::store(&world.home(), &Host::real(), &config(&["ExampleOrg"], 1)).expect("config");
    let error = world
        .service
        .setup(b"program")
        .expect_err("the id is taken");
    assert!(error.message.contains("\"kim\""), "{error}");
    let record = fs::read_to_string(world.dir.join("state/record.json")).expect("record");
    assert!(!record.contains(&id), "nothing is saved: {record}");
    world.service.remove().expect("remove");
    assert_untouched(&world, &id);
    assert_eq!(
        world.mac.state().users.keys().collect::<Vec<_>>(),
        ["kim", "root"]
    );
}

#[test]
fn an_old_record_alone_does_nothing_to_a_person() {
    let world = World::new("se-person2");
    world.set_up(&["ExampleOrg"], 1);
    let user = identity(Trust::Private, "ExampleOrg", 1);
    let name = user.system_name();
    let id = world.mac.id(&name).to_string();
    let home = world.dir.join("Users").join(&name);
    fs::create_dir(&home).expect("home");
    fs::write(world.dir.join("tmp/of-kim"), "kept").expect("file");
    world.mac.state().users.remove(&name);
    person_with(&world, &id);
    {
        let helper = world.helper();
        helper.keep_firewall();
        let clean = crate::helper::Request::Clean { name: name.clone() };
        helper.do_now(clean).expect("clean");
        let status = helper.status().expect("status");
        assert!(matches!(status.users[&name].phase, Phase::Blocked(_)));
        let problem = status.users[&name].problem.clone().expect("problem");
        assert!(problem.contains("\"kim\""), "{problem}");
        let prepare = crate::helper::Request::Prepare { user };
        helper.do_now(prepare).expect_err("blocked");
    }
    // The clean-up of the other user would remove it: here one person owns all files.
    assert!(world.dir.join("tmp/of-kim").exists());
    assert_untouched(&world, &id);
    world.service.remove().expect("remove");
    assert_untouched(&world, &id);
    assert!(!home.exists(), "it has the name of the job user");
}

#[test]
fn a_user_that_was_only_half_made_can_be_removed() {
    let world = World::new("se-half");
    world.set_up(&["ExampleOrg"], 1);
    let [private, public] =
        [Trust::Private, Trust::Public].map(|trust| identity(trust, "ExampleOrg", 1).system_name());
    {
        let mut state = world.mac.state();
        state.users.remove(&private);
        let half = state.users.get_mut(&public).expect("user");
        half.remove("UniqueID");
    }
    world.service.remove().expect("remove");
    assert_eq!(world.mac.state().users.keys().collect::<Vec<_>>(), ["root"]);
}

#[test]
fn remove_needs_a_machine() {
    let world = World::new("se-remove-nothing");
    let error = world.service.remove().expect_err("nothing there");
    assert_eq!(error.code, "machine.not_set_up");
}

#[test]
fn services_run_again_after_every_error() {
    let world = World::new("se-again");
    world.set_up(&["ExampleOrg"], 1);
    // The second service does not end, when the first one has already.
    world.mac.state().stuck_service = Some(HELPER_LABEL);
    let error = world.service.setup(b"new").expect_err("stuck");
    assert_eq!(error.code, "machine.service");
    assert_eq!(world.running(), [HELPER_LABEL, SUPERVISOR_LABEL]);
    world.mac.state().stuck_service = None;
    world.mac.state().fail_rust = true;
    world.service.add_rust().expect_err("rustup");
    assert_eq!(world.running(), [HELPER_LABEL, SUPERVISOR_LABEL]);
}

#[test]
fn remove_leaves_what_somebody_else_made() {
    let world = World::new("se-remove-foreign");
    world.set_up(&["ExampleOrg"], 1);
    {
        let mut state = world.mac.state();
        let user = state.users.get_mut(SUPERVISOR).expect("user");
        user.insert("UniqueID".to_string(), "777".to_string());
        state.groups.insert(SUPERVISOR.to_string(), 777);
        // The next restart of the Mac must not start a half of it.
        state.broken = vec!["/sbin/pfctl"];
    }
    world.service.remove().expect_err("not complete");
    assert_eq!(world.names("services"), [""; 0]);
    world.mac.state().broken.clear();
    world.service.remove().expect("remove");
    let state = world.mac.state();
    assert_eq!(state.users.keys().collect::<Vec<_>>(), ["root", SUPERVISOR]);
    assert_eq!(state.groups[SUPERVISOR], 777);
    drop(state);

    // Without a record nothing is ours.
    let world = World::new("se-remove-foreign2");
    let user = |id: &str| BTreeMap::from([("UniqueID".to_string(), id.to_string())]);
    world
        .mac
        .state()
        .users
        .insert(SUPERVISOR.to_string(), user("60990"));
    let error = world.service.remove().expect_err("not set up");
    assert_eq!(error.code, "machine.not_set_up");
    assert!(world.mac.state().users.contains_key(SUPERVISOR));
}

#[test]
fn rust_is_installed_by_a_job_user_and_published_by_the_helper() {
    let world = World::new("se-rust");
    let error = world.service.add_rust().expect_err("no setup");
    assert_eq!(error.code, "machine.not_set_up");
    world.service.setup(b"program").expect("setup");
    let error = world.service.add_rust().expect_err("nobody can install it");
    assert_eq!(error.code, "machine.no_free_user");
    assert!(error.message.contains("connect"), "{error}");
    assert_eq!(world.running(), [HELPER_LABEL, SUPERVISOR_LABEL]);

    world.set_up(&["ExampleOrg"], 1);
    world.mac.state().calls.clear();
    world.service.add_rust().expect("add");
    let prepared = world.dir.join("state/prepared");
    let text = |name: &str| fs::read_to_string(prepared.join(name)).expect(name);
    assert_eq!(text(".cargo/bin/rustup"), "new");
    assert_eq!(text(".rustup/toolchains/stable/bin/rustc"), "new");
    // A job has another home, so the links must work there too.
    for name in ["cargo", "rustc"] {
        let target = fs::read_link(prepared.join(".cargo/bin").join(name)).expect("link");
        assert!(target.is_relative(), "{target:?}");
        assert_eq!(text(&format!(".cargo/bin/{name}")), "new");
    }
    assert!(!prepared.join(".cargo/credentials.toml").exists());
    let state = world.mac.state();
    let runs: Vec<_> = state
        .calls
        .iter()
        .filter(|call| call.contains("/bin/sh"))
        .collect();
    assert_eq!(runs.len(), 1);
    assert!(
        runs[0].starts_with("610"),
        "a job user runs it: {}",
        runs[0]
    );
    drop(state);
    assert_eq!(world.names("Users"), [""; 0], "the home is gone again");
    assert_eq!(world.running(), [HELPER_LABEL, SUPERVISOR_LABEL]);
    let tools = world.helper().status().expect("status").facts.tools;
    assert_eq!(tools.expect("tools"), ["rust"]);
}

#[test]
fn failed_install_of_rust_keeps_the_old_tools() {
    let world = World::new("se-rust-fail");
    world.set_up(&["ExampleOrg"], 1);
    world.service.add_rust().expect("add");
    let rustup = world.dir.join("state/prepared/.cargo/bin/rustup");
    fs::write(&rustup, "old").expect("old");
    world.mac.state().fail_rust = true;
    let error = world.service.add_rust().expect_err("no network");
    assert!(error.message.contains("no network"), "{error}");
    world.mac.state().fail_rust = false;
    world.mac.state().rust_link = Some(PathBuf::from("/etc/passwd"));
    let error = world.service.add_rust().expect_err("link");
    assert!(error.message.contains("/etc/passwd"), "{error}");
    assert_eq!(fs::read_to_string(rustup).expect("rustup"), "old");
    assert_eq!(world.names("Users"), [""; 0]);
    assert_eq!(world.running(), [HELPER_LABEL, SUPERVISOR_LABEL]);
}

#[test]
fn unused_homes_with_the_old_rust_are_removed() {
    let world = World::new("se-rust-home");
    let (private, public) = (
        identity(Trust::Private, "ExampleOrg", 1),
        identity(Trust::Public, "ExampleOrg", 1),
    );
    world.set_up(&["ExampleOrg"], 1);
    let program = world.home().path("machine/program");
    fs::create_dir_all(&program).expect("dir");
    let bytes = archive(&[(tar::EntryType::Regular, "run.sh", "", 0o755)]);
    let sha256 = sha256(&bytes);
    fs::write(program.join(format!("{sha256}.archive")), bytes).expect("archive");
    let text = format!(r#"{{"v":1,"version":"2.1.0","sha256":"{sha256}","checked_at":1}}"#);
    fs::write(program.join("program.json"), text).expect("record");
    {
        let helper = world.helper();
        helper.keep_firewall();
        for user in [&private, &public] {
            helper
                .do_now(crate::helper::Request::Prepare { user: user.clone() })
                .expect("prepare");
        }
        let name = public.system_name();
        let registration = "x".to_string();
        let start = crate::helper::Request::Start {
            name,
            registration,
            xcode: None,
        };
        helper.do_now(start).expect("start");
    }
    world.service.add_rust().expect("add");
    let status = world.helper().status().expect("status");
    assert_eq!(status.users[&private.system_name()].phase, Phase::Empty);
    // This one has a job, which goes on.
    assert_eq!(status.users[&public.system_name()].phase, Phase::Alive);
    assert_eq!(world.names("Users"), [public.system_name()]);
}

#[test]
fn xcode_is_checked_before_it_is_used() {
    let world = World::new("se-xcode");
    let file = world.dir.join("Xcode 27.3.xip");
    fs::write(&file, "").expect("file");
    let error = world.service.add_xcode(&file).expect_err("no setup");
    assert_eq!(error.code, "machine.not_set_up");
    world.service.setup(b"program").expect("setup");
    let fails = |code: &str| {
        let error = world.service.add_xcode(&file).expect_err(code);
        assert_eq!(error.code, code, "{error}");
        assert_eq!(world.names("Applications"), [""; 0], "{code}");
    };
    world.mac.state().calls.clear();
    let other = "signed by a developer certificate issued by Apple for distribution";
    world.mac.state().signed_by = other.to_string();
    fails("machine.not_from_apple");
    assert!(
        !world
            .mac
            .state()
            .calls
            .iter()
            .any(|call| call.contains("xip --expand"))
    );
    world.mac.state().signed_by = "signed Apple Software".to_string();
    for program in ["/usr/bin/codesign", "/usr/sbin/spctl"] {
        world.mac.state().refuse = vec![program];
        fails("machine.not_from_apple");
    }
    world.mac.state().refuse.clear();
    world.mac.state().xcode_version = "../x".to_string();
    fails("machine.bad_xcode");
    world.mac.state().xcode_version = "27.3".to_string();
    // Its name must not become an option of a program.
    let error = world
        .service
        .add_xcode(Path::new("-x.xip"))
        .expect_err("relative");
    assert_eq!(error.code, "machine.bad_xcode");

    let app = world.dir.join("Applications/Xcode-27.3.app");
    let added = world.service.add_xcode(&file).expect("add");
    let wanted = AddedXcode {
        version: "27.3".to_string(),
        app: app.clone(),
        broken: Vec::new(),
    };
    assert_eq!(added, wanted);
    assert!(app.join("Contents/Developer").is_dir());
    let error = world.service.add_xcode(&file).expect_err("again");
    assert_eq!(error.code, "machine.tool_exists");
    assert_eq!(world.names("Applications"), ["Xcode-27.3.app"]);
}

#[test]
fn older_xcodes_are_tested_again() {
    let world = World::new("se-xcode-old");
    world.service.setup(b"program").expect("setup");
    let file = world.dir.join("x.xip");
    fs::write(&file, "").expect("file");
    world.mac.state().xcode_version = "26.4".to_string();
    world.service.add_xcode(&file).expect("old");
    world.mac.state().xcode_version = "27.3".to_string();
    world.mac.state().broken_xcodes = vec!["26.4"];
    let added = world.service.add_xcode(&file).expect("new");
    assert_eq!(added.broken, ["26.4"]);
}

#[test]
fn only_one_supervisor_runs() {
    let home = home_at(&xqua_test_support::home("se-one"));
    let first = only_supervisor(&home).expect("first");
    let error = only_supervisor(&home).expect_err("second");
    assert_eq!(error.code, "machine.supervisor_running");
    drop(first);
    only_supervisor(&home).expect("after it");
}

#[test]
fn ls_json_shape() {
    let world = World::new("se-status");
    let error = read_status_at(&places(&world.dir)).expect_err("no setup");
    assert_eq!(error.code, "machine.not_set_up");
    world.set_up(&["ExampleOrg"], 1);
    let error = read_status_at(&places(&world.dir)).expect_err("nothing yet");
    assert_eq!(error.code, "machine.supervisor_silent");

    let (home, host, server) = (world.home(), Host::real(), Server::start());
    let github = server.github(host.clock);
    let machine = FakeHost::new(config(&["ExampleOrg"], 1).users(), 1, 0);
    let mut supervisor = Supervisor::new(&home, &host, &github, &machine);
    let (lines, rounds) = (RefCell::new(Vec::new()), RefCell::new(0));
    let log = |line: &str| lines.borrow_mut().push(line.to_string());
    let status = world.dir.join("state/status");
    let wait = |_seconds: u64| {
        *rounds.borrow_mut() += 1;
        *rounds.borrow() < 3
    };
    let program = || Some("no download".to_string());
    supervise(
        &home,
        &host,
        &mut supervisor,
        &program,
        &status,
        &log,
        &wait,
    )
    .expect("run");
    assert_eq!(world.mode("state/status/status.json"), 0o640);
    let status = read_status_at(&places(&world.dir)).expect("status");
    assert!(status.report.problems.contains(&"no download".to_string()));
    let repeated = lines
        .borrow()
        .iter()
        .filter(|line| line.contains("no download"))
        .count();
    assert_eq!(repeated, 1, "the log has each problem once: {lines:?}");
    let value = serde_json::to_value(&status).expect("json");
    let keys: Vec<_> = value.as_object().expect("object").keys().collect();
    assert_eq!(keys, ["at", "machine", "report", "v", "version"]);
    let machine = serde_json::json!({"name": "m", "pool": "mini", "jobs": 1,
        "tools": ["rust", "xcode-27"], "orgs": ["ExampleOrg"]});
    assert_eq!(value["machine"], machine);
    assert!(value["report"]["orgs"][0]["problem"].is_string(), "{value}");
}

#[test]
fn check_names_what_keeps_the_machine_from_working() {
    let good = Status {
        v: 1,
        version: env!("CARGO_PKG_VERSION").to_string(),
        at: 1000,
        machine: Some(MachineInfo {
            name: "m".to_string(),
            pool: "mini".to_string(),
            jobs: 1,
            tools: Vec::new(),
            orgs: vec!["ExampleOrg".to_string()],
        }),
        report: Report::default(),
    };
    let codes = |change: &dyn Fn(&mut Status), now: u64| {
        let mut status = good.clone();
        change(&mut status);
        let found = attention(&status, now).into_iter();
        found
            .map(|finding| finding.code.into_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(codes(&|_| (), 1010), [""; 0]);
    assert_eq!(codes(&|_| (), 1000 + 301), ["machine.supervisor_silent"]);
    assert_eq!(codes(&|s| s.machine = None, 1010), ["machine.not_joined"]);
    let nobody = |s: &mut Status| s.machine.as_mut().expect("machine").orgs.clear();
    assert_eq!(codes(&nobody, 1010), ["machine.not_connected"]);
    assert_eq!(
        codes(&|s| s.report.draining = true, 1010),
        ["machine.draining"]
    );
    let org = crate::OrgReport {
        org: "ExampleOrg".to_string(),
        problem: Some("no key".to_string()),
        refused: vec!["x".to_string()],
        missing: Default::default(),
        excluded: [("allow it".to_string(), ["o/r".to_string()].into())].into(),
    };
    let blocked = Finding {
        code: "machine.low_disk".into(),
        message: String::new(),
    };
    let all = |s: &mut Status| {
        s.report.blocked = vec![blocked.clone()];
        s.report.problems = vec!["p".to_string()];
        s.report.orgs = vec![org.clone()];
    };
    assert_eq!(
        codes(&all, 1010),
        [
            "machine.low_disk",
            "machine.problem",
            "machine.org_problem",
            "machine.repo_excluded"
        ]
    );
}

#[test]
fn unblock_cleans_only_a_blocked_slot() {
    let home = home_at(&xqua_test_support::home("se-unblock"));
    let host = Host::real();
    let config = config(&["ExampleOrg"], 1);
    crate::store(&home, &host, &config).expect("config");
    let user = UserIdentity {
        slot: 1,
        ..identity(Trust::Public, "ExampleOrg", 1)
    };
    let machine = FakeHost::new(config.users(), 1, 0);
    for slot in [user.label(), user.system_name()] {
        let error = unblock(&home, &host, &machine, &slot).expect_err("not blocked");
        assert_eq!(error.code, "machine.not_blocked");
        let blocked = Phase::Blocked("home".to_string());
        machine
            .state()
            .users
            .get_mut(&user.system_name())
            .expect("user")
            .user
            .phase = blocked;
        assert_eq!(
            unblock(&home, &host, &machine, &slot).expect("unblock"),
            user.system_name()
        );
        assert_eq!(
            machine.state().calls.pop(),
            Some(format!("clean {}", user.system_name()))
        );
        machine
            .state()
            .users
            .get_mut(&user.system_name())
            .expect("user")
            .user
            .phase = Phase::Empty;
    }
    let error = unblock(&home, &host, &machine, "slot1").expect_err("unknown");
    assert_eq!(error.code, "machine.unknown_user");
}

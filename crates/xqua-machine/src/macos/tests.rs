use super::{fake::FakeMac, *};
use crate::{Source, Trust};

fn places(tag: &str) -> Places {
    let dir = std::fs::canonicalize(xqua_test_support::scratch(tag)).expect("scratch");
    let places = Places {
        state: dir.join("state"),
        users: dir.join("Users"),
        temporary: vec![dir.join("tmp"), dir.join("missing")],
        user_folders: dir.join("folders"),
        messages: dir.join("messages"),
        applications: dir.join("Applications"),
        services: dir.join("services"),
        supervisor: dir.join("db/supervisor"),
    };
    for path in [&places.users, &places.temporary[0], &places.applications] {
        std::fs::create_dir(path).expect("dir");
    }
    places
}

fn identity(slot: usize) -> UserIdentity {
    UserIdentity {
        source: Source::Gh,
        trust: Trust::Private,
        org: "Example-Org".to_string(),
        slot,
    }
}

fn id(id: u32) -> JobId {
    JobId::try_from(id).expect("a job user")
}

/// The user and group of the tests.
fn me() -> (u32, u32) {
    use std::os::unix::fs::MetadataExt as _;
    let dir = xqua_test_support::scratch("mac-me");
    let meta = std::fs::metadata(dir).expect("meta");
    (meta.uid(), meta.gid())
}

#[test]
fn new_user_is_never_in_staff() {
    let (system, places) = (FakeMac::new(me()), places("mac-staff"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    mac.make_group(GROUP, GROUP_ID).expect("group");
    mac.make_group(GROUP, GROUP_ID).expect("again");
    let user = identity(1);
    let name = user.system_name();
    let own = mac.free_id(&BTreeSet::new()).expect("id");
    assert_eq!(own, id(61001), "the id of the group is not a user's");
    mac.create_user(&user, own).expect("create");
    mac.create_user(&user, own).expect("repair");
    {
        let state = system.state();
        let made = &state.users[&name];
        let get = |key: &str| made[key].as_str();
        assert_eq!(get("PrimaryGroupID"), "61000");
        assert_eq!(get("RealName"), "gh-ci-private--Example-Org--slot1");
        assert_eq!(get("UserShell"), "/bin/zsh");
        assert_eq!((get("IsHidden"), get("Password")), ("1", "*"));
        // It must never change, because macOS keeps a folder for it.
        assert_eq!(get("GeneratedUID"), user_uuid("xq7bcf0a0978227a03"));
        assert_eq!(get("GeneratedUID").len(), 36);
        assert!(!state.calls.iter().any(|call| call.contains("sysadminctl")));
    }
    assert_eq!(mac.free_id(&BTreeSet::new()).expect("next"), id(61002));
    assert_eq!(
        mac.free_id(&BTreeSet::from([id(61002)])).expect("next"),
        id(61003)
    );
    // Someone made it a member of another group.
    for group in [0, 20, 80] {
        system.state().more_groups = vec![group];
        let error = mac.check_user(&name, own).expect_err("group");
        assert_eq!(error.code, "machine.job_user", "{group}");
        mac.create_user(&user, own).expect_err("group");
    }
    system.state().more_groups = vec![701];
    mac.check_user(&name, own).expect("a group for sharing");
    mac.check_user(&name, id(61002)).expect_err("another id");
    mac.check_user("xq0000000000000000", own)
        .expect_err("missing");
    let mut state = system.state();
    let made = state.users.get_mut(&name).expect("user");
    made.insert("PrimaryGroupID".to_string(), "20".to_string());
    drop(state);
    mac.check_user(&name, own).expect_err("staff");
}

#[test]
fn foreign_ids_and_groups_are_refused() {
    let (system, places) = (FakeMac::new(me()), places("mac-foreign"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    system.state().groups.insert("other".to_string(), 61000);
    let error = mac
        .make_group(GROUP, GROUP_ID)
        .expect_err("the id is in use");
    assert_eq!(error.code, "machine.foreign_name");
    let other = BTreeMap::from([("UniqueID".to_string(), "61005".to_string())]);
    system.state().users.insert("other".to_string(), other);
    let error = mac.create_user(&identity(1), id(61005)).expect_err("id");
    assert_eq!(error.code, "machine.foreign_name");
    // An empty answer does not mean that there are no users.
    system.state().users.clear();
    mac.free_id(&BTreeSet::new()).expect_err("no users at all");
}

#[test]
fn kill_as_user_is_never_run_as_root() {
    for other in [0, 1, 501, 60999, 62000, u32::MAX] {
        JobId::try_from(other).expect_err("not a job user");
        serde_json::from_str::<JobId>(&other.to_string()).expect_err("not a job user");
    }
    let (system, places) = (FakeMac::new(me()), places("mac-kill"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    let error = mac.root(KILL, &["-9", "-1"]).expect_err("as root");
    assert_eq!(error.code, "machine.kill_as_root");
    assert!(system.state().calls.is_empty());
    mac.stop("xq7bcf0a0978227a03", id(61001)).expect("stop");
    let state = system.state();
    let mut kills = state.calls.iter().filter(|call| call.contains(KILL));
    assert_eq!(
        kills.next().map(String::as_str),
        Some("61001 /bin/kill -9 -1")
    );
    assert!(kills.next().is_none());
    // The fake refuses the call, and so does the real one, before it runs anything.
    let call = Call {
        program: "/bin/sh",
        args: &["-c", "exit 0"],
        user: Some(id(61001)),
        input: "",
        limit: Duration::from_secs(5),
    };
    // The tests are not root, so they cannot become another user either.
    RealSystem.run(&call).expect_err("another user");
}

#[test]
fn process_starter_is_stopped_within_the_limit() {
    let (system, places) = (FakeMac::new(me()), places("mac-starter"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    let name = "xq7bcf0a0978227a03";
    {
        let mut state = system.state();
        for (user, lives) in [(61001, 0), (61001, 50), (61002, 0), (501, 0)] {
            state.processes.push(fake::Process { user, lives });
        }
        state.jobs.insert(name.to_string(), true);
        state.jobs.insert("other".to_string(), true);
        state.crontabs.insert(name.to_string());
        state.crontabs.insert("other".to_string());
        state.at = vec![(61001, 4), (61002, 5)];
    }
    let start = system.mono_ns();
    mac.stop(name, id(61001)).expect("stop");
    assert!(system.mono_ns() - start < STOP_LIMIT.as_nanos() as u64);
    let state = system.state();
    let left: Vec<_> = state.processes.iter().map(|p| p.user).collect();
    assert_eq!(left, [61002, 501], "others go on");
    assert_eq!(state.jobs.keys().collect::<Vec<_>>(), ["other"]);
    assert_eq!(state.crontabs.iter().collect::<Vec<_>>(), ["other"]);
    assert_eq!(state.at, [(61002, 5)]);
}

#[test]
fn a_list_that_failed_does_not_count_as_empty() {
    let (system, places) = (FakeMac::new(me()), places("mac-broken"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    for program in [PS, LAUNCHCTL, CRONTAB, ATQ] {
        system.state().broken = vec![program];
        mac.stop("xq7bcf0a0978227a03", id(61001))
            .expect_err(program);
    }
}

#[test]
fn wipe_removes_what_the_user_owns_everywhere() {
    let (system, places) = (FakeMac::new(me()), places("mac-wipe"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    let name = "xq7bcf0a0978227a03";
    let write = |path: PathBuf| {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(path, "x").expect("write");
    };
    let folders = places.user_folders.join("zz/abc");
    write(places.home(name).join("a/b/file"));
    write(places.home("someone").join("file"));
    write(places.temporary[0].join("left/file"));
    write(folders.join("T/file"));
    write(folders.join("C/a/b/file"));
    write(places.messages.join("61001/file"));
    write(places.messages.join("61002/file"));
    let left = mac.wipe(name, id(61001)).expect("wipe");
    assert_eq!(left, 0);
    assert!(!places.home(name).exists());
    assert!(places.home("someone").join("file").exists());
    assert!(!places.temporary[0].join("left").exists());
    // macOS protects these folders themselves.
    for folder in ["T", "C"] {
        let entries = std::fs::read_dir(folders.join(folder)).expect("folder");
        assert_eq!(entries.count(), 0);
    }
    assert!(!places.messages.join("61001").exists());
    assert!(places.messages.join("61002/file").exists());
    assert_eq!(mac.wipe(name, id(61001)).expect("again"), 0);
}

#[test]
fn network_check_needs_a_refusal_and_the_internet() {
    let (system, places) = (FakeMac::new(me()), places("mac-probe"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    let check = || mac.probe_network(id(61001));
    check().expect("closed inside, open outside");
    system.state().inside_open = true;
    assert_eq!(check().expect_err("open").code, "machine.network_open");
    system.state().inside_open = false;
    system.state().outside_closed = true;
    check().expect_err("no internet");
    system.state().outside_closed = false;
    // A program that does not run refuses nothing.
    system.state().broken = vec![NC];
    check().expect_err("nc failed");
    let state = system.state();
    let calls = state.calls.iter().filter(|call| call.contains(NC));
    assert!(calls.clone().count() > 0);
    assert!(calls.into_iter().all(|call| call.starts_with("61001 ")));
}

#[test]
fn installed_xcodes_come_from_the_names_of_the_apps() {
    let places = places("mac-xcode");
    for name in [
        "Xcode-27.1.2.app",
        "Xcode-26.app",
        "Xcode.app",
        "Xcode-x.app",
    ] {
        std::fs::create_dir(places.applications.join(name)).expect("app");
    }
    let mut found = places.xcodes().expect("list");
    found.sort_by(|a, b| a.version.cmp(&b.version));
    let versions: Vec<_> = found.iter().map(|xcode| xcode.version.as_str()).collect();
    assert_eq!(versions, ["26", "27.1.2"]);
}

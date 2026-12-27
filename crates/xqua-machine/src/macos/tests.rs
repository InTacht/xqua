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
        ids: dir.join("ids.json"),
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

/// Let the job user exist whose clean-up is tested.
fn add_user(system: &FakeMac, name: &str) {
    let user = BTreeMap::from([("UniqueID".to_string(), "61001".to_string())]);
    system.state().users.insert(name.to_string(), user);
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
    let own = mac.id_for(&name, &BTreeMap::new()).expect("id");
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
fn id_is_never_given_to_another_name() {
    let (system, places) = (FakeMac::new(me()), places("mac-ids"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    let none = BTreeMap::new();
    let get = |name: &str| mac.id_for(name, &none).expect("id");
    assert_eq!(get("a"), id(61001));
    // The user is not there any more, and nothing but this file knows about it.
    assert_eq!(
        (get("b"), get("a"), get("b")),
        (id(61002), id(61001), id(61002))
    );
    // Of somebody else, and of a record from before this file.
    let other = BTreeMap::from([("UniqueID".to_string(), "61003".to_string())]);
    system.state().users.insert("other".to_string(), other);
    let known = BTreeMap::from([("old".to_string(), id(61004))]);
    assert_eq!(mac.id_for("c", &known).expect("id"), id(61005));
    assert_eq!((get("old"), get("d")), (id(61004), id(61006)));
    // Somebody else got the id of `a`.
    let other = BTreeMap::from([("UniqueID".to_string(), "61001".to_string())]);
    system.state().users.insert("kim".to_string(), other);
    let error = mac.id_for("a", &none).expect_err("taken");
    assert_eq!(error.code, "machine.foreign_id");
    assert!(error.message.contains("\"kim\""), "{}", error.message);
    // Without the file it is not known which ids are free.
    std::fs::write(&places.ids, "{").expect("damage");
    let error = mac.id_for("e", &none).expect_err("damaged");
    assert_eq!(error.code, "machine.ids");
    assert!(error.message.contains("ids.json"), "{}", error.message);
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
    mac.id_for("xq", &BTreeMap::new())
        .expect_err("no users at all");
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
    add_user(&system, "xq7bcf0a0978227a03");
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
        user: Some(("xq7bcf0a0978227a03", id(61001))),
        input: "",
        limit: Duration::from_secs(5),
        interrupt: false,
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
    add_user(&system, name);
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
    add_user(&system, "xq7bcf0a0978227a03");
    for program in [PS, LAUNCHCTL, CRONTAB, ATQ] {
        system.state().broken = vec![program];
        mac.stop("xq7bcf0a0978227a03", id(61001))
            .expect_err(program);
    }
}

#[test]
fn only_what_is_understood_counts_as_no_process() {
    let (system, places) = (FakeMac::new(me()), places("mac-ps"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    let count = |ps: &[&str]| {
        system.state().more_ps = ps.iter().map(|line| format!("{line}\n")).collect();
        mac.processes(id(61001))
    };
    assert_eq!(count(&["61001 61001 Z", "61001 61001 Z+"]).expect("ps"), 0);
    // A program with setuid that the user started.
    assert_eq!(count(&["  0 61001 S", "61001 0 R"]).expect("ps"), 2);
    for odd in ["61001", "61001 61001", "61001 61001 S x", ""] {
        count(&[odd]).expect_err(odd);
    }
}

#[test]
fn only_the_known_text_means_no_timers() {
    let (system, places) = (FakeMac::new(me()), places("mac-timers"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    let name = "xq7bcf0a0978227a03";
    add_user(&system, name);
    mac.stop(name, id(61001)).expect("no timers");
    for program in [CRONTAB, ATQ] {
        // Both end with 1 for many reasons.
        system.state().refuse = vec![program];
        let error = mac.stop(name, id(61001)).expect_err(program);
        assert!(error.message.contains("not allowed"), "{error}");
    }
}

#[test]
fn only_our_own_users_and_groups_are_deleted() {
    let (system, places) = (FakeMac::new(me()), places("mac-delete"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    let user = |id: &str| BTreeMap::from([("UniqueID".to_string(), id.to_string())]);
    let users = [
        ("a", user("501")),
        ("b", user("61002")),
        ("c", BTreeMap::new()),
    ];
    let users = users.map(|(name, user)| (name.to_string(), user));
    system.state().users.extend(users);
    system
        .state()
        .groups
        .extend([("a".to_string(), 501), ("b".to_string(), 61002)]);
    for name in ["a", "b", "c", "d"] {
        mac.delete_user(name, 61002).expect("user");
        mac.delete_group(name, 61002).expect("group");
    }
    let state = system.state();
    // The creation of `c` was interrupted, before it had an id.
    assert_eq!(state.users.keys().collect::<Vec<_>>(), ["a", "root"]);
    assert_eq!(
        state.groups.keys().collect::<Vec<_>>(),
        ["a", "staff", "wheel"]
    );
}

#[test]
fn wipe_detaches_the_mounts_of_the_user_and_no_others() {
    let (system, places) = (FakeMac::new(me()), places("mac-mounts"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    let name = "xq7bcf0a0978227a03";
    add_user(&system, name);
    let home = places.home(name);
    let mount = |from: &str, path: &Path, owner| Mount {
        from: from.to_string(),
        path: path.to_path_buf(),
        owner,
    };
    let kept = home.join("kept");
    std::fs::create_dir(&home).expect("home");
    std::fs::write(&kept, "").expect("file");
    let shared = Path::new("/Volumes/x");
    let own = [
        mount("/dev/disk4s1", shared, 61001),
        mount("/dev/disk5s1", &home, 61001),
        mount("/dev/disk6s1", &home.join("a/b"), 61001),
        mount("same", Path::new("/Volumes/y"), 61001),
    ];
    // At the same path, below a name that starts the same, and of the system.
    let others = [
        mount("same", Path::new("/Volumes/z"), 501),
        mount("/dev/disk7s1", Path::new("/Volumes/x 1"), 501),
        mount("/dev/disk8s1", &places.home(&format!("{name}0")), 61002),
        mount("/dev/disk1s1", Path::new("/"), 0),
    ];
    let set = |mounts: &[&[Mount]]| system.state().mounts = mounts.concat();
    set(&[&own, &others]);
    system.state().refuse = vec![UMOUNT];
    let (step, error) = mac.wipe(name, id(61001)).expect_err("it stays mounted");
    assert_eq!(
        (step.as_str(), error.code.as_str()),
        ("mounts", "machine.mounts_left")
    );
    assert!(kept.exists(), "nothing is removed before");
    system.state().refuse.clear();
    // It is not known what it has attached.
    system.state().broken = vec![HDIUTIL];
    let (step, _) = mac.wipe(name, id(61001)).expect_err("no list");
    assert_eq!(step, "mounts");
    system.state().broken.clear();
    // Another user covers an own one, so macOS refuses to detach it.
    set(&[&own, &others, &[mount("/dev/disk9s1", shared, 501)]]);
    let (step, error) = mac.wipe(name, id(61001)).expect_err("covered");
    assert_eq!(step, "mounts");
    assert!(
        error.message.contains("by hand: /Volumes/x"),
        "{}",
        error.message
    );
    assert_eq!(system.state().mounts.len(), 1 + others.len() + 1);
    // Whose files are these?
    set(&[&own, &others, &[mount("/dev/disk9s1", &home.join("c"), 0)]]);
    let (step, _) = mac.wipe(name, id(61001)).expect_err("unclear");
    assert_eq!(step, "mounts");
    assert!(kept.exists());
    // An image can stay attached without a mount.
    let image = |owner, disk: &str| (owner, vec![disk.to_string(), format!("{disk}s1")]);
    set(&[&own, &others]);
    system.state().images = vec![image(61001, "/dev/disk4"), image(501, "/dev/disk7")];
    system.state().refuse = vec!["eject"];
    let (step, _) = mac.wipe(name, id(61001)).expect_err("it stays attached");
    assert_eq!(step, "mounts");
    system.state().refuse.clear();
    // Somebody else uses this image of the user.
    set(&[
        &own,
        &others,
        &[mount("/dev/disk4s1", Path::new("/y"), 501)],
    ]);
    let (step, _) = mac.wipe(name, id(61001)).expect_err("in use");
    assert_eq!(step, "mounts");
    assert_eq!(system.state().images.len(), 2);
    assert!(kept.exists());
    set(&[&own, &others]);
    mac.wipe(name, id(61001)).expect("wipe");
    assert_eq!(system.state().mounts, others);
    assert_eq!(system.state().images, [image(501, "/dev/disk7")]);
    let state = system.state();
    assert!(
        state.processes.is_empty(),
        "what detaching started has ended"
    );
    let detach = |call: &&String| call.contains("umount") || call.contains("eject");
    assert!(
        !state
            .calls
            .iter()
            .filter(detach)
            .any(|call| call.starts_with("root"))
    );
    assert!(!home.exists());
}

#[test]
fn wipe_removes_what_the_user_owns_everywhere() {
    let (system, places) = (FakeMac::new(me()), places("mac-wipe"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    let name = "xq7bcf0a0978227a03";
    add_user(&system, name);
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
    assert_eq!(left, Kept::default());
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
    assert_eq!(mac.wipe(name, id(61001)).expect("again"), Kept::default());
}

#[test]
fn network_check_needs_a_refusal_and_the_internet() {
    let (system, places) = (FakeMac::new(me()), places("mac-probe"));
    let mac = Mac {
        system: &system,
        places: &places,
    };
    add_user(&system, "xq7bcf0a0978227a03");
    let check = || mac.probe_network("xq7bcf0a0978227a03", id(61001));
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

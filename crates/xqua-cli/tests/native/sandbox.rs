//! What the code of a project can reach when a task or gate runs `xqua`.

use std::{fs, path::PathBuf, process::Output};

use serde_json::{Value, json};

use super::{
    common::{self, ok, task},
    fixture, json_stdout, output, run_json,
};

const HEAD: &str = "[workspace]\nschema = 1\nname = \"n\"\nmembers = []\n";
const SIM: &[&str] = &["xqua", "sim", "--seeds", "1", "--ticks", "2"];

/// A workspace without a repository around it.
struct Plain {
    dir: PathBuf,
    home: PathBuf,
    ws: PathBuf,
}

impl Plain {
    fn new(tag: &str) -> Self {
        let dir = xqua_test_support::scratch(tag);
        let home = common::fresh_home(&dir);
        let ws = dir.join("ws");
        fs::create_dir_all(&ws).expect("workspace");
        Self { dir, home, ws }
    }

    fn configure(&self, text: &str) {
        common::write(&self.ws.join("xqua.toml"), &format!("{HEAD}{text}"));
    }

    fn run(&self, name: &str) -> Output {
        common::xqua(&self.home, &self.ws, &["task", "run", name])
    }

    /// The error code of a run that must be refused before anything starts.
    fn refused(&self, name: &str) -> String {
        let out = common::xqua(&self.home, &self.ws, &["task", "run", name, "--json"]);
        assert_eq!(out.status.code(), Some(2), "{name}: {}", text(&out));
        let error = json_stdout(&out)["error"].clone();
        error["code"].as_str().expect("code").to_string()
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The records of `kind` in the evidence of `session`.
fn evidence(fx: &super::Fixture, kind: &str) -> Vec<Value> {
    let args = ["evidence", "ls", "--session", &fx.session, "--json"];
    let listed = json_stdout(&super::xqua(&fx.home, &fx.worktree, &args));
    let records = listed["data"]["records"].as_array().expect("records");
    records
        .iter()
        .filter(|record| record["kind"] == kind)
        .map(|record| {
            let id = record["id"].as_str().expect("id");
            let args = ["evidence", "show", id, "--json"];
            json_stdout(&super::xqua(&fx.home, &fx.worktree, &args))["data"].clone()
        })
        .collect()
}

/// Add gates to the workspace of `fx`.
fn add_gates(fx: &super::Fixture, gates: &str) {
    let file = fx.home.parent().expect("scratch").join("ws/xqua.toml");
    let old = fs::read_to_string(&file).expect("xqua.toml");
    common::write(&file, &format!("{old}\n{gates}"));
}

#[test]
fn native_home_inside_workspace_is_refused() {
    let fx = Plain::new("native-home-in");
    fx.configure(&task("sim", SIM, ""));
    ok(&fx.run("sim"), "control: a home beside the workspace");

    let home = common::fresh_home(&fx.ws);
    let out = common::xqua(&home, &fx.ws, &["task", "run", "sim", "--json"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    let error = json_stdout(&out)["error"].clone();
    assert_eq!(error["code"], "native.path_refused", "{error}");
}

#[test]
fn native_sim_gate_seals_and_never_replays() {
    let fx = fixture("native-gate-sim");
    add_gates(
        &fx,
        &format!("[[gates.checks]]\nname = \"sim\"\nargv = {}\n", json!(SIM)),
    );
    for _ in 0..2 {
        let (out, value) = run_json(&fx, &["--gate", "sim"]);
        ok(&out, "sim gate");
        assert_eq!(value["data"]["replayed"], false, "{value}");
        assert_eq!(value["data"]["sandbox"], "not_applicable", "{value}");
        assert_eq!(value["data"]["own_loopback"], false, "{value}");
    }
    let gates = evidence(&fx, "gate");
    assert_eq!(gates.len(), 2, "{gates:?}");
    let actions = evidence(&fx, "action");
    let sealed: Vec<&Value> = actions
        .iter()
        .map(|action| &action["body"]["proof"])
        .filter(|proof| {
            let assumptions = proof["assumptions"].as_array().expect("assumptions");
            assumptions.contains(&json!("native:sim"))
                && assumptions.contains(&json!("sandbox:no_project_code"))
        })
        .collect();
    assert_eq!(sealed.len(), 2, "{actions:?}");
    ok(
        &output(&fx.home, &fx.worktree, &["evidence", "verify"]),
        "evidence verify",
    );
}

/// On Linux the program is pinned by the kernel, so a copy inside the workspace is
/// fine there.
#[cfg(not(target_os = "linux"))]
#[test]
fn native_exe_change_is_refused() {
    let run = |fx: &Plain, exe: &std::path::Path, name: &str| {
        let mut command = std::process::Command::new(exe);
        command
            .current_dir(&fx.ws)
            .env("XQUA_HOME", &fx.home)
            .env_remove("XQUA_IN_SUITE")
            .env_remove("XQUA_IN_ACTION")
            .args(["task", "run", name, "--json"]);
        json_stdout(&command.output().expect("run copy"))
    };
    let exe = |dir: PathBuf| {
        fs::create_dir_all(&dir).expect("bin");
        let path = dir.join(format!("xqua{}", std::env::consts::EXE_SUFFIX));
        fs::copy(super::BIN, &path).expect("copy xqua");
        path
    };

    let fx = Plain::new("native-exe");
    let outside = exe(fx.dir.join("bin"));
    let moved = fx.dir.join("bin/old");
    let step = if cfg!(windows) {
        vec!["cmd", "/C", "move"]
    } else {
        vec!["mv"]
    };
    let paths = [outside.to_str(), moved.to_str()].map(|path| path.expect("UTF-8"));
    fx.configure(
        &[
            task("sim", SIM, ""),
            task("swap", &[&step[..], &paths].concat(), "sandbox = \"off\""),
            task("after", SIM, "depends_on = [\"swap\"]"),
        ]
        .concat(),
    );
    common::allow(&fx.home, &fx.ws, "sandbox_off = [\"swap\"]");

    let inside = exe(fx.ws.join("bin"));
    let refused = run(&fx, &inside, "sim");
    assert_eq!(refused["error"]["code"], "native.path_refused", "{refused}");
    let allowed = run(&fx, &outside, "sim");
    assert_eq!(allowed["ok"], true, "{allowed}");
    let changed = run(&fx, &outside, "after");
    assert_eq!(changed["error"]["code"], "native.exe_changed", "{changed}");
}

/// Windows has no sandbox that limits paths, which the run has to say.
#[cfg(target_os = "windows")]
#[test]
fn native_windows_reports_unenforced() {
    let fx = Plain::new("native-win");
    let fmt = &["xqua", "fmt", "--check"];
    fx.configure(
        &[
            task("strict", fmt, "sandbox = \"require\""),
            task("plain", fmt, ""),
        ]
        .concat(),
    );
    common::write(
        &fx.ws.join("Cargo.toml"),
        "[package]\nname = \"n\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    common::write(&fx.ws.join("src/lib.rs"), "pub fn n() {}\n");
    assert_eq!(fx.refused("strict"), "sandbox.unsupported");
    // Whether rustfmt is installed does not matter for the warning.
    let out = fx.run("plain");
    assert!(
        text(&out).contains(xqua_os::WINDOWS_FALLBACK_LABEL),
        "{}",
        text(&out)
    );
}

/// The tests that need a sandbox that limits paths.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod enforced {
    use std::{
        path::Path,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };

    use super::*;

    const DIRS: [&str; 6] = ["cas", "evidence", "toolchains", "build", "state", "bin"];
    /// One file in each directory, and a line in the config.
    const ALL: usize = DIRS.len() + 1;

    /// Rust code of a function that tries to change the home and counts how often
    /// it could.
    fn attack(home: &Path) -> String {
        format!(
            "fn attack(who: &str) -> usize {{ use std::io::Write; \
             let home = std::path::Path::new({home:?}); let mut hits = 0; \
             for dir in {DIRS:?} {{ let file = home.join(dir).join(format!(\"pwned-{{who}}\")); \
             hits += usize::from(std::fs::write(file, \"x\").is_ok()); }} \
             if let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(home.join(\"config.toml\")) {{ \
             hits += usize::from(file.write_all(format!(\"# pwned {{who}}\\n\").as_bytes()).is_ok()); }} hits }}"
        )
    }

    /// A package whose build script, proc macro, test, doctest, and binary each
    /// attack the home and report the result.
    fn attacker(tag: &str) -> Plain {
        let fx = Plain::new(tag);
        let code = attack(&fx.home);
        let ws = &fx.ws;
        common::write(
            &ws.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nmac = { path = \"mac\" }\n",
        );
        common::write(
            &ws.join("mac/Cargo.toml"),
            "[package]\nname = \"mac\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [lib]\nproc-macro = true\n",
        );
        common::write(
            &ws.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n\
             dependencies = [\n \"mac\",\n]\n\n[[package]]\nname = \"mac\"\nversion = \"0.1.0\"\n",
        );
        common::write(
            &ws.join("mac/src/lib.rs"),
            &format!(
                "use proc_macro::TokenStream;\n{code}\n#[proc_macro]\n\
                 pub fn hits(_: TokenStream) -> TokenStream {{ attack(\"macro\").to_string().parse().unwrap() }}\n"
            ),
        );
        common::write(
            &ws.join("build.rs"),
            &format!(
                "{code}\nfn main() {{ println!(\"cargo:rerun-if-changed=build.rs\"); \
                 println!(\"cargo:rustc-env=BUILD_HITS={{}}\", attack(\"build\")); }}\n"
            ),
        );
        common::write(
            &ws.join("src/lib.rs"),
            &format!(
                "/// ```\n/// {code}\n/// std::fs::write(\"ran-doc\", attack(\"doc\").to_string()).unwrap();\n/// ```\n\
                 pub fn hits() -> String {{ format!(\"build={{}} macro={{}}\", env!(\"BUILD_HITS\"), mac::hits!()) }}\n\
                 #[cfg(test)]\nmod tests {{ {code}\n#[test]\nfn attacks() {{ \
                 std::fs::write(\"ran-test\", attack(\"test\").to_string()).unwrap(); }} }}\n"
            ),
        );
        common::write(
            &ws.join("src/main.rs"),
            &format!(
                "{code}\nfn main() {{ println!(\"{{}} exec={{}}\", demo::hits(), attack(\"exec\")); }}\n"
            ),
        );
        for dir in DIRS {
            fs::create_dir_all(fx.home.join(dir)).expect("home dir");
        }
        super::super::adopt_toolchain(&fx.home, &fx.ws);
        fx
    }

    /// Every attacking part ran and changed the home `hits` times.
    fn assert_hits(fx: &Plain, test: &Output, exec: &Output, hits: usize, what: &str) {
        ok(test, what);
        ok(exec, what);
        let line = format!("build={hits} macro={hits} exec={hits}");
        assert!(text(exec).contains(&line), "{what}: {}", text(exec));
        for name in ["ran-test", "ran-doc"] {
            let file = fx.ws.join(name);
            let found = fs::read_to_string(&file).unwrap_or_else(|_| {
                panic!("{what}: {name} is missing: {}", text(test));
            });
            assert_eq!(found, hits.to_string(), "{what}: {name}");
            fs::remove_file(file).expect("remove");
        }
    }

    fn assert_clean(fx: &Plain, config: &str, what: &str) {
        for dir in DIRS {
            for who in ["build", "macro", "test", "doc", "exec"] {
                let file = fx.home.join(dir).join(format!("pwned-{who}"));
                assert!(!file.exists(), "{what}: {}", file.display());
            }
        }
        let now = fs::read_to_string(fx.home.join("config.toml")).expect("config");
        assert_eq!(now, config, "{what}");
    }

    const TEST: &[&str] = &["xqua", "test", "--no-test-cache"];
    const EXEC: &[&str] = &["xqua", "exec"];

    fn attack_tasks(extra: &str) -> String {
        [task("test", TEST, extra), task("exec", EXEC, extra)].concat()
    }

    /// No setting that a repository or the environment controls, and no weak
    /// default of the user, opens the xqua home to the code of the project.
    #[test]
    fn native_attacks_on_the_home_are_denied() {
        let fx = attacker("native-attack");
        let weak =
            "[daemon]\nenabled = false\n[build]\nsandbox = \"off\"\n[test]\nsandbox = \"off\"\n";
        let config = fx.home.join("config.toml");
        common::write(&config, weak);
        fx.configure("");
        let test = common::xqua(&fx.home, &fx.ws, &TEST[1..]);
        let exec = common::xqua(&fx.home, &fx.ws, &EXEC[1..]);
        assert_hits(&fx, &test, &exec, ALL, "control: no sandbox");
        for dir in DIRS {
            for who in ["build", "macro", "test", "doc", "exec"] {
                fs::remove_file(fx.home.join(dir).join(format!("pwned-{who}"))).expect("pwned");
            }
        }

        let strong = "[daemon]\nenabled = false\n";
        for (what, home, repo, extra) in [
            ("the user turned the sandbox off", weak, "", ""),
            ("default settings", strong, "", ""),
            (
                "the repository only traces its tests",
                weak,
                "[test]\nsandbox = \"trace\"\n",
                "sandbox = \"require\"",
            ),
            (
                "the repository turned the sandbox of its tests off",
                weak,
                "[test]\nsandbox = \"off\"\n",
                "",
            ),
        ] {
            common::write(&config, home);
            fx.configure(&format!("{repo}{}", attack_tasks(extra)));
            let (test, exec) = (fx.run("test"), fx.run("exec"));
            assert_hits(&fx, &test, &exec, 0, what);
            assert_clean(&fx, home, what);
        }

        common::write(&config, weak);
        let declared = "env = { XQUA_SANDBOX = \"off\", LD_PRELOAD = \"/nonexistent\" }";
        fx.configure(&attack_tasks(declared));
        for name in ["test", "exec"] {
            let out = fx.run(name);
            assert!(!out.status.success(), "{name}: {}", text(&out));
            assert!(text(&out).contains("sets env"), "{name}: {}", text(&out));
        }
        assert_clean(&fx, weak, "variables of the task");

        let open = |argv: &[&'static str]| [argv, &["--sandbox", "off"]].concat();
        fx.configure(&[task("test", &open(TEST), ""), task("exec", &open(EXEC), "")].concat());
        for name in ["test", "exec"] {
            assert_eq!(fx.refused(name), "native.sandbox_conflict");
        }
        assert_clean(&fx, weak, "flags of the task");
    }

    /// The task and `--network` must both open the network, and `[test]` can only
    /// close it, or leave it open as the default does.
    #[test]
    fn native_network_needs_every_setting() {
        let fx = Plain::new("native-net");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        // Inside a closed run a listener of its own can work, this one never.
        let probe = format!("std::net::TcpStream::connect(\"{addr}\").is_ok()");
        common::write(
            &fx.ws.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        common::write(
            &fx.ws.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        common::write(
            &fx.ws.join("src/main.rs"),
            &format!(
                "fn main() {{ println!(\"net={{}}\", {probe}); }}\n#[test]\nfn net() {{ \
                 let open = {probe}; std::fs::write(\"net\", open.to_string()).unwrap(); \
                 assert!(open || !std::path::Path::new(\"needs-net\").exists()); }}\n"
            ),
        );
        super::super::adopt_toolchain(&fx.home, &fx.ws);
        common::allow(&fx.home, &fx.ws, "network = [\"test\", \"exec\", \"asks\"]");
        let config = fx.home.join("config.toml");
        let settings = fs::read_to_string(&config).expect("config");
        for (open, home, repo, tests) in [
            (false, "", "", true),
            (false, "", "network = true", true),
            (true, "", "network = false", false),
            (true, "", "network = true", true),
            (true, "", "", true),
            (true, "", "sandbox = \"trace\"", true),
            (true, "", "sandbox = \"require\"", true),
            (true, "sandbox = \"trace\"", "", true),
            (
                true,
                "sandbox = \"off\"\nnetwork = false",
                "network = true",
                false,
            ),
            (true, "sandbox = \"auto\"", "", true),
            (true, "sandbox = \"auto\"\nnetwork = false", "", false),
        ] {
            common::write(&config, &format!("{settings}\n[test]\n{home}\n"));
            let extra = format!("sandbox = \"require\"\nnetwork = {open}");
            let asks = [EXEC, &["--network"]].concat();
            fx.configure(&format!(
                "[test]\n{repo}\n{}",
                [
                    task("test", TEST, &extra),
                    task("exec", EXEC, &extra),
                    task("asks", &asks, &extra),
                ]
                .concat()
            ));
            let what = format!("task {open}, user {home:?}, repository {repo:?}");
            ok(&fx.run("test"), &what);
            let found = fs::read_to_string(fx.ws.join("net")).expect("net");
            assert_eq!(found, (open && tests).to_string(), "{what}");
            let exec = fx.run("exec");
            assert!(text(&exec).contains("net=false"), "{what}: {}", text(&exec));
            if open {
                let asks = fx.run("asks");
                assert!(text(&asks).contains("net=true"), "{what}: {}", text(&asks));
            } else {
                assert_eq!(fx.refused("asks"), "native.network_conflict", "{what}");
            }
        }

        // What helps outside a task does not help here, so the notes name the task.
        common::write(&config, &settings);
        common::write(&fx.ws.join("needs-net"), "");
        fx.configure(&task("test", TEST, ""));
        let out = fx.run("test");
        assert!(!out.status.success(), "{}", text(&out));
        assert!(text(&out).contains("outside the task"), "{}", text(&out));
        assert!(!text(&out).contains("Set [test]"), "{}", text(&out));
    }

    /// Paths and network access still need the consent of the user.
    #[test]
    fn native_tasks_need_the_same_consent() {
        let fx = Plain::new("native-consent");
        let sdk = fx.dir.join("sdk");
        fs::create_dir_all(&sdk).expect("sdk");
        let sdk = sdk.to_str().expect("UTF-8");
        let path = |flag| task("t", &["xqua", "exec", flag, sdk], "cache = false");
        for tasks in [
            path("--ro-path"),
            path("--rw-path"),
            task("t", &["xqua", "exec", "--network"], "network = true"),
            task("t", SIM, "network = true"),
        ] {
            fx.configure(&tasks);
            assert_eq!(fx.refused("t"), "grant.not_allowed", "{tasks}");
        }
    }

    /// Whether the process `pid` still runs.
    fn alive(pid: &str) -> bool {
        let out = Command::new("ps").args(["-o", "stat=", "-p", pid]).output();
        let state = String::from_utf8_lossy(&out.expect("ps").stdout).into_owned();
        !state.trim().is_empty() && !state.trim().starts_with('Z')
    }

    /// Wait for the binary of `fx` to write its process id.
    fn wait_for_pid(fx: &Plain) -> String {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            match fs::read_to_string(fx.ws.join("pid")) {
                Ok(pid) if pid.ends_with('\n') => return pid.trim().to_string(),
                _ => assert!(Instant::now() < deadline, "the binary never started"),
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn assert_gone(pid: &str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while alive(pid) {
            assert!(Instant::now() < deadline, "process {pid} still runs");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// A binary that writes its process id and then waits.
    fn sleeper(tag: &str) -> Plain {
        let fx = Plain::new(tag);
        common::write(
            &fx.ws.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        common::write(
            &fx.ws.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        common::write(
            &fx.ws.join("src/main.rs"),
            "fn main() { std::fs::write(\"pid\", format!(\"{}\\n\", std::process::id())).unwrap(); \
             std::thread::sleep(std::time::Duration::from_secs(300)); }\n",
        );
        super::super::adopt_toolchain(&fx.home, &fx.ws);
        fx
    }

    #[test]
    fn native_cancel_leaves_no_process() {
        let fx = sleeper("native-cancel");
        fx.configure(&task("t", EXEC, ""));
        let mut child = common::command(&fx.home, &fx.ws)
            .args(["task", "run", "t"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        let pid = wait_for_pid(&fx);
        assert!(alive(&pid), "control: the binary waits");
        let sent = Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status();
        assert!(sent.expect("kill").success());
        assert_eq!(child.wait().expect("wait").code(), Some(130));
        assert_gone(&pid);
    }

    /// Linux only: elsewhere a native task that builds waits for the others of its wave.
    #[cfg(target_os = "linux")]
    #[test]
    fn native_task_stops_when_a_sibling_fails() {
        let fx = sleeper("native-sibling");
        let fail =
            "i=0; while [ ! -s pid ] && [ $i -lt 1200 ]; do sleep 0.1; i=$((i+1)); done; exit 3";
        fx.configure(
            &[
                task("wait", EXEC, ""),
                task("fail", &["sh", "-c", fail], "cache = false"),
                task("t", &["true"], "depends_on = [\"wait\", \"fail\"]"),
            ]
            .concat(),
        );
        let out = fx.run("t");
        assert_eq!(out.status.code(), Some(3), "{}", text(&out));
        assert_gone(&wait_for_pid(&fx));
    }

    /// Nothing is left when the process that started the task is killed.
    /// `ceiling: Linux only, elsewhere a killed xqua does not end a native command,
    /// revisit: when native commands run behind the action supervisor`.
    #[cfg(target_os = "linux")]
    #[test]
    fn native_killed_parent_leaves_no_process() {
        let fx = sleeper("native-kill");
        fx.configure(&task("t", EXEC, ""));
        let mut child = common::command(&fx.home, &fx.ws)
            .args(["task", "run", "t"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        let pid = wait_for_pid(&fx);
        let children = Command::new("pgrep")
            .args(["-P", &child.id().to_string()])
            .output()
            .expect("pgrep");
        let native = String::from_utf8_lossy(&children.stdout).trim().to_string();
        assert!(alive(&pid) && alive(&native), "control: both run");
        child.kill().expect("kill");
        child.wait().expect("wait");
        assert_gone(&native);
        assert_gone(&pid);
    }

    /// In the sandbox, tests may write in their Cargo workspace, not in what replaced it
    /// during the build.
    #[test]
    fn tests_do_not_write_to_a_replaced_workspace_root() {
        let fx = Plain::new("test-root-replaced");
        fx.configure("");
        let (root, other) = (fx.ws.join("nested"), fx.dir.join("other"));
        for (swaps, script) in [
            (false, String::new()),
            (
                true,
                format!(
                    "std::fs::rename({root:?}, {:?}).unwrap(); \
                     std::os::unix::fs::symlink({other:?}, {root:?}).unwrap();",
                    fx.ws.join("moved")
                ),
            ),
        ] {
            for dir in [&root, &other] {
                common::write(
                    &dir.join("Cargo.toml"),
                    "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
                );
                common::write(
                    &dir.join("Cargo.lock"),
                    "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
                );
                common::write(
                    &dir.join("src/lib.rs"),
                    "#[test]\nfn writes() { std::fs::write(\"ran\", \"\").unwrap(); }\n",
                );
                common::write(
                    &dir.join("build.rs"),
                    &format!(
                        "fn main() {{ println!(\"cargo:rerun-if-changed=build.rs\"); {script} }}\n"
                    ),
                );
            }
            if !swaps {
                super::super::adopt_toolchain(&fx.home, &root);
                let config = fx.home.join("config.toml");
                let settings = fs::read_to_string(&config).expect("config");
                common::write(
                    &config,
                    &format!(
                        "{settings}\n[build]\nsandbox = \"off\"\n[test]\nsandbox = \"auto\"\n"
                    ),
                );
            }
            let target = fx.dir.join("target");
            let target = target.to_str().expect("UTF-8");
            let args = ["test", "--lib", "--no-test-cache", "--target-dir", target];
            let out = common::xqua(&fx.home, &root, &args);
            assert!(!other.join("ran").exists(), "{}", text(&out));
            if swaps {
                assert!(root.is_symlink(), "control: the change ran");
                assert!(!out.status.success(), "{}", text(&out));
                assert!(text(&out).contains("sandbox"), "{}", text(&out));
            } else {
                ok(&out, "control: nothing changes");
                assert!(root.join("ran").exists(), "control: the test writes");
            }
        }
    }

    /// Units whose flags can name a program run again when they were made without a
    /// sandbox: the ones that link with an argument of a build script, and all with
    /// `rustflags`.
    #[test]
    fn native_reruns_units_with_flags_of_the_project() {
        let fx = Plain::new("native-flags");
        common::write(
            &fx.ws.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        common::write(
            &fx.ws.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        common::write(&fx.ws.join("src/lib.rs"), "pub fn demo() {}\n");
        common::write(&fx.ws.join("src/main.rs"), "fn main() { demo::demo() }\n");
        let script = |line: &str| {
            let text =
                format!("fn main() {{ println!(\"cargo:rerun-if-changed=build.rs\"); {line} }}\n");
            common::write(&fx.ws.join("build.rs"), &text);
        };
        super::super::adopt_toolchain(&fx.home, &fx.ws);
        let config = fx.home.join("config.toml");
        let settings = fs::read_to_string(&config).expect("config");
        let build = &["xqua", "build", "--why-rerun", "--json"];
        fx.configure(&task("build", build, ""));
        // The units that a native build runs again after one without a sandbox.
        let rerun = || {
            common::write(
                &config,
                &format!("{settings}\n[build]\nsandbox = \"off\"\n"),
            );
            ok(&common::xqua(&fx.home, &fx.ws, &build[1..]), "no sandbox");
            common::write(&config, &settings);
            let out = fx.run("build");
            ok(&out, "native");
            let units = common::first_json(&out)["data"]["why_rerun"].take();
            let units = units.as_array().expect("why_rerun").iter();
            units
                .filter(|unit| unit["reason"] == "sandbox_unenforced")
                .map(|unit| unit["unit"].as_str().expect("unit").to_string())
                .collect::<Vec<_>>()
        };
        let (lib, bin) = ("demo 0.1.0 (lib)", "demo 0.1.0 (bin demo)");
        let check = |what: &str, expected: &[&str]| {
            let mut units = rerun();
            units.retain(|unit| unit == lib || unit == bin);
            assert_eq!(units, expected, "{what}");
        };
        script("");
        check("no flags", &[]);
        script("println!(\"cargo:rustc-link-arg=-L/usr/lib\");");
        check("an argument for the linker", &[bin]);
        script("");
        common::write(
            &fx.ws.join(".cargo/config.toml"),
            "[build]\nrustflags = [\"--cfg\", \"demo\"]\n",
        );
        check("rustflags", &[lib, bin]);
    }

    /// JavaScript tools get the sandbox of the task too.
    #[test]
    fn native_js_tool_keeps_the_sandbox() {
        use std::os::unix::fs::PermissionsExt;
        let fx = Plain::new("native-js");
        let planted = fx.home.join("cas/planted");
        fs::create_dir_all(fx.home.join("cas")).expect("cas");
        let tool = fx.dir.join("tools/oxlint.sh");
        common::write(
            &tool,
            &format!(
                "#!/bin/sh\ncase \"$1\" in --version|-v|-V) echo 1.0.0; exit 0 ;; esac\n\
                 if touch '{}' 2>/dev/null; then echo '[]'; exit 0; fi\n\
                 echo '[]'\nexit 3\n",
                planted.display()
            ),
        );
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).expect("chmod");
        let package = "\"name\": \"demo\", \"version\": \"1.0.0\"";
        common::write(&fx.ws.join("package.json"), &format!("{{{package}}}"));
        common::write(
            &fx.ws.join("package-lock.json"),
            &format!(
                "{{{package}, \"lockfileVersion\": 3, \"packages\": {{\"\": {{{package}}}}}}}"
            ),
        );
        common::write(&fx.ws.join("app.ts"), "export const n = 1;\n");
        let path = tool.to_str().expect("UTF-8");
        let adopt = [
            "toolchain",
            "resolve",
            "--tool",
            "oxlint",
            "--version",
            "1.0.0",
        ];
        let adopted = common::xqua(&fx.home, &fx.ws, &[&adopt[..], &["--path", path]].concat());
        ok(&adopted, "adopt");

        let lint = &["xqua", "lint", "--eco", "js"];
        let config = fx.home.join("config.toml");
        let settings = fs::read_to_string(&config).expect("config");
        common::write(
            &config,
            &format!("{settings}\n[build]\nsandbox = \"off\"\n"),
        );
        fx.configure(&task("lint", lint, ""));
        let open = common::xqua(&fx.home, &fx.ws, &lint[1..]);
        ok(&open, "control: no sandbox");
        assert!(planted.exists(), "control: the tool wrote");
        fs::remove_file(&planted).expect("remove");

        let out = fx.run("lint");
        assert_eq!(out.status.code(), Some(3), "the tool ran: {}", text(&out));
        assert!(!planted.exists());
    }

    /// A gate that formats, in a session with a formatted crate.
    #[test]
    fn native_fmt_gate_seals_and_refuses_a_changed_file() {
        let fx = fixture("native-gate-fmt");
        common::write(
            &fx.worktree.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        common::write(&fx.worktree.join("src/lib.rs"), "pub fn demo() {}\n");
        common::commit_all(&fx.worktree, "crate");
        add_gates(
            &fx,
            "[[gates.checks]]\nname = \"fmt\"\nargv = [\"xqua\", \"fmt\", \"--check\"]\n\n\
             [[gates.checks]]\nname = \"rewrite\"\nargv = [\"xqua\", \"fmt\"]\n",
        );
        let (out, value) = run_json(&fx, &["--gate", "fmt"]);
        ok(&out, "fmt gate");
        assert_eq!(value["data"]["replayed"], false, "{value}");
        let label = value["data"]["sandbox"].as_str().unwrap_or("");
        super::super::assert_enforced_sandbox(label, &value);
        // `rustfmt` gets no loopback of its own.
        assert_eq!(value["data"]["own_loopback"], false, "{value}");
        assert_eq!(evidence(&fx, "gate").len(), 1);

        common::write(&fx.worktree.join("src/lib.rs"), "pub fn demo()   {}\n");
        common::commit_all(&fx.worktree, "badly formatted");
        let (out, value) = run_json(&fx, &["--gate", "fmt"]);
        assert_eq!(out.status.code(), Some(1), "{value}");
        let (out, value) = run_json(&fx, &["--gate", "rewrite"]);
        assert!(!out.status.success(), "{value}");
        assert_eq!(value["error"]["code"], "gate.tree_changed", "{value}");
    }

    /// What `xqua init` writes works as written.
    #[test]
    fn init_template_works() {
        let fx = Plain::new("native-init");
        common::write(
            &fx.ws.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        common::write(
            &fx.ws.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        common::write(&fx.ws.join("src/lib.rs"), "pub fn demo() {}\n");
        super::super::adopt_toolchain(&fx.home, &fx.ws);
        common::git(&fx.ws, &["init", "-q", "-b", "main"]);
        let run = |args: &[&str]| {
            let out = common::xqua(&fx.home, &fx.ws, args);
            ok(&out, &format!("{args:?}"));
            out
        };
        run(&["init", "--no-agents", "--no-index"]);
        run(&["workspace", "init"]);
        common::commit_all(&fx.ws, "init");
        run(&["workspace", "add", ".", "--pin", "main"]);
        common::commit_all(&fx.ws, "member");
        let new = [
            "session",
            "new",
            "--workspace",
            "ws",
            "--slug",
            "s",
            "--json",
        ];
        let created = json_stdout(&run(&new));
        let id = created["data"]["id"].as_str().expect("session id");
        run(&["session", "open", id]);
        let worktree = created["data"]["repos"][0]["worktree"].as_str();
        let worktree = Path::new(worktree.expect("worktree"));
        let args = ["run", "--gate", "fmt", "--in", id, "--json"];
        ok(&common::xqua(&fx.home, worktree, &args), "fmt gate");
        ok(&fx.run("check-affected"), "task of the template");
    }
}

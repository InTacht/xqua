//! How a native task runs: its program, environment, output, and cache.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use xqua_test_support::registry::RegistryServer;

use super::common::{self, allow, command, first_json, json_out, ok, task, write};

const HEAD: &str = "[workspace]\nschema = 1\nname = \"n\"\nmembers = []\n";
const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";
const SIM: &[&str] = &["xqua", "sim", "--seeds", "1", "--ticks", "2"];
const EXEC: &[&str] = &["xqua", "exec", "-q", "--"];

struct Fx {
    dir: PathBuf,
    home: PathBuf,
    ws: PathBuf,
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn script(path: &Path, body: &str) {
    write(path, &format!("#!/bin/sh\n{body}\n"));
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

impl Fx {
    /// A package `demo` with the given `main.rs`.
    fn new(tag: &str, main: &str) -> Self {
        let dir = xqua_test_support::scratch(tag);
        let home = common::fresh_home(&dir);
        let ws = dir.join("ws");
        write(
            &ws.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write(
            &ws.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        write(
            &ws.join("rust-toolchain.toml"),
            &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
        );
        write(&ws.join("src/main.rs"), main);
        Self { dir, home, ws }
    }

    fn configure(&self, tasks: &[String]) {
        write(
            &self.ws.join("xqua.toml"),
            &format!("{HEAD}{}", tasks.concat()),
        );
    }

    fn run(&self, args: &[&str]) -> Output {
        common::xqua(&self.home, &self.ws, &[&["task", "run"], args].concat())
    }

    fn code(&self, args: &[&str]) -> Value {
        let out = self.run(&[args, &["--json"]].concat());
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out));
        json_out(&out)["error"]["code"].clone()
    }

    /// `PATH` with a program `xqua` in front that leaves the returned file.
    fn planted_path(&self) -> (String, PathBuf) {
        let marker = self.ws.join("planted");
        script(&self.dir.join("fake/xqua"), "echo ran > planted");
        let path = std::env::var("PATH").unwrap_or_default();
        (
            format!("{}:{path}", self.dir.join("fake").display()),
            marker,
        )
    }

    fn sims(&self) -> usize {
        let out = common::xqua(&self.home, &self.ws, &["evidence", "ls", "--json"]);
        ok(&out, "evidence ls");
        json_out(&out)["data"]["records"]
            .as_array()
            .expect("records")
            .len()
    }
}

/// `sandbox = "off"` still starts what `PATH` names. A sandboxed task runs the
/// program that runs the task.
#[test]
fn native_runs_itself_and_off_uses_path() {
    let fx = Fx::new("native-self", "fn main() {}\n");
    let (path, marker) = fx.planted_path();
    let run = |extra: &str| {
        fx.configure(&[task("t", SIM, extra)]);
        let mut command = command(&fx.home, &fx.ws);
        command.env("PATH", &path).args(["task", "run", "t"]);
        ok(&command.output().expect("run xqua"), extra);
        marker.exists()
    };
    assert!(!run(""), "a native task ran the xqua on PATH");
    assert!(!run("sandbox = \"require\""));
    allow(&fx.home, &fx.ws, "sandbox_off = [\"t\"]");
    assert!(run("sandbox = \"off\""), "control: off uses PATH");
}

/// The task uses the home of the caller, seals its evidence there, and runs every
/// time.
#[test]
fn native_sim_task_seals_in_the_outer_home() {
    let fx = Fx::new("native-home", "fn main() {}\n");
    let user = fx.dir.join("user");
    fs::create_dir_all(&user).expect("user home");
    let sealing = [SIM, &["--check-determinism"]].concat();
    fx.configure(&[task("t", &sealing, "cache = true")]);
    let before = fx.sims();
    for _ in 0..2 {
        let mut command = command(&fx.home, &fx.ws);
        command
            .env("HOME", &user)
            .args(["task", "run", "t", "--json"]);
        let out = command.output().expect("run xqua");
        ok(&out, "sim task");
        let ran = &json_out(&out)["data"]["waves"][0]["tasks"][0];
        assert_eq!(ran["mode"], "native", "{ran}");
        assert_eq!(ran["sandbox"], "not_applicable", "{ran}");
    }
    assert_eq!(fx.sims(), before + 2);
    assert!(!user.join(".xqua").exists(), "the task used another home");

    let listed = common::xqua(&fx.home, &fx.ws, &["task", "ls", "--json"]);
    assert_eq!(json_out(&listed)["data"]["tasks"][0]["native"], true);
}

/// The file of the running program is replaced between two tasks. The program that
/// runs stays the one that started.
#[test]
fn native_exe_swap_runs_the_original() {
    let fx = Fx::new(
        "native-swap",
        "fn main() { println!(\"value={}\", env!(\"VALUE\")); }\n",
    );
    write(
        &fx.ws.join("build.rs"),
        "fn main() { println!(\"cargo:rustc-env=VALUE=7\"); }\n",
    );
    let exe = fx.ws.join("bin/xqua");
    fs::create_dir_all(fx.ws.join("bin")).expect("bin");
    fs::copy(common::BIN, &exe).expect("copy xqua");
    let marker = fx.ws.join("planted");
    script(
        &fx.dir.join("planted.sh"),
        &format!("echo ran > {}", marker.display()),
    );
    let swap = "rm bin/xqua && cp ../planted.sh bin/xqua && cp ../planted.sh 'bin/xqua (deleted)'";
    fx.configure(&[
        task(
            "swap",
            &["sh", "-c", swap],
            "cache = false\nsandbox = \"off\"",
        ),
        task("build", &["xqua", "build"], "depends_on = [\"swap\"]"),
        task(
            "check",
            &["xqua", "check", "--affected"],
            "depends_on = [\"build\"]",
        ),
    ]);
    write(&fx.ws.join(".gitignore"), "/target\n/planted\n/xqua.lock\n");
    common::git(&fx.ws, &["init", "-q", "-b", "main"]);
    common::commit_all(&fx.ws, "init");
    // The check starts the daemon, which is this program too.
    write(&fx.home.join("config.toml"), "");
    allow(&fx.home, &fx.ws, "sandbox_off = [\"swap\"]");
    let out = Command::new(&exe)
        .current_dir(&fx.ws)
        .env("XQUA_HOME", &fx.home)
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("CARGO_TARGET_DIR")
        .env("XQUA_DAEMON", "1")
        .args(["task", "run", "check"])
        .output()
        .expect("run copy");
    let status = common::xqua(&fx.home, &fx.ws, &["daemon", "status"]);
    let _ = common::xqua(&fx.home, &fx.ws, &["daemon", "stop"]);
    ok(&out, "tasks after the swap");
    assert!(!marker.exists(), "a replaced program ran");
    assert!(text(&status).contains("daemon_id="), "{}", text(&status));
    assert!(fx.ws.join("target/debug/demo").is_file());
}

/// Exit code and output reach the caller as from any other task.
#[test]
fn native_exit_code_and_output() {
    let main = "fn main() { let arg = std::env::args().nth(1).unwrap(); println!(\"out-{arg}\"); \
                eprintln!(\"err-{arg}\"); std::process::exit(arg.parse().unwrap()); }\n";
    let fx = Fx::new("native-output", main);
    let exec = |name: &str, exit: &str| task(name, &[EXEC, &[exit]].concat(), "");
    fx.configure(&[
        exec("t", "7"),
        exec("a", "0"),
        exec("b", "0"),
        task("both", &["true"], "depends_on = [\"a\", \"b\"]"),
    ]);
    let out = fx.run(&["t"]);
    assert_eq!(out.status.code(), Some(7), "{}", text(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("out-7\n"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("err-7\n"));

    let out = fx.run(&["t", "--json"]);
    assert_eq!(out.status.code(), Some(7), "{}", text(&out));
    let entry = &json_out(&out)["data"]["waves"][0]["tasks"][0];
    assert_eq!(entry["exit"], 7, "{entry}");
    assert_eq!(entry["stdout_excerpt"], "out-7\n", "{entry}");

    // Both of one wave, with room for one job.
    write(
        &fx.home.join("config.toml"),
        "[daemon]\nenabled = false\n[jobs]\ncpu = 1\n",
    );
    let out = fx.run(&["both"]);
    ok(&out, "parallel tasks");
    let printed = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(printed.matches("out-0\n").count(), 2, "{printed}");
}

/// A native task has no stored result, but what depends on it can have one.
#[test]
fn native_task_runs_each_time_and_feeds_a_cached_one() {
    let main = "fn main() { use std::io::Write; \
                let mut runs = std::fs::OpenOptions::new().create(true).append(true).open(\"runs\").unwrap(); \
                writeln!(runs, \"x\").unwrap(); std::fs::write(\"made\", \"same\").unwrap(); }\n";
    let fx = Fx::new("native-cache", main);
    fx.configure(&[
        task("make", EXEC, "cache = true\noutputs = [\"made\"]"),
        task(
            "use",
            &["sh", "-c", "echo x >> used; cat made > copy"],
            "depends_on = [\"make\"]\ninputs = [\"src/**\"]\noutputs = [\"copy\"]\nread_patch = \"off\"",
        ),
    ]);
    let lines = |name: &str| {
        let text = fs::read_to_string(fx.ws.join(name)).expect(name);
        text.lines().count()
    };
    for round in 1..=2 {
        ok(&fx.run(&["use"]), "use");
        assert_eq!(lines("runs"), round);
        assert_eq!(lines("used"), 1, "the dependent replays");
    }
}

/// Nothing of a wave starts when a later native task breaks a rule.
#[test]
fn native_closure_is_checked_before_the_first_task() {
    let fx = Fx::new("native-closure", "fn main() {}\n");
    let first = task("first", &["touch", "ran"], "cache = false");
    let after = "depends_on = [\"first\"]";
    let argv = |more: &[&'static str]| [&["xqua", "check"], more].concat();
    let with = |argv: &[&str]| fx.configure(&[first.clone(), task("t", argv, after)]);
    for (argv, code) in [
        (argv(&["--sandbox", "off"]), "native.sandbox_conflict"),
        (argv(&["--via", "cargo"]), "native.flag_refused"),
        (argv(&["--in", "s"]), "native.flag_refused"),
        (argv(&["--lock-timeout", "9"]), "native.flag_refused"),
        (argv(&["-pdemo"]), "native.flag_refused"),
        (argv(&["--target-dir", "../t"]), "native.path_refused"),
        (argv(&["--target-dir", "/t"]), "native.path_refused"),
        (
            argv(&["--manifest-path", "../Cargo.toml"]),
            "native.path_refused",
        ),
    ] {
        with(&argv);
        assert_eq!(fx.code(&["t"]), code, "{argv:?}");
    }
    // A link has to stay inside too.
    let link = fx.ws.join("link");
    std::os::unix::fs::symlink(&fx.dir, &link).expect("link");
    with(&argv(&["--target-dir", "link/t"]));
    assert_eq!(fx.code(&["t"]), "native.path_refused");
    fs::remove_file(link).expect("remove link");

    with(&argv(&[]));
    let nested = command(&fx.home, &fx.ws)
        .env("XQUA_IN_ACTION", "1")
        .args(["task", "run", "t", "--json"])
        .output()
        .expect("run xqua");
    assert!(!nested.status.success(), "{}", text(&nested));
    assert!(!fx.ws.join("ran").exists(), "the first task ran");
    ok(&fx.run(&["t"]), "control: an allowed command");
    assert!(fx.ws.join("ran").exists());
}

/// A target directory that only a file in the repository names is refused.
#[test]
fn native_target_dir_of_the_repository_is_refused() {
    let fx = Fx::new("native-target", "fn main() {}\n");
    fx.configure(&[task("t", &["xqua", "check"], "")]);
    write(
        &fx.ws.join(".cargo/config.toml"),
        "[build]\ntarget-dir = \"../elsewhere\"\n",
    );
    let out = fx.run(&["t"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(text(&out).contains("native.path_refused"), "{}", text(&out));
    assert!(!fx.dir.join("elsewhere").exists());
}

#[test]
fn native_read_patch_reaches_the_build() {
    let fx = Fx::new("native-read-patch", "fn main() {}\n");
    write(&fx.ws.join("build.rs"), "fn main() {}\n");
    let build = ["xqua", "build", "--json"];
    let require = "read_patch = \"require\"";
    fx.configure(&[
        task("build", &build, ""),
        task("strict", &build, require),
        task("exec", EXEC, require),
        task("weak", &["xqua", "build", "--read-patch", "auto"], require),
        task("fmt", &["xqua", "fmt", "--check"], require),
        task("sim", SIM, ""),
    ]);
    ok(&fx.run(&["build"]), "control");
    // Where another tracer follows this test, `require` cannot work. It arrives
    // there too.
    let result = first_json(&fx.run(&["strict"]));
    assert_eq!(result["data"]["read_patch_mode"], "require", "{result}");
    let exec = fx.run(&["exec"]);
    assert!(
        exec.status.success() || text(&exec).contains("readpatch."),
        "{}",
        text(&exec)
    );
    assert_eq!(fx.code(&["weak"]), "native.read_patch_conflict");
    assert_eq!(fx.code(&["fmt"]), "readpatch.unsupported");
    ok(&fx.run(&["sim"]), "control: sim without the option");
    let refused = fx.code(&["sim", "--read-patch", "require"]);
    assert_eq!(refused, "readpatch.unsupported");
}

/// No code of the project sees the remote settings.
#[test]
fn native_remote_settings_stay_with_xqua() {
    let token = "token-of-the-remote-cache";
    let seen = "std::env::vars().filter(|(k, v)| k == \"XQUA_NATIVE_REMOTE\" || v.contains(\"token-of-the\") || v.contains(\"127.0.0.1\")).count()";
    let fx = Fx::new(
        "native-remote",
        &format!(
            "fn main() {{ println!(\"seen build={{}} exec={{}}\", env!(\"SEEN\"), {seen}); }}\n\
             #[test]\nfn env() {{ assert_eq!({seen}, 0); }}\n"
        ),
    );
    write(
        &fx.ws.join("build.rs"),
        &format!("fn main() {{ println!(\"cargo:rustc-env=SEEN={{}}\", {seen}); }}\n"),
    );
    let server = RegistryServer::start(Vec::new()).expect("server");
    let configure = |url: &str| {
        fx.configure(&[
            format!("\n[remote]\nurl = {}\n", json!(url)),
            task("exec", EXEC, ""),
            task("test", &["xqua", "test", "--no-test-cache"], ""),
            task("sim", SIM, ""),
        ]);
    };
    let run = |args: &[&str]| {
        command(&fx.home, &fx.ws)
            .env("XQUA_REMOTE_TOKEN", token)
            .args(["task", "run"])
            .args(args)
            .output()
            .expect("run xqua")
    };
    configure(&server.url());
    let entry = format!("remote = {{ url = {} }}", json!(server.url()));
    allow(&fx.home, &fx.ws, &entry);
    let out = run(&["exec"]);
    ok(&out, "exec");
    assert!(text(&out).contains("seen build=0 exec=0"), "{}", text(&out));
    ok(&run(&["test"]), "test");

    let noted = run(&["sim", "--remote-require"]);
    assert!(
        text(&noted).contains("remote cache is not used by sim"),
        "{}",
        text(&noted)
    );
}

/// A native task that requires the remote refuses the one that nobody approved, and
/// does not take that of the user instead.
#[test]
fn native_task_refuses_an_unapproved_required_remote() {
    let fx = Fx::new("native-unapproved", "fn main() {}\n");
    let [asked, own] = [(), ()].map(|()| RegistryServer::start(Vec::new()).expect("server"));
    fx.configure(&[
        format!("\n[remote]\nurl = {}\n", json!(asked.url())),
        task("strict", &["xqua", "build", "--remote-require"], ""),
        task("plain", &["xqua", "build"], ""),
    ]);
    common::append_config(
        &fx.home,
        &format!("[remote]\nurl = {}\nmode = \"read\"", json!(own.url())),
    );
    let out = fx.run(&["strict"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(text(&out).contains("grant.not_allowed"), "{}", text(&out));
    assert!(own.requests().is_empty(), "the home remote was used");
    // Only the outer command says what is not approved.
    let out = fx.run(&["plain"]);
    ok(&out, "plain");
    assert_eq!(
        text(&out).matches("[[grants]]").count(),
        1,
        "{}",
        text(&out)
    );
    assert!(!own.requests().is_empty(), "control: the home remote works");
    assert!(
        asked.requests().is_empty(),
        "the unapproved remote was used"
    );
}

/// A shell line that runs this `xqua` with the home of the test.
fn sh_xqua(fx: &Fx, args: &str) -> String {
    format!("XQUA_HOME={} {} {args}", fx.home.display(), common::BIN)
}

/// Another process that holds the build lock of the checkout. Its first build has to
/// be done.
fn hold_lock(fx: &Fx) -> Child {
    let locks = fs::read_dir(fx.home.join("build/engine/locks")).expect("locks");
    let lock = locks
        .map(|entry| entry.expect("entry").path())
        .next()
        .expect("one lock");
    let ready = fx.dir.join("held");
    let child = Command::new("flock")
        .arg("-o")
        .arg(lock)
        .args(["sh", "-c", "touch \"$1\"; exec sleep 60", "sh"])
        .arg(&ready)
        .spawn()
        .expect("flock");
    until("the lock is held", || ready.exists());
    child
}

fn until(what: &str, done: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < end, "{what}: not in time");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Start `xqua args` and return once a process in the workspace waits for the lock.
fn start_waiting(fx: &Fx, args: &[&str]) -> Child {
    let child = command(&fx.home, &fx.ws)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start xqua");
    until("a process waits for the lock", || {
        let locks = fs::read_to_string("/proc/locks").expect("locks");
        let waits =
            |pid: &str| fs::read_link(format!("/proc/{pid}/cwd")).is_ok_and(|cwd| cwd == fx.ws);
        locks
            .lines()
            .filter(|line| line.contains("-> FLOCK"))
            .any(|line| line.split_whitespace().nth(5).is_some_and(waits))
    });
    child
}

fn signal(child: &Child, name: &str) {
    let status = Command::new("kill")
        .args([name, &child.id().to_string()])
        .status();
    assert!(status.expect("kill").success());
}

/// The programs that still run in the workspace.
fn left_in(ws: &Path) -> Vec<String> {
    let entries = fs::read_dir("/proc").expect("proc").flatten();
    entries
        .filter(|entry| fs::read_link(entry.path().join("cwd")).is_ok_and(|cwd| cwd == ws))
        .map(|entry| fs::read_to_string(entry.path().join("cmdline")).unwrap_or_default())
        .filter(|line| !line.is_empty())
        .collect()
}

/// The tasks of a wave run side by side. Those that need the build lock wait for the
/// one that holds it, also below a shell, and an explicit `--lock-timeout` bounds that.
#[test]
fn native_wave_waits_for_the_build_lock() {
    // `other` can only write `go` if it runs beside the test that holds the lock.
    let main = "fn main() {}\n#[test]\nfn slow() { use std::{fs, path::Path, thread::sleep, time::Duration}; \
                fs::write(\"held\", \"\").unwrap(); \
                for _ in 0..600 { if Path::new(\"go\").exists() { break; } sleep(Duration::from_millis(50)); } \
                assert!(Path::new(\"go\").exists()); sleep(Duration::from_secs(4)); }\n";
    let fx = Fx::new("native-wave", main);
    let after = |line: &str| format!("while [ ! -e held ]; do sleep 0.05; done; {line}");
    let below_shell = after(&sh_xqua(&fx, "check"));
    let in_shell = after(&format!("{}; true", sh_xqua(&fx, "exec -q")));
    let off = "cache = false\nsandbox = \"off\"";
    fx.configure(&[
        task("long", &["xqua", "test", "--no-test-cache"], ""),
        task("short-a", &["sh", "-c", &below_shell], off),
        task("short-b", &["sh", "-c", &in_shell], off),
        task("other", &["sh", "-c", &after("touch go")], "cache = false"),
        task(
            "all",
            &["true"],
            "depends_on = [\"long\", \"short-a\", \"short-b\", \"other\"]",
        ),
    ]);
    allow(&fx.home, &fx.ws, "sandbox_off = [\"short-a\", \"short-b\"]");
    let out = fx.run(&["all", "-j", "4"]);
    ok(&out, "the wave");
    let printed = text(&out);
    let note = "Blocking waiting for checkout build lock (xqua test (process ";
    assert!(printed.contains(note), "{printed}");

    for file in ["held", "go"] {
        fs::remove_file(fx.ws.join(file)).expect(file);
    }
    let args = ["--lock-timeout", "1", "task", "run", "all", "-j", "4"];
    let out = common::xqua(&fx.home, &fx.ws, &args);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(text(&out).contains("engine.busy"), "{}", text(&out));
}

/// Each task that is not cached gets the wait, unless it sets its own. A program that
/// runs under the lock does not, and it is part of no key.
#[test]
fn native_lock_wait_reaches_every_task() {
    let main = "fn main() { println!(\"exec={}\", std::env::var(\"XQUA_LOCK_WAIT\").unwrap()); }\n\
                #[test]\nfn unset() { assert!(std::env::var_os(\"XQUA_LOCK_WAIT\").is_none()); }\n";
    let fx = Fx::new("native-lock-wait", main);
    write(
        &fx.ws.join("build.rs"),
        "fn main() { println!(\"cargo:rerun-if-env-changed=XQUA_LOCK_WAIT\"); \
         assert!(std::env::var_os(\"XQUA_LOCK_WAIT\").is_none()); }\n",
    );
    let show = |name: &str| format!("echo {name}=$XQUA_LOCK_WAIT");
    fx.configure(&[
        task("boxed", &["sh", "-c", &show("boxed")], "cache = false"),
        task(
            "off",
            &["sh", "-c", &show("off")],
            "cache = false\nsandbox = \"off\"",
        ),
        task(
            "cached",
            &["sh", "-c", &show("cached")],
            "inputs = [\"src/**\"]",
        ),
        task(
            "own",
            &["sh", "-c", &show("own")],
            "cache = false\nenv = { XQUA_LOCK_WAIT = \"7\" }",
        ),
        task("exec", EXEC, ""),
        task("test", &["xqua", "test"], ""),
        task(
            "all",
            &["true"],
            "depends_on = [\"boxed\", \"off\", \"cached\", \"own\", \"exec\", \"test\"]",
        ),
    ]);
    allow(&fx.home, &fx.ws, "sandbox_off = [\"off\"]");
    let run = |args: &[&str], env: Option<&str>| {
        let mut run = command(&fx.home, &fx.ws);
        run.env_remove("XQUA_LOCK_WAIT")
            .args(args)
            .args(["task", "run", "all"]);
        if let Some(name) = env {
            run.env(name, "1");
        }
        let out = run.output().expect("run xqua");
        ok(&out, "tasks");
        text(&out)
    };
    let first = run(&[], None);
    for line in ["boxed=3600", "off=3600", "cached=\n", "own=7", "exec=3600"] {
        assert!(first.contains(line), "{line}: {first}");
    }
    let explicit = run(&["--lock-timeout", "50"], None);
    for line in ["boxed=50", "off=50", "own=7", "exec=50"] {
        assert!(explicit.contains(line), "{line}: {explicit}");
    }
    // A replay prints nothing.
    assert!(!explicit.contains("cached="), "it replays: {explicit}");
    assert!(
        !explicit.contains("Compiled"),
        "nothing builds again: {explicit}"
    );
    // Below a test suite, whose `xqua` may hold the lock.
    let suite = run(&[], Some("XQUA_IN_SUITE"));
    assert!(suite.contains("boxed=120"), "{suite}");
}

/// An `xqua` that a test starts in the same checkout would wait for its own parent. It
/// fails at once, also with a task runner between them. `xqua exec` holds no lock while
/// its program runs.
#[test]
fn native_wait_for_the_own_parent_fails_at_once() {
    let main = "fn main() { run(&[\"check\"]); }\n\
                fn run(args: &[&str]) { \
                let out = std::process::Command::new(BIN).env(\"XQUA_HOME\", HOME).args(args).output().unwrap(); \
                print!(\"code={:?} {}\", out.status.code(), String::from_utf8_lossy(&out.stderr)); }\n\
                #[test]\nfn nested() { run(&[\"check\"]); run(&[\"task\", \"run\", \"check\"]); }\n";
    let fx = Fx::new("native-own-parent", "");
    let consts = format!(
        "const BIN: &str = {:?};\nconst HOME: &str = {:?};\n",
        common::BIN,
        fx.home
    );
    write(&fx.ws.join("src/main.rs"), &format!("{consts}{main}"));
    let off = "cache = false\nsandbox = \"off\"";
    fx.configure(&[
        task("check", &["xqua", "check"], ""),
        task(
            "test",
            &[
                "sh",
                "-c",
                &sh_xqua(&fx, "test --sandbox trace -- --nocapture"),
            ],
            off,
        ),
        task(
            "exec",
            &["sh", "-c", &sh_xqua(&fx, "exec -q --sandbox off")],
            off,
        ),
    ]);
    allow(&fx.home, &fx.ws, "sandbox_off = [\"test\", \"exec\"]");
    let start = Instant::now();
    let out = fx.run(&["test"]);
    ok(&out, "test");
    let printed = text(&out);
    assert_eq!(
        printed.matches("started this command").count(),
        2,
        "{printed}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(60),
        "{:?}",
        start.elapsed()
    );

    let out = fx.run(&["exec"]);
    ok(&out, "exec");
    assert!(text(&out).contains("code=Some(0)"), "{}", text(&out));
}

/// Ctrl-C and a failed sibling end a task that waits for the lock at once and leave no
/// process. If the holder is killed, the task goes on.
#[test]
fn native_wait_ends_with_the_run_or_the_holder() {
    let fx = Fx::new("native-wait-ends", "fn main() {}\n");
    let off = "cache = false\nsandbox = \"off\"";
    fx.configure(&[
        task("native", &["xqua", "check"], ""),
        task(
            "shell",
            &["sh", "-c", &format!("{}; true", sh_xqua(&fx, "check"))],
            off,
        ),
        task(
            "fails",
            &[
                "sh",
                "-c",
                "while [ ! -e fail ]; do sleep 0.05; done; exit 7",
            ],
            "cache = false",
        ),
        task(
            "both",
            &["true"],
            "depends_on = [\"native\", \"shell\", \"fails\"]",
        ),
    ]);
    allow(&fx.home, &fx.ws, "sandbox_off = [\"shell\"]");
    ok(&common::xqua(&fx.home, &fx.ws, &["check"]), "first build");
    let mut holder = hold_lock(&fx);
    let ends = |child: Child, code: i32| {
        let start = Instant::now();
        let out = child.wait_with_output().expect("wait");
        assert_eq!(out.status.code(), Some(code), "{}", text(&out));
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
        until("no process is left", || left_in(&fx.ws).is_empty());
    };
    for name in ["native", "shell"] {
        let child = start_waiting(&fx, &["task", "run", name]);
        signal(&child, "-INT");
        ends(child, 130);
    }
    // `fix` turns signals into a flag before it waits.
    let child = start_waiting(&fx, &["fix", "--machine-applicable"]);
    signal(&child, "-INT");
    ends(child, 130);

    let child = start_waiting(&fx, &["task", "run", "both", "-j", "3"]);
    write(&fx.ws.join("fail"), "");
    ends(child, 7);

    for name in ["native", "shell"] {
        let child = start_waiting(&fx, &["task", "run", name]);
        signal(&holder, "-KILL");
        holder.wait().expect("holder");
        ends(child, 0);
        fs::remove_file(fx.dir.join("held")).expect("held");
        holder = hold_lock(&fx);
    }
    signal(&holder, "-KILL");
    holder.wait().expect("holder");
}

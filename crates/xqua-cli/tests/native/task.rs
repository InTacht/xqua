//! How a native task runs: its program, environment, output, and cache.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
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

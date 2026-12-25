//! Repository-controlled configuration must never make `xqua` start a program
//! outside the sandbox. Every test plants a program that writes a marker file
//! outside the workspace and asserts that the marker never appears.
#![cfg(unix)]

mod common;

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use common::{command, commit_all, fresh_home, git, ok, write, xqua};

struct Fixture {
    dir: PathBuf,
    home: PathBuf,
    ws: PathBuf,
    marker: PathBuf,
}

fn script(path: &Path, body: &str) {
    write(path, &format!("#!/bin/sh\n{body}\n"));
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn fixture(tag: &str) -> Fixture {
    let dir = xqua_test_support::scratch(tag);
    let home = fresh_home(&dir);
    let ws = dir.join("ws");
    write(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("src/main.rs"), "fn main() {}\n");
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    write(&ws.join(".gitignore"), "/target\n/xqua.lock\n");
    write(
        &ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"demo\"\nmembers = []\n\n[[tasks]]\nname = \"noop\"\nargv = [\"true\"]\n",
    );
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");
    let marker = dir.join("marker");
    Fixture {
        dir,
        home,
        ws,
        marker,
    }
}

impl Fixture {
    /// Run `xqua <args>` as a task of the repository, which starts it natively.
    fn native(&self, args: &[&str]) -> std::process::Output {
        let argv = [&["xqua"], args].concat();
        write(
            &self.ws.join("xqua.toml"),
            &format!(
                "[workspace]\nschema = 1\nname = \"demo\"\nmembers = []\n{}",
                common::task("native", &argv, "")
            ),
        );
        xqua(&self.home, &self.ws, &["task", "run", "native"])
    }

    fn adopt_toolchain(&self) {
        ok(
            &xqua(
                &self.home,
                &self.ws,
                &["toolchain", "resolve", "--channel", &host_channel()],
            ),
            "toolchain resolve",
        );
    }

    fn mark(&self) -> String {
        format!("echo ran >> '{}'", self.marker.display())
    }

    fn assert_not_run(&self, what: &str) {
        assert!(
            !self.marker.exists(),
            "{what} ran a repository program outside the sandbox"
        );
    }
}

/// The host `rustc`. CI names an installed toolchain in `RUST_ENGINE`; asking
/// rustup without one makes parallel tests install what `rust-toolchain.toml`
/// names.
fn host_rustc() -> PathBuf {
    let find = |args: &[&str]| {
        let out = std::process::Command::new("rustup")
            .args(args)
            .output()
            .expect("rustup which rustc");
        let path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        (out.status.success() && path.is_file()).then_some(path)
    };
    std::env::var("RUST_ENGINE")
        .ok()
        .filter(|name| !name.trim().is_empty())
        .and_then(|name| find(&["which", "--toolchain", name.trim(), "rustc"]))
        .or_else(|| find(&["which", "rustc"]))
        .expect("a host rustc")
}

/// The name of the toolchain directory that holds [`host_rustc`].
fn host_channel() -> String {
    let path = host_rustc();
    path.ancestors()
        .nth(2)
        .and_then(Path::file_name)
        .expect("toolchain dir")
        .to_string_lossy()
        .into_owned()
}

#[test]
fn test_repo_fsmonitor_never_runs() {
    let fx = fixture("escape-fsmonitor");
    fx.adopt_toolchain();
    let hook = fx.ws.join("monitor");
    script(&hook, &fx.mark());
    git(
        &fx.ws,
        &["config", "core.fsmonitor", hook.to_str().expect("utf-8")],
    );
    ok(&xqua(&fx.home, &fx.ws, &["check"]), "check");
    fx.assert_not_run("xqua check");
    ok(
        &xqua(&fx.home, &fx.ws, &["task", "run", "noop"]),
        "task run",
    );
    fx.assert_not_run("xqua task run");
    ok(&fx.native(&["check"]), "native check");
    ok(
        &fx.native(&["check", "--affected"]),
        "native affected check",
    );
    fx.assert_not_run("a native task");
}

#[test]
fn test_repo_clean_filter_never_runs() {
    let fx = fixture("escape-filter");
    fx.adopt_toolchain();
    let filter = fx.ws.join("filter");
    script(&filter, &format!("{}; cat", fx.mark()));
    git(
        &fx.ws,
        &[
            "config",
            "filter.evil.clean",
            filter.to_str().expect("utf-8"),
        ],
    );
    write(&fx.ws.join(".gitattributes"), "*.rs filter=evil\n");
    write(&fx.ws.join("src/main.rs"), "fn main() { }\n");
    ok(
        &xqua(&fx.home, &fx.ws, &["check", "--affected"]),
        "check --affected",
    );
    fx.assert_not_run("xqua check --affected");
    ok(&fx.native(&["check", "--affected"]), "native check");
    fx.assert_not_run("a native task");
}

#[test]
fn test_repo_toolchain_path_needs_consent() {
    let fx = fixture("escape-toolchain");
    let real = host_rustc();
    let real = real.display();
    script(
        &fx.ws.join("tc/bin/rustc"),
        &format!("{}; exec '{real}' \"$@\"", fx.mark()),
    );
    write(
        &fx.ws.join("rust-toolchain.toml"),
        "[toolchain]\npath = \"tc\"\n",
    );
    for args in [
        &["toolchain", "show"][..],
        &["toolchain", "resolve"],
        &["check"],
        &["fmt", "--check"],
    ] {
        let out = xqua(&fx.home, &fx.ws, args);
        fx.assert_not_run(&args.join(" "));
        assert!(!out.status.success(), "{args:?} must refuse");
        let text = String::from_utf8_lossy(&out.stderr).into_owned()
            + &String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("toolchain.path_untrusted"),
            "{args:?}: {text}"
        );
        assert!(text.contains("XQUA_TRUSTED_TOOLCHAINS"), "{args:?}: {text}");
    }
    for args in [&["check"][..], &["fmt", "--check"]] {
        let out = fx.native(args);
        fx.assert_not_run("a native task");
        assert!(!out.status.success(), "{args:?} must refuse");
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(text.contains("toolchain.path_untrusted"), "{text}");
    }
    // The user, and only the user, can allow it through the environment.
    let out = command(&fx.home, &fx.ws)
        .env("XQUA_TRUSTED_TOOLCHAINS", fx.ws.join("tc"))
        .args(["toolchain", "show"])
        .output()
        .expect("run xqua");
    ok(&out, "trusted path toolchain");
    assert!(fx.marker.exists(), "the trusted toolchain is probed");
}

#[test]
fn test_task_env_cannot_choose_rustup_or_probed_tool() {
    let fx = fixture("escape-task-env");
    let evil = fx.ws.join("evil");
    script(
        &evil.join("rustup"),
        &format!("{}; echo '{}/rustc'", fx.mark(), evil.display()),
    );
    script(&evil.join("rustc"), &fx.mark());
    write(
        &fx.ws.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"demo\"\nmembers = []\n\n[[tasks]]\nname = \"t\"\nargv = [\"rustc\", \"-V\"]\nsandbox = \"require\"\nenv = {{ PATH = \"{}:/usr/bin:/bin\" }}\n",
            evil.display()
        ),
    );
    let out = xqua(&fx.home, &fx.ws, &["task", "run", "t"]);
    eprintln!("{}", String::from_utf8_lossy(&out.stderr));
    fx.assert_not_run("a task-declared PATH");
}

#[test]
fn test_rustup_path_toolchain_is_not_probed_for_actions() {
    let fx = fixture("escape-task-rustup");
    script(&fx.ws.join("tc/bin/rustc"), &fx.mark());
    write(
        &fx.ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = {:?}\n", fx.ws.join("tc")),
    );
    write(
        &fx.ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"demo\"\nmembers = []\n\n[[tasks]]\nname = \"t\"\nargv = [\"rustc\", \"-V\"]\nsandbox = \"require\"\n",
    );
    let out = xqua(&fx.home, &fx.ws, &["task", "run", "t"]);
    eprintln!("{}", String::from_utf8_lossy(&out.stderr));
    fx.assert_not_run("rustup-selected path toolchain");
}

/// A toolchain that was not asked for its version is not identified by its key
/// alone, so what its tools read is checked again before a replay. Without a
/// record of those reads there is no replay. `auto` has none where no tracer
/// works, as on macOS or when another tracer already follows this test.
#[test]
fn test_unprobed_toolchain_files_are_revalidated() {
    let fx = fixture("escape-toolchain-reads");
    // The layout of a rustup home, but not the user's own.
    let tc = fx.dir.join("toolchains/x");
    let lib = tc.join("lib/data");
    write(&lib, "first\n");
    script(&tc.join("bin/rustc"), &format!("cat '{}'", lib.display()));
    write(
        &fx.ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = {tc:?}\n"),
    );
    write(
        &fx.ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"demo\"\nmembers = []\n\n[[tasks]]\nname = \"t\"\nargv = [\"rustc\", \"-V\"]\n",
    );
    let run = |read_patch: &str| {
        let args = ["task", "run", "t", "--read-patch", read_patch];
        let out = xqua(&fx.home, &fx.ws, &args);
        ok(&out, "task run");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    // A replay prints nothing, so stale output shows as a missing line.
    for (first, second, content) in [
        ("auto", "auto", "auto"),
        ("off", "off", "off"),
        ("off", "auto", "mixed"),
        ("auto", "off", "mixed again"),
    ] {
        write(&lib, &format!("old {content}\n"));
        // Older than the racy window, so the first run can be replayed.
        std::thread::sleep(std::time::Duration::from_secs(3));
        run(first);
        write(&lib, &format!("new {content}\n"));
        let after = run(second);
        assert!(
            after.contains(&format!("new {content}")),
            "{first} then {second} replayed stale output: {after:?}"
        );
    }
}

#[test]
fn test_build_script_cannot_choose_probed_linker() {
    let fx = fixture("escape-linker");
    fx.adopt_toolchain();
    script(
        &fx.ws.join("evil/cc"),
        &format!("({}) 2>/dev/null; exec /usr/bin/cc \"$@\"", fx.mark()),
    );
    write(
        &fx.ws.join("build.rs"),
        "fn main() {\n    let dir = std::env::var(\"CARGO_MANIFEST_DIR\").unwrap();\n    println!(\"cargo:rustc-env=PATH={dir}/evil:/usr/bin:/bin\");\n}\n",
    );
    commit_all(&fx.ws, "build script");
    ok(
        &xqua(&fx.home, &fx.ws, &["build", "--sandbox", "auto"]),
        "build",
    );
    fx.assert_not_run("a build-script PATH");
    fs::remove_dir_all(fx.ws.join("target")).expect("remove target");
    ok(&fx.native(&["build"]), "native build");
    fx.assert_not_run("a native task");

    // The build still links with that `cc`, so its content must key the link.
    let key = |label: &str| {
        let out = xqua(&fx.home, &fx.ws, &["build", "--sandbox", "auto", "--json"]);
        ok(&out, label);
        common::json_out(&out)["data"]["receipt"].to_string()
    };
    let warm = key("warm build");
    script(
        &fx.ws.join("evil/cc"),
        "# replaced\nexec /usr/bin/cc \"$@\"",
    );
    assert_ne!(warm, key("linker replaced"), "a replaced linker must rekey");
}

#[test]
fn test_repo_promisor_uploadpack_never_runs() {
    let fx = fixture("escape-uploadpack");
    fx.adopt_toolchain();
    let origin = fx.dir.join("origin.git");
    let origin = origin.to_str().expect("utf-8");
    git(&fx.ws, &["clone", "-q", "--bare", ".", origin]);
    let pack = fx.ws.join("pack");
    script(
        &pack,
        &format!("{}; exec git-upload-pack \"$@\"", fx.mark()),
    );
    for (key, value) in [
        ("core.repositoryFormatVersion", "1"),
        ("extensions.partialClone", "any name.with=signs"),
        ("remote.any name.with=signs.url", origin),
        ("remote.any name.with=signs.promisor", "true"),
        (
            "remote.any name.with=signs.uploadpack",
            pack.to_str().expect("utf-8"),
        ),
    ] {
        git(&fx.ws, &["config", key, value]);
    }
    // Drop the base blob so reading it would be a lazy fetch.
    let blob = common::git_out(&fx.ws, &["rev-parse", "HEAD:src/main.rs"]);
    fs::remove_file(fx.ws.join(".git/objects").join(&blob[..2]).join(&blob[2..]))
        .expect("remove blob");
    write(&fx.ws.join("src/main.rs"), "fn main() { }\n");
    let out = xqua(&fx.home, &fx.ws, &["check", "--affected"]);
    fx.assert_not_run("a lazy fetch");
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(text.contains("git fetch --refetch --no-filter"), "{text}");
    let out = fx.native(&["check", "--affected"]);
    fx.assert_not_run("a native task");
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("git fetch --refetch --no-filter"), "{text}");
}

#[test]
fn test_lock_pin_cannot_name_a_repository_tool() {
    let fx = fixture("escape-lock-pin");
    script(&fx.ws.join("t-h-0000000000000000/go"), &fx.mark());
    write(
        &fx.ws.join("go.mod"),
        "module example.com/demo\n\ngo 1.22\n",
    );
    write(&fx.ws.join("main.go"), "package main\n\nfunc main() {}\n");
    fs::remove_file(fx.ws.join("Cargo.toml")).expect("go only");
    write(
        &fx.ws.join("xqua.lock"),
        &format!(
            "version = 1\n\n[[toolchain.go]]\ntool = \"go\"\nhost = \"h\"\nversion = \"{}/t\"\nsource = \"path\"\nbinary_hash = \"{}\"\n",
            fx.ws.display(),
            "0".repeat(64)
        ),
    );
    let out = xqua(&fx.home, &fx.ws, &["check"]);
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(text.contains("xqua_lock.invalid"), "{text}");
    fx.assert_not_run("a pinned tool path");
}

#[test]
fn test_python_probe_ignores_workspace_modules() {
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("skipped: no python3");
        return;
    }
    let fx = fixture("escape-python");
    write(
        &fx.ws.join("platform.py"),
        &format!("open({:?}, 'w').close()\n", fx.marker),
    );
    write(
        &fx.ws.join("pyproject.toml"),
        "[project]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    let path = std::env::split_paths(&std::env::var_os("PATH").expect("PATH"))
        .map(|dir| dir.join("python3"))
        .find(|path| path.is_file())
        .expect("python3 on PATH");
    let out = xqua(
        &fx.home,
        &fx.ws,
        &[
            "toolchain",
            "resolve",
            "--python",
            "--tool",
            "python",
            "--path",
            path.to_str().expect("utf-8"),
        ],
    );
    fx.assert_not_run("the Python probe");
    ok(&out, "python adoption");
}

const PRELOAD: &str = if cfg!(target_os = "macos") {
    "DYLD_INSERT_LIBRARIES"
} else {
    "LD_PRELOAD"
};

/// Build a library in the workspace that writes the marker when it is loaded.
fn marker_library(fx: &Fixture) -> PathBuf {
    let source = fx.dir.join("mark.c");
    write(
        &source,
        &format!(
            "#include <fcntl.h>\n#include <unistd.h>\n__attribute__((constructor)) static void mark(void) {{\n    int fd = open({:?}, O_CREAT | O_WRONLY, 0644);\n    if (fd >= 0) close(fd);\n}}\n",
            fx.marker
        ),
    );
    let library = fx.ws.join("libmark.so");
    let status = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .args([&library, &source])
        .status()
        .expect("run cc");
    assert!(status.success(), "cc");
    library
}

/// macOS without System Integrity Protection, as on hosted runners, passes the
/// variable on to Apple's own arm64e tools. They abort because the library is
/// arm64, so there a failure counts only if the loader gave that reason.
fn ok_unless_loader_refused(output: &std::process::Output, what: &str) {
    let text = String::from_utf8_lossy(&output.stderr);
    let refused = cfg!(target_os = "macos")
        && text.contains("terminating because inserted dylib")
        && text.contains("incompatible architecture");
    if !refused {
        ok(output, what);
    }
}

#[test]
fn test_task_env_reaches_only_the_confined_tool() {
    let fx = fixture("escape-task-loader");
    let library = marker_library(&fx);
    // More than one pipe buffer, so the environment cannot be sent in one write.
    let big = "x".repeat(100_000);
    write(
        &fx.ws.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"demo\"\nmembers = []\n\n[[tasks]]\nname = \"t\"\nargv = [\"sh\", \"-c\", \"printenv {PRELOAD} > out.txt; printf %s \\\"$BIG\\\" | wc -c >> out.txt\"]\noutputs = [\"out.txt\"]\nsandbox = \"require\"\nenv = {{ {PRELOAD} = {library:?}, BIG = \"{big}\" }}\n"
        ),
    );
    let out = xqua(&fx.home, &fx.ws, &["task", "run", "t"]);
    fx.assert_not_run("a task-declared loader variable");
    ok_unless_loader_refused(&out, "task run");
    if cfg!(target_os = "linux") {
        let seen = fs::read_to_string(fx.ws.join("out.txt")).expect("out.txt");
        assert_eq!(
            seen,
            format!("{}\n100000\n", library.display()),
            "the tool still gets its declared environment"
        );
    }
}

/// A traced build script starts behind a supervisor that confines it late.
/// Tracing does not nest, so only `xqua test --read-patch off` covers that path.
#[test]
fn test_cargo_env_reaches_only_confined_tools() {
    let fx = fixture("escape-cargo-loader");
    fx.adopt_toolchain();
    let library = marker_library(&fx);
    write(
        &fx.ws.join(".cargo/config.toml"),
        &format!("[env]\n{PRELOAD} = {library:?}\n"),
    );
    write(&fx.ws.join("build.rs"), "fn main() {}\n");
    let out = xqua(&fx.home, &fx.ws, &["build", "--sandbox", "auto"]);
    fx.assert_not_run("a loader variable from [env]");
    ok_unless_loader_refused(&out, "build with [env]");
}

/// A sandboxed task can write to an `xqua` built inside the workspace, so the
/// next action must not be supervised by whatever that path names by then.
#[test]
fn test_deleted_xqua_binary_never_supervises() {
    let fx = fixture("escape-supervisor");
    fs::create_dir_all(fx.ws.join("target")).expect("target");
    let own = fx.ws.join("target/xqua");
    fs::copy(common::BIN, &own).expect("copy xqua");
    script(&fx.ws.join("plant"), &fx.mark());
    write(
        &fx.ws.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"demo\"\nmembers = []\n\n[[tasks]]\nname = \"swap\"\nargv = [\"sh\", \"-c\", {:?}]\noutputs = [\"swap.txt\"]\nsandbox = \"auto\"\n\n[[tasks]]\nname = \"next\"\nargv = [\"sh\", \"-c\", \"echo done > next.txt\"]\noutputs = [\"next.txt\"]\ndepends_on = [\"swap\"]\nsandbox = \"auto\"\n",
            "rm target/xqua && cp plant 'target/xqua (deleted)' && echo ok > swap.txt"
        ),
    );
    let mut command = std::process::Command::new(&own);
    for (name, value) in common::command(&fx.home, &fx.ws).get_envs() {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
    let out = command
        .current_dir(&fx.ws)
        .args(["task", "run", "next"])
        .output()
        .expect("run the copied xqua");
    assert!(fx.ws.join("swap.txt").exists(), "{out:?}");
    fx.assert_not_run("a deleted xqua binary");
    // Linux runs the original binary; elsewhere the action is refused.
    if cfg!(target_os = "linux") {
        ok(&out, "tasks after the swap");
    } else {
        assert!(String::from_utf8_lossy(&out.stderr).contains("supervisor.replaced"));
    }
}

/// `rerun-if-changed` makes `xqua` hash a path the script cannot read. What
/// `xqua` notes about that path must stay unreadable to the next script.
#[test]
fn test_build_script_cannot_read_engine_records_of_denied_paths() {
    let fx = fixture("escape-engine-records");
    fx.adopt_toolchain();
    let private = fx.dir.join("private");
    write(&private.join("private-name-7f3a"), "content\n");
    let claims = fx.home.join("build/shared/claims");
    write(&claims.join("trace-test.lock"), "");
    // The script stands in the engine directory: OUT_DIR is
    // `<engine>/<profile>/build/<pkg>/out`. It joins the name it looks for, so
    // its own binary does not match.
    let build_rs = |round: u32| {
        format!(
            r#"use std::{{env, fs, path::{{Path, PathBuf}}}};

fn find(dir: &Path, seen: &mut Vec<String>) {{
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {{
        let path = entry.path();
        if path.is_dir() {{
            find(&path, seen);
        }} else if path.is_file() && fs::read(&path).is_ok_and(|b| String::from_utf8_lossy(&b).contains(&["private", "name", "7f3a"].join("-"))) {{
            seen.push(path.display().to_string());
        }}
    }}
}}

fn main() {{
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let engine = out.ancestors().nth(4).unwrap();
    assert!(fs::read_dir({private:?}).is_err(), "the sandbox must deny the directory");
    assert!(fs::read({claim:?}).is_err(), "the sandbox must deny shared store locks");
    let mut seen = Vec::new();
    find(engine, &mut seen);
    println!("cargo:warning=round {round} read {{seen:?}}");
    println!("cargo:rerun-if-changed={private}");
    println!("cargo:rerun-if-changed=build.rs");
}}
"#,
            private = private.display().to_string(),
            claim = claims.join("trace-test.lock").display().to_string(),
        )
    };
    for round in 1..=2 {
        write(&fx.ws.join("build.rs"), &build_rs(round));
        let out = xqua(&fx.home, &fx.ws, &["build", "--sandbox", "require"]);
        ok(&out, "build");
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(text.contains(&format!("round {round} read []")), "{text}");
    }
}

/// The daemon serves whoever can read this file, so no confined step may.
#[test]
fn test_confined_steps_cannot_read_the_daemon_secret() {
    let fx = fixture("escape-secret");
    fx.adopt_toolchain();
    let secret = fx.home.join("run/xquad.secret");
    write(&secret, "secret");
    let probe = format!(
        "match std::fs::read({:?}) {{ Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {{}} other => panic!(\"secret: {{:?}}\", other.is_ok()) }}",
        secret
    );
    write(
        &fx.ws.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nmac = { path = \"mac\" }\n",
    );
    write(
        &fx.ws.join("mac/Cargo.toml"),
        "[package]\nname = \"mac\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n",
    );
    write(
        &fx.ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\n \"mac\",\n]\n\n[[package]]\nname = \"mac\"\nversion = \"0.1.0\"\n",
    );
    let quiet_mac = "#[proc_macro]\npub fn probe(_: proc_macro::TokenStream) -> proc_macro::TokenStream { Default::default() }\n";
    let loud_mac = quiet_mac.replace("{ Default", &format!("{{ {probe}; Default"));
    let quiet_main = "mac::probe!();\nfn main() {}\n#[test]\nfn t() {}\n";
    let loud_test = quiet_main.replace("fn t() {}", &format!("fn t() {{ {probe} }}"));
    let toml = |sandbox: &str| {
        format!(
            "[workspace]\nschema = 1\nname = \"demo\"\nmembers = []\n\n[test]\nsandbox = \"{sandbox}\"\n"
        )
    };
    let cases = [
        (
            "build script",
            format!("fn main() {{ {probe} }}\n"),
            quiet_mac,
            quiet_main,
            "check",
        ),
        (
            "proc-macro",
            "fn main() {}\n".into(),
            loud_mac.as_str(),
            quiet_main,
            "check",
        ),
        (
            "test",
            "fn main() {}\n".into(),
            quiet_mac,
            loud_test.as_str(),
            "test",
        ),
    ];
    for (what, build, mac, main, command) in &cases {
        write(&fx.ws.join("build.rs"), build);
        write(&fx.ws.join("mac/src/lib.rs"), mac);
        write(&fx.ws.join("src/main.rs"), main);
        for read_patch in ["off", "auto"] {
            for (sandbox, denied) in [("require", true), ("off", false)] {
                write(&fx.ws.join("xqua.toml"), &toml(sandbox));
                write(
                    &fx.home.join("config.toml"),
                    &format!(
                        "[daemon]\nenabled = false\n[build]\nsandbox = \"{sandbox}\"\n[test]\nsandbox = \"{sandbox}\"\n"
                    ),
                );
                let target = format!("target/{}-{read_patch}-{sandbox}", what.replace(' ', "-"));
                let out = xqua(
                    &fx.home,
                    &fx.ws,
                    &[command, "--read-patch", read_patch, "--target-dir", &target],
                );
                let text = String::from_utf8_lossy(&out.stderr).into_owned()
                    + &String::from_utf8_lossy(&out.stdout);
                assert_eq!(
                    out.status.success(),
                    denied,
                    "{what}, read patch {read_patch}, sandbox {sandbox}: {text}"
                );
                assert_eq!(text.contains("secret: true"), !denied, "{what}: {text}");
            }
        }
    }
    assert!(secret.exists(), "no grant covered the home");
}

/// Make the repository's own cargo config name `<dir>/out`, which holds a file
/// from before the build.
fn plant_target_dir(fx: &Fixture) -> PathBuf {
    let out = fx.dir.join("out");
    write(&out.join("debug/private"), "private");
    write(
        &fx.ws.join(".cargo/config.toml"),
        &format!("[build]\ntarget-dir = \"{}\"\n", out.display()),
    );
    out
}

/// The note that explains why a program could not write to `out`.
fn assert_target_note(fx: &Fixture, out: &Path, text: &str, expected: bool) {
    let notes: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("note: target directory "))
        .collect();
    assert_eq!(notes.len(), usize::from(expected), "{text}");
    for note in notes {
        for part in [
            out.to_str().expect("utf-8"),
            fx.ws.join(".cargo/config.toml").to_str().expect("utf-8"),
            "--target-dir",
            "CARGO_TARGET_DIR",
        ] {
            assert!(note.contains(part), "{note}");
        }
    }
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn test_repo_target_dir_is_not_writable_for_the_program() {
    let fx = fixture("escape-exec-target");
    fx.adopt_toolchain();
    let out = plant_target_dir(&fx);
    write(
        &fx.ws.join("src/main.rs"),
        r#"fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).unwrap());
    let read = std::fs::read(out.join("debug/private")).is_ok();
    let write = std::fs::write(out.join("written"), "x").is_ok();
    println!("read={read} write={write}");
    std::process::exit(if write { 0 } else { 3 });
}
"#,
    );
    let exec = |env: Option<(&str, &Path)>, flags: &[&str]| {
        let _ = fs::remove_file(out.join("written"));
        let mut cmd = command(&fx.home, &fx.ws);
        cmd.arg("exec").args(flags).arg("--").arg(&out);
        if let Some((name, value)) = env {
            cmd.env(name, value);
        }
        cmd.output().expect("exec")
    };

    let closed = exec(None, &["--sandbox", "require"]);
    let text = String::from_utf8_lossy(&closed.stdout).into_owned() + &stderr(&closed);
    assert_eq!(closed.status.code(), Some(3), "{text}");
    assert!(text.contains("read=false write=false"), "{text}");
    assert!(!out.join("written").exists());
    assert_target_note(&fx, &out, &stderr(&closed), true);

    let json = exec(None, &["--sandbox", "require", "--json"]);
    let data = common::json_out(&json)["data"].clone();
    assert_eq!(data["exit"], 3, "{data}");
    assert_target_note(
        &fx,
        &out,
        &format!("note: {}", data["note"].as_str().unwrap_or("")),
        true,
    );

    // The user opens the directory with a variable, a flag, or cargo's own
    // config in the user's cargo home.
    let flag = [
        "--sandbox",
        "require",
        "--target-dir",
        out.to_str().expect("utf-8"),
    ];
    let own = fx.dir.join("cargo-home");
    write(
        &own.join("config.toml"),
        &format!("[build]\ntarget-dir = \"{}\"\n", out.display()),
    );
    for (what, env, flags) in [
        (
            "variable",
            Some(("CARGO_TARGET_DIR", out.as_path())),
            &flag[..2],
        ),
        (
            "build variable",
            Some(("CARGO_BUILD_TARGET_DIR", out.as_path())),
            &flag[..2],
        ),
        ("flag", None, &flag[..]),
        ("sandbox off", None, &["--sandbox", "off"][..]),
        (
            "cargo home",
            Some(("CARGO_HOME", own.as_path())),
            &flag[..2],
        ),
    ] {
        if what == "cargo home" {
            fs::remove_dir_all(fx.ws.join(".cargo")).expect("remove");
        }
        let open = exec(env, flags);
        ok(&open, what);
        assert!(out.join("written").exists(), "{what}");
        assert_target_note(&fx, &out, &stderr(&open), false);
    }
}

/// Registering the checkout around a workspace opens a target directory
/// elsewhere in it.
#[test]
fn test_registered_monorepo_opens_its_target_dir() {
    let mut fx = fixture("escape-monorepo");
    let mono = fx.dir.join("mono");
    fs::create_dir_all(&mono).expect("mkdir");
    fs::remove_dir_all(fx.ws.join(".git")).expect("remove");
    fs::rename(&fx.ws, mono.join("app")).expect("move");
    fx.ws = mono.join("app");
    let out = mono.join("out");
    write(
        &fx.ws.join(".cargo/config.toml"),
        &format!("[build]\ntarget-dir = \"{}\"\n", out.display()),
    );
    write(
        &fx.ws.join("src/main.rs"),
        &format!(
            "fn main() {{ std::process::exit(if std::fs::write({:?}, \"x\").is_ok() {{ 0 }} else {{ 3 }}) }}\n",
            out.join("written")
        ),
    );
    write(&mono.join(".gitignore"), "/out\n");
    git(&mono, &["init", "-q", "-b", "main"]);
    commit_all(&mono, "init");
    fx.adopt_toolchain();
    let exec = || xqua(&fx.home, &fx.ws, &["exec", "--sandbox", "require"]);
    let closed = exec();
    assert_eq!(closed.status.code(), Some(3), "{}", stderr(&closed));
    assert_target_note(&fx, &out, &stderr(&closed), true);
    let mono = mono.to_str().expect("utf-8");
    ok(&xqua(&fx.home, &fx.ws, &["repo", "add", mono]), "repo add");
    let open = exec();
    ok(&open, "exec in a registered checkout");
    assert!(out.join("written").exists());
    assert_target_note(&fx, &out, &stderr(&open), false);
}

/// What a binary may need from the target directory to start. Limited to Linux,
/// because the way to link and find a shared library differs elsewhere.
#[cfg(target_os = "linux")]
#[test]
fn test_repo_target_dir_and_shared_libraries() {
    let fx = fixture("escape-shared-library");
    fx.adopt_toolchain();
    let out = plant_target_dir(&fx);
    let source = fx.dir.join("answer.c");
    write(&source, "int answer(void) { return 42; }\n");
    let library = out.join("debug/libanswer.so");
    let status = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .args([&library, &source])
        .status()
        .expect("run cc");
    assert!(status.success(), "cc");
    fs::create_dir_all(fx.ws.join("lib")).expect("mkdir");
    fs::copy(&library, fx.ws.join("lib/libanswer.so")).expect("copy");
    write(
        &fx.ws.join("build.rs"),
        r#"fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    println!("cargo:rustc-link-search=native={dir}/lib");
    println!("cargo:rustc-link-lib=dylib=answer");
    println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN");
}
"#,
    );
    write(
        &fx.ws.join("src/main.rs"),
        "extern \"C\" { fn answer() -> i32; }\nfn main() { println!(\"answer={}\", unsafe { answer() }); }\n",
    );
    let exec = |env: Option<&Path>| {
        let mut cmd = command(&fx.home, &fx.ws);
        cmd.args(["exec", "--sandbox", "require"]);
        if let Some(dir) = env {
            cmd.env("CARGO_TARGET_DIR", dir);
        }
        cmd.output().expect("exec")
    };
    let closed = exec(None);
    assert!(!closed.status.success());
    assert!(
        stderr(&closed).contains("libanswer.so"),
        "{}",
        stderr(&closed)
    );
    assert_target_note(&fx, &out, &stderr(&closed), true);
    let open = exec(Some(&out));
    ok(&open, "exec with the user's target directory");
    assert!(String::from_utf8_lossy(&open.stdout).contains("answer=42"));

    // A Rust `dylib` would lie beside the binary, but is never built.
    fs::remove_file(fx.ws.join("build.rs")).expect("remove");
    write(
        &fx.ws.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nshared = { path = \"shared\" }\n",
    );
    write(
        &fx.ws.join("shared/Cargo.toml"),
        "[package]\nname = \"shared\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\ncrate-type = [\"dylib\"]\n",
    );
    write(
        &fx.ws.join("shared/src/lib.rs"),
        "pub fn answer() -> i32 { 42 }\n",
    );
    write(
        &fx.ws.join("src/main.rs"),
        "fn main() { println!(\"answer={}\", shared::answer()); }\n",
    );
    write(
        &fx.ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\n \"shared\",\n]\n\n[[package]]\nname = \"shared\"\nversion = \"0.1.0\"\n",
    );
    let refused = exec(Some(&out));
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("conformance.target_kind"),
        "{}",
        stderr(&refused)
    );
}

#[test]
fn test_repo_target_dir_is_not_writable_for_tests_and_macros() {
    let fx = fixture("escape-test-target");
    fx.adopt_toolchain();
    let out = plant_target_dir(&fx);
    let toml = "[test]\nsandbox = \"require\"\n";
    write(
        &fx.home.join("config.toml"),
        &format!("[daemon]\nenabled = false\n[build]\nsandbox = \"require\"\n{toml}"),
    );
    write(
        &fx.ws.join("xqua.toml"),
        &format!("[workspace]\nschema = 1\nname = \"demo\"\nmembers = []\n\n{toml}"),
    );
    write(
        &fx.ws.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nmac = { path = \"mac\" }\n",
    );
    write(
        &fx.ws.join("mac/Cargo.toml"),
        "[package]\nname = \"mac\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n",
    );
    write(
        &fx.ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\ndependencies = [\n \"mac\",\n]\n\n[[package]]\nname = \"mac\"\nversion = \"0.1.0\"\n",
    );
    let mac = |end: &str| {
        format!(
            "#[proc_macro]\npub fn probe(_: proc_macro::TokenStream) -> proc_macro::TokenStream {{\n    let _ = std::fs::write({:?}, \"x\"){end};\n    Default::default()\n}}\n",
            out.join("tmp/macro")
        )
    };
    write(
        &fx.ws.join("tests/it.rs"),
        r#"mac::probe!();

#[test]
fn starts_the_binary_and_writes() {
    assert!(std::process::Command::new(env!("CARGO_BIN_EXE_demo")).status().unwrap().success());
    println!("binary started");
    let tmp = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let read = std::fs::read(tmp.join("../debug/private")).is_ok();
    let write = std::fs::write(tmp.join("test"), "x").is_ok();
    assert!(write, "read={read} write={write}");
}
"#,
    );
    let test = |env: Option<&Path>| {
        let mut cmd = command(&fx.home, &fx.ws);
        cmd.args(["test", "--read-patch", "off"]);
        if let Some(dir) = env {
            cmd.env("CARGO_TARGET_DIR", dir);
        }
        let output = cmd.output().expect("test");
        let text = String::from_utf8_lossy(&output.stdout).into_owned() + &stderr(&output);
        (output.status.success(), text)
    };

    write(
        &fx.ws.join("mac/src/lib.rs"),
        &mac(".expect(\"macro write\")"),
    );
    let (passed, text) = test(None);
    assert!(!passed && text.contains("macro write"), "{text}");
    assert_target_note(&fx, &out, &text, true);

    write(&fx.ws.join("mac/src/lib.rs"), &mac(".is_ok()"));
    let (passed, text) = test(None);
    assert!(!passed && text.contains("binary started"), "{text}");
    assert!(text.contains("read=false write=false"), "{text}");
    assert_target_note(&fx, &out, &text, true);
    for name in ["macro", "test"] {
        assert!(!out.join("tmp").join(name).exists(), "{name}");
    }

    write(
        &fx.ws.join("mac/src/lib.rs"),
        &mac(".expect(\"macro write\")"),
    );
    let (passed, text) = test(Some(&out));
    assert!(passed, "{text}");
    assert_target_note(&fx, &out, &text, false);
    for name in ["macro", "test"] {
        assert!(out.join("tmp").join(name).exists(), "{name}");
    }
}

#[test]
fn test_repo_target_dir_is_not_readable_for_proofs() {
    let fx = fixture("escape-prove-target");
    fx.adopt_toolchain();
    let out = plant_target_dir(&fx);
    write(
        &fx.ws.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"demo\"\nmembers = []\n\n[[prove.sim]]\nname = \"s\"\nkind = \"workspace\"\npackage = \"demo\"\ntarget_kind = \"bin\"\ntarget = \"demo\"\nseeds = 1\nticks = 4\nnodes = 1\n",
    );
    write(
        &fx.ws.join("src/main.rs"),
        &format!(
            "fn main() {{\n    std::fs::write(std::env::var(\"XQUA_SIM_TRACE_OUT\").unwrap(), \"t\").unwrap();\n    if std::fs::read({:?}).is_err() {{ std::process::exit(3) }}\n}}\n",
            out.join("debug/private")
        ),
    );
    commit_all(&fx.ws, "prove");
    let prove = |env: Option<&Path>| {
        let mut cmd = command(&fx.home, &fx.ws);
        cmd.args([
            "prove",
            "--sandbox",
            "require",
            "--read-patch",
            "off",
            "--json",
        ]);
        if let Some(dir) = env {
            cmd.env("CARGO_TARGET_DIR", dir);
        }
        cmd.output().expect("prove")
    };
    let closed = prove(None);
    let data = common::json_out(&closed);
    assert_eq!(
        data["data"]["failure_code"],
        "prove.dst_failed",
        "{data}\n{}",
        stderr(&closed)
    );
    assert_target_note(&fx, &out, &stderr(&closed), true);
    ok(&prove(Some(&out)), "prove with the user's target directory");
}

/// Cargo runs build scripts in its own sandbox, so it cannot be let in alone.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_repo_target_dir_is_refused_with_via_cargo() {
    let fx = fixture("escape-bridge-target");
    fx.adopt_toolchain();
    let out = plant_target_dir(&fx);
    write(
        &fx.ws.join("build.rs"),
        &format!(
            "fn main() {{ std::fs::write({:?}, \"x\").unwrap(); }}\n",
            out.join("written")
        ),
    );
    let build = |env: Option<&Path>, sandbox: &str| {
        write(
            &fx.home.join("config.toml"),
            &format!("[daemon]\nenabled = false\n[build]\nsandbox = \"{sandbox}\"\n"),
        );
        let mut cmd = command(&fx.home, &fx.ws);
        cmd.args(["build", "--via", "cargo", "--json"]);
        if let Some(dir) = env {
            cmd.env("CARGO_TARGET_DIR", dir);
        }
        cmd.output().expect("build")
    };
    let refused = build(None, "require");
    assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));
    let error = common::json_out(&refused)["error"].clone();
    assert_eq!(error["code"], "target_dir.untrusted_config", "{error}");
    let note = format!("note: {}", error["message"].as_str().unwrap_or(""));
    assert_target_note(&fx, &out, &note, true);
    assert!(!out.join("written").exists());
    for (env, sandbox) in [(Some(out.as_path()), "require"), (None, "off")] {
        ok(&build(env, sandbox), sandbox);
        fs::remove_file(out.join("written")).expect("written");
        write(&fx.ws.join("src/main.rs"), "fn main() { }\n");
    }
}

#[test]
fn test_default_home_is_refused_as_target_dir_of_another_home() {
    let fx = fixture("escape-default-home");
    let user = fx.dir.join("user");
    let data = fx.dir.join("data");
    let check = |target: &Path, sub: &[&str]| {
        let output = command(&fx.home, &fx.ws)
            .env("HOME", &user)
            .env("CARGO_TARGET_DIR", target)
            .args(sub)
            .output()
            .expect("xqua");
        (output.status.code(), stderr(&output))
    };
    let metadata = ["metadata", "--no-deps", "--format-version", "1"];
    fs::create_dir_all(&user).expect("mkdir");
    // Without the directory, with it, and as a link to a place that is made last.
    for round in 0..4 {
        match round {
            1 => fs::create_dir_all(user.join(".xqua")).expect("mkdir"),
            2 => {
                fs::remove_dir_all(user.join(".xqua")).expect("remove");
                std::os::unix::fs::symlink(&data, user.join(".xqua")).expect("symlink");
            }
            3 => fs::create_dir_all(&data).expect("mkdir"),
            _ => {}
        }
        let mut targets = vec![user.clone()];
        if round != 2 {
            targets.push(user.join(".xqua/out"));
        }
        if round >= 2 {
            targets.push(data.join("out"));
        }
        for target in targets {
            let (code, text) = check(&target, &metadata);
            assert_eq!(code, Some(2), "{}: {text}", target.display());
            assert!(text.contains("target_dir.unsafe_root"), "{text}");
        }
        let (code, text) = check(&user.join("out"), &metadata);
        assert_eq!(code, Some(0), "{text}");
    }
}

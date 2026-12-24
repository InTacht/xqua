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

/// The toolchain directory name rustup selects for this checkout.
fn host_channel() -> String {
    let rustc = std::process::Command::new("rustup")
        .args(["which", "rustc"])
        .output()
        .expect("rustup which rustc");
    let path = PathBuf::from(String::from_utf8_lossy(&rustc.stdout).trim().to_string());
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
}

#[test]
fn test_repo_toolchain_path_needs_consent() {
    let fx = fixture("escape-toolchain");
    let real = std::process::Command::new("rustup")
        .args(["which", "rustc"])
        .output()
        .expect("rustup which rustc");
    let real = String::from_utf8_lossy(&real.stdout).trim().to_string();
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
    ok(&out, "task run");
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
    ok(&out, "build with [env]");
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

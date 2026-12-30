//! A gate pass counts only under the settings it was made with.

#![cfg(unix)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Output,
};

use serde_json::Value;

mod common;

use common::{
    allow, append_config, commit_all, git, git_out, json_out, ok_json, printed_entry, write,
};

const TRUE_GATE: &str = "argv = [\"true\"]\n";

struct World {
    root: PathBuf,
    home: PathBuf,
    workspace: PathBuf,
    repo_id: String,
    id: String,
    worktree: PathBuf,
}

impl World {
    /// One repository, one workspace with the required gate `check`, and one
    /// open work session with a commit. The home is `<root>/.xqua`, so an
    /// `xqua` that a gate starts finds it through `HOME`.
    fn new(tag: &str, config: &str) -> Self {
        let root = xqua_test_support::scratch(tag);
        let home = root.join(".xqua");
        let repo = root.join("repo");
        write(&home.join("config.toml"), "[daemon]\nenabled = false\n");
        write(&repo.join("README.md"), "hi\n");
        git(&repo, &["init", "-q", "-b", "main"]);
        commit_all(&repo, "init");
        let mut world = Self {
            workspace: root.join("ws"),
            root,
            home,
            repo_id: String::new(),
            id: String::new(),
            worktree: PathBuf::new(),
        };
        fs::create_dir_all(&world.workspace).expect("workspace");
        let ws = world.workspace.clone();
        world.ok(&ws, &["workspace", "init", ".", "--name", "w", "--json"]);
        let added = world.ok(
            &ws,
            &["workspace", "add", "../repo", "--pin", "main", "--json"],
        );
        world.repo_id = added["data"]["member"]["repo"]
            .as_str()
            .expect("repo id")
            .to_string();
        world.configure(config);
        allow(
            &world.home,
            &world.workspace,
            "sandbox_off = [\"verify\", \"gate:check\"]\nnetwork = [\"gate:check\"]",
        );
        let created = world.session("work", "s", None);
        world.id = created["data"]["id"].as_str().expect("id").to_string();
        world.worktree = PathBuf::from(
            created["data"]["repos"][0]["worktree"]
                .as_str()
                .expect("worktree"),
        );
        let id = world.id.clone();
        world.ok(&ws, &["session", "open", &id, "--json"]);
        write(&world.worktree.join("README.md"), "changed\n");
        commit_all(&world.worktree, "change");
        world
    }

    /// Rewrite the registered `xqua.toml`: `config` follows the opening of the
    /// `check` entry, so it starts with the keys of that gate.
    fn configure(&self, config: &str) {
        write(
            &self.workspace.join("xqua.toml"),
            &format!(
                "[workspace]\nschema = 1\nname = \"w\"\n\
                 members = [{{ repo = \"{}\", pin = \"main\" }}]\n\n\
                 [sessions]\nlanding = \"gated\"\n\n\
                 [gates]\nrequired = [\"check\"]\n\
                 [[gates.checks]]\nname = \"check\"\n{config}",
                self.repo_id
            ),
        );
    }

    fn command(&self, cwd: &Path, args: &[&str]) -> std::process::Command {
        let path = format!(
            "{}:{}",
            Path::new(env!("CARGO_BIN_EXE_xqua"))
                .parent()
                .expect("bin dir")
                .display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut command = common::command(&self.home, cwd);
        command.args(args).env("HOME", &self.root).env("PATH", path);
        if std::env::var_os("RUSTUP_HOME").is_none()
            && let Some(home) = std::env::var_os("HOME")
        {
            command.env("RUSTUP_HOME", Path::new(&home).join(".rustup"));
        }
        command
    }

    fn xqua(&self, cwd: &Path, args: &[&str]) -> Output {
        self.command(cwd, args).output().expect("run xqua")
    }

    fn ok(&self, cwd: &Path, args: &[&str]) -> Value {
        ok_json(&self.xqua(cwd, args), &format!("xqua {args:?}"))
    }

    fn session(&self, kind: &str, slug: &str, base: Option<&str>) -> Value {
        let mut args = vec![
            "session",
            "new",
            "--kind",
            kind,
            "--workspace",
            "w",
            "--slug",
            slug,
            "--json",
        ];
        if let Some(base) = base {
            args.extend(["--base", base]);
        }
        self.ok(&self.workspace, &args)
    }

    /// Commit a crate without dependencies and its toolchain pin.
    fn commit_crate(&self) {
        let repo = &self.worktree;
        write(&repo.join(".gitignore"), "/target\n");
        write(
            &repo.join("Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write(&repo.join("src/lib.rs"), "#[test]\nfn t() {}\n");
        write(
            &repo.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n",
        );
        let sysroot = std::process::Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()
            .expect("rustc");
        write(
            &repo.join("rust-toolchain.toml"),
            &format!(
                "[toolchain]\npath = \"{}\"\n",
                String::from_utf8_lossy(&sysroot.stdout).trim()
            ),
        );
        self.ok(repo, &["toolchain", "resolve", "--json"]);
        commit_all(repo, "crate");
    }

    fn gate_args<'a>(&'a self, argv: &[&'a str]) -> Vec<&'a str> {
        let mut args = vec!["run", "--in", &self.id, "--gate", "check", "--json", "--"];
        args.extend(argv);
        args
    }

    fn run_gate(&self, argv: &[&str]) -> Output {
        self.xqua(&self.worktree, &self.gate_args(argv))
    }

    fn gate_ids(&self) -> Vec<String> {
        let listed = self.ok(
            &self.workspace,
            &[
                "evidence",
                "ls",
                "--session",
                &self.id,
                "--kind",
                "gate",
                "--json",
            ],
        );
        listed["data"]["records"]
            .as_array()
            .expect("records")
            .iter()
            .map(|row| row["id"].as_str().expect("id").to_string())
            .collect()
    }

    /// Run the gate, which has to pass, and approve its record.
    fn pass(&self, argv: &[&str], reviewer: &str) -> String {
        ok_json(&self.run_gate(argv), "gate run");
        let gate = self.gate_ids().pop().expect("gate record");
        self.approve(&gate, reviewer);
        gate
    }

    fn approve(&self, gate: &str, reviewer: &str) {
        let head = git_out(&self.worktree, &["rev-parse", "HEAD"]);
        let review = self.session("review", reviewer, Some(&format!("commit:{head}")));
        let review = review["data"]["id"].as_str().expect("review");
        self.ok(
            &self.workspace,
            &["evidence", "approve", gate, "--session", review, "--json"],
        );
    }

    /// Error code of `xqua session <verb>`, or `ok`.
    fn session_code(&self, verb: &str) -> String {
        code(&self.xqua(&self.workspace, &["session", verb, &self.id, "--json"]))
    }
}

fn code(output: &Output) -> String {
    if output.status.success() {
        return "ok".to_string();
    }
    json_out(output)["error"]["code"]
        .as_str()
        .unwrap_or("no code")
        .to_string()
}

fn task_gate(script: &str) -> String {
    format!(
        "argv = [\"xqua\", \"task\", \"run\", \"verify\"]\nsandbox = \"off\"\nread_patch = \"off\"\n\n\
         [[tasks]]\nname = \"verify\"\nargv = [\"sh\", \"-c\", \"{script}\"]\n\
         sandbox = \"off\"\ncache = false\n"
    )
}

/// A pass made while the task was weaker does not count once the definition is
/// restored, and a rerun executes the task instead of replaying that pass.
#[test]
fn task_gate_pass_belongs_to_the_task_definition() {
    let argv = ["xqua", "task", "run", "verify"];
    let world = World::new("gs-task", &task_gate("exit 0"));
    world.pass(&argv, "r1");
    world.configure(&task_gate("exit 7"));
    let rerun = world.run_gate(&argv);
    assert_eq!(
        rerun.status.code(),
        Some(7),
        "the rerun replayed the pass of the weaker task: {}",
        String::from_utf8_lossy(&rerun.stdout)
    );
    assert_eq!(world.session_code("gate"), "record.gate_missing");

    // The definition the pass was made under satisfies the gate again.
    world.configure(&task_gate("exit 0"));
    assert_eq!(world.session_code("gate"), "ok");
    world.configure(&task_gate("exit 7"));
    assert_eq!(world.session_code("land"), "land.gates_changed");
}

/// Run the gate `check`, which declares `argv`, without a command and with it.
fn assert_bare_matches_typed(world: &World, argv: &[&str]) {
    // The key of a prove run is the id of its evidence, so compare what is sealed.
    let sealed = |output: Output| {
        ok_json(&output, &format!("{argv:?}"));
        let gate = world.bodies("gate").pop().expect("gate record");
        // The bridge seals the cargo command that it ran.
        if !argv.contains(&"--via") {
            assert_eq!(gate["command"]["argv"], serde_json::json!(argv));
        }
        assert!(gate["body"]["argv_digest"].is_string());
        assert!(gate["body"]["gate_digest"].is_string());
        [
            gate["command"].clone(),
            gate["body"]["argv_digest"].clone(),
            gate["body"]["gate_digest"].clone(),
        ]
    };
    let before = world.gate_ids().len();
    let bare = ["run", "--in", &world.id, "--gate", "check", "--json"];
    let bare = sealed(world.xqua(&world.worktree, &bare));
    assert_eq!(world.gate_ids().len(), before + 1, "{argv:?}");
    assert_eq!(bare, sealed(world.run_gate(argv)), "{argv:?}");
    assert_eq!(world.gate_ids().len(), before + 2, "{argv:?}");
}

/// Without a command, the gate takes the path of its declared argv: the same
/// checks and the same evidence.
#[test]
fn gate_without_a_command_runs_the_declared_argv() {
    let world = World::new("gs-bare", TRUE_GATE);
    let bare = ["run", "--in", &world.id, "--gate", "check", "--json"];
    let run = || world.xqua(&world.worktree, &bare);
    for argv in [
        &["sh", "-c", "exit 0"][..],
        &["xqua", "task", "run", "verify"],
        &["xqua", "prove", "sim"],
    ] {
        world.configure(&format!(
            "argv = {}\nsandbox = \"off\"\nread_patch = \"off\"\n\n\
             [[tasks]]\nname = \"verify\"\nargv = [\"true\"]\n\n{}",
            serde_json::json!(argv),
            sim_table(1)
        ));
        assert_bare_matches_typed(&world, argv);
        assert_eq!(
            code(&world.run_gate(&["true"])),
            "gate.argv_mismatch",
            "{argv:?}"
        );
    }

    // The native engine and the cargo bridge see the declared argv too: both
    // look for a manifest, which this repository does not have.
    for argv in [&["xqua", "check"][..], &["xqua", "check", "--via", "cargo"]] {
        world.configure(&format!("argv = {}\n", serde_json::json!(argv)));
        let refused = code(&run());
        assert!(refused.starts_with("manifest."), "{argv:?}: {refused}");
        assert_eq!(refused, code(&world.run_gate(argv)), "{argv:?}");
    }

    // With a crate they build it.
    world.commit_crate();
    for argv in [&["xqua", "check"][..], &["xqua", "check", "--via", "cargo"]] {
        world.configure(&format!("argv = {}\n", serde_json::json!(argv)));
        assert_bare_matches_typed(&world, argv);
    }

    // Consent is asked for the declared gate, and nothing runs without it.
    world.configure(&format!("{TRUE_GATE}sandbox = \"off\"\n"));
    write(
        &world.home.join("config.toml"),
        "[daemon]\nenabled = false\n",
    );
    let before = world.gate_ids();
    assert_eq!(code(&run()), "grant.not_allowed");
    assert_eq!(world.gate_ids(), before);

    let no_gate = world.xqua(&world.worktree, &["run", "--in", &world.id]);
    assert_eq!(no_gate.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&no_gate.stderr).contains("<CMD>"));
}

/// `--no-cache` still attaches to a run in progress, here one that started
/// under the weaker definition.
#[test]
fn task_gate_never_takes_over_a_run_in_progress() {
    let argv = ["xqua", "task", "run", "verify"];
    let world = World::new("gs-attach", "argv = [\"true\"]\n");
    let started = world.root.join("started");
    world.configure(&task_gate(&format!("touch {}; sleep 2", started.display())));
    let mut args = vec!["run", "--in", &world.id, "--sandbox", "off"];
    args.extend(["--read-patch", "off", "--"]);
    args.extend(argv);
    let mut first = world
        .command(&world.worktree, &args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !started.exists() {
        assert!(std::time::Instant::now() < deadline, "the task never ran");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    world.configure(&task_gate("exit 7"));
    let gate = world.run_gate(&argv);
    assert!(first.wait().expect("first run").success());
    assert_eq!(
        gate.status.code(),
        Some(7),
        "the gate took over the run of the weaker task"
    );
    assert!(world.gate_ids().is_empty());
}

/// The registered `[prove]` governs when the commit has no `xqua.toml`.
#[test]
fn prove_gate_pass_belongs_to_the_registered_prove_table() {
    let argv = ["xqua", "prove", "sim"];
    let config = |seeds: u32| {
        format!(
            "argv = [\"xqua\", \"prove\", \"sim\"]\n\n\
             [[prove.sim]]\nname = \"qa\"\nkind = \"builtin\"\nsuite = \"qa\"\nseeds = {seeds}\n"
        )
    };
    let world = World::new("gs-prove", &config(1));
    world.pass(&argv, "r1");
    world.configure(&config(3));
    assert_eq!(world.session_code("gate"), "record.gate_missing");
    world.configure(&config(1));
    assert_eq!(world.session_code("gate"), "ok");
    world.configure(&config(3));
    assert_eq!(world.session_code("land"), "land.gates_changed");
}

/// The registered `[prove]` table with one simulation, after the gate's keys.
fn sim_table(seeds: u32) -> String {
    format!("[[prove.sim]]\nname = \"qa\"\nkind = \"builtin\"\nsuite = \"qa\"\nseeds = {seeds}\n")
}

/// A gate that reaches `xqua` by its path, or with `--lock-timeout` first, runs
/// as a plain command, whose stored result does not cover `[prove]`.
#[test]
fn prove_gate_spelled_as_a_plain_command_never_replays() {
    for (tag, argv) in [
        ("gs-path", &[common::BIN, "prove", "sim"][..]),
        ("gs-lock", &["xqua", "--lock-timeout", "5", "prove", "sim"]),
    ] {
        let config = |seeds: u32| {
            format!(
                "argv = {}\nsandbox = \"off\"\nread_patch = \"off\"\n\n{}",
                serde_json::to_string(argv).expect("argv"),
                sim_table(seeds)
            )
        };
        let world = World::new(tag, &config(1));
        ok_json(&world.run_gate(argv), "first run");
        world.configure(&config(3));
        let rerun = ok_json(&world.run_gate(argv), "rerun");
        assert_eq!(rerun["data"]["replayed"], false, "{tag}: {rerun}");
    }
}

/// `xqua.toml` in the worktree governs a prove gate only if the commit has it:
/// an ignored one is in no digest and no reviewer sees it.
#[test]
fn prove_gate_takes_the_worktree_table_only_from_the_commit() {
    for (tag, argv) in [
        ("gs-ignored", &["xqua", "prove", "sim"][..]),
        ("gs-ignored-path", &[common::BIN, "prove", "sim"]),
    ] {
        // The registered simulation needs a package that does not exist.
        let world = World::new(
            tag,
            &format!(
                "argv = {}\nsandbox = \"off\"\nread_patch = \"off\"\n\n\
                 [[prove.sim]]\nname = \"strict\"\npackage = \"absent\"\ntarget = \"absent\"\n",
                serde_json::to_string(argv).expect("argv"),
            ),
        );
        let own = format!(
            "[workspace]\nschema = 1\nname = \"own\"\nmembers = []\n\n{}",
            sim_table(1)
        );
        write(&world.worktree.join(".gitignore"), "/xqua.toml\n");
        commit_all(&world.worktree, "ignore xqua.toml");
        write(&world.worktree.join("xqua.toml"), &own);
        let ignored = world.run_gate(argv);
        assert!(
            !ignored.status.success(),
            "{tag}: the ignored table governed: {}",
            String::from_utf8_lossy(&ignored.stdout)
        );
        assert!(ignored.status.code().is_some(), "{tag}: killed");
        assert!(world.gate_ids().is_empty(), "{tag}");

        git(&world.worktree, &["add", "-f", "xqua.toml"]);
        commit_all(&world.worktree, "commit xqua.toml");
        ok_json(&world.run_gate(argv), &format!("{tag}: committed table"));
    }
}

/// A cacheable task inside a task gate executes too: its key does not cover
/// `stage_inputs` or the sandbox. It also does not take over a run in progress.
#[test]
fn tasks_of_a_gate_execute_again() {
    let argv = ["xqua", "task", "run", "verify"];
    let world = World::new("gs-inner", TRUE_GATE);
    let runs = world.root.join("runs");
    world.configure(
        &task_gate(&format!("echo x >> {}; sleep 2", runs.display()))
            .replace("cache = false", "cache = true\nread_patch = \"off\""),
    );
    let count = || {
        fs::read_to_string(&runs)
            .unwrap_or_default()
            .lines()
            .count()
    };
    let mut first = world
        .command(&world.worktree, &argv[1..])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while count() == 0 {
        assert!(std::time::Instant::now() < deadline, "the task never ran");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    ok_json(&world.run_gate(&argv), "gate during the first run");
    assert!(first.wait().expect("first run").success());
    assert_eq!(count(), 2, "the gate took over the run in progress");
    ok_json(&world.run_gate(&argv), "gate after a stored result");
    assert_eq!(count(), 3, "the gate replayed the stored result");
    // Outside a gate the cache works as before.
    world.ok(&world.worktree, &["task", "run", "verify", "--json"]);
    assert_eq!(count(), 3);
}

#[test]
fn gate_pass_belongs_to_the_sandbox_and_network_of_the_gate() {
    for (tag, before, after) in [
        ("gs-sandbox", "sandbox = \"off\"\n", "sandbox = \"auto\"\n"),
        ("gs-network", "network = true\n", "network = false\n"),
    ] {
        let config = |extra: &str| format!("{TRUE_GATE}{extra}");
        let world = World::new(tag, &config(before));
        world.pass(&["true"], "r1");
        world.configure(&config(after));
        assert_eq!(world.session_code("gate"), "record.gate_missing", "{tag}");
        world.configure(&config(before));
        assert_eq!(world.session_code("gate"), "ok", "{tag}");
        world.configure(&config(after));
        assert_eq!(world.session_code("land"), "land.gates_changed", "{tag}");
    }
}

/// An edit of a setting outside the digest, made after the gate was checked, does
/// not reach the run either.
#[test]
fn a_gate_run_applies_the_workspace_it_was_checked_with() {
    use std::os::unix::fs::PermissionsExt;

    let argv = ["xqua", "test"];
    let world = World::new("gs-pin", "argv = [\"xqua\", \"test\"]\nsandbox = \"off\"\n");
    let repo = &world.worktree;
    world.commit_crate();

    // xqua asks `git check-ignore` right after it checked the gate.
    let bin = world.root.join("bin");
    let marker = world.root.join("edited");
    write(
        &bin.join("git"),
        &format!(
            r#"#!/bin/sh
PATH=${{PATH#*:}}
for arg; do
    if [ "$arg" = check-ignore ] && [ ! -e '{marker}' ]; then
        touch '{marker}'
        printf '\n[test]\nquarantine = ["a::lib"]\n' >> '{toml}'
    fi
done
exec git "$@"
"#,
            marker = marker.display(),
            toml = world.workspace.join("xqua.toml").display()
        ),
    );
    fs::set_permissions(bin.join("git"), fs::Permissions::from_mode(0o755)).expect("chmod");
    let mut command = world.command(repo, &world.gate_args(&argv));
    let path = command
        .get_envs()
        .find_map(|(name, value)| value.filter(|_| name == "PATH"))
        .expect("PATH")
        .to_string_lossy()
        .into_owned();
    let output = command
        .env("PATH", format!("{}:{path}", bin.display()))
        .output()
        .expect("run xqua");
    ok_json(&output, "gate run");
    assert!(marker.exists(), "the edit never happened");
    // The next run reads the edit.
    assert_eq!(code(&world.run_gate(&argv)), "gate.quarantined_test");
}

#[test]
fn settings_changed_during_the_run_seal_no_gate_evidence() {
    let world = World::new("gs-race", TRUE_GATE);
    let toml = world.workspace.join("xqua.toml");
    // The gate table is the last one, so the line lands in it.
    let script = format!("echo 'network = true' >> {}", toml.display());
    let argv = ["sh", "-c", &script];
    world.configure(&format!(
        "argv = {}\nsandbox = \"off\"\n",
        serde_json::to_string(&argv).expect("argv")
    ));
    let output = world.run_gate(&argv);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(code(&output), "gate.settings_changed");
    assert!(world.gate_ids().is_empty(), "no gate evidence");
    let runs = world.ok(
        &world.workspace,
        &[
            "evidence",
            "ls",
            "--session",
            &world.id,
            "--kind",
            "action",
            "--json",
        ],
    );
    assert_eq!(
        runs["data"]["records"].as_array().map(Vec::len),
        Some(1),
        "the run record stays"
    );
}

#[test]
fn gate_record_names_its_settings_and_the_same_digest_as_workspace_ls() {
    let world = World::new("gs-record", TRUE_GATE);
    let gate = world.pass(&["true"], "r1");
    let shown = world.ok(&world.workspace, &["evidence", "show", &gate, "--json"]);
    let record = &shown["data"]["body"];
    let listed = world.ok(&world.workspace, &["workspace", "ls", "--json"]);
    let declared = &listed["data"]["workspaces"][0]["gates"][0];
    let digest = declared["gate_digest"].as_str().expect("digest");
    assert_eq!(digest.len(), 64);
    assert_eq!(record["body"]["gate_digest"], digest);
    assert_eq!(record["proof"]["witnesses"]["gate_digest"], digest);
    // Unchanged, so that 0.10 still accepts the record.
    assert_eq!(record["body"]["argv_digest"], declared["argv_digest"]);
    let assumptions: Vec<&str> = record["proof"]["assumptions"]
        .as_array()
        .expect("assumptions")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(assumptions[..2], ["sandbox:auto", "network:false"]);
    for entry in [
        "gate:sandbox=auto",
        "gate:network=false",
        "gate:read_patch=inherit",
    ] {
        assert!(assumptions.contains(&entry), "{entry}: {assumptions:?}");
    }
    assert!(
        !assumptions
            .iter()
            .any(|entry| entry.starts_with("gate:test")),
        "{assumptions:?}"
    );
}

/// A session gated under other settings recovers without a new commit.
#[test]
fn rerun_and_approval_on_the_same_commit_land() {
    let world = World::new("gs-recover", TRUE_GATE);
    world.pass(&["true"], "r1");
    assert_eq!(world.session_code("gate"), "ok");
    world.configure(&format!("{TRUE_GATE}network = true\n"));
    assert_eq!(world.session_code("land"), "land.gates_changed");
    world.pass(&["true"], "r2");
    assert_eq!(world.session_code("land"), "ok");
}

/// An entry for a task does not serve a gate with the same name.
#[test]
fn gate_needs_gate_item() {
    let world = World::new("gs-consent", TRUE_GATE);
    let forget = || {
        write(
            &world.home.join("config.toml"),
            "[daemon]\nenabled = false\n",
        )
    };
    for (setting, list, others) in [
        ("sandbox = \"off\"", "sandbox_off", &["network"][..]),
        ("network = true", "network", &[]),
    ] {
        world.configure(&format!("{TRUE_GATE}{setting}\n"));
        forget();
        allow(
            &world.home,
            &world.workspace,
            "sandbox_off = [\"check\"]\nnetwork = [\"check\"]",
        );
        for other in others {
            let lists = format!("{other} = [\"gate:check\"]");
            allow(&world.home, &world.workspace, &lists);
        }
        let sealed = world.gate_ids().len();
        let output = world.run_gate(&["true"]);
        assert_eq!(output.status.code(), Some(2), "{setting}");
        assert_eq!(code(&output), "grant.not_allowed", "{setting}");
        assert_eq!(world.gate_ids().len(), sealed, "{setting}");
        let entry = printed_entry(&json_out(&output));
        assert!(
            entry.ends_with(&format!("\n{list} = [\"gate:check\"]")),
            "{entry}"
        );
        append_config(&world.home, &entry);
        ok_json(&world.run_gate(&["true"]), setting);
        assert_eq!(world.gate_ids().len(), sealed + 1, "{setting}");
    }
}

/// A gate can have any name. The message shows no character that a terminal hides
/// or acts on, and its entry still names exactly this gate.
#[test]
fn printed_entry_names_a_gate_with_control_characters() {
    let world = World::new("gs-names", TRUE_GATE);
    let name = "a\u{202e}b\u{7f}\u{85}\u{1b}\"\\\n'c";
    world.configure(&format!(
        "{TRUE_GATE}\n[[gates.checks]]\nname = \"a\\u202Eb\\u007F\\u0085\\u001B\\\"\\\\\\n'c\"\n{TRUE_GATE}network = true\n"
    ));
    let args = [
        "run", "--in", &world.id, "--gate", name, "--json", "--", "true",
    ];
    let refused = json_out(&world.xqua(&world.worktree, &args));
    assert_eq!(refused["error"]["code"], "grant.not_allowed", "{refused}");
    let message = refused["error"]["message"].as_str().expect("message");
    assert!(
        !message.contains(['\u{202e}', '\u{7f}', '\u{85}', '\u{1b}']),
        "{message:?}"
    );
    append_config(&world.home, &printed_entry(&refused));
    ok_json(&world.xqua(&world.worktree, &args), "approved gate");
}

/// The keys of a gate that runs `script` and asks to read `~/.cache/sdk`.
fn sdk_gate(script: &str) -> String {
    format!(
        "argv = {}\nro_paths = [\"~/.cache/sdk\"]\n",
        serde_json::to_string(&["sh", "-c", script]).expect("argv")
    )
}

impl World {
    /// A world whose gate runs `script` with a grant for the directory `sdk` in the
    /// cache of the user, whose home is the root of the world.
    fn with_sdk(tag: &str, script: &str) -> Self {
        let world = Self::new(tag, &sdk_gate(script));
        write(&world.sdk().join("data"), "one\n");
        world.allow_sdk();
        world
    }

    fn sdk(&self) -> PathBuf {
        self.root.join(".cache/sdk")
    }

    fn allow_sdk(&self) {
        allow(&self.home, &self.workspace, "ro_paths = [\"~/.cache/sdk\"]");
    }

    /// The bodies of the records of `kind`.
    fn bodies(&self, kind: &str) -> Vec<Value> {
        let args = [
            "evidence",
            "ls",
            "--session",
            &self.id,
            "--kind",
            kind,
            "--json",
        ];
        let listed = self.ok(&self.workspace, &args);
        listed["data"]["records"]
            .as_array()
            .expect("records")
            .iter()
            .map(|row| {
                let id = row["id"].as_str().expect("id");
                let shown = self.ok(&self.workspace, &["evidence", "show", id, "--json"]);
                shown["data"]["body"].clone()
            })
            .collect()
    }

    fn entries(&self, dir: &str) -> usize {
        fs::read_dir(self.home.join(dir)).map_or(0, Iterator::count)
    }
}

#[test]
fn gate_ro_grant_never_replays() {
    let script = "set -e\ntest \"$XQUA_IN_ACTION\" = 1\ntouch \"$TMPDIR/x\"\n\
                  if touch ~/.cache/sdk/new; then exit 9; fi\ngrep one ~/.cache/sdk/data";
    let world = World::with_sdk("gs-grant", script);
    let argv = ["sh", "-c", script];
    let first = ok_json(&world.run_gate(&argv), "gate run");
    let data = &first["data"];
    assert_eq!(
        data["path_grants"],
        serde_json::json!([{
            "access": "ro",
            "declared": "~/.cache/sdk",
            "path": fs::canonicalize(world.sdk()).expect("sdk"),
            "enforced": true,
        }])
    );
    let key = data["key"].as_str().expect("key");
    let digest = world.bodies("gate")[0]["body"]["gate_digest"].clone();
    assert_eq!(
        key,
        format!("granted-{}", &digest.as_str().expect("digest")[..16])
    );
    assert!(!world.sdk().join("new").exists());

    // The same commit, but the command now fails.
    write(&world.sdk().join("data"), "two\n");
    let second = world.run_gate(&argv);
    assert_eq!(second.status.code(), Some(1));
    assert_eq!(json_out(&second)["data"]["replayed"], false);
    assert_eq!(world.gate_ids().len(), 1);
    assert_eq!(world.entries("build/actions"), 0, "the run was stored");
    assert_eq!(world.entries("build/scratch/ephemeral"), 0);

    // Without the grant the same path is closed.
    world.configure(&sdk_gate(script).replace("ro_paths", "# ro_paths"));
    write(&world.sdk().join("data"), "one\n");
    assert!(!world.run_gate(&argv).status.success());
    // Control: a gate without grants replays, and reports none.
    world.configure(TRUE_GATE);
    for replayed in [false, true] {
        let run = ok_json(&world.run_gate(&["true"]), "plain gate");
        assert_eq!(run["data"]["replayed"], replayed);
        assert!(run["data"].get("path_grants").is_none());
    }
}

#[test]
fn granted_gate_refuses_what_it_cannot_honor() {
    let world = World::with_sdk("gs-grant-refuse", "touch ran");
    let argv = ["sh", "-c", "touch ran"];
    let base = sdk_gate("touch ran");
    for config in [
        format!("{base}read_patch = \"require\"\n"),
        format!("{base}\n[build]\nread_patch = \"require\"\n"),
    ] {
        world.configure(&config);
        assert_eq!(code(&world.run_gate(&argv)), "readpatch.unsupported");
    }
    world.configure(&base);
    let mut args = world.gate_args(&argv);
    args.insert(1, "--remote-require");
    let refused = world.xqua(&world.worktree, &args);
    assert_eq!(code(&refused), "grant.remote_require");
    assert!(!world.worktree.join("ran").exists());
    assert!(world.bodies("action").is_empty());
}

/// The environment can require the remote for everything else. The command of a gate
/// with path grants never uses it, so nothing connects.
#[test]
fn granted_gate_never_opens_a_required_remote() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let connections = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&connections);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            seen.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    let world = World::with_sdk("gs-grant-remote", "true");
    let run = |argv: &[&str]| {
        world
            .command(&world.worktree, &world.gate_args(argv))
            .env("XQUA_REMOTE_REQUIRE", "1")
            .env("XQUA_REMOTE_URL", &url)
            .env("XQUA_REMOTE_MODE", "read-write")
            .env("XQUA_REMOTE_ALLOW_INSECURE_HTTP", "1")
            .output()
            .expect("run xqua")
    };
    let granted = ok_json(&run(&["sh", "-c", "true"]), "granted gate");
    assert!(granted["data"].get("remote").is_none(), "{granted}");
    assert_eq!(connections.load(Ordering::SeqCst), 0);
    // Control: a gate without grants needs the remote, which does not answer.
    world.configure(TRUE_GATE);
    assert!(!run(&["true"]).status.success());
    assert!(connections.load(Ordering::SeqCst) > 0);
}

#[test]
fn gate_grant_evidence_and_binding() {
    let script = "cat ~/.cache/sdk/data";
    let world = World::with_sdk("gs-grant-bind", script);
    let argv = ["sh", "-c", script];
    world.pass(&argv, "r1");

    let listed = world.ok(&world.workspace, &["workspace", "ls", "--json"]);
    let declared = &listed["data"]["workspaces"][0]["gates"][0];
    assert_eq!(declared["ro_paths"], serde_json::json!(["~/.cache/sdk"]));
    let gate = world.bodies("gate").remove(0);
    let action = world.bodies("action").remove(0);
    // 0.10 compares only this field, and only with the digest of the argv.
    assert_eq!(gate["body"]["argv_digest"], declared["gate_digest"]);
    assert_ne!(gate["body"]["argv_digest"], declared["argv_digest"]);
    let witnesses = &gate["proof"]["witnesses"];
    assert_eq!(witnesses["argv_digest"], declared["argv_digest"]);
    assert_eq!(
        action["proof"]["witnesses"]["grants_digest"]
            .as_str()
            .map(str::len),
        Some(64)
    );
    let canonical = fs::canonicalize(world.sdk()).expect("sdk");
    let sandbox = format!("sandbox:{}", action["body"]["sandbox"].as_str().unwrap());
    for record in [&gate, &action] {
        let count = |list: &str, entry: &str| {
            let list = record["proof"][list].as_array().expect("list");
            list.iter().filter(|item| *item == entry).count()
        };
        assert_eq!(count("assumptions", "path_grant:ro:~/.cache/sdk"), 1);
        assert_eq!(count("assumptions", &sandbox), 1);
        assert_eq!(count("unverified", "inputs:path_grants_unrecorded"), 1);
        assert!(
            !record.to_string().contains(canonical.to_str().unwrap()),
            "{record}"
        );
    }
    world.ok(&world.workspace, &["evidence", "verify", "--json"]);
    let events = world.xqua(
        &world.workspace,
        &["events", "--kind", "run.requested", "--json"],
    );
    let events = String::from_utf8_lossy(&events.stdout).into_owned();
    assert!(events.contains("\"path_grants\""), "{events}");

    let granted = sdk_gate(script);
    let others = [
        granted.replace("/sdk\"", "/sdk/data\""),
        granted.replace("ro_paths", "# ro_paths"),
        format!("{granted}network = true\n"),
        format!("{granted}sandbox = \"require\"\n"),
    ];
    for other in &others {
        world.configure(other);
        assert_eq!(world.session_code("gate"), "record.gate_missing", "{other}");
    }
    world.configure(&granted);
    assert_eq!(world.session_code("gate"), "ok");
    for other in &others {
        world.configure(other);
        assert_eq!(world.session_code("land"), "land.gates_changed", "{other}");
    }
    world.configure(&granted);
    assert_eq!(world.session_code("land"), "ok");
}

/// The reverse: a pass without a grant is none for the gate with one.
#[test]
fn plain_pass_does_not_satisfy_a_granted_gate() {
    let world = World::with_sdk("gs-grant-plain", "true");
    world.configure(&sdk_gate("true").replace("ro_paths", "# ro_paths"));
    world.pass(&["sh", "-c", "true"], "r1");
    world.configure(&sdk_gate("true"));
    assert_eq!(world.session_code("gate"), "record.gate_missing");
}

#[test]
fn gate_paths_need_consent() {
    let world = World::new("gs-grant-consent", &sdk_gate("touch ran"));
    let argv = ["sh", "-c", "touch ran"];
    write(&world.sdk().join("data"), "one\n");
    // The approvals that every world has are for the gate without a sandbox.
    let refused = world.run_gate(&argv);
    assert_eq!(refused.status.code(), Some(2));
    assert_eq!(code(&refused), "grant.not_allowed");
    assert!(!world.worktree.join("ran").exists());
    assert!(world.bodies("action").is_empty());
    let entry = printed_entry(&json_out(&refused));
    assert!(entry.contains("\nro_paths = ["), "{entry}");
    append_config(&world.home, &entry);
    // The file `ran` is new in the worktree, but git sees no tracked change.
    ok_json(&world.run_gate(&argv), "approved gate");
    assert!(world.worktree.join("ran").exists());
    assert_eq!(world.gate_ids().len(), 1);
}

/// The user takes the consent back after the gate was checked.
#[test]
fn consent_removed_before_the_start_runs_nothing() {
    use std::os::unix::fs::PermissionsExt;

    let world = World::with_sdk("gs-grant-revoked", "touch ran");
    // xqua reads the committed files between the two checks.
    let bin = world.root.join("bin");
    let marker = world.root.join("revoked");
    write(
        &bin.join("git"),
        &format!(
            "#!/bin/sh\nPATH=${{PATH#*:}}\nfor arg; do\n    if [ \"$arg\" = cat-file ]; then\n        \
             touch '{}'\n        echo '[daemon]\nenabled = false' > '{}'\n    fi\ndone\nexec git \"$@\"\n",
            marker.display(),
            world.home.join("config.toml").display()
        ),
    );
    fs::set_permissions(bin.join("git"), fs::Permissions::from_mode(0o755)).expect("chmod");
    let mut command = world.command(
        &world.worktree,
        &world.gate_args(&["sh", "-c", "touch ran"]),
    );
    let path = command
        .get_envs()
        .find_map(|(name, value)| value.filter(|_| name == "PATH"))
        .expect("PATH")
        .to_string_lossy()
        .into_owned();
    let output = command
        .env("PATH", format!("{}:{path}", bin.display()))
        .output()
        .expect("run xqua");
    assert!(marker.exists(), "the consent was never removed");
    assert_eq!(code(&output), "grant.not_allowed");
    assert!(!world.worktree.join("ran").exists());
    assert!(world.bodies("action").is_empty());
    assert!(world.bodies("gate").is_empty());
    assert_eq!(world.entries("build/scratch/ephemeral"), 0);
}

#[test]
fn cancelled_granted_gate_seals_no_gate_evidence() {
    let script = "echo $$ > pid; exec sleep 120";
    let world = World::with_sdk("gs-grant-cancel", script);
    let gate = world
        .command(&world.worktree, &world.gate_args(&["sh", "-c", script]))
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    let pid = world.worktree.join("pid");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !fs::read_to_string(&pid).is_ok_and(|text| text.ends_with('\n')) {
        assert!(std::time::Instant::now() < deadline, "the gate never ran");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let kill = |args: &[&str]| {
        std::process::Command::new("kill")
            .args(args)
            .stderr(std::process::Stdio::null())
            .status()
            .expect("kill")
            .success()
    };
    assert!(kill(&["-TERM", &gate.id().to_string()]));
    let output = gate.wait_with_output().expect("gate");
    assert_eq!(output.status.code(), Some(130));
    let child = fs::read_to_string(&pid).expect("pid");
    assert!(!kill(&["-0", child.trim()]), "the command still runs");
    assert!(world.gate_ids().is_empty());
    assert_eq!(world.entries("build/scratch/ephemeral"), 0);
}

#[test]
fn sessionless_gate_refuses_uncommitted_worktree_xqua_toml() {
    let dir = xqua_test_support::scratch("gs-uncommitted-wt");
    let home = dir.join("home");
    let wt = dir.join("wt");
    fs::create_dir_all(&home).expect("home");
    fs::create_dir_all(&wt).expect("wt");
    fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");

    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&wt)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .output()
            .expect("git");
        assert!(out.status.success(), "git {args:?}: {out:?}");
    };
    run_git(&["init", "-b", "main"]);
    fs::write(wt.join(".gitignore"), "/xqua.toml\n").expect("gitignore");
    run_git(&["add", ".gitignore"]);
    run_git(&["commit", "-m", "init"]);
    fs::write(
        wt.join("xqua.toml"),
        "[workspace]\nschema = 1\nname = \"wt\"\nmembers = []\n\n\
         [gates]\nrequired = [\"check\"]\n\
         [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n",
    )
    .expect("xqua.toml");

    let out = common::xqua(&home, &wt, &["run", "--gate", "check", "--json"]);
    assert!(!out.status.success());
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(body["error"]["code"], "gate.uncommitted_config", "{body}");
}

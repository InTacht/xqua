//! Tasks and gates whose argv is `xqua <verb> ...`.
//!
//! An `xqua` process inside the sandbox of a task cannot use the xqua home, so such
//! a task never worked. Here this same program is started again without a sandbox
//! around it, and the sandbox and network settings of the entry become a bound on
//! everything the project itself runs: build scripts, proc macros, linkers, tests,
//! and binaries. Only a checked argv gets that far. The bound travels in a hidden
//! argv prefix, which no child inherits and which can only make a run stricter.

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    path::{Component, Path, PathBuf},
    sync::OnceLock,
};

use xqua_build::{
    Budget, CancelToken, EphemeralOutcome, EphemeralRequest, EphemeralStdio, IN_ACTION_ENV,
    Scheduler, Sink, default_env,
};
use xqua_engine::{CeilingMode, NativeCeiling};
use xqua_home::{Home, TestSandboxMode, home_locations};
use xqua_os::{
    Error, Host, ReadPatchMode, Result, SandboxMode, SandboxPolicy, SandboxStatus,
    TRUSTED_TOOLCHAINS_ENV, path_lies_inside,
};
use xqua_workspace::{GateSpec, TaskSpec};

use crate::{
    build::canon_simplified,
    fmt::TempDirGuard,
    remote::{RemoteFlags, ResolvedRemote},
};

/// Marks a native run. Then follow the sandbox mode, `net` or `nonet`, and the
/// workspace root.
const PREFIX: &str = "--xqua-internal-native";

/// The remote settings of the parent, which can hold a token.
const REMOTE_ENV: &str = "XQUA_NATIVE_REMOTE";

/// The file in the temporary directory of a native run that says whether its suites or
/// its binary had their own loopback. No sandbox policy grants that directory.
const OWN_LOOPBACK_FILE: &str = "own-loopback";

/// The label of a command that runs no project code.
const NOT_APPLICABLE: &str = "not_applicable";

/// An `xqua` command that can run natively.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeVerb {
    Fmt,
    Lint,
    Clippy,
    Check,
    Build,
    Test,
    Sim,
    Exec,
}

impl NativeVerb {
    const ALL: [Self; 8] = [
        Self::Fmt,
        Self::Lint,
        Self::Clippy,
        Self::Check,
        Self::Build,
        Self::Test,
        Self::Sim,
        Self::Exec,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Fmt => "fmt",
            Self::Lint => "lint",
            Self::Clippy => "clippy",
            Self::Check => "check",
            Self::Build => "build",
            Self::Test => "test",
            Self::Sim => "sim",
            Self::Exec => "exec",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|verb| verb.as_str() == text)
    }

    /// Whether the command builds with the engine, which knows the remote cache and
    /// `--read-patch`.
    pub(crate) fn builds(self) -> bool {
        !matches!(self, Self::Fmt | Self::Sim)
    }

    /// Whether the command starts code or tools for the project.
    pub(crate) fn runs_project_code(self) -> bool {
        self != Self::Sim
    }

    /// The flags that may stand before `--`. A flag that a command gets later is
    /// refused until it is listed here.
    fn flags(self) -> Vec<Flag> {
        let mut flags = match self {
            Self::Fmt => return FMT_FLAGS.to_vec(),
            Self::Sim => return SIM_FLAGS.to_vec(),
            Self::Exec => return EXEC_FLAGS.to_vec(),
            Self::Lint | Self::Clippy | Self::Check | Self::Build | Self::Test => {
                ENGINE_FLAGS.to_vec()
            }
        };
        if self != Self::Build {
            flags.extend(AFFECTED_FLAGS);
        }
        match self {
            Self::Lint | Self::Clippy => flags.push(switch("--no-deps")),
            Self::Test => flags.extend(TEST_FLAGS),
            _ => {}
        }
        flags
    }
}

/// How a task or gate runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Lane {
    /// As any other command, inside its sandbox. The note says which setting kept an
    /// `xqua` command here.
    Sandboxed { note: Option<String> },
    /// Natively, with this bound.
    Native {
        verb: NativeVerb,
        ceiling: NativeCeiling,
    },
}

/// Decide on the declared entry, before parameters are filled in.
pub(crate) fn classify_task(task: &TaskSpec) -> Lane {
    let blocker = [
        ("env", !task.env.is_empty()),
        ("secrets", !task.secrets.is_empty()),
        ("stage_inputs", task.stage_inputs),
        ("ro_paths", !task.ro_paths.is_empty()),
        ("rw_paths", !task.rw_paths.is_empty()),
    ];
    classify(
        &format!("task {}", task.name),
        &task.argv,
        task.sandbox,
        task.network,
        &blocker,
        &NativeVerb::ALL,
    )
}

/// Like [`classify_task`]. The gates of the other commands already run in this
/// process, under the settings of the gate. `fmt` and `sim` gates have no keys that
/// keep them in their sandbox.
pub(crate) fn classify_gate(gate: &GateSpec) -> Lane {
    classify(
        &format!("gate {}", gate.name),
        &gate.argv,
        gate.sandbox,
        gate.network,
        &[],
        &[NativeVerb::Fmt, NativeVerb::Sim],
    )
}

fn classify(
    title: &str,
    argv: &[String],
    sandbox: SandboxMode,
    network: bool,
    blockers: &[(&str, bool)],
    verbs: &[NativeVerb],
) -> Lane {
    let verb = match argv {
        [program, verb, ..] if program == "xqua" => NativeVerb::parse(verb),
        _ => None,
    };
    let mode = match sandbox {
        SandboxMode::Off => None,
        SandboxMode::Auto => Some(CeilingMode::Auto),
        SandboxMode::Require => Some(CeilingMode::Require),
    };
    let (Some(verb), Some(mode)) = (verb.filter(|verb| verbs.contains(verb)), mode) else {
        return Lane::Sandboxed { note: None };
    };
    if let Some((field, _)) = blockers.iter().find(|(_, set)| *set) {
        return Lane::Sandboxed {
            note: Some(format!(
                "note: {title}: sets {field}, so xqua {} runs inside its sandbox and cannot use the xqua home; remove {field} to run it natively",
                verb.as_str()
            )),
        };
    }
    Lane::Native {
        verb,
        ceiling: NativeCeiling { mode, network },
    }
}

/// A flag of a command.
#[derive(Clone, Copy)]
struct Flag {
    long: &'static str,
    short: Option<&'static str>,
    takes_value: bool,
}

const fn switch(long: &'static str) -> Flag {
    Flag {
        long,
        short: None,
        takes_value: false,
    }
}

const fn value(long: &'static str) -> Flag {
    Flag {
        long,
        short: None,
        takes_value: true,
    }
}

const fn short(flag: Flag, short: &'static str) -> Flag {
    Flag {
        short: Some(short),
        ..flag
    }
}

const ENGINE_FLAGS: &[Flag] = &[
    short(value("--package"), "-p"),
    value("--exclude"),
    switch("--workspace"),
    switch("--all"),
    switch("--lib"),
    switch("--bins"),
    value("--bin"),
    switch("--examples"),
    value("--example"),
    switch("--tests"),
    value("--test"),
    switch("--all-targets"),
    short(switch("--release"), "-r"),
    value("--profile"),
    value("--target"),
    short(value("--features"), "-F"),
    switch("--all-features"),
    switch("--no-default-features"),
    short(value("--jobs"), "-j"),
    switch("--locked"),
    switch("--offline"),
    switch("--frozen"),
    value("--manifest-path"),
    value("--target-dir"),
    value("--eco"),
    value("--sandbox"),
    value("--read-patch"),
    value("--incremental"),
    switch("--no-remote"),
    switch("--remote-require"),
    short(switch("--quiet"), "-q"),
    value("--progress"),
    switch("--why-rerun"),
    switch("--json"),
];

const AFFECTED_FLAGS: &[Flag] = &[switch("--affected"), value("--base")];

const TEST_FLAGS: &[Flag] = &[
    switch("--doc"),
    switch("--no-run"),
    switch("--no-fail-fast"),
    switch("--sequential"),
    switch("--no-test-cache"),
    switch("--rerun-flaky"),
    switch("--no-test-prune"),
    switch("--no-failure-context"),
    value("--context-budget-bytes"),
    value("--capability-profile"),
];

const EXEC_FLAGS: &[Flag] = &[
    short(value("--package"), "-p"),
    value("--bin"),
    value("--example"),
    short(switch("--release"), "-r"),
    short(value("--features"), "-F"),
    switch("--all-features"),
    switch("--no-default-features"),
    short(value("--jobs"), "-j"),
    value("--manifest-path"),
    value("--target-dir"),
    value("--sandbox"),
    value("--read-patch"),
    switch("--network"),
    value("--ro-path"),
    value("--rw-path"),
    switch("--no-remote"),
    switch("--remote-require"),
    short(switch("--quiet"), "-q"),
    value("--progress"),
    switch("--json"),
];

const FMT_FLAGS: &[Flag] = &[
    value("--toolchain"),
    switch("--check"),
    switch("--all"),
    value("--eco"),
    value("--sandbox"),
    switch("--json"),
];

const SIM_FLAGS: &[Flag] = &[
    value("--suite"),
    value("--seed"),
    value("--seeds"),
    value("--ticks"),
    value("--tick-ns"),
    value("--time-limit-ns"),
    value("--nodes"),
    value("--backend"),
    switch("--check-determinism"),
    switch("--no-check-determinism"),
    switch("--json"),
];

fn refused(code: &str, message: impl Into<String>) -> Error {
    Error::operational(code, message)
}

/// The flags of `args` with their values, up to the first `--`. Anything that is not
/// on the list of `verb` in exactly one of the plain spellings is refused.
fn read_flags(verb: NativeVerb, args: &[String]) -> Result<Vec<(&'static str, Option<&str>)>> {
    let flags = verb.flags();
    let mut found = Vec::new();
    let mut filters = 0;
    let mut rest = args.iter().map(String::as_str);
    while let Some(token) = rest.next() {
        if token == "--" {
            break;
        }
        let bad = |why: &str| {
            refused(
                "native.flag_refused",
                format!(
                    "{token:?} {why} for xqua {} in a sandboxed task or gate",
                    verb.as_str()
                ),
            )
        };
        if !token.starts_with('-') {
            filters += 1;
            if verb != NativeVerb::Test || filters > 1 {
                return Err(bad("is not accepted"));
            }
            continue;
        }
        let (name, joined) = match token.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value)),
            _ => (token, None),
        };
        let flag = flags
            .iter()
            .find(|flag| flag.long == name || (joined.is_none() && flag.short == Some(name)))
            .ok_or_else(|| bad("is not accepted"))?;
        let value = match (flag.takes_value, joined) {
            (false, None) => None,
            (false, Some(_)) => return Err(bad("takes no value")),
            (true, Some(value)) => Some(value),
            (true, None) => Some(rest.next().ok_or_else(|| bad("needs a value"))?),
        };
        if value.is_some_and(|value| value.starts_with('-')) {
            return Err(bad("must not have a value that starts with '-'"));
        }
        found.push((flag.long, value));
    }
    Ok(found)
}

/// What [`check`] looks at besides the bound.
pub(crate) struct NativeRequest<'a> {
    /// The argv with its parameters filled in.
    pub(crate) rendered: &'a [String],
    pub(crate) ws_root: &'a Path,
    pub(crate) cwd: &'a Path,
    /// `--read-patch` of the outer command or `read_patch` of the entry.
    pub(crate) read_patch: Option<ReadPatchMode>,
    pub(crate) remote: &'a ResolvedRemote,
    /// The remote flags of the outer command.
    pub(crate) flags: RemoteFlags,
    /// Whether the command may start the daemon.
    pub(crate) allow_daemon: bool,
    /// `--lock-timeout` of the outer command, if given.
    pub(crate) lock_timeout: Option<u64>,
}

/// A command that passed every check. Only [`check`] makes one.
#[derive(Debug)]
pub(crate) struct NativeCommand {
    verb: NativeVerb,
    argv: Vec<String>,
    cwd: PathBuf,
    env: BTreeMap<String, String>,
    label: String,
    /// What the sandbox does not limit on this system.
    unlimited: Option<&'static str>,
}

/// Check that the command in `req` cannot leave the bound, and prepare it.
pub(crate) fn check(
    home: &Home,
    host: &Host<'_>,
    verb: NativeVerb,
    ceiling: NativeCeiling,
    req: &NativeRequest<'_>,
) -> Result<NativeCommand> {
    if std::env::var_os(IN_ACTION_ENV).is_some() {
        return Err(refused(
            "native.in_action",
            format!(
                "{IN_ACTION_ENV} is set: an xqua command of a task or gate never runs inside another xqua action"
            ),
        ));
    }
    let args = &req.rendered[2..];
    let flags = read_flags(verb, args)?;
    let values = |name: &'static str| {
        flags
            .iter()
            .filter(move |(found, _)| *found == name)
            .filter_map(|(_, value)| *value)
    };
    let has = |name: &str| flags.iter().any(|(found, _)| *found == name);
    let unknown = |name: &str, value: &str| {
        refused(
            "native.flag_refused",
            format!("{name} {value:?} is not one of auto, require, and off"),
        )
    };

    for value in values("--sandbox") {
        let mode = TestSandboxMode::parse(value)
            .filter(|mode| verb == NativeVerb::Test || *mode != TestSandboxMode::Trace)
            .ok_or_else(|| unknown("--sandbox", value))?;
        if ceiling.tighten_test(mode) != mode {
            return Err(refused(
                "native.sandbox_conflict",
                format!(
                    "--sandbox {value} is weaker than sandbox = \"{}\" of the task or gate",
                    ceiling.sandbox().as_str()
                ),
            ));
        }
    }
    // Turning it on is the choice of the person, not of a repository.
    if let Some(value) = values("--incremental").find(|value| *value != "off") {
        return Err(refused(
            "native.flag_refused",
            format!("--incremental {value:?}: a task or gate can only turn it off"),
        ));
    }
    if has("--network") && !ceiling.network {
        return Err(refused(
            "native.network_conflict",
            "--network needs network = true on the task",
        ));
    }
    let mut extra = Vec::new();
    if let Some(wanted) = req.read_patch {
        if !verb.builds() {
            if wanted == ReadPatchMode::Require {
                return Err(refused(
                    "readpatch.unsupported",
                    format!(
                        "read_patch = \"require\" cannot cover xqua {}, which traces no inputs",
                        verb.as_str()
                    ),
                ));
            }
        } else if !has("--read-patch") {
            extra = vec!["--read-patch".to_string(), wanted.as_str().to_string()];
        }
        for value in values("--read-patch") {
            let mode = ReadPatchMode::parse(value).ok_or_else(|| unknown("--read-patch", value))?;
            if read_patch_rank(mode) < read_patch_rank(wanted) {
                return Err(refused(
                    "native.read_patch_conflict",
                    format!(
                        "--read-patch {value} is weaker than the requested {}",
                        wanted.as_str()
                    ),
                ));
            }
        }
    }
    if (has("--no-remote") || req.flags.no_remote)
        && (has("--remote-require") || req.flags.remote_require)
    {
        return Err(refused(
            "remote.conflicting_flags",
            "--no-remote cannot be combined with --remote-require",
        ));
    }
    if let Some(value) = values("--toolchain").find(|value| value.contains(['/', '\\'])) {
        return Err(refused(
            "native.path_refused",
            format!("--toolchain {value:?} must be a name, not a path"),
        ));
    }

    let root = canon_simplified(host, req.ws_root);
    let cwd = canon_simplified(host, req.cwd);
    check_home_apart(home, host, &root)?;
    let inside = |what: &str, path: &Path| require_below(&root, what, path);
    inside("the working directory", &cwd)?;
    if !cfg!(target_os = "linux") {
        // Elsewhere the program is started by path, so nobody may replace the file.
        let exe = xqua_os::self_exe().startup_path().map(canonical(host));
        if exe.is_none_or(|exe| exe.starts_with(&root)) {
            return Err(refused(
                "native.path_refused",
                "the running xqua program must be outside the workspace",
            ));
        }
    }
    let mut start = cwd.clone();
    for name in ["--manifest-path", "--target-dir"] {
        for value in values(name) {
            let path = Path::new(value);
            if !path
                .components()
                .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
            {
                return Err(refused(
                    "native.path_refused",
                    format!("{name} {value:?} must be a relative path without `..`"),
                ));
            }
            let path = canon_existing(host, &cwd.join(path));
            inside(name, &path)?;
            if name == "--manifest-path" {
                start = path.parent().unwrap_or(&cwd).to_path_buf();
            }
        }
    }
    // Without a manifest the command itself has the better message.
    if verb.runs_project_code()
        && let Ok((found, _)) = xqua_eco_rust::manifest::discover_root(host, Some(&start))
    {
        inside("the Cargo workspace root", &canon_simplified(host, &found))?;
    }

    let (label, unlimited) = if verb.runs_project_code() {
        let status = xqua_os::predict_status(&SandboxPolicy {
            mode: ceiling.sandbox(),
            network: ceiling.network,
            ..SandboxPolicy::default()
        })
        .map_err(|error| Error::from_io("sandbox.unsupported", error))?;
        (status.label(), unlimited(&status, ceiling.network))
    } else {
        (NOT_APPLICABLE.to_string(), None)
    };

    let root_text = root
        .to_str()
        .ok_or_else(|| refused("native.path_refused", "the workspace path is not UTF-8"))?;
    let mut argv = vec![
        "xqua".to_string(),
        PREFIX.to_string(),
        ceiling.sandbox().as_str().to_string(),
        if ceiling.network { "net" } else { "nonet" }.to_string(),
        root_text.to_string(),
    ];
    if let Some(secs) = req.lock_timeout {
        argv.push("--lock-timeout".to_string());
        argv.push(secs.to_string());
    }
    argv.push(verb.as_str().to_string());
    argv.extend(extra);
    argv.extend_from_slice(args);

    let mut env = default_env(&BTreeMap::new());
    let home_text = home
        .root()
        .to_str()
        .ok_or_else(|| refused("native.path_refused", "the xqua home path is not UTF-8"))?;
    xqua_os::env_upsert(&mut env, "XQUA_HOME", home_text.to_string());
    // Without the first two, tests could read a cargo home that is not `~/.cargo`.
    for name in [
        "CARGO_HOME",
        "RUSTUP_HOME",
        TRUSTED_TOOLCHAINS_ENV,
        "XQUA_DAEMON",
        "XQUA_NO_DAEMON",
    ] {
        if let Ok(value) = std::env::var(name) {
            xqua_os::env_upsert(&mut env, name, value);
        }
    }
    if std::env::var("CARGO_INCREMENTAL").is_ok_and(|value| value == "0") {
        xqua_os::env_upsert(&mut env, "CARGO_INCREMENTAL", "0".to_string());
    }
    if xqua_daemon::is_ci() {
        // The command must know too, or it would leave a daemon running there.
        xqua_os::env_upsert(&mut env, "CI", "true".to_string());
    }
    if !req.allow_daemon {
        xqua_os::env_upsert(&mut env, "XQUA_NO_DAEMON", "1".to_string());
    }
    if !ceiling.network {
        // `rustup` would otherwise download a toolchain that the project names.
        xqua_os::env_upsert(&mut env, "RUSTUP_AUTO_INSTALL", "0".to_string());
    }
    if verb.builds() {
        crate::lock_wait::hand_to_task(&mut env);
        xqua_os::env_upsert(&mut env, REMOTE_ENV, req.remote.to_native()?);
    }
    Ok(NativeCommand {
        verb,
        argv,
        cwd,
        env,
        label,
        unlimited,
    })
}

fn read_patch_rank(mode: ReadPatchMode) -> u8 {
    match mode {
        ReadPatchMode::Off => 0,
        ReadPatchMode::Auto => 1,
        ReadPatchMode::Require => 2,
    }
}

fn canonical<'a>(host: &'a Host<'_>) -> impl Fn(&Path) -> PathBuf + 'a {
    move |path| canon_simplified(host, path)
}

/// `path` with every link resolved in the part that exists.
fn canon_existing(host: &Host<'_>, path: &Path) -> PathBuf {
    for dir in path.ancestors() {
        if let Ok(real) = host.fs.canonicalize(dir) {
            let rest = path.strip_prefix(dir).unwrap_or(Path::new(""));
            let real = xqua_os::simplify_windows_verbatim(real);
            return if rest.as_os_str().is_empty() {
                real
            } else {
                real.join(rest)
            };
        }
    }
    path.to_path_buf()
}

fn require_below(root: &Path, what: &str, path: &Path) -> Result<()> {
    if path.starts_with(root) {
        return Ok(());
    }
    Err(refused(
        "native.path_refused",
        format!(
            "{what} {} must be inside the workspace {}",
            path.display(),
            root.display()
        ),
    ))
}

/// Refuse a directory that project code may write if the xqua home lies in it, or if
/// it is a part of the home other than a session.
fn check_home_apart(home: &Home, host: &Host<'_>, dir: &Path) -> Result<()> {
    let homes = [Some(home.root()), home.default_root()];
    for root in homes.into_iter().flatten() {
        for part in home_locations(host.fs, root)? {
            if path_lies_inside(host.fs, &part, &[dir.to_path_buf()])? {
                return Err(refused(
                    "native.path_refused",
                    format!(
                        "the workspace {} must not contain the xqua home {}",
                        dir.display(),
                        root.display()
                    ),
                ));
            }
        }
        let sessions = canon_simplified(host, &root.join("sessions"));
        let in_session = dir
            .strip_prefix(&sessions)
            .is_ok_and(|rest| rest.components().count() >= 2);
        if !in_session && path_lies_inside(host.fs, dir, &[root.to_path_buf()])? {
            return Err(refused(
                "native.path_refused",
                format!(
                    "the workspace {} must not be inside the xqua home {}, except in a session",
                    dir.display(),
                    root.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Start the command, wait for it, and report the sandbox of its project code. The
/// caller must hold no lock, because the command takes its own.
/// `ceiling: only the locks of this thread are seen, revisit: when a task or gate
/// starts while another thread keeps a lock for it`.
pub(crate) fn run(
    home: &Home,
    host: &Host<'_>,
    budget: Budget,
    command: &NativeCommand,
    cancel: CancelToken,
    sink: Box<dyn Sink>,
) -> Result<EphemeralOutcome> {
    let held = xqua_os::held_ranks();
    if !held.is_empty() {
        return Err(Error::invariant(
            "native.lock_held",
            format!("a native xqua command cannot start while locks {held:?} are held"),
        ));
    }
    let exe = xqua_os::self_exe();
    exe.require_unchanged();
    let program = exe.program().map_err(|error| {
        let text = error.to_string();
        let message = text.strip_prefix("native.exe_changed: ").unwrap_or(&text);
        refused("native.exe_changed", message)
    })?;
    let scratch = TempDirGuard::new(home, host)?;
    let mut env = command.env.clone();
    scratch.set_in(&mut env);
    let mut outcome = Scheduler::new(home, host, budget).run_ephemeral(EphemeralRequest {
        program,
        argv: command.argv.clone(),
        workdir: command.cwd.clone(),
        env,
        cancel: Some(cancel),
        sandbox: None,
        stdio: EphemeralStdio::PipedNullStdin,
        sink,
    })?;
    outcome.sandbox = command.label.clone();
    outcome.own_loopback = if matches!(command.verb, NativeVerb::Test | NativeVerb::Exec) {
        let said = host.fs.read(&scratch.path().join(OWN_LOOPBACK_FILE));
        said.ok().and_then(|said| match said.as_slice() {
            b"true" => Some(true),
            b"false" => Some(false),
            _ => None,
        })
    } else {
        // Compilers and tools never get one.
        Some(false)
    };
    Ok(outcome)
}

/// In a native run, tell the parent what `data`, the result of a test or exec command,
/// says about the own loopback. A mixed workspace has a list of `tests`: its other
/// languages have no own loopback, so the answer is `false`. If the file cannot be
/// written, the parent does not know the answer.
pub(crate) fn report_own_loopback(host: &Host<'_>, data: &serde_json::Value) {
    if child().is_none() {
        return;
    }
    let own = data["own_loopback"] == true || data["tests"]["own_loopback"] == true;
    let file = std::env::temp_dir().join(OWN_LOOPBACK_FILE);
    let _ = host.fs.write_new(
        &file,
        own.to_string().as_bytes(),
        xqua_os::FileMode::Private,
    );
}

/// What project code can do under `status` although the entry does not allow it.
fn unlimited(status: &SandboxStatus, network: bool) -> Option<&'static str> {
    let net_enforced = status.net_enforced();
    match (!status.is_enforced(), !network && !net_enforced) {
        (true, true) => Some(
            "does not limit paths or the network on this system, so code of the project can change the xqua home and use the network",
        ),
        (true, false) => Some(
            "does not limit paths on this system, so code of the project can change the xqua home",
        ),
        (false, true) => {
            Some("does not limit the network on this system, so code of the project can use it")
        }
        (false, false) => None,
    }
}

/// Say, before `command` starts, what the sandbox does not limit on this system.
pub(crate) fn warn_unenforced(title: &str, command: &NativeCommand) {
    if let Some(what) = command.unlimited {
        eprintln!("warning: {title}: the sandbox ({}) {what}", command.label);
    }
}

/// Say that `--remote-require` has nothing to act on.
pub(crate) fn note_no_remote(title: &str, verb: NativeVerb) {
    if !verb.builds() {
        eprintln!(
            "note: {title}: remote cache is not used by {}",
            verb.as_str()
        );
    }
}

/// What the parent told this process.
#[derive(Debug)]
pub(crate) struct NativeChild {
    pub(crate) ceiling: NativeCeiling,
    /// `None` for a command that uses no remote.
    pub(crate) remote: Option<ResolvedRemote>,
    /// The canonical workspace root that everything has to stay in.
    root: PathBuf,
}

static CHILD: OnceLock<NativeChild> = OnceLock::new();

/// The settings of a native run, `None` in any other process.
pub(crate) fn child() -> Option<&'static NativeChild> {
    CHILD.get()
}

/// Take the prefix off `raw` and the remote settings out of the environment, so that
/// no program started from here receives them. `main` calls this before the process
/// has a second thread or a child.
pub(crate) fn take_prefix(raw: &mut Vec<OsString>) -> Result<()> {
    if raw.get(1).map(OsString::as_os_str) != Some(OsStr::new(PREFIX)) {
        return Ok(());
    }
    let remote = xqua_os::take_env(REMOTE_ENV);
    let child = parse_prefix(raw, remote)?;
    raw.drain(1..5);
    xqua_os::self_exe().require_unchanged();
    let _ = CHILD.set(child);
    Ok(())
}

fn parse_prefix(raw: &[OsString], remote: Option<OsString>) -> Result<NativeChild> {
    let malformed = || Error::usage("native.bad_prefix", format!("{PREFIX} is malformed"));
    let word = |index: usize| raw.get(index).and_then(|word| word.to_str());
    let mode = match word(2) {
        Some("auto") => CeilingMode::Auto,
        Some("require") => CeilingMode::Require,
        _ => return Err(malformed()),
    };
    let network = match word(3) {
        Some("net") => true,
        Some("nonet") => false,
        _ => return Err(malformed()),
    };
    let root = word(4)
        .map(PathBuf::from)
        .filter(|root| root.is_absolute())
        .ok_or_else(malformed)?;
    let verb = if word(5) == Some("--lock-timeout") {
        word(7)
    } else {
        word(5)
    };
    let verb = verb.and_then(NativeVerb::parse).ok_or_else(malformed)?;
    let remote = match remote {
        Some(text) => Some(ResolvedRemote::from_native(
            text.to_str().ok_or_else(malformed)?,
        )?),
        None if verb.builds() => return Err(malformed()),
        None => None,
    };
    Ok(NativeChild {
        ceiling: NativeCeiling { mode, network },
        remote,
        root,
    })
}

/// In a native run, refuse a project root outside the workspace. The parent checked
/// this too, but a task that ran since may have changed links or manifests.
pub(crate) fn require_inside(host: &Host<'_>, what: &str, dir: &Path) -> Result<()> {
    let Some(child) = child() else {
        return Ok(());
    };
    require_below(&child.root, what, &canon_existing(host, dir))
}

/// In a native run, refuse to build where project code could reach the xqua home or
/// this program, or where only a file in the repository chose the target directory.
pub(crate) fn require_build_dirs(
    home: &Home,
    host: &Host<'_>,
    checkout: &Path,
    workspace_root: &Path,
    target_dir: &Path,
    target_dir_given: bool,
    withheld: Option<&xqua_bridge::WithheldTargetDir>,
) -> Result<()> {
    if child().is_none() {
        return Ok(());
    }
    require_inside(host, "the Cargo workspace root", workspace_root)?;
    if target_dir_given {
        require_inside(host, "--target-dir", target_dir)?;
    }
    if let Some(withheld) = withheld {
        return Err(refused("native.path_refused", withheld.to_string()));
    }
    check_home_apart(home, host, &canon_simplified(host, checkout))?;
    if !cfg!(target_os = "linux") {
        let exe = xqua_os::self_exe().startup_path().map(canonical(host));
        if exe.is_none_or(|exe| exe.starts_with(canon_existing(host, target_dir))) {
            return Err(refused(
                "native.path_refused",
                "the running xqua program must be outside the target directory",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;
    use xqua_os::SandboxBackend;

    use super::*;

    const AUTO: NativeCeiling = NativeCeiling {
        mode: CeilingMode::Auto,
        network: false,
    };

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    /// The one task of an `xqua.toml` whose entry has `keys`.
    fn task(keys: &str) -> TaskSpec {
        let text = format!(
            "[workspace]\nschema = 1\nname = \"w\"\nmembers = []\n\n[[tasks]]\nname = \"t\"\n{keys}\n"
        );
        xqua_workspace::parse_toml(&text)
            .expect("xqua.toml")
            .tasks
            .remove(0)
    }

    fn gate(keys: &str) -> GateSpec {
        let text = format!(
            "[workspace]\nschema = 1\nname = \"w\"\nmembers = []\n\n[gates]\nrequired = [\"g\"]\n[[gates.checks]]\nname = \"g\"\n{keys}\n"
        );
        xqua_workspace::parse_toml(&text)
            .expect("xqua.toml")
            .gates
            .remove(0)
    }

    #[test]
    fn classify_takes_only_the_literal_command() {
        for verb in NativeVerb::ALL {
            let argv = format!("argv = [\"xqua\", \"{}\"]", verb.as_str());
            for (keys, mode, network) in [
                ("", CeilingMode::Auto, false),
                ("sandbox = \"require\"", CeilingMode::Require, false),
                ("network = true", CeilingMode::Auto, true),
            ] {
                let ceiling = NativeCeiling { mode, network };
                assert_eq!(
                    classify_task(&task(&format!("{argv}\n{keys}"))),
                    Lane::Native { verb, ceiling }
                );
            }
            assert_eq!(
                classify_task(&task(&format!("{argv}\nsandbox = \"off\""))),
                Lane::Sandboxed { note: None }
            );
        }
        for argv in [
            "[\"./xqua\", \"build\"]",
            "[\"/usr/bin/xqua\", \"build\"]",
            "[\"xqua.exe\", \"build\"]",
            "[\"env\", \"xqua\", \"build\"]",
            "[\"sh\", \"-c\", \"xqua build\"]",
            "[\"xqua\"]",
            "[\"xqua\", \"rustc\"]",
            "[\"xqua\", \"prove\"]",
            "[\"xqua\", \"run\"]",
            "[\"xqua\", \"--lock-timeout\", \"1\", \"build\"]",
        ] {
            assert_eq!(
                classify_task(&task(&format!("argv = {argv}"))),
                Lane::Sandboxed { note: None },
                "{argv}"
            );
        }
        for argv in [
            "[\"{{tool}}\", \"build\"]\nparams = [{ name = \"tool\", type = \"string\", default = \"xqua\" }]",
            "[\"xqua\", \"{{verb}}\"]\nparams = [{ name = \"verb\", type = \"string\", default = \"build\" }]",
        ] {
            assert_eq!(
                classify_task(&task(&format!("argv = {argv}"))),
                Lane::Sandboxed { note: None },
                "{argv}"
            );
        }
    }

    #[test]
    fn classify_names_the_setting_that_blocks() {
        for (keys, field) in [
            ("env = { A = \"1\" }", "env"),
            ("secrets = [\"TOKEN\"]\ncache = false", "secrets"),
            (
                "stage_inputs = true\ninputs = [\"a\"]\noutputs = [\"b\"]",
                "stage_inputs",
            ),
            ("ro_paths = [\"~/sdk\"]\ncache = false", "ro_paths"),
            ("rw_paths = [\"~/sdk\"]\ncache = false", "rw_paths"),
        ] {
            let lane = classify_task(&task(&format!("argv = [\"xqua\", \"build\"]\n{keys}")));
            let Lane::Sandboxed { note: Some(note) } = lane else {
                panic!("{keys}: {lane:?}");
            };
            assert!(note.contains(&format!("sets {field},")), "{note}");
        }
    }

    #[test]
    fn classify_gate_leaves_engine_and_exec_gates_alone() {
        for verb in NativeVerb::ALL {
            let native = matches!(
                classify_gate(&gate(&format!("argv = [\"xqua\", \"{}\"]", verb.as_str()))),
                Lane::Native { .. }
            );
            assert_eq!(
                native,
                matches!(verb, NativeVerb::Fmt | NativeVerb::Sim),
                "{verb:?}"
            );
        }
        let off = gate("argv = [\"xqua\", \"fmt\"]\nsandbox = \"off\"");
        assert_eq!(classify_gate(&off), Lane::Sandboxed { note: None });
    }

    /// A workspace with a home beside it, both on the real file system.
    struct World {
        home: Home,
        ws: PathBuf,
        remote: ResolvedRemote,
    }

    struct TestEnv(PathBuf);

    impl xqua_home::Env for TestEnv {
        fn var(&self, name: &str) -> Option<String> {
            match name {
                "XQUA_HOME" => Some(self.0.to_string_lossy().into_owned()),
                "HOME" => self
                    .0
                    .parent()
                    .map(|dir| dir.to_string_lossy().into_owned()),
                _ => None,
            }
        }

        fn temp_dir(&self) -> PathBuf {
            std::env::temp_dir()
        }
    }

    impl World {
        fn new(tag: &str) -> Self {
            let host = Host::real();
            let dir = canon_simplified(&host, &xqua_test_support::scratch(tag));
            Self::with_home(&dir, &dir.join("home"))
        }

        fn with_home(dir: &Path, home: &Path) -> Self {
            let ws = dir.join("ws");
            std::fs::create_dir_all(ws.join("sub")).expect("workspace");
            std::fs::create_dir_all(home).expect("home");
            let remote = serde_json::json!({
                "url": null, "mode": "off", "require": false, "source": "none",
                "missing_token_env": null, "connect_timeout_secs": 1, "read_timeout_secs": 1,
                "request_timeout_secs": 1, "retries": 0, "max_blob_bytes": 1,
                "max_concurrency": 1, "require_attestation": false, "trusted_keys": [],
                "allow_insecure_http": false, "s3_path_style": false, "token": null,
                "s3_endpoint": null, "aws_region": null, "aws_access_key_id": null,
                "aws_secret_access_key": null, "aws_session_token": null, "ssh_bin": null,
            });
            Self {
                home: Home::resolve(&TestEnv(home.to_path_buf()), &Host::real()).expect("home"),
                ws,
                remote: ResolvedRemote::from_native(&remote.to_string()).expect("remote"),
            }
        }

        fn check_with<'a>(
            &'a self,
            argv: &'a [String],
            ceiling: NativeCeiling,
            change: impl FnOnce(&mut NativeRequest<'a>),
        ) -> std::result::Result<NativeCommand, String> {
            let mut request = NativeRequest {
                rendered: argv,
                ws_root: &self.ws,
                cwd: &self.ws,
                read_patch: None,
                remote: &self.remote,
                flags: RemoteFlags::default(),
                allow_daemon: true,
                lock_timeout: Some(7),
            };
            change(&mut request);
            let verb = NativeVerb::parse(&argv[1]).expect("verb");
            check(&self.home, &Host::real(), verb, ceiling, &request).map_err(|error| {
                assert_eq!(error.exit, 2, "{error:?}");
                error.code
            })
        }

        fn check(&self, argv: &str) -> std::result::Result<NativeCommand, String> {
            self.check_with(&words(argv), AUTO, |_| {})
        }
    }

    #[test]
    fn check_builds_the_child_command() {
        let world = World::new("native-check-ok");
        let argv = words("xqua exec -p app -- --sandbox off --network -x");
        let command = world.check_with(&argv, AUTO, |_| {}).expect("check");
        let root = world.ws.to_str().expect("UTF-8");
        let mut want = words("xqua --xqua-internal-native auto nonet ROOT --lock-timeout 7");
        want[4] = root.to_string();
        want.extend_from_slice(&argv[1..]);
        assert_eq!(command.argv, want);
        let env = |name: &str| xqua_os::env_get(&command.env, name);
        assert_eq!(env("XQUA_HOME"), world.home.root().to_str());
        assert_eq!(env("RUSTUP_AUTO_INSTALL"), Some("0"));
        assert_eq!(env(IN_ACTION_ENV), None);
        assert!(env(REMOTE_ENV).is_some());
        let sim = world.check("xqua sim --seeds 1").expect("sim");
        assert_eq!(sim.label, NOT_APPLICABLE);
        assert!(!sim.env.contains_key(REMOTE_ENV));

        let raw: Vec<OsString> = command.argv.iter().map(OsString::from).collect();
        let child = parse_prefix(&raw, env(REMOTE_ENV).map(OsString::from)).expect("prefix");
        assert_eq!(child.ceiling, AUTO);
        assert_eq!(child.root, world.ws);
    }

    #[test]
    fn check_refuses_flags_off_the_list() {
        let world = World::new("native-check-flags");
        for argv in [
            "xqua build --via cargo",
            "xqua build --via=cargo",
            "xqua build --in s1",
            "xqua build --lock-timeout 1",
            "xqua build --affected",
            "xqua build --release=1",
            "xqua build --package",
            "xqua build --package --release",
            "xqua build --package=-x",
            "xqua build -pfoo",
            "xqua build -p=foo",
            "xqua build -rq",
            "xqua build foo",
            "xqua build --sandbox weak",
            "xqua build --sandbox trace",
            "xqua check --no-deps",
            "xqua lint --no-run",
            "xqua test one two",
            "xqua test --quarantine-list",
            "xqua test --quarantine-clear x",
            "xqua exec --crate-type lib",
            "xqua exec --affected",
            "xqua exec app",
            "xqua fmt --read-patch auto",
            "xqua fmt --manifest-path a/Cargo.toml",
            "xqua sim --sandbox auto",
            "xqua sim --no-remote",
        ] {
            assert_eq!(
                world.check(argv).unwrap_err(),
                "native.flag_refused",
                "{argv}"
            );
        }
        world.check("xqua test name -- --nocapture").expect("tail");
        world.check("xqua clippy -- -D warnings").expect("tail");
    }

    /// Every task against every `[test] sandbox` and `network` of the user and of the
    /// repository.
    #[test]
    fn test_settings_only_tighten_the_bound() {
        use xqua_engine::{PostureSource, TestPosture};
        use xqua_home::{TestConfig, TestSandboxMode::*};
        use xqua_workspace::{REPO_MAY, WorkspaceTestSpec};

        let mut settings = Vec::new();
        for sandbox in [None, Some(Off), Some(Trace), Some(Auto), Some(Require)] {
            for network in [None, Some(true), Some(false)] {
                settings.push((sandbox, network));
            }
        }
        let pairs = settings
            .iter()
            .flat_map(|home| settings.iter().map(move |repo| (*home, *repo)));
        for (home, repo) in pairs {
            let user = TestConfig {
                sandbox: home.0,
                network: home.1,
                ..TestConfig::default()
            };
            let spec = WorkspaceTestSpec {
                sandbox: repo.0,
                network: repo.1,
                ..WorkspaceTestSpec::default()
            };
            let free = TestPosture::resolve(&spec.resolve(&user, None, REPO_MAY), None, true);
            // `off` and `trace` close nothing, so only an explicit `false` counts there.
            let denied = home.1 == Some(false)
                || repo.1 == Some(false)
                || (matches!(free.mode, Auto | Require) && !free.network);
            for mode in [CeilingMode::Auto, CeilingMode::Require] {
                for network in [true, false] {
                    let bound = NativeCeiling { mode, network };
                    let got = free.within(bound);
                    let what = format!("{bound:?}, user {home:?}, repository {repo:?}");
                    let least = TestSandboxMode::from(bound.sandbox()).rank();
                    assert_eq!(got.mode.rank(), least.max(free.mode.rank()), "{what}");
                    assert_eq!(got.network, network && !denied, "{what}");
                    let by_task = got.network_from == PostureSource::Task;
                    assert_eq!(by_task, !network && !denied, "{what}");
                }
            }
        }
    }

    #[test]
    fn check_refuses_what_the_entry_does_not_allow() {
        let world = World::new("native-check-bound");
        let require = NativeCeiling {
            mode: CeilingMode::Require,
            network: true,
        };
        for argv in [
            "xqua build --sandbox off",
            "xqua test --sandbox=off",
            "xqua test --sandbox trace",
            "xqua fmt --sandbox auto --sandbox off",
            "xqua exec --sandbox off",
        ] {
            let code = world.check(argv).unwrap_err();
            assert_eq!(code, "native.sandbox_conflict", "{argv}");
        }
        let weaker = words("xqua build --sandbox auto");
        assert_eq!(
            world.check_with(&weaker, require, |_| {}).unwrap_err(),
            "native.sandbox_conflict"
        );
        world.check("xqua build --sandbox auto").expect("equal");
        world
            .check("xqua test --sandbox require")
            .expect("stricter");
        assert_eq!(
            world.check("xqua exec --network").unwrap_err(),
            "native.network_conflict"
        );
        for argv in [
            "xqua exec --toolchain x",
            "xqua fmt --toolchain ./evil",
            "xqua fmt --toolchain=a\\b",
        ] {
            assert!(world.check(argv).is_err(), "{argv}");
        }
        world
            .check("xqua fmt --toolchain +nightly --check")
            .expect("name");
    }

    #[test]
    fn check_applies_read_patch_and_remote_flags() {
        let world = World::new("native-check-modes");
        let with = |argv: &str, mode: ReadPatchMode| {
            world.check_with(&words(argv), AUTO, |req| req.read_patch = Some(mode))
        };
        for verb in ["build", "exec"] {
            let added = with(&format!("xqua {verb}"), ReadPatchMode::Require).expect("added");
            assert!(
                added
                    .argv
                    .ends_with(&words(&format!("{verb} --read-patch require"))),
                "{:?}",
                added.argv
            );
            let equal = format!("xqua {verb} --read-patch require");
            let kept = with(&equal, ReadPatchMode::Auto).expect("kept");
            assert_eq!(kept.argv.iter().filter(|w| *w == "--read-patch").count(), 1);
            let weak = format!("xqua {verb} --read-patch=auto");
            assert_eq!(
                with(&weak, ReadPatchMode::Require).unwrap_err(),
                "native.read_patch_conflict"
            );
        }
        for verb in ["fmt", "sim"] {
            let argv = format!("xqua {verb}");
            assert_eq!(
                with(&argv, ReadPatchMode::Require).unwrap_err(),
                "readpatch.unsupported"
            );
            with(&argv, ReadPatchMode::Auto).expect("no effect");
        }
        for (argv, no_remote, remote_require) in [
            ("xqua build --no-remote --remote-require", false, false),
            ("xqua build --no-remote", false, true),
            ("xqua exec --remote-require", true, false),
        ] {
            let code = world.check_with(&words(argv), AUTO, |req| {
                req.flags = RemoteFlags {
                    no_remote,
                    remote_require,
                };
            });
            assert_eq!(code.unwrap_err(), "remote.conflicting_flags", "{argv}");
        }
    }

    #[test]
    fn check_refuses_paths_outside_the_workspace() {
        let world = World::new("native-check-paths");
        let dir = world.ws.parent().expect("parent").to_path_buf();
        for name in ["--manifest-path", "--target-dir"] {
            for verb in ["build", "exec"] {
                let absolute = world.ws.join("x");
                for value in ["../x", "sub/../../x", absolute.to_str().expect("UTF-8")] {
                    let mut argv = words(&format!("xqua {verb} {name}"));
                    argv.push(value.to_string());
                    assert_eq!(
                        world.check_with(&argv, AUTO, |_| {}).unwrap_err(),
                        "native.path_refused",
                        "{argv:?}"
                    );
                }
                world
                    .check(&format!("xqua {verb} {name} sub/x"))
                    .expect("inside");
            }
        }
        let outside = world.check_with(&words("xqua build"), AUTO, |req| req.cwd = &dir);
        assert_eq!(outside.unwrap_err(), "native.path_refused");

        // The project that the command would find lies around the workspace.
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"outer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .expect("manifest");
        assert_eq!(
            world.check("xqua build").unwrap_err(),
            "native.path_refused"
        );
    }

    #[cfg(unix)]
    #[test]
    fn check_refuses_links_out_of_the_workspace() {
        let world = World::new("native-check-links");
        let out = world.ws.parent().expect("parent").join("out");
        std::fs::create_dir_all(&out).expect("out");
        std::os::unix::fs::symlink(&out, world.ws.join("link")).expect("link");
        for argv in [
            "xqua build --manifest-path link/Cargo.toml",
            "xqua build --target-dir link/target",
        ] {
            assert_eq!(
                world.check(argv).unwrap_err(),
                "native.path_refused",
                "{argv}"
            );
        }
        let cwd = world.ws.join("link");
        let linked = world.check_with(&words("xqua build"), AUTO, |req| req.cwd = &cwd);
        assert_eq!(linked.unwrap_err(), "native.path_refused");
    }

    #[test]
    fn check_keeps_the_home_out_of_the_workspace() {
        let host = Host::real();
        let dir = canon_simplified(&host, &xqua_test_support::scratch("native-check-home"));
        let inside = World::with_home(&dir, &dir.join("ws/.home"));
        assert_eq!(
            inside.check("xqua build").unwrap_err(),
            "native.path_refused"
        );
        let around = World::with_home(&dir.join("h/cas"), &dir.join("h"));
        assert_eq!(
            around.check("xqua build").unwrap_err(),
            "native.path_refused"
        );
        let session = World::with_home(&dir.join("k/sessions/s1/worktrees"), &dir.join("k"));
        session.check("xqua build").expect("a session worktree");
    }

    /// The table must follow the parsers: what it lists has to parse, and what a
    /// parser has is either listed or refused on purpose.
    #[test]
    fn allowlist_matches_parsers() {
        for (verb, refused) in [
            (NativeVerb::Exec, &["--in", "--help", "--lock-timeout"][..]),
            (NativeVerb::Fmt, &["--in", "--help", "--lock-timeout"][..]),
            #[cfg(feature = "sim")]
            (NativeVerb::Sim, &["--help", "--lock-timeout"][..]),
        ] {
            let mut cli = crate::Cli::command();
            cli.build();
            let command = cli
                .get_subcommands()
                .find(|command| command.get_name() == verb.as_str())
                .expect("command");
            let mut parsed = BTreeMap::new();
            for arg in command.get_arguments() {
                if let Some(long) = arg.get_long() {
                    let short = arg.get_short().map(|short| format!("-{short}"));
                    let takes_value = arg.get_action().takes_values();
                    parsed.insert(format!("--{long}"), (short, takes_value));
                }
            }
            for name in refused {
                parsed.remove(*name);
            }
            let listed: BTreeMap<String, (Option<String>, bool)> = verb
                .flags()
                .iter()
                .map(|flag| {
                    let short = flag.short.map(str::to_string);
                    (flag.long.to_string(), (short, flag.takes_value))
                })
                .collect();
            assert_eq!(listed, parsed, "{verb:?}");
        }

        for verb in NativeVerb::ALL {
            if matches!(verb, NativeVerb::Exec | NativeVerb::Fmt | NativeVerb::Sim) {
                continue;
            }
            for flag in verb.flags() {
                let value = match flag.long {
                    "--jobs" => "1",
                    "--context-budget-bytes" => "2048",
                    "--eco" => "rust",
                    "--sandbox" | "--read-patch" => "auto",
                    "--incremental" => "off",
                    "--progress" => "plain",
                    _ => "x",
                };
                let mut spellings = Vec::new();
                for name in [Some(flag.long), flag.short].into_iter().flatten() {
                    spellings.push(if flag.takes_value {
                        vec![name.to_string(), value.to_string()]
                    } else {
                        vec![name.to_string()]
                    });
                }
                if flag.takes_value {
                    spellings.push(vec![format!("{}={value}", flag.long)]);
                }
                for spelling in spellings {
                    let mut argv = vec!["xqua".to_string(), verb.as_str().to_string()];
                    argv.extend(spelling);
                    if flag.long == "--exclude" {
                        argv.push("--workspace".to_string());
                    }
                    let raw: Vec<OsString> = argv.iter().map(OsString::from).collect();
                    let split = crate::build::split_argv(&raw).expect("split");
                    assert_eq!(split.parse_error, None, "{argv:?}");
                    match xqua_engine::parse_engine_argv(&split.argv) {
                        Ok(engine) => assert!(engine.is_some(), "{argv:?}"),
                        // The engine takes `--flag=value` of some flags only.
                        Err(error) => assert!(
                            error.code == "conformance.argv_unsupported" && argv[2].contains('='),
                            "{argv:?}: {error:?}"
                        ),
                    }
                }
            }
        }
    }

    #[test]
    fn malformed_prefixes_are_refused() {
        let raw = |text: &str| -> Vec<OsString> {
            words(&text.replace("ROOT", if cfg!(windows) { "C:\\w" } else { "/w" }))
                .iter()
                .map(OsString::from)
                .collect()
        };
        for text in [
            "xqua --xqua-internal-native",
            "xqua --xqua-internal-native off nonet ROOT sim",
            "xqua --xqua-internal-native auto maybe ROOT sim",
            "xqua --xqua-internal-native auto nonet relative sim",
            "xqua --xqua-internal-native auto nonet ROOT",
            "xqua --xqua-internal-native auto nonet ROOT run",
            "xqua --xqua-internal-native auto nonet ROOT --lock-timeout 1 run",
            // A command that builds needs the remote settings of the parent.
            "xqua --xqua-internal-native auto nonet ROOT build",
        ] {
            let error = parse_prefix(&raw(text), None).unwrap_err();
            assert_eq!((error.code.as_str(), error.exit), ("native.bad_prefix", 1));
        }
        let secret = OsString::from("{\"token\":\"s3cret\"");
        let text = "xqua --xqua-internal-native auto nonet ROOT build";
        let error = parse_prefix(&raw(text), Some(secret)).unwrap_err();
        assert!(!error.message.contains("s3cret"), "{error:?}");
        parse_prefix(&raw("xqua --xqua-internal-native auto net ROOT sim"), None).expect("sim");
    }

    struct Nothing;

    impl Sink for Nothing {
        fn data(&mut self, _stream: xqua_build::Stream, _bytes: &[u8]) {}
    }

    #[test]
    fn unlimited_names_paths_and_the_network() {
        let landlock = |abi, closed| SandboxStatus::Enforced {
            backend: SandboxBackend::Landlock { abi },
            net: xqua_os::NetState::without_loopback(closed),
        };
        let windows = SandboxStatus::Fallback {
            kind: xqua_os::WINDOWS_FALLBACK_LABEL,
        };
        for (status, network, paths, net) in [
            (landlock(4, true), false, false, false),
            (landlock(4, false), true, false, false),
            (landlock(3, false), false, false, true),
            (landlock(3, false), true, false, false),
            (SandboxStatus::Unsupported, false, true, true),
            (SandboxStatus::Unsupported, true, true, false),
            (windows, false, true, true),
        ] {
            let text = unlimited(&status, network).unwrap_or_default();
            assert_eq!(text.contains("paths"), paths, "{status:?}: {text}");
            assert_eq!(text.contains("the network"), net, "{status:?}: {text}");
        }
    }

    #[test]
    fn native_lock_held_refused() {
        let world = World::new("native-lock-held");
        let host = Host::real();
        let command = world.check("xqua sim --seeds 1").expect("check");
        let lock = world.home.root().join("state/roots.lock");
        let held = xqua_os::lock_file(&lock, xqua_os::LockMode::Exclusive, None, host.clock)
            .expect("lock");
        let error = run(
            &world.home,
            &host,
            Budget::from_config(&world.home.config(&host).expect("config")),
            &command,
            CancelToken::new(),
            Box::new(Nothing),
        )
        .unwrap_err();
        assert_eq!(error.code, "native.lock_held");
        drop(held);
    }
}

//! Incremental compiles, and results that stay in the checkout that made them.
//!
//! A local result may differ from what a clean compile writes under the same key.
//! It, and everything built on it, is kept from the shared store, from remotes, and
//! from gates. `Coordinator::local` says what is built on it.
//!
//! A unit is compiled with `-C incremental` from its second real compile after the
//! first build on. Its folder is one of its own below `incr/` in the engine directory
//! of the checkout, and holds only what this boot and this compiler wrote.

#[cfg(feature = "test-hooks")]
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use xqua_bridge::Purpose;
use xqua_build::ProcessOutcome;
use xqua_eco_rust::build_manifest::ProfileToml;
use xqua_home::{Home, IncrementalMode};
use xqua_os::{BootId, Error, Host, Result};

use crate::{
    Mode,
    graph::{Target, UnitGraph, UnitMode},
    keys,
    plan::EnginePlan,
    profile::{self, LtoSetting},
    rustc_args::Layout,
    statcache::StatCache,
};

/// Partitioned incremental lane so `check`, `clippy`, and `build` never
/// thrash each other's `-C incremental` directories or local slot eviction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IncrLane {
    Build,
    Check,
    Clippy,
}

impl IncrLane {
    pub(crate) fn for_mode(mode: Mode) -> Self {
        match mode {
            Mode::Check => Self::Check,
            Mode::Clippy => Self::Clippy,
            Mode::Build | Mode::Test | Mode::Bench | Mode::Rustc => Self::Build,
        }
    }

    pub(crate) fn for_unit_mode(mode: UnitMode) -> Self {
        match mode {
            UnitMode::Check => Self::Check,
            UnitMode::Clippy => Self::Clippy,
            UnitMode::Build | UnitMode::Run => Self::Build,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Check => "check",
            Self::Clippy => "clippy",
        }
    }

    pub(crate) fn slot_suffix(self) -> &'static str {
        match self {
            Self::Build => "-build.json",
            Self::Check => "-check.json",
            Self::Clippy => "-clippy.json",
        }
    }
}

/// Why a run neither compiles incrementally nor uses such a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OffWhy {
    /// `[build] incremental` or `--incremental` is `off`.
    Config,
    /// `CARGO_INCREMENTAL=0`.
    CargoEnv,
    /// A profile that inherits from `release`.
    Release,
    Gate,
    /// `xqua prove`, whose programs are evidence.
    Prove,
    Ci,
    /// Inside a test suite, which must not read the boot id.
    InSuite,
    /// The kernel does not name its boot.
    NoBootId,
    /// The engine directory is on a network file system.
    NotLocalFs,
    LowDisk,
    /// The second attempt of a run whose first one failed.
    Repeat,
    /// `--dev-codegen cranelift` is active.
    DevCodegen,
}

impl OffWhy {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            OffWhy::Config => "config",
            OffWhy::CargoEnv => "cargo_env",
            OffWhy::Release => "release",
            OffWhy::Gate => "gate",
            OffWhy::Prove => "prove",
            OffWhy::Ci => "ci",
            OffWhy::InSuite => "in_suite",
            OffWhy::NoBootId => "no_boot_id",
            OffWhy::NotLocalFs => "not_local_fs",
            OffWhy::LowDisk => "low_disk",
            OffWhy::Repeat => "repeat",
            OffWhy::DevCodegen => "dev_codegen",
        }
    }
}

/// Whether one attempt compiles incrementally and uses local results.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Incremental {
    Off(OffWhy),
    On { boot: BootId },
}

/// What a run asks for.
pub(crate) struct Asked<'a> {
    pub(crate) mode: IncrementalMode,
    pub(crate) purpose: Purpose,
    /// Set by the command, whatever the settings say.
    pub(crate) off: Option<OffWhy>,
    /// `CARGO_INCREMENTAL`.
    pub(crate) cargo_env: Option<&'a str>,
    pub(crate) release: bool,
}

/// What the machine answers. Each is asked only if everything before allows it.
pub(crate) struct Machine<'a> {
    pub(crate) boot: &'a dyn Fn() -> std::result::Result<BootId, OffWhy>,
    pub(crate) is_local: &'a dyn Fn() -> bool,
    pub(crate) has_room: &'a dyn Fn() -> bool,
}

impl Incremental {
    /// The one decision of a run.
    pub(crate) fn decide(asked: &Asked<'_>, machine: &Machine<'_>) -> Self {
        let why = if asked.mode == IncrementalMode::Off {
            OffWhy::Config
        } else if asked.purpose == Purpose::Gate {
            OffWhy::Gate
        } else if let Some(why) = asked.off {
            why
        } else if asked.cargo_env == Some("0") {
            OffWhy::CargoEnv
        } else if asked.release {
            OffWhy::Release
        } else {
            match (machine.boot)() {
                Err(why) => why,
                Ok(_) if !(machine.is_local)() => OffWhy::NotLocalFs,
                Ok(_) if !(machine.has_room)() => OffWhy::LowDisk,
                Ok(boot) => return Incremental::On { boot },
            }
        };
        Incremental::Off(why)
    }

    pub(crate) fn is_on(self) -> bool {
        matches!(self, Incremental::On { .. })
    }

    /// The folder of a unit that this attempt may compile incrementally.
    pub(crate) fn dir_for(
        self,
        plan: &EnginePlan,
        layout: &Layout,
        unit: usize,
    ) -> Option<IncrDir> {
        let graph = &plan.graph;
        let key = &graph.units[unit].key;
        let own = graph.pkg(unit).registry.is_none();
        let script = matches!(key.target, Target::BuildScript | Target::Run);
        let lto = !matches!(key.profile.lto, LtoSetting::False | LtoSetting::Off);
        let fits = own && !script && !key.profile.base_release && !lto && !refused(plan, unit);
        (self.is_on() && fits).then(|| IncrDir(unit_dir(graph, layout, unit)))
    }

    /// `why` is for the receipt: `None` while it is on.
    pub(crate) fn receipt(self, repeat: Option<Value>) -> Value {
        let why = match self {
            Incremental::Off(why) => Some(why.as_str()),
            Incremental::On { .. } => None,
        };
        json!({"on": self.is_on(), "why": why, "repeat": repeat})
    }
}

/// The boot id, but not inside a suite: it differs from one boot to the next, and a
/// suite whose trace names it is not kept. `XQUA_TEST_BOOT_ID` stands in for it.
pub(crate) fn boot() -> std::result::Result<BootId, OffWhy> {
    #[cfg(feature = "test-hooks")]
    if let Some(boot) = hook("XQUA_TEST_BOOT_ID") {
        return BootId::parse(&boot).ok_or(OffWhy::NoBootId);
    }
    if xqua_os::in_suite() {
        return Err(OffWhy::InSuite);
    }
    xqua_os::boot_id().ok_or(OffWhy::NoBootId)
}

/// True when a profile table that applies to the unit says `incremental = false`.
fn refused(plan: &EnginePlan, unit: usize) -> bool {
    let graph = &plan.graph;
    let package = graph.pkg(unit);
    let mut setting = None;
    let mut apply = |toml: Option<&ProfileToml>| {
        setting = toml.and_then(|toml| toml.incremental).or(setting);
    };
    let (_, chain) = profile::chain(&plan.root.profiles, &plan.profile);
    chain.iter().for_each(|toml| apply(Some(toml)));
    if graph.units[unit].host_only {
        chain
            .iter()
            .for_each(|toml| apply(toml.build_override.as_deref()));
    }
    if !package.member {
        chain.iter().for_each(|toml| apply(toml.package.get("*")));
    }
    let name = &package.manifest.name;
    chain.iter().for_each(|toml| apply(toml.package.get(name)));
    setting == Some(false)
}

/// The folder that rustc keeps its state of one unit in. Only [`Incremental::dir_for`]
/// makes one.
#[derive(Clone, Debug)]
pub(crate) struct IncrDir(PathBuf);

impl IncrDir {
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    pub(crate) fn args(&self) -> [String; 2] {
        let arg = format!("incremental={}", self.0.display());
        ["-C".to_string(), arg]
    }
}

/// Where the folders of all units of one profile and lane are.
fn root(layout: &Layout, lane: IncrLane) -> PathBuf {
    layout.target_profile_dir.join(DIR).join(lane.as_str())
}

/// The name of [`root`] in a profile directory.
pub(crate) const DIR: &str = "incr";

pub(crate) fn unit_dir(graph: &UnitGraph, layout: &Layout, unit: usize) -> PathBuf {
    let u = &graph.units[unit];
    let name = graph.crate_name(unit);
    let lane = IncrLane::for_unit_mode(u.key.mode);
    root(layout, lane).join(format!("{name}-{}-{}", u.metadata, u.key.mode.as_str()))
}

fn failed(path: &Path) -> impl Fn(std::io::Error) -> Error + '_ {
    move |error| {
        let text = format!("{}: {error}", path.display());
        Error::from_io(
            "engine.incremental",
            std::io::Error::new(error.kind(), text),
        )
    }
}

/// Remove a directory tree, if it is there. The caller took the write-ahead barrier.
fn remove(host: &Host<'_>, dir: &Path) -> Result<()> {
    match host.fs.remove_dir_all(dir) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(failed(dir)(error)),
        _ => Ok(()),
    }
}

/// What `incr/boot` has to say: this boot, and the files of the compiler.
fn identity(boot: BootId, rustc: &Path) -> Result<Vec<u8>> {
    let mut files = vec![rustc.to_path_buf()];
    if let Some(lib) = rustc
        .parent()
        .and_then(Path::parent)
        .map(|dir| dir.join("lib"))
        && let Ok(entries) = std::fs::read_dir(lib)
    {
        let found = entries.flatten().map(|entry| entry.path()).filter(|path| {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            name.starts_with("librustc_driver")
        });
        files.extend(found);
    }
    files.sort();
    let mut stats = Vec::new();
    for file in &files {
        let Some(stat) = crate::clock::stat(file).map_err(failed(file))? else {
            continue;
        };
        let times = [stat.mtime_ns, stat.ctime_ns].map(|time| time.to_string());
        stats.push(json!([file.to_string_lossy(), stat.ino, stat.size, times]));
    }
    Ok(keys::canon(
        &json!({"v": 1, "boot": boot.to_string(), "compiler": stats}),
    ))
}

/// Start a run that is on, with the engine lock held: what another boot or another
/// compiler left is not used. After a power loss a file can have its size and times but
/// not its content, so every output is hashed again, too. The boot file comes last, so
/// that a run that is killed in between is followed by one that does all of it.
///
/// `ceiling: a virtual machine restored from a memory snapshot keeps its boot id while
/// its disk may be older, revisit: if xqua runs on snapshotted machines`.
pub(crate) fn enter(
    host: &Host<'_>,
    home: &Home,
    plan: &EnginePlan,
    layout: &Layout,
    boot: BootId,
    stat: &mut StatCache,
) -> Result<()> {
    let legacy_boot = layout.target_profile_dir.join(DIR).join("boot");
    if legacy_boot.exists() {
        let _ = host.fs.remove_file(&legacy_boot);
    }
    let lane = IncrLane::for_mode(plan.args.mode);
    let dir = root(layout, lane);
    let file = dir.join("boot");
    let now = identity(boot, &plan.inputs.toolchain.rustc)?;
    if std::fs::read(&file).is_ok_and(|old| old == now) {
        return Ok(());
    }
    host.barrier()?;
    remove(host, &dir)?;
    kill_at("boot2");
    stat.forget_below(&plan.engine_dir);
    stat.save()
        .map_err(|e| Error::from_io("engine.statcache", e))?;
    kill_at("boot3");
    xqua_os::replace_unsynced(host.fs, &home.cas_tmp(), &file, &now).map_err(failed(&file))
}

/// Remove local results and incremental state for `lane`, with the engine lock held.
pub(crate) fn discard_local(host: &Host<'_>, layout: &Layout, lane: IncrLane) -> Result<()> {
    #[derive(Deserialize)]
    struct Slot {
        #[serde(default)]
        origin: Origin,
    }
    host.barrier()?;
    kill_at("discard1");
    let suffix = lane.slot_suffix();
    for dir in [&layout.host_units, &layout.target_units] {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in rd {
            let path = entry.map_err(failed(dir))?.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !name.ends_with(suffix) {
                continue;
            }
            let slot = std::fs::read(&path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Slot>(&bytes).ok());
            if slot.is_none_or(|slot| slot.origin == Origin::Local) {
                match host.fs.remove_file(&path) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                        return Err(failed(&path)(error));
                    }
                    _ => {}
                }
            }
        }
    }
    kill_at("discard2");
    remove(host, &root(layout, lane))
}

/// Why a unit failed, as far as it decides about the repeat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailureKind {
    /// The source is wrong, and a clean compile says the same.
    Source,
    /// A local result can be the cause.
    Suspect(usize),
    Other,
}

/// Errors that have a span but speak of a library.
const LIBRARY_ERRORS: [&str; 7] = [
    "E0460", "E0461", "E0462", "E0463", "E0464", "E0514", "E0786",
];

/// Whether a failed compile plainly blames the source. The source that the compiler sees
/// can also come from a local macro or script, which the caller looks at. A wrong `false` costs one clean
/// run, a wrong `true` would leave a damaged result in place.
pub(crate) fn blames_source(outcome: &ProcessOutcome, stderr: &str) -> bool {
    if *outcome != (ProcessOutcome::Exited { exit: 1 }) {
        return false;
    }
    let mut blamed = false;
    for line in stderr.lines().filter(|line| line.starts_with('{')) {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            return false;
        };
        let level = value["level"].as_str().unwrap_or_default();
        if level == "error: internal compiler error" {
            return false;
        }
        if level != "error" {
            continue;
        }
        let code = value["code"]["code"].as_str().unwrap_or_default();
        if LIBRARY_ERRORS.contains(&code) {
            return false;
        }
        let spans = value["spans"].as_array();
        let primary = |span: &Value| span["is_primary"].as_bool() == Some(true);
        if spans.is_some_and(|spans| spans.iter().any(primary)) {
            blamed = true;
        } else {
            let message = value["message"].as_str().unwrap_or_default();
            if !message.starts_with("aborting due to") {
                return false;
            }
        }
    }
    blamed
}

/// `stderr` without the warnings of rustc about its files in `dir`, as after some of them
/// were lost. rustc makes do without them, and with the result such a warning would be
/// shown until the next compile. No source can cause one: they have no span and no code,
/// and name the folder.
pub(crate) fn without_own_warnings(stderr: &str, dir: &IncrDir) -> String {
    let inside = format!("{}{}", dir.path().display(), std::path::MAIN_SEPARATOR);
    let plain_warning = |line: &str| {
        let value = serde_json::from_str::<Value>(line).ok()?;
        let plain = value["level"] == "warning"
            && value["code"].is_null()
            && value["spans"].as_array().is_some_and(Vec::is_empty);
        value["message"]
            .as_str()
            .filter(|_| plain)
            .map(String::from)
    };
    let own = |line: &str| plain_warning(line).is_some_and(|text| text.contains(&inside));
    if !stderr.lines().any(own) {
        return stderr.to_string();
    }
    // Then the line that counts the warnings is wrong, too.
    let counts = |line: &str| plain_warning(line).is_some_and(|text| text.ends_with(" emitted"));
    let kept = stderr.lines().filter(|line| !own(line) && !counts(line));
    kept.flat_map(|line| [line, "\n"]).collect()
}

/// The value of a test hook.
#[cfg(feature = "test-hooks")]
pub(crate) fn hook(name: &str) -> Option<String> {
    let armed = std::env::var("XQUA_TEST_HOOKS").ok().as_deref() == Some("1");
    armed.then(|| std::env::var(name).ok()).flatten()
}

/// `XQUA_TEST_INCR_KILL=<point>` ends the process there, as a kill would.
#[cfg(feature = "test-hooks")]
pub(crate) fn kill_at(point: &str) {
    if hook("XQUA_TEST_INCR_KILL").as_deref() == Some(point) {
        std::process::abort();
    }
}

#[cfg(not(feature = "test-hooks"))]
pub(crate) fn kill_at(_point: &str) {}

/// Whether an output is the one a clean compile writes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Origin {
    #[default]
    Clean,
    Local,
}

impl Origin {
    pub(crate) fn of(local: bool) -> Self {
        if local { Origin::Local } else { Origin::Clean }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Origin::Clean => "clean",
            Origin::Local => "local",
        }
    }

    pub(crate) fn is_clean(&self) -> bool {
        *self == Origin::Clean
    }
}

/// What keeps local results where they are, in pairs: each of the first two is enough by
/// itself for a compile, and so is each of the last one and the graph for a suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Barrier {
    /// A local unit is never placed in the store.
    Place,
    /// The finished result of a local unit is withheld.
    Finish,
    /// The result of a suite that read a local file is local.
    Reads,
}

/// The units that a test marks as local, and the barriers that it takes out.
/// Without the feature `test-hooks` there are none, and both barriers stand.
///
/// `XQUA_TEST_LOCAL_UNITS=<crate>[=<word>],..` compiles the crate with
/// `--cfg xqua_local="<word>"`, which is in no key, as `-C incremental` is. A
/// source can so give a local result other bytes than the clean one.
/// `XQUA_TEST_NO_BARRIER=place|finish|both|reads` takes barriers out.
#[derive(Debug, Default)]
pub(crate) struct Marks {
    #[cfg(feature = "test-hooks")]
    units: BTreeMap<String, String>,
    #[cfg(feature = "test-hooks")]
    no_barrier: String,
}

#[cfg(feature = "test-hooks")]
impl Marks {
    /// Only an attempt that is on may make a local result, so another reads no units.
    pub(crate) fn read(on: bool) -> Self {
        let units = hook("XQUA_TEST_LOCAL_UNITS").unwrap_or_default();
        let units = units.split(',').filter(|unit| !unit.is_empty() && on);
        Self {
            units: units
                .map(|unit| unit.split_once('=').unwrap_or((unit, "local")))
                .map(|(unit, word)| (unit.to_string(), word.to_string()))
                .collect(),
            no_barrier: hook("XQUA_TEST_NO_BARRIER").unwrap_or_default(),
        }
    }

    /// The compiler arguments of a marked unit.
    pub(crate) fn args(&self, graph: &UnitGraph, unit: usize) -> Option<[String; 2]> {
        if matches!(
            graph.units[unit].key.target,
            Target::BuildScript | Target::Run
        ) {
            return None;
        }
        let word = self.units.get(&graph.crate_name(unit))?;
        Some(["--cfg".to_string(), format!("xqua_local=\"{word}\"")])
    }

    pub(crate) fn stands(&self, barrier: Barrier) -> bool {
        let name = match barrier {
            Barrier::Place => "place",
            Barrier::Finish => "finish",
            Barrier::Reads => return self.no_barrier != "reads",
        };
        self.no_barrier != name && self.no_barrier != "both"
    }
}

#[cfg(not(feature = "test-hooks"))]
impl Marks {
    pub(crate) fn read(_on: bool) -> Self {
        Self::default()
    }

    pub(crate) fn args(&self, _graph: &UnitGraph, _unit: usize) -> Option<[String; 2]> {
        None
    }

    pub(crate) fn stands(&self, _barrier: Barrier) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    fn asked() -> Asked<'static> {
        Asked {
            mode: IncrementalMode::Auto,
            purpose: Purpose::Dev,
            off: None,
            cargo_env: None,
            release: false,
        }
    }

    #[test]
    fn test_only_warnings_about_the_folder_are_dropped() {
        let dir = IncrDir(PathBuf::from("/e/debug/incr/base-1-build"));
        let line = |level: &str, code: Value, spans: Value, message: &str| {
            let line = json!({"$message_type": "diagnostic", "level": level, "code": code, "spans": spans, "message": message});
            format!("{line}\n")
        };
        let plain = |message: &str| line("warning", Value::Null, json!([]), message);
        let lost = format!(
            "could not load dep-graph from `{}`",
            dir.path().join("x").display()
        );
        let lost = lost.as_str();
        let other = dir.path().with_file_name("base-1-build2").join("x");
        let kept = [
            line("error", Value::Null, json!([]), lost),
            line("warning", json!({"code": "unused"}), json!([]), lost),
            line("warning", Value::Null, json!([{"is_primary": true}]), lost),
            plain(&format!("unused `{}`", other.display())),
            "not JSON\n".to_string(),
        ]
        .concat();
        let count = plain("5 warnings emitted");
        let all = format!("{kept}{count}");
        assert_eq!(without_own_warnings(&all, &dir), all);
        let all = format!("{}{all}", plain(lost));
        assert_eq!(without_own_warnings(&all, &dir), kept);
    }

    #[test]
    fn test_decide() {
        let id = "11111111-2222-4333-8444-555555555555";
        let boot = BootId::parse(id).expect("boot id");
        let calls = RefCell::new(Vec::new());
        let ask = |name: &'static str| calls.borrow_mut().push(name);
        let decide = |asked: &Asked<'_>, bad: &str| {
            calls.borrow_mut().clear();
            let machine = Machine {
                boot: &|| {
                    ask("boot");
                    match bad {
                        "suite" => Err(OffWhy::InSuite),
                        "boot" => Err(OffWhy::NoBootId),
                        _ => Ok(boot),
                    }
                },
                is_local: &|| {
                    ask("fs");
                    bad != "fs"
                },
                has_room: &|| {
                    ask("disk");
                    bad != "disk"
                },
            };
            (Incremental::decide(asked, &machine), calls.borrow().clone())
        };
        let off = Incremental::Off;
        assert_eq!(
            decide(&asked(), ""),
            (Incremental::On { boot }, vec!["boot", "fs", "disk"])
        );
        for (bad, why, known) in [
            ("suite", OffWhy::InSuite, vec!["boot"]),
            ("boot", OffWhy::NoBootId, vec!["boot"]),
            ("fs", OffWhy::NotLocalFs, vec!["boot", "fs"]),
            ("disk", OffWhy::LowDisk, vec!["boot", "fs", "disk"]),
        ] {
            assert_eq!(decide(&asked(), bad), (off(why), known));
        }

        // The machine is asked nothing, above all not for the boot id.
        let gate = Asked {
            purpose: Purpose::Gate,
            ..asked()
        };
        let config = Asked {
            mode: IncrementalMode::Off,
            ..asked()
        };
        let release = Asked {
            release: true,
            ..asked()
        };
        let cargo = |value| Asked {
            cargo_env: Some(value),
            ..asked()
        };
        let command = |why| Asked {
            off: Some(why),
            ..asked()
        };
        for (asked, why) in [
            (gate, OffWhy::Gate),
            (config, OffWhy::Config),
            (release, OffWhy::Release),
            (cargo("0"), OffWhy::CargoEnv),
            (command(OffWhy::Prove), OffWhy::Prove),
            (command(OffWhy::Ci), OffWhy::Ci),
        ] {
            assert_eq!(decide(&asked, ""), (off(why), Vec::new()));
        }
        assert!(decide(&cargo("1"), "").0.is_on());
        // It does not turn on what the setting or the profile turns off.
        let release = Asked {
            release: true,
            ..cargo("1")
        };
        assert_eq!(decide(&release, "").0, off(OffWhy::Release));
    }

    /// Lines of rustc 1.97.1, cut to what is read.
    #[test]
    fn test_failure_kinds() {
        const TYPES: &str = r#"{"$message_type":"diagnostic","message":"mismatched types","code":{"code":"E0308","explanation":""},"level":"error","spans":[{"is_primary":true}],"rendered":""}"#;
        const LINT: &str = r#"{"$message_type":"diagnostic","message":"unused variable: `x`","code":{"code":"unused_variables","explanation":null},"level":"error","spans":[{"is_primary":true}],"rendered":""}"#;
        const COMPILE_ERROR: &str = r#"{"$message_type":"diagnostic","message":"no","code":null,"level":"error","spans":[{"is_primary":true}],"rendered":""}"#;
        const WARNING: &str = r#"{"$message_type":"diagnostic","message":"unused","code":null,"level":"warning","spans":[],"rendered":""}"#;
        const ARTIFACT: &str =
            r#"{"$message_type":"artifact","artifact":"a.rmeta","emit":"metadata"}"#;
        const ABORTING: &str = r#"{"$message_type":"diagnostic","message":"aborting due to 1 previous error","code":null,"level":"error","spans":[],"rendered":""}"#;
        const LINK: &str = r#"{"$message_type":"diagnostic","message":"linking with `cc` failed: exit status: 1","code":null,"level":"error","spans":[],"rendered":""}"#;
        const ICE: &str = r#"{"$message_type":"diagnostic","message":"unexpected","code":null,"level":"error: internal compiler error","spans":[{"is_primary":true}],"rendered":""}"#;
        const NOT_PRIMARY: &str = r#"{"$message_type":"diagnostic","message":"x","code":null,"level":"error","spans":[{"is_primary":false}],"rendered":""}"#;
        let failed = ProcessOutcome::Exited { exit: 1 };
        let source = |lines: &[&str]| blames_source(&failed, &lines.join("\n"));
        assert!(source(&[ARTIFACT, WARNING, TYPES, ABORTING]));
        assert!(source(&[LINT, ABORTING]));
        assert!(source(&[COMPILE_ERROR]));
        for other in [LINK, ICE, NOT_PRIMARY, "{\"cut"] {
            assert!(!source(&[other]), "{other}");
            assert!(!source(&[TYPES, other, ABORTING]), "{other}");
        }
        assert!(!source(&[]));
        assert!(!source(&[ABORTING]));
        assert!(!source(&[WARNING, ABORTING]));
        for code in [
            "E0460", "E0461", "E0462", "E0463", "E0464", "E0514", "E0786",
        ] {
            assert!(
                !source(&[&TYPES.replace("E0308", code), ABORTING]),
                "{code}"
            );
        }
        for outcome in [
            ProcessOutcome::Exited { exit: 101 },
            ProcessOutcome::Signaled { signal: 11 },
            ProcessOutcome::Cancelled,
        ] {
            assert!(!blames_source(&outcome, TYPES));
        }
    }

    #[test]
    fn test_discard_local_only_touches_matching_lane() {
        let dir = xqua_test_support::scratch("incr-lanes");
        let host = Host::real();
        let profile_dir = dir.join("debug");
        let host_units = profile_dir.join("host-units");
        let target_units = profile_dir.join("units");
        std::fs::create_dir_all(&host_units).unwrap();
        std::fs::create_dir_all(&target_units).unwrap();
        let layout = Layout {
            engine_dir: dir.clone(),
            host_profile_dir: profile_dir.clone(),
            host_deps: profile_dir.join("deps"),
            host_build: profile_dir.join("build"),
            host_units: host_units.clone(),
            target_profile_dir: profile_dir.clone(),
            target_deps: profile_dir.join("deps"),
            target_build: profile_dir.join("build"),
            target_units: target_units.clone(),
            host_naming: crate::rustc_args::TargetNaming::default(),
            target_naming: crate::rustc_args::TargetNaming::default(),
            jobserver_auth: String::new(),
            store_runs: PathBuf::new(),
        };
        let build_incr = root(&layout, IncrLane::Build).join("a-1-build");
        let check_incr = root(&layout, IncrLane::Check).join("a-1-check");
        std::fs::create_dir_all(&build_incr).unwrap();
        std::fs::create_dir_all(&check_incr).unwrap();
        let build_slot = target_units.join("a-1-build.json");
        let check_slot = target_units.join("a-1-check.json");
        std::fs::write(&build_slot, r#"{"origin":"local"}"#).unwrap();
        std::fs::write(&check_slot, r#"{"origin":"local"}"#).unwrap();

        discard_local(&host, &layout, IncrLane::Check).unwrap();

        assert!(build_incr.exists(), "build incr dir must remain");
        assert!(build_slot.exists(), "build local slot must remain");
        assert!(!check_incr.exists(), "check incr dir must be removed");
        assert!(!check_slot.exists(), "check local slot must be removed");
    }
}

//! `xqua build|check|test|lint|clippy [ENGINE_ARG...] [TARGET_SELECTOR...]`:
//! the exact argument set the engine accepts. Anything else refuses
//! `conformance.argv_unsupported` naming the token and `--via cargo`.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use xqua_bridge::Purpose;
use xqua_home::{DevCodegen, IncrementalMode, LinkSplice, TestSandboxMode};
use xqua_os::{Error, ReadPatchMode, Result, SandboxMode};

use crate::{Mode, incremental::OffWhy, progress::ProgressMode, test_run::os_sandbox_rank};

/// The sandbox that the task or gate of a native `xqua` run declares. It has no
/// `off`, because such an entry never runs natively.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CeilingMode {
    Auto,
    Require,
}

/// Upper bound on what project code may do in a native `xqua` run: a stricter
/// setting stays as it is, a weaker one is raised to the bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeCeiling {
    pub mode: CeilingMode,
    /// Whether settings and flags may allow network access. It allows none by
    /// itself.
    pub network: bool,
}

impl NativeCeiling {
    /// The declared mode as an OS sandbox mode.
    pub fn sandbox(self) -> SandboxMode {
        match self.mode {
            CeilingMode::Auto => SandboxMode::Auto,
            CeilingMode::Require => SandboxMode::Require,
        }
    }

    /// The stronger of the bound and `mode`.
    pub fn tighten(self, mode: SandboxMode) -> SandboxMode {
        stronger(self.sandbox(), mode)
    }

    /// Like [`NativeCeiling::tighten`] for test programs. `trace` confines
    /// nothing, so it is weaker than `auto`.
    pub fn tighten_test(self, mode: TestSandboxMode) -> TestSandboxMode {
        match (self.mode, mode) {
            (CeilingMode::Require, _) | (_, TestSandboxMode::Require) => TestSandboxMode::Require,
            (CeilingMode::Auto, _) => TestSandboxMode::Auto,
        }
    }
}

/// The stronger of two OS sandbox modes.
fn stronger(a: SandboxMode, b: SandboxMode) -> SandboxMode {
    if os_sandbox_rank(b) > os_sandbox_rank(a) {
        b
    } else {
        a
    }
}

/// The name that keeps a gate's compile results apart from a plain build's
/// (`None` shares its keys). A gate runs under its own `sandbox`, so they are
/// apart when exactly one of the two modes is `off`.
///
/// `auto` and `require` share: on one host both resolve to the same
/// confinement wherever `require` is accepted.
///
/// The names differ from the `--sandbox` ones, because a gate's compile steps
/// may have network access and those of a `--sandbox` run never do.
/// `ceiling: results that auto stored on a host without a sandbox, for example
/// through a shared remote, are reused under require elsewhere, revisit: when
/// gates check the sandbox label of slots and shared entries`.
pub(crate) fn gate_sandbox_scope(gate: SandboxMode, build: SandboxMode) -> Option<&'static str> {
    let apart = (gate == SandboxMode::Off) != (build == SandboxMode::Off);
    apart.then_some(match gate {
        SandboxMode::Off => "gate-off",
        SandboxMode::Auto => "gate-auto",
        SandboxMode::Require => "gate-require",
    })
}

/// Target kind for affected-test filtering in `Mode::Test`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AffectedTargetKind {
    Lib,
    Bin,
    Test,
    Doctest,
}

/// One runnable test target allowed by `xqua test --affected`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AffectedTarget {
    pub package: String,
    pub kind: AffectedTargetKind,
    pub name: String,
}

/// Target kind for affected-target filtering in `Mode::Check` and `Mode::Clippy` (`lint` / `clippy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CheckTargetKind {
    Lib,
    LibTest,
    Bin,
    BinTest,
    Test,
}

/// One checkable target allowed by `xqua check --affected` or `xqua clippy --affected`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AffectedCheckTarget {
    pub package: String,
    pub kind: CheckTargetKind,
    pub name: String,
}

/// Filter applied to root targets before interning into the unit graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AffectedFilter {
    Test(BTreeSet<AffectedTarget>),
    Check(BTreeSet<AffectedCheckTarget>),
}

impl AffectedFilter {
    /// True if `(package, kind, name)` is included in a `Mode::Test` affected target set.
    pub fn contains_test(&self, package: &str, kind: AffectedTargetKind, name: &str) -> bool {
        match self {
            Self::Test(targets) => targets.iter().any(|target| {
                target.package == package && target.kind == kind && target.name == name
            }),
            Self::Check(_) => false,
        }
    }

    /// True if `(package, kind, name)` is included in a `Mode::Check` / `Mode::Clippy` affected target set.
    pub fn contains_check(&self, package: &str, kind: CheckTargetKind, name: &str) -> bool {
        match self {
            Self::Check(targets) => targets.iter().any(|target| {
                target.package == package && target.kind == kind && target.name == name
            }),
            Self::Test(_) => false,
        }
    }
}

/// Test-result cache replay policy for `Purpose::Gate`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GateTestCacheMode {
    #[default]
    Off,
    VerifiedOnly,
    VerifiedOrConfined,
}

/// Structured `libtest` filter and flags extracted from `EngineArgs`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedTestFilter {
    pub filters: Vec<String>,
    pub exact: bool,
    pub skips: Vec<String>,
    pub list_only: bool,
    pub unknown_flag: bool,
}

/// A parsed engine invocation. Built only by [`parse_engine_argv`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineArgs {
    pub(crate) mode: Mode,
    pub(crate) release: bool,
    pub(crate) profile: Option<String>,
    pub(crate) target: Option<String>,
    pub(crate) packages: Vec<String>,
    pub(crate) excludes: Vec<String>,
    pub(crate) workspace: bool,
    pub(crate) features: Vec<String>,
    pub(crate) no_default_features: bool,
    pub(crate) all_features: bool,
    pub(crate) jobs: Option<u32>,
    pub(crate) lib: bool,
    pub(crate) bins: bool,
    pub(crate) bin: Vec<String>,
    pub(crate) examples: bool,
    pub(crate) example: Vec<String>,
    pub(crate) tests: bool,
    pub(crate) test: Vec<String>,
    pub(crate) benches: bool,
    pub(crate) bench: Vec<String>,
    pub(crate) doc: bool,
    pub(crate) all_targets: bool,
    pub(crate) no_run: bool,
    pub(crate) no_fail_fast: bool,
    pub(crate) sequential: bool,
    pub(crate) no_test_cache: bool,
    pub(crate) rerun_flaky: bool,
    pub(crate) no_test_prune: bool,
    pub(crate) quarantine_list: bool,
    pub(crate) quarantine_clear: Option<String>,
    pub(crate) test_name: Option<String>,
    pub(crate) test_args: Vec<String>,
    pub(crate) no_deps: bool,
    pub(crate) clippy_args: Vec<String>,
    pub(crate) quiet: bool,
    pub(crate) progress: ProgressMode,
    pub(crate) manifest_path: Option<PathBuf>,
    pub(crate) target_dir: Option<PathBuf>,
    pub(crate) why_rerun: bool,
    pub(crate) argv: Vec<String>,
    /// Enforce that the resolved build graph selects exactly one root binary.
    pub single_bin: bool,
    /// Optional affected-target filter attached by `xqua check|clippy|test --affected`.
    pub affected_filter: Option<AffectedFilter>,
    /// Per-target exact test names from `--affected --granularity test`.
    pub(crate) per_target_tests: BTreeMap<(String, String, String), Vec<String>>,
    /// Optional ReadPatch mode override for engine execution.
    pub read_patch: Option<ReadPatchMode>,
    /// Optional `--crate-type` override for `Mode::Rustc`.
    pub crate_types: Vec<String>,
    /// Extra `rustc` arguments passed after `--` in `Mode::Rustc`.
    pub rustc_args: Vec<String>,
    /// Optional resolved workspace `[test]` policy merged over home `config.test`.
    pub test_config_override: Option<xqua_home::TestConfig>,
    /// Declarative pinned suites from `xqua.toml` `[test].quarantine`.
    pub pinned_quarantine: BTreeSet<String>,
    /// Declarative `[test].inputs` glob patterns forwarded from `xqua.toml`.
    pub test_inputs: Vec<String>,
    /// Explicit gate test-cache policy (`None` in Dev).
    pub gate_test_cache: Option<GateTestCacheMode>,
    /// Whether `[[gates.checks]].allow_quarantined` permits quarantined suites in Gate.
    pub gate_allow_quarantined: bool,
    /// Explicit CLI `--sandbox` of a dev run, or a `[prove] sandbox` that
    /// differs from `[build] sandbox`. Gates leave this unset.
    pub(crate) sandbox_override: Option<SandboxMode>,
    /// The bound of a native task on the sandbox of all project code.
    pub(crate) ceiling: Option<NativeCeiling>,
    /// `xqua test --sandbox trace`: only the test binaries run without a sandbox.
    trace_tests: bool,
    /// `--incremental` of a dev run, in place of `[build] incremental`.
    pub(crate) incremental: Option<IncrementalMode>,
    /// Why this run may not compile incrementally, whatever the settings say.
    pub(crate) incremental_off: Option<OffWhy>,
    /// Targets pruned by `-- <filter>` AST analysis (`xqua-intel`).
    pub pruned_targets: BTreeSet<AffectedTarget>,
    /// Package names whose doctests were pruned by `-- <filter>` AST analysis.
    pub pruned_doctests: BTreeSet<String>,
    /// Path to the `xqua` binary for `xqua-cc` multi-call staging (CLI only).
    pub(crate) xqua_exe: Option<PathBuf>,
    /// Requested dev-only codegen backend (`llvm` or `cranelift`).
    pub(crate) dev_codegen: Option<DevCodegen>,
    /// True when `--dev-codegen` was explicitly passed on the CLI.
    pub(crate) dev_codegen_explicit: bool,
    /// True when invoked from `xqua prove` (forbids Cranelift).
    pub(crate) dev_codegen_forbid_prove: bool,
    /// Requested differential binary splicer mode (`off`, `auto`, or `require`).
    pub(crate) link_splice: Option<LinkSplice>,
    /// True when `--link-splice` was explicitly passed on the CLI.
    pub(crate) link_splice_explicit: bool,
    /// True when invoked from `xqua prove` (forbids LinkSplice).
    pub(crate) link_splice_forbid_prove: bool,
    /// Optional runtime capability profile from `[capabilities]` / `--capability-profile`.
    pub capability_profile: Option<crate::RuntimeCapabilityProfile>,
}

impl EngineArgs {
    /// Build engine arguments for `xqua exec` / `xqua xtask`, compiling a
    /// single binary or example target in `Mode::Build`.
    #[allow(clippy::too_many_arguments)]
    pub fn for_exec(
        package: Option<String>,
        bin: Option<String>,
        example: Option<String>,
        release: bool,
        features: impl IntoIterator<Item = impl AsRef<str>>,
        no_default_features: bool,
        all_features: bool,
        jobs: Option<u32>,
    ) -> Result<Self> {
        if jobs == Some(0) {
            return Err(Error::usage("exec.bad_jobs", "--jobs must be at least 1"));
        }
        if bin.is_some() && example.is_some() {
            return Err(Error::usage(
                "exec.conflicting_flags",
                "--bin cannot be combined with --example",
            ));
        }
        let mut normalized_features = Vec::new();
        for item in features {
            push_features(&mut normalized_features, item.as_ref());
        }
        let mut argv = vec!["xqua".to_string(), "build".to_string()];
        if release {
            argv.push("--release".to_string());
        }
        if let Some(pkg) = &package {
            argv.push("-p".to_string());
            argv.push(pkg.clone());
        }
        if let Some(name) = &bin {
            argv.push("--bin".to_string());
            argv.push(name.clone());
        } else if let Some(name) = &example {
            argv.push("--example".to_string());
            argv.push(name.clone());
        } else {
            argv.push("--bins".to_string());
        }
        if no_default_features {
            argv.push("--no-default-features".to_string());
        }
        if all_features {
            argv.push("--all-features".to_string());
        }
        if !normalized_features.is_empty() {
            argv.push("--features".to_string());
            argv.push(normalized_features.join(","));
        }
        if let Some(n) = jobs {
            argv.push("-j".to_string());
            argv.push(n.to_string());
        }
        Ok(EngineArgs {
            mode: Mode::Build,
            release,
            profile: None,
            target: None,
            packages: package.into_iter().collect(),
            excludes: Vec::new(),
            workspace: false,
            features: normalized_features,
            no_default_features,
            all_features,
            jobs,
            lib: false,
            bins: bin.is_none() && example.is_none(),
            bin: bin.into_iter().collect(),
            examples: false,
            example: example.into_iter().collect(),
            tests: false,
            test: Vec::new(),
            benches: false,
            bench: Vec::new(),
            doc: false,
            all_targets: false,
            no_run: false,
            no_fail_fast: false,
            sequential: false,
            no_test_cache: false,
            rerun_flaky: false,
            no_test_prune: false,
            quarantine_list: false,
            quarantine_clear: None,
            test_name: None,
            test_args: Vec::new(),
            no_deps: false,
            clippy_args: Vec::new(),
            quiet: false,
            progress: ProgressMode::Auto,
            manifest_path: None,
            target_dir: None,
            why_rerun: false,
            argv,
            single_bin: true,
            affected_filter: None,
            read_patch: None,
            crate_types: Vec::new(),
            rustc_args: Vec::new(),
            test_config_override: None,
            pinned_quarantine: BTreeSet::new(),
            per_target_tests: BTreeMap::new(),
            test_inputs: Vec::new(),
            gate_test_cache: None,
            gate_allow_quarantined: false,
            sandbox_override: None,
            ceiling: None,
            trace_tests: false,
            incremental: None,
            incremental_off: None,
            pruned_targets: BTreeSet::new(),
            pruned_doctests: BTreeSet::new(),
            xqua_exe: None,
            dev_codegen: None,
            dev_codegen_explicit: false,
            dev_codegen_forbid_prove: false,
            link_splice: None,
            link_splice_explicit: false,
            link_splice_forbid_prove: false,
            capability_profile: None,
        })
    }

    /// Build engine arguments for `xqua fix`, running `Mode::Clippy` or `Mode::Check`.
    #[allow(clippy::too_many_arguments)]
    pub fn for_fix(
        clippy: bool,
        packages: Vec<String>,
        excludes: Vec<String>,
        workspace: bool,
        all_targets: bool,
        lib: bool,
        bins: bool,
        tests: bool,
        affected_filter: Option<AffectedFilter>,
        quiet: bool,
        progress: ProgressMode,
    ) -> Result<Self> {
        for pkg in &packages {
            if pkg.is_empty() || pkg.starts_with('-') {
                return Err(Error::usage(
                    "fix.bad_arg",
                    "package name must not be empty or start with '-'",
                ));
            }
        }
        for spec in &excludes {
            if spec.is_empty() || spec.starts_with('-') {
                return Err(Error::usage(
                    "fix.bad_arg",
                    "excluded package name must not be empty or start with '-'",
                ));
            }
            if has_glob_meta(spec) {
                return Err(unsupported(&format!("--exclude {spec}")));
            }
        }
        if !excludes.is_empty() && !workspace {
            return Err(Error::usage(
                "build.exclude_requires_workspace",
                "--exclude can only be used together with --workspace",
            ));
        }
        let mode = if clippy { Mode::Clippy } else { Mode::Check };
        let mut argv = vec!["xqua".to_string(), mode.as_str().to_string()];
        if workspace {
            argv.push("--workspace".to_string());
        }
        for pkg in &packages {
            argv.push("-p".to_string());
            argv.push(pkg.clone());
        }
        for spec in &excludes {
            argv.push("--exclude".to_string());
            argv.push(spec.clone());
        }
        if all_targets {
            argv.push("--all-targets".to_string());
        }
        if lib {
            argv.push("--lib".to_string());
        }
        if bins {
            argv.push("--bins".to_string());
        }
        if tests {
            argv.push("--tests".to_string());
        }
        if quiet {
            argv.push("-q".to_string());
        }
        match progress {
            ProgressMode::Auto => {}
            ProgressMode::Plain => {
                argv.push("--progress".to_string());
                argv.push("plain".to_string());
            }
            ProgressMode::Off => {
                argv.push("--progress".to_string());
                argv.push("off".to_string());
            }
        }
        Ok(EngineArgs {
            mode,
            release: false,
            profile: None,
            target: None,
            packages,
            excludes,
            workspace,
            features: Vec::new(),
            no_default_features: false,
            all_features: false,
            jobs: None,
            lib,
            bins,
            bin: Vec::new(),
            examples: false,
            example: Vec::new(),
            tests,
            test: Vec::new(),
            benches: false,
            bench: Vec::new(),
            doc: false,
            all_targets,
            no_run: false,
            no_fail_fast: false,
            sequential: false,
            no_test_cache: false,
            rerun_flaky: false,
            no_test_prune: false,
            quarantine_list: false,
            quarantine_clear: None,
            test_name: None,
            test_args: Vec::new(),
            no_deps: false,
            clippy_args: Vec::new(),
            quiet,
            progress,
            manifest_path: None,
            target_dir: None,
            why_rerun: false,
            argv,
            single_bin: false,
            affected_filter,
            read_patch: None,
            crate_types: Vec::new(),
            rustc_args: Vec::new(),
            test_config_override: None,
            pinned_quarantine: BTreeSet::new(),
            per_target_tests: BTreeMap::new(),
            test_inputs: Vec::new(),
            gate_test_cache: None,
            gate_allow_quarantined: false,
            sandbox_override: None,
            ceiling: None,
            trace_tests: false,
            incremental: None,
            incremental_off: None,
            pruned_targets: BTreeSet::new(),
            pruned_doctests: BTreeSet::new(),
            xqua_exe: None,
            dev_codegen: None,
            dev_codegen_explicit: false,
            dev_codegen_forbid_prove: false,
            link_splice: None,
            link_splice_explicit: false,
            link_splice_forbid_prove: false,
            capability_profile: None,
        })
    }

    /// Build engine arguments for `xqua bench`, compiling selected benchmark
    /// targets in `Mode::Bench` (`ProfileName::Bench`).
    #[allow(clippy::too_many_arguments)]
    pub fn for_bench(
        packages: Vec<String>,
        excludes: Vec<String>,
        workspace: bool,
        bench: Vec<String>,
        features: impl IntoIterator<Item = impl AsRef<str>>,
        no_default_features: bool,
        all_features: bool,
        jobs: Option<u32>,
        no_run: bool,
    ) -> Result<Self> {
        if jobs == Some(0) {
            return Err(Error::usage("bench.bad_jobs", "--jobs must be at least 1"));
        }
        for pkg in &packages {
            if pkg.is_empty() || pkg.starts_with('-') {
                return Err(Error::usage(
                    "bench.bad_arg",
                    "package name must not be empty or start with '-'",
                ));
            }
        }
        for spec in &excludes {
            if spec.is_empty() || spec.starts_with('-') {
                return Err(Error::usage(
                    "bench.bad_arg",
                    "excluded package name must not be empty or start with '-'",
                ));
            }
            if has_glob_meta(spec) {
                return Err(unsupported(&format!("--exclude {spec}")));
            }
        }
        if !excludes.is_empty() && !workspace {
            return Err(Error::usage(
                "build.exclude_requires_workspace",
                "--exclude can only be used together with --workspace",
            ));
        }
        let mut normalized_features = Vec::new();
        for item in features {
            push_features(&mut normalized_features, item.as_ref());
        }
        let mut argv = vec!["xqua".to_string(), "bench".to_string()];
        if workspace {
            argv.push("--workspace".to_string());
        }
        for pkg in &packages {
            argv.push("-p".to_string());
            argv.push(pkg.clone());
        }
        for spec in &excludes {
            argv.push("--exclude".to_string());
            argv.push(spec.clone());
        }
        for name in &bench {
            argv.push("--bench".to_string());
            argv.push(name.clone());
        }
        if no_default_features {
            argv.push("--no-default-features".to_string());
        }
        if all_features {
            argv.push("--all-features".to_string());
        }
        if !normalized_features.is_empty() {
            argv.push("--features".to_string());
            argv.push(normalized_features.join(","));
        }
        if let Some(n) = jobs {
            argv.push("-j".to_string());
            argv.push(n.to_string());
        }
        if no_run {
            argv.push("--no-run".to_string());
        }
        Ok(EngineArgs {
            mode: Mode::Bench,
            release: false,
            profile: None,
            target: None,
            packages,
            excludes,
            workspace,
            features: normalized_features,
            no_default_features,
            all_features,
            jobs,
            lib: false,
            bins: false,
            bin: Vec::new(),
            examples: false,
            example: Vec::new(),
            tests: false,
            test: Vec::new(),
            benches: bench.is_empty(),
            bench,
            doc: false,
            all_targets: false,
            no_run,
            no_fail_fast: false,
            sequential: false,
            no_test_cache: false,
            rerun_flaky: false,
            no_test_prune: false,
            quarantine_list: false,
            quarantine_clear: None,
            test_name: None,
            test_args: Vec::new(),
            no_deps: false,
            clippy_args: Vec::new(),
            quiet: false,
            progress: ProgressMode::Auto,
            manifest_path: None,
            target_dir: None,
            why_rerun: false,
            argv,
            single_bin: false,
            affected_filter: None,
            read_patch: None,
            crate_types: Vec::new(),
            rustc_args: Vec::new(),
            test_config_override: None,
            pinned_quarantine: BTreeSet::new(),
            per_target_tests: BTreeMap::new(),
            test_inputs: Vec::new(),
            gate_test_cache: None,
            gate_allow_quarantined: false,
            sandbox_override: None,
            ceiling: None,
            trace_tests: false,
            incremental: None,
            incremental_off: None,
            pruned_targets: BTreeSet::new(),
            pruned_doctests: BTreeSet::new(),
            xqua_exe: None,
            dev_codegen: None,
            dev_codegen_explicit: false,
            dev_codegen_forbid_prove: false,
            link_splice: None,
            link_splice_explicit: false,
            link_splice_forbid_prove: false,
            capability_profile: None,
        })
    }

    /// Check, build, test, or lint (`clippy`).
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// `--release`.
    pub fn release(&self) -> bool {
        self.release
    }

    /// `-q` / `--quiet`.
    pub fn quiet(&self) -> bool {
        self.quiet
    }

    /// `--progress <auto|plain|off>`.
    pub fn progress(&self) -> ProgressMode {
        self.progress
    }

    /// `--sequential` (run test suites one at a time; `Mode::Test` only).
    pub fn sequential(&self) -> bool {
        self.sequential
    }

    /// `--why-rerun` (report per-unit rerun attribution).
    pub fn why_rerun(&self) -> bool {
        self.why_rerun
    }

    /// Override presentation flags (used by `xqua exec` / `xqua xtask`).
    pub fn set_presentation(&mut self, quiet: bool, progress: ProgressMode) {
        self.quiet = quiet;
        self.progress = progress;
    }

    /// Optional `--read-patch` override.
    pub fn read_patch(&self) -> Option<ReadPatchMode> {
        self.read_patch
    }

    /// Set `--read-patch` override.
    pub fn set_read_patch(&mut self, mode: ReadPatchMode) {
        self.read_patch = Some(mode);
    }

    /// Record an explicit CLI `--sandbox`. It decides the sandbox of the run's
    /// units and, for `xqua test`, of the test binaries.
    pub fn set_sandbox_override(&mut self, mode: SandboxMode) {
        self.sandbox_override = Some(mode);
    }

    /// Explicit CLI `--sandbox` override, when the caller set one.
    pub fn sandbox_override(&self) -> Option<SandboxMode> {
        self.sandbox_override
    }

    /// Set `--incremental`.
    pub fn set_incremental(&mut self, mode: IncrementalMode) {
        self.incremental = Some(mode);
    }

    /// Never compile incrementally in this run, and use no such result. The first reason
    /// stays.
    pub fn set_incremental_off(&mut self, why: OffWhy) {
        self.incremental_off.get_or_insert(why);
    }

    /// Record the `xqua` executable path for staging `xqua-cc` / `xqua-c++`.
    pub fn set_xqua_exe(&mut self, exe: PathBuf) {
        self.xqua_exe = Some(exe);
    }

    /// Set the requested dev codegen backend (`explicit` = CLI `--dev-codegen`).
    pub fn set_dev_codegen(&mut self, mode: DevCodegen, explicit: bool) {
        self.dev_codegen = Some(mode);
        self.dev_codegen_explicit = explicit;
    }

    /// Optional `--dev-codegen` override.
    pub fn dev_codegen(&self) -> Option<DevCodegen> {
        self.dev_codegen
    }

    /// Mark this run as `xqua prove` (forbids Cranelift).
    pub fn set_dev_codegen_prove(&mut self) {
        self.dev_codegen_forbid_prove = true;
    }

    /// Set the requested differential binary splicer mode (`explicit` = CLI `--link-splice`).
    pub fn set_link_splice(&mut self, mode: LinkSplice, explicit: bool) {
        self.link_splice = Some(mode);
        self.link_splice_explicit = explicit;
    }

    /// Optional `--link-splice` override.
    pub fn link_splice(&self) -> Option<LinkSplice> {
        self.link_splice
    }

    /// Mark this run as `xqua prove` (forbids differential binary splicing).
    pub fn set_link_splice_prove(&mut self) {
        self.link_splice_forbid_prove = true;
    }

    /// Bound the sandbox of all project code in this run.
    pub fn set_ceiling(&mut self, ceiling: NativeCeiling) {
        self.ceiling = Some(ceiling);
    }

    /// The bound set by [`EngineArgs::set_ceiling`].
    pub fn ceiling(&self) -> Option<NativeCeiling> {
        self.ceiling
    }

    /// Record an explicit `xqua test --sandbox`. `trace` says nothing about the
    /// build, which keeps `[build] sandbox`.
    pub fn set_test_sandbox_override(&mut self, mode: TestSandboxMode) {
        self.sandbox_override = mode.os_mode();
        self.trace_tests = mode == TestSandboxMode::Trace;
    }

    /// Explicit `--sandbox` of the test binaries, when the caller set one.
    pub fn test_sandbox_override(&self) -> Option<TestSandboxMode> {
        if self.trace_tests {
            return Some(TestSandboxMode::Trace);
        }
        self.sandbox_override.map(TestSandboxMode::from)
    }

    /// The sandbox of a dev run's rustc units, build scripts, and proc macros,
    /// and the name that keeps their results apart from other runs' (`None`
    /// shares the keys of a run without `--sandbox`).
    ///
    /// `requested` is the mode without an override, `configured` is
    /// `[build] sandbox`. `xqua test --sandbox` names the sandbox of the test
    /// binaries, so it only ever strengthens the build.
    ///
    /// Stored results do not say how they were confined, so an explicit mode
    /// that differs from `configured` gets its own keys, and `require` always
    /// does: older results under the shared keys can come from `off`.
    /// `ceiling: enforced auto results are built again under require, revisit:
    /// when every run checks the sandbox label of slots and shared entries`.
    ///
    /// Under a [`NativeCeiling`] the keys stay shared, because such a run does
    /// check the labels.
    pub(crate) fn unit_sandbox(
        &self,
        requested: SandboxMode,
        configured: SandboxMode,
    ) -> (SandboxMode, Option<&'static str>) {
        if let Some(ceiling) = self.ceiling {
            let asked = self.sandbox_override.unwrap_or(SandboxMode::Off);
            return (ceiling.tighten(stronger(requested, asked)), None);
        }
        let Some(explicit) = self.sandbox_override else {
            return (requested, None);
        };
        let weaker = os_sandbox_rank(explicit) < os_sandbox_rank(requested);
        let mode = if self.mode == Mode::Test && weaker {
            requested
        } else {
            explicit
        };
        let own_keys = mode != configured || explicit == SandboxMode::Require;
        (mode, own_keys.then(|| mode.as_str()))
    }

    /// Optional `--manifest-path`.
    pub fn manifest_path(&self) -> Option<&Path> {
        self.manifest_path.as_deref()
    }

    /// Optional `--target-dir`.
    pub fn target_dir(&self) -> Option<&Path> {
        self.target_dir.as_deref()
    }

    /// Set `--manifest-path`, inserting or replacing `--manifest-path <path>`
    /// before `--` in `argv`.
    pub fn set_manifest_path(&mut self, path: PathBuf) {
        upsert_argv_flag(&mut self.argv, "--manifest-path", &path);
        self.manifest_path = Some(path);
    }

    /// Set `--target-dir`, inserting or replacing `--target-dir <path>`
    /// before `--` in `argv`.
    pub fn set_target_dir(&mut self, path: PathBuf) {
        upsert_argv_flag(&mut self.argv, "--target-dir", &path);
        self.target_dir = Some(path);
    }

    /// The argv as given, `xqua` first.
    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    /// `--no-test-cache`.
    pub fn no_test_cache(&self) -> bool {
        self.no_test_cache
    }

    /// Override `--no-test-cache`.
    pub fn set_no_test_cache(&mut self, on: bool) {
        self.no_test_cache = on;
    }

    /// `--rerun-flaky`.
    pub fn rerun_flaky(&self) -> bool {
        self.rerun_flaky
    }

    /// `--no-test-prune`.
    pub fn no_test_prune(&self) -> bool {
        self.no_test_prune
    }

    /// `--quarantine-list`.
    pub fn quarantine_list(&self) -> bool {
        self.quarantine_list
    }

    /// `--quarantine-clear <SUITE_ID|all>`.
    pub fn quarantine_clear(&self) -> Option<&str> {
        self.quarantine_clear.as_deref()
    }

    /// Optional positional test filter before `--`.
    pub fn test_name(&self) -> Option<&str> {
        self.test_name.as_deref()
    }

    /// Arguments forwarded after `--` in `Mode::Test`.
    pub fn test_args(&self) -> &[String] {
        &self.test_args
    }

    /// Set resolved workspace `[test]` policy overrides.
    pub fn set_test_config_override(&mut self, cfg: xqua_home::TestConfig) {
        self.test_config_override = Some(cfg);
    }

    /// Set declarative pinned quarantine suite IDs from `xqua.toml` `[test].quarantine`.
    pub fn set_pinned_quarantine(&mut self, suites: BTreeSet<String>) {
        self.pinned_quarantine = suites;
    }

    /// Set declarative `[test].inputs` glob patterns from `xqua.toml`.
    pub fn set_test_inputs(&mut self, inputs: Vec<String>) {
        self.test_inputs = inputs;
    }

    /// Declarative `[test].inputs` glob patterns from `xqua.toml`.
    pub fn test_inputs(&self) -> &[String] {
        &self.test_inputs
    }

    /// Set gate test-cache policy (`Off`, `VerifiedOnly`, or `VerifiedOrConfined`).
    pub fn set_gate_test_cache(&mut self, mode: GateTestCacheMode) {
        self.gate_test_cache = Some(mode);
    }

    /// Set whether `[[gates.checks]].allow_quarantined` permits quarantined suites in Gate.
    pub fn set_gate_allow_quarantined(&mut self, allow: bool) {
        self.gate_allow_quarantined = allow;
    }

    /// Set the active runtime capability profile for this engine run.
    pub fn set_capability_profile(&mut self, profile: Option<crate::RuntimeCapabilityProfile>) {
        self.capability_profile = profile;
    }

    /// Set per-target exact test filters for `--affected --granularity test`.
    pub fn set_per_target_tests(&mut self, map: BTreeMap<(String, String, String), Vec<String>>) {
        self.per_target_tests = map;
    }

    /// Set targets and doctests pruned by `-- <filter>` AST analysis.
    pub fn set_filter_prune(
        &mut self,
        targets: BTreeSet<AffectedTarget>,
        doctests: BTreeSet<String>,
    ) {
        self.pruned_targets = targets;
        self.pruned_doctests = doctests;
    }
}

fn upsert_argv_flag(argv: &mut Vec<String>, flag: &str, path: &Path) {
    let sep_pos = argv.iter().position(|t| t == "--").unwrap_or(argv.len());
    let tail = argv.split_off(sep_pos);
    let eq_prefix = format!("{flag}=");
    let mut head = Vec::with_capacity(argv.len() + 2);
    let mut i = 0;
    while i < argv.len() {
        if argv[i] == flag {
            i += if i + 1 < argv.len() { 2 } else { 1 };
            continue;
        }
        if argv[i].starts_with(&eq_prefix) {
            i += 1;
            continue;
        }
        head.push(std::mem::take(&mut argv[i]));
        i += 1;
    }
    head.push(flag.to_string());
    head.push(path.to_string_lossy().into_owned());
    head.extend(tail);
    *argv = head;
}

fn unsupported(token: &str) -> Error {
    Error::operational(
        "conformance.argv_unsupported",
        format!("`{token}` is not supported by the native engine; use --via cargo"),
    )
}

/// Reject test-cache and quarantine CLI overrides when parsing a gate argv.
pub fn reject_gate_test_overrides(argv: &[String]) -> Result<()> {
    if argv.len() < 2 || argv[0] != "xqua" {
        return Ok(());
    }
    let rest = &argv[2..];
    let before_sep = match rest.iter().position(|t| t == "--") {
        Some(pos) => &rest[..pos],
        None => rest,
    };
    if before_sep.iter().any(|token| {
        matches!(
            token.as_str(),
            "--no-test-cache"
                | "--rerun-flaky"
                | "--no-test-prune"
                | "--quarantine-list"
                | "--quarantine-clear"
        ) || token.starts_with("--quarantine-clear=")
    }) {
        return Err(Error::usage(
            "gate.override_forbidden",
            "a gate argv never accepts --no-test-cache, --rerun-flaky, --no-test-prune, --quarantine-list, or --quarantine-clear",
        ));
    }
    Ok(())
}

/// Parse `xqua <build|check|test|lint|clippy> ...` enforcing gate restrictions when
/// `purpose == Purpose::Gate`.
pub fn parse_engine_argv_for_purpose(
    argv: &[String],
    purpose: Purpose,
) -> Result<Option<EngineArgs>> {
    if purpose == Purpose::Gate {
        reject_gate_test_overrides(argv)?;
    }
    parse_engine_argv(argv)
}

/// Extract structured `libtest` filter and flags from `args.test_name` and `args.test_args`.
pub fn parse_libtest_filter(args: &EngineArgs) -> ParsedTestFilter {
    let mut out = ParsedTestFilter::default();
    if let Some(name) = &args.test_name {
        out.filters.push(name.clone());
    }
    let mut after_sep = false;
    let mut i = 0;
    while i < args.test_args.len() {
        let token = args.test_args[i].as_str();
        if after_sep {
            out.filters.push(token.to_string());
            i += 1;
            continue;
        }
        if token == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        match token {
            "--exact" => out.exact = true,
            "--list" => out.list_only = true,
            "--ignored" | "--include-ignored" | "--nocapture" | "--show-output" | "--quiet"
            | "-q" | "--ensure-time" => {}
            "--skip" => {
                if let Some(val) = args.test_args.get(i + 1) {
                    out.skips.push(val.clone());
                    i += 2;
                    continue;
                }
                out.unknown_flag = true;
            }
            "--format" | "--color" | "--test-threads" | "--logfile" | "-Z" | "--shuffle-seed" => {
                if args.test_args.get(i + 1).is_some() {
                    i += 2;
                    continue;
                }
                out.unknown_flag = true;
            }
            _ => {
                if let Some(val) = token.strip_prefix("--skip=") {
                    out.skips.push(val.to_string());
                } else if token.starts_with("--format=")
                    || token.starts_with("--color=")
                    || token.starts_with("--test-threads=")
                    || token.starts_with("--logfile=")
                    || token.starts_with("-Z")
                    || token.starts_with("--shuffle-seed=")
                {
                } else if token.starts_with('-') {
                    out.unknown_flag = true;
                } else {
                    out.filters.push(token.to_string());
                }
            }
        }
        i += 1;
    }
    out
}

/// Parse `xqua <build|check|test|lint|clippy> ...`.
///
/// `Ok(None)` means the argv is not an engine invocation: not `xqua build`,
/// `xqua check`, `xqua test`, `xqua lint`, or `xqua clippy`, or `--via` appears before `--`
/// (the bridge owns it). `--in` and `--json` before `--` refuse
/// `gate.bridge_argv`: the CLI strips its own flags first, so only a declared
/// gate argv can carry them.
pub fn parse_engine_argv(argv: &[String]) -> Result<Option<EngineArgs>> {
    if argv.len() < 2 || argv[0] != "xqua" {
        return Ok(None);
    }
    let mode = match argv[1].as_str() {
        "build" => Mode::Build,
        "check" => Mode::Check,
        "test" => Mode::Test,
        "bench" => Mode::Bench,
        "lint" | "clippy" => Mode::Clippy,
        "rustc" => Mode::Rustc,
        _ => return Ok(None),
    };
    let rest = &argv[2..];
    let before_sep = match rest.iter().position(|t| t == "--") {
        Some(pos) => &rest[..pos],
        None => rest,
    };
    // R9: reject --affected / --base / --granularity in declared gate argvs before the --via early return.
    if before_sep.iter().any(|token| {
        token == "--affected"
            || token == "--base"
            || token.starts_with("--base=")
            || token == "--granularity"
            || token.starts_with("--granularity=")
    }) {
        return Err(Error::usage(
            "gate.affected_forbidden",
            "a gate run never accepts --affected, --base, or --granularity; gates must test the full declared scope",
        ));
    }
    if before_sep
        .iter()
        .any(|token| token == "--read-patch" || token.starts_with("--read-patch="))
    {
        return Err(Error::usage(
            "gate.override_forbidden",
            "a gate argv never accepts --read-patch; configure read_patch in xqua.toml",
        ));
    }
    if before_sep
        .iter()
        .any(|token| token == "--remote-require" || token == "--no-remote")
    {
        return Err(Error::usage(
            "gate.override_forbidden",
            "a gate argv never accepts --remote-require or --no-remote; configure remote in xqua.toml or CLI",
        ));
    }
    if before_sep
        .iter()
        .any(|token| token == "--via" || token.starts_with("--via="))
    {
        return Ok(None);
    }
    let mut args = EngineArgs {
        mode,
        release: false,
        profile: None,
        target: None,
        packages: Vec::new(),
        excludes: Vec::new(),
        workspace: false,
        features: Vec::new(),
        no_default_features: false,
        all_features: false,
        jobs: None,
        lib: false,
        bins: false,
        bin: Vec::new(),
        examples: false,
        example: Vec::new(),
        tests: false,
        test: Vec::new(),
        benches: false,
        bench: Vec::new(),
        doc: false,
        all_targets: false,
        no_run: false,
        no_fail_fast: false,
        sequential: false,
        no_test_cache: false,
        rerun_flaky: false,
        no_test_prune: false,
        quarantine_list: false,
        quarantine_clear: None,
        test_name: None,
        test_args: Vec::new(),
        no_deps: false,
        clippy_args: Vec::new(),
        quiet: false,
        progress: ProgressMode::Auto,
        manifest_path: None,
        target_dir: None,
        why_rerun: false,
        argv: argv.to_vec(),
        single_bin: false,
        affected_filter: None,
        read_patch: None,
        crate_types: Vec::new(),
        rustc_args: Vec::new(),
        test_config_override: None,
        pinned_quarantine: BTreeSet::new(),
        per_target_tests: BTreeMap::new(),
        test_inputs: Vec::new(),
        gate_test_cache: None,
        gate_allow_quarantined: false,
        sandbox_override: None,
        ceiling: None,
        trace_tests: false,
        incremental: None,
        incremental_off: None,
        pruned_targets: BTreeSet::new(),
        pruned_doctests: BTreeSet::new(),
        xqua_exe: None,
        dev_codegen: None,
        dev_codegen_explicit: false,
        dev_codegen_forbid_prove: false,
        link_splice: None,
        link_splice_explicit: false,
        link_splice_forbid_prove: false,
        capability_profile: None,
    };
    let mut progress_set = false;
    let mut index = 0;
    let value = |index: &mut usize, token: &str| -> Result<String> {
        *index += 1;
        rest.get(*index)
            .cloned()
            .ok_or_else(|| unsupported(&format!("{token} without a value")))
    };
    while index < rest.len() {
        let token = rest[index].as_str();
        if token == "--" {
            match mode {
                Mode::Test | Mode::Bench => args.test_args = rest[index + 1..].to_vec(),
                Mode::Clippy => parse_clippy_tail(&rest[index + 1..], &mut args)?,
                Mode::Rustc => args.rustc_args = rest[index + 1..].to_vec(),
                Mode::Build | Mode::Check => return Err(unsupported("--")),
            }
            break;
        }
        if token == "--in" || token.starts_with("--in=") || token == "--json" {
            return Err(Error::usage(
                "gate.bridge_argv",
                "an engine gate argv carries neither --in nor --json; the gate supplies the session",
            ));
        }
        match token {
            "--release" | "-r" => args.release = true,
            "--workspace" | "--all" => args.workspace = true,
            "--no-default-features" => args.no_default_features = true,
            "--all-features" => args.all_features = true,
            "--locked" | "--offline" | "--frozen" => {}
            "-q" | "--quiet" => args.quiet = true,
            "--why-rerun" => args.why_rerun = true,
            "--progress" => {
                if progress_set {
                    return Err(unsupported(token));
                }
                let raw = value(&mut index, token)?;
                let Some(parsed) = ProgressMode::parse(&raw) else {
                    return Err(unsupported(&format!("--progress {raw}")));
                };
                args.progress = parsed;
                progress_set = true;
            }
            "--lib" => args.lib = true,
            "--bins" => args.bins = true,
            "--examples" => args.examples = true,
            "--tests" => args.tests = true,
            "--benches" => {
                if mode != Mode::Bench {
                    return Err(unsupported(token));
                }
                args.benches = true;
            }
            "--all-targets" => args.all_targets = true,
            "--no-deps" => {
                if mode != Mode::Clippy {
                    return Err(unsupported(token));
                }
                args.no_deps = true;
            }
            "--crate-type" => {
                if mode != Mode::Rustc {
                    return Err(unsupported(token));
                }
                let raw = value(&mut index, token)?;
                push_crate_types(&mut args.crate_types, &raw)?;
            }
            "--no-run" => {
                if !matches!(mode, Mode::Test | Mode::Bench) {
                    return Err(unsupported(token));
                }
                args.no_run = true;
            }
            "--doc" | "--no-fail-fast" | "--sequential" | "--no-test-cache" | "--rerun-flaky"
            | "--no-test-prune" | "--quarantine-list" => {
                if mode != Mode::Test {
                    return Err(unsupported(token));
                }
                match token {
                    "--doc" => args.doc = true,
                    "--no-fail-fast" => args.no_fail_fast = true,
                    "--sequential" => args.sequential = true,
                    "--no-test-cache" => args.no_test_cache = true,
                    "--rerun-flaky" => args.rerun_flaky = true,
                    "--no-test-prune" => args.no_test_prune = true,
                    "--quarantine-list" => args.quarantine_list = true,
                    _ => unreachable!(),
                }
            }
            "--quarantine-clear" => {
                if mode != Mode::Test {
                    return Err(unsupported(token));
                }
                if args.quarantine_clear.is_some() {
                    return Err(Error::usage(
                        "test.conflicting_flags",
                        "--quarantine-clear cannot be specified more than once",
                    ));
                }
                let raw = value(&mut index, token)?;
                set_quarantine_clear(&mut args, &raw)?;
            }
            "-p" | "--package" => {
                let name = value(&mut index, token)?;
                args.packages.push(name);
            }
            "--exclude" => {
                let name = value(&mut index, token)?;
                push_exclude(&mut args, &name)?;
            }
            "--features" | "-F" => {
                let list = value(&mut index, token)?;
                push_features(&mut args.features, &list);
            }
            "-j" | "--jobs" => {
                let text = value(&mut index, token)?;
                args.jobs = Some(parse_jobs(&text)?);
            }
            "--bin" => {
                let name = value(&mut index, token)?;
                args.bin.push(name);
            }
            "--example" => {
                let name = value(&mut index, token)?;
                args.example.push(name);
            }
            "--test" => {
                let name = value(&mut index, token)?;
                args.test.push(name);
            }
            "--bench" => {
                if mode != Mode::Bench {
                    return Err(unsupported(token));
                }
                let name = value(&mut index, token)?;
                args.bench.push(name);
            }
            "--profile" => {
                let name = value(&mut index, token)?;
                set_profile(&mut args, &name)?;
            }
            "--target" => {
                let triple = value(&mut index, token)?;
                set_target(&mut args, &triple)?;
            }
            "--manifest-path" => {
                if args.manifest_path.is_some() {
                    return Err(unsupported("--manifest-path"));
                }
                let raw = value(&mut index, token)?;
                if raw == "--" {
                    return Err(unsupported("--manifest-path without a value"));
                }
                set_manifest_path_arg(&mut args, &raw)?;
            }
            "--target-dir" => {
                if args.target_dir.is_some() {
                    return Err(unsupported("--target-dir"));
                }
                let raw = value(&mut index, token)?;
                if raw == "--" {
                    return Err(unsupported("--target-dir without a value"));
                }
                set_target_dir_arg(&mut args, &raw)?;
            }
            _ => {
                if let Some(name) = token.strip_prefix("--package=") {
                    args.packages.push(name.to_string());
                } else if let Some(name) = token.strip_prefix("--exclude=") {
                    push_exclude(&mut args, name)?;
                } else if let Some(list) = token.strip_prefix("--features=") {
                    push_features(&mut args.features, list);
                } else if let Some(text) = token.strip_prefix("--jobs=") {
                    args.jobs = Some(parse_jobs(text)?);
                } else if let Some(name) = token.strip_prefix("--bin=") {
                    args.bin.push(name.to_string());
                } else if let Some(name) = token.strip_prefix("--example=") {
                    args.example.push(name.to_string());
                } else if let Some(name) = token.strip_prefix("--test=") {
                    args.test.push(name.to_string());
                } else if let Some(name) = token.strip_prefix("--bench=") {
                    if mode != Mode::Bench {
                        return Err(unsupported(token));
                    }
                    args.bench.push(name.to_string());
                } else if let Some(name) = token.strip_prefix("--profile=") {
                    set_profile(&mut args, name)?;
                } else if let Some(triple) = token.strip_prefix("--target=") {
                    set_target(&mut args, triple)?;
                } else if let Some(raw) = token.strip_prefix("--manifest-path=") {
                    set_manifest_path_arg(&mut args, raw)?;
                } else if let Some(raw) = token.strip_prefix("--target-dir=") {
                    set_target_dir_arg(&mut args, raw)?;
                } else if let Some(raw) = token.strip_prefix("--crate-type=") {
                    if mode != Mode::Rustc {
                        return Err(unsupported(token));
                    }
                    push_crate_types(&mut args.crate_types, raw)?;
                } else if let Some(raw) = token.strip_prefix("--progress=") {
                    if progress_set {
                        return Err(unsupported("--progress"));
                    }
                    let Some(parsed) = ProgressMode::parse(raw) else {
                        return Err(unsupported(token));
                    };
                    args.progress = parsed;
                    progress_set = true;
                } else if let Some(raw) = token.strip_prefix("--quarantine-clear=") {
                    if mode != Mode::Test {
                        return Err(unsupported(token));
                    }
                    if args.quarantine_clear.is_some() {
                        return Err(Error::usage(
                            "test.conflicting_flags",
                            "--quarantine-clear cannot be specified more than once",
                        ));
                    }
                    set_quarantine_clear(&mut args, raw)?;
                } else if !token.starts_with('-') {
                    if mode != Mode::Test || args.test_name.is_some() {
                        return Err(unsupported(token));
                    }
                    args.test_name = Some(token.to_string());
                } else {
                    return Err(unsupported(token));
                }
            }
        }
        index += 1;
    }
    if !args.excludes.is_empty() && !args.workspace {
        return Err(Error::usage(
            "build.exclude_requires_workspace",
            "--exclude can only be used together with --workspace",
        ));
    }
    if args.release && args.profile.is_some() {
        return Err(unsupported("--release with --profile"));
    }
    if args.doc
        && (args.lib
            || args.bins
            || !args.bin.is_empty()
            || args.tests
            || !args.test.is_empty()
            || args.all_targets)
    {
        return Err(unsupported("--doc with target selectors"));
    }
    if args.quarantine_list && args.quarantine_clear.is_some() {
        return Err(Error::usage(
            "test.conflicting_flags",
            "--quarantine-list cannot be combined with --quarantine-clear",
        ));
    }
    if (args.quarantine_list || args.quarantine_clear.is_some())
        && (args.no_test_cache
            || args.rerun_flaky
            || args.no_test_prune
            || args.no_run
            || args.no_fail_fast
            || args.sequential
            || args.doc
            || args.test_name.is_some()
            || !args.test_args.is_empty())
    {
        return Err(Error::usage(
            "test.conflicting_flags",
            "--quarantine-list and --quarantine-clear cannot be combined with test execution flags or filters",
        ));
    }
    Ok(Some(args))
}

fn set_quarantine_clear(args: &mut EngineArgs, raw: &str) -> Result<()> {
    if raw.is_empty()
        || raw == "--"
        || raw.starts_with('-')
        || raw.contains('\0')
        || raw.chars().any(char::is_whitespace)
    {
        return Err(Error::usage(
            "test.bad_quarantine_target",
            "--quarantine-clear requires <SUITE_ID> or `all`",
        ));
    }
    args.quarantine_clear = Some(raw.to_string());
    Ok(())
}

fn is_valid_lint_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.starts_with('@')
        && name
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b':'))
}

fn parse_clippy_tail(tail: &[String], args: &mut EngineArgs) -> Result<()> {
    let mut index = 0;
    while index < tail.len() {
        let token = tail[index].as_str();
        if token == "--no-deps" {
            args.no_deps = true;
            index += 1;
            continue;
        }
        let split_flag = match token {
            "-D" | "--deny" => Some("--deny"),
            "-W" | "--warn" => Some("--warn"),
            "-A" | "--allow" => Some("--allow"),
            "-F" | "--forbid" => Some("--forbid"),
            "--force-warn" => Some("--force-warn"),
            _ => None,
        };
        if let Some(canon) = split_flag {
            index += 1;
            let lint = tail
                .get(index)
                .map(String::as_str)
                .ok_or_else(|| unsupported(&format!("{token} without a value")))?;
            if !is_valid_lint_name(lint) {
                return Err(unsupported(lint));
            }
            args.clippy_args.push(format!("{canon}={lint}"));
            index += 1;
            continue;
        }
        if token == "--cap-lints" {
            index += 1;
            let level = tail
                .get(index)
                .map(String::as_str)
                .ok_or_else(|| unsupported("--cap-lints without a value"))?;
            if !matches!(level, "allow" | "warn" | "deny" | "forbid") {
                return Err(unsupported(level));
            }
            args.clippy_args.push(format!("--cap-lints={level}"));
            index += 1;
            continue;
        }
        if let Some(level) = token.strip_prefix("--cap-lints=") {
            if !matches!(level, "allow" | "warn" | "deny" | "forbid") {
                return Err(unsupported(token));
            }
            args.clippy_args.push(format!("--cap-lints={level}"));
            index += 1;
            continue;
        }
        let attached = token
            .strip_prefix("--deny=")
            .map(|v| ("--deny", v))
            .or_else(|| token.strip_prefix("--warn=").map(|v| ("--warn", v)))
            .or_else(|| token.strip_prefix("--allow=").map(|v| ("--allow", v)))
            .or_else(|| token.strip_prefix("--forbid=").map(|v| ("--forbid", v)))
            .or_else(|| {
                token
                    .strip_prefix("--force-warn=")
                    .map(|v| ("--force-warn", v))
            })
            .or_else(|| token.strip_prefix("-D").map(|v| ("--deny", v)))
            .or_else(|| token.strip_prefix("-W").map(|v| ("--warn", v)))
            .or_else(|| token.strip_prefix("-A").map(|v| ("--allow", v)))
            .or_else(|| token.strip_prefix("-F").map(|v| ("--forbid", v)));
        if let Some((canon, lint)) = attached {
            if !is_valid_lint_name(lint) {
                return Err(unsupported(token));
            }
            args.clippy_args.push(format!("{canon}={lint}"));
            index += 1;
            continue;
        }
        return Err(unsupported(token));
    }
    Ok(())
}

fn has_glob_meta(spec: &str) -> bool {
    spec.contains(['*', '?', '['])
}

fn push_exclude(args: &mut EngineArgs, name: &str) -> Result<()> {
    if name.is_empty() || name.starts_with('-') || has_glob_meta(name) {
        return Err(unsupported(&format!("--exclude {name}")));
    }
    args.excludes.push(name.to_string());
    Ok(())
}

fn push_features(out: &mut Vec<String>, list: &str) {
    out.extend(
        list.split([',', ' '])
            .filter(|part| !part.is_empty())
            .map(str::to_string),
    );
}

fn push_crate_types(out: &mut Vec<String>, raw: &str) -> Result<()> {
    if raw.is_empty() {
        return Err(unsupported("--crate-type"));
    }
    for ty in raw.split(',') {
        if ty.is_empty() {
            return Err(unsupported("--crate-type"));
        }
        match ty {
            "lib" | "rlib" | "cdylib" | "staticlib" | "proc-macro" | "bin" => {
                if !out.iter().any(|existing| existing == ty) {
                    out.push(ty.to_string());
                }
            }
            "dylib" => {
                return Err(Error::operational(
                    "conformance.target_kind",
                    "crate-type `dylib` is not supported by the native engine; use --via cargo",
                ));
            }
            _ => return Err(unsupported(&format!("--crate-type {ty}"))),
        }
    }
    Ok(())
}

fn parse_jobs(text: &str) -> Result<u32> {
    match text.parse::<u32>() {
        Ok(jobs) if jobs > 0 => Ok(jobs),
        _ => Err(unsupported(&format!("--jobs {text}"))),
    }
}

fn set_profile(args: &mut EngineArgs, name: &str) -> Result<()> {
    if args.profile.is_some() {
        return Err(unsupported("--profile"));
    }
    xqua_eco_rust::build_manifest::validate_profile_name(name)?;
    args.profile = Some(name.to_string());
    Ok(())
}

fn set_target(args: &mut EngineArgs, triple: &str) -> Result<()> {
    if args.target.is_some() {
        return Err(unsupported("--target"));
    }
    let valid = !triple.is_empty()
        && !triple.starts_with('-')
        && !triple.contains('/')
        && !triple.contains('\\')
        && !triple.contains("..")
        && !triple.ends_with(".json")
        && triple
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'));
    if !valid {
        return Err(unsupported(&format!("--target {triple}")));
    }
    args.target = Some(triple.to_string());
    Ok(())
}

fn set_manifest_path_arg(args: &mut EngineArgs, raw: &str) -> Result<()> {
    if args.manifest_path.is_some() {
        return Err(unsupported("--manifest-path"));
    }
    if raw.is_empty() || raw.contains('\0') {
        return Err(Error::usage(
            "manifest.path_invalid",
            "manifest-path must not be empty or contain NUL bytes",
        ));
    }
    args.manifest_path = Some(PathBuf::from(raw));
    Ok(())
}

fn set_target_dir_arg(args: &mut EngineArgs, raw: &str) -> Result<()> {
    if args.target_dir.is_some() {
        return Err(unsupported("--target-dir"));
    }
    let path = xqua_bridge::validate_target_dir_raw(raw)?;
    args.target_dir = Some(path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn test_engine_argv() {
        let args = parse_engine_argv(&argv(
            "xqua build --release -p a --package=b --features x,y --features=a/z -j 3 --locked",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(args.mode, Mode::Build);
        assert!(args.release);
        assert_eq!(args.packages, ["a", "b"]);
        assert_eq!(args.features, ["x", "y", "a/z"]);
        assert_eq!(args.jobs, Some(3));
        assert!(
            parse_engine_argv(&argv("xqua build --via cargo"))
                .unwrap()
                .is_none()
        );
        let clippy = parse_engine_argv(&argv("xqua clippy")).unwrap().unwrap();
        assert_eq!(clippy.mode, Mode::Clippy);
        assert!(!clippy.no_deps);
        assert!(clippy.clippy_args.is_empty());
        assert!(
            parse_engine_argv(&argv("xqua clippy --via cargo -- -D warnings"))
                .unwrap()
                .is_none()
        );
        for bad in [
            "--benches",
            "--message-format",
            "--config",
            "-Z",
            "+nightly",
            "--",
        ] {
            let error = parse_engine_argv(&argv(&format!("xqua check {bad} x"))).unwrap_err();
            assert_eq!(error.code, "conformance.argv_unsupported", "{bad}");
            assert!(error.message.contains("--via cargo"));
        }
        let error = parse_engine_argv(&argv("xqua build --json")).unwrap_err();
        assert_eq!(error.code, "gate.bridge_argv");

        // R9: --affected and --base before -- are forbidden in gate argvs (even with --via cargo).
        for sub in ["build", "check", "lint", "clippy", "test"] {
            for bad in [
                format!("xqua {sub} --affected"),
                format!("xqua {sub} --base HEAD"),
                format!("xqua {sub} --base=HEAD"),
                format!("xqua {sub} --via cargo --affected"),
                format!("xqua {sub} --affected --via cargo"),
            ] {
                let err = parse_engine_argv(&argv(&bad)).unwrap_err();
                assert_eq!(err.code, "gate.affected_forbidden", "{bad}");
                assert_eq!(err.exit, 1);
            }
        }
        // After `--`, --affected / --base belong to the test harness, not xqua.
        assert!(
            parse_engine_argv(&argv("xqua test -- --affected --base HEAD"))
                .unwrap()
                .is_some()
        );

        // --read-patch before -- is forbidden on declared gate argvs (even with --via cargo).
        for sub in ["build", "check", "lint", "clippy", "test"] {
            for bad in [
                format!("xqua {sub} --read-patch off"),
                format!("xqua {sub} --read-patch=require"),
                format!("xqua {sub} --via cargo --read-patch off"),
                format!("xqua {sub} --read-patch=auto --via cargo"),
            ] {
                let err = parse_engine_argv(&argv(&bad)).unwrap_err();
                assert_eq!(err.code, "gate.override_forbidden", "{bad}");
                assert_eq!(err.exit, 1);
            }
        }
        assert!(
            parse_engine_argv(&argv("xqua test -- --read-patch off"))
                .unwrap()
                .is_some()
        );

        // --remote-require and --no-remote before -- are forbidden on declared gate argvs.
        for sub in ["build", "check", "lint", "clippy", "test", "rustc"] {
            for bad in [
                format!("xqua {sub} --remote-require"),
                format!("xqua {sub} --no-remote"),
                format!("xqua {sub} --via cargo --remote-require"),
                format!("xqua {sub} --no-remote --via cargo"),
            ] {
                let err = parse_engine_argv(&argv(&bad)).unwrap_err();
                assert_eq!(err.code, "gate.override_forbidden", "{bad}");
                assert_eq!(err.exit, 1);
            }
        }
        assert!(
            parse_engine_argv(&argv("xqua test -- --remote-require --no-remote"))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn test_affected_filter_contains_is_mode_disjoint() {
        let mut test_set = BTreeSet::new();
        test_set.insert(AffectedTarget {
            package: "a".to_string(),
            kind: AffectedTargetKind::Lib,
            name: "a".to_string(),
        });
        let test_filter = AffectedFilter::Test(test_set);
        assert!(test_filter.contains_test("a", AffectedTargetKind::Lib, "a"));
        assert!(!test_filter.contains_check("a", CheckTargetKind::Lib, "a"));

        let mut check_set = BTreeSet::new();
        check_set.insert(AffectedCheckTarget {
            package: "a".to_string(),
            kind: CheckTargetKind::LibTest,
            name: "a".to_string(),
        });
        let check_filter = AffectedFilter::Check(check_set);
        assert!(check_filter.contains_check("a", CheckTargetKind::LibTest, "a"));
        assert!(!check_filter.contains_check("a", CheckTargetKind::Lib, "a"));
        assert!(!check_filter.contains_test("a", AffectedTargetKind::Lib, "a"));
    }

    #[test]
    fn test_engine_argv_profile_and_target() {
        let args = parse_engine_argv(&argv(
            "xqua build --profile web --target wasm32-unknown-unknown",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(args.profile.as_deref(), Some("web"));
        assert_eq!(args.target.as_deref(), Some("wasm32-unknown-unknown"));
        assert!(!args.release);

        let eq = parse_engine_argv(&argv(
            "xqua check --profile=release-lto --target=x86_64-unknown-linux-gnu",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(eq.profile.as_deref(), Some("release-lto"));
        assert_eq!(eq.target.as_deref(), Some("x86_64-unknown-linux-gnu"));

        // Duplicate, missing value, release+profile, and malformed targets are argv_unsupported.
        for bad in [
            "xqua build --profile",
            "xqua build --target",
            "xqua build --profile web --profile other",
            "xqua build --profile=web --profile=other",
            "xqua build --release --profile web",
            "xqua build -r --profile=web",
            "xqua build --profile web --release",
            "xqua build --target wasm32-unknown-unknown --target x86_64-unknown-linux-gnu",
            "xqua build --target=",
            "xqua build --target -bad",
            "xqua build --target foo/bar",
            "xqua build --target foo\\bar",
            "xqua build --target a..b",
            "xqua build --target custom.json",
            "xqua build --target=foo.json",
            "xqua build --target bad@triple",
        ] {
            let err = parse_engine_argv(&argv(bad)).unwrap_err();
            assert_eq!(err.code, "conformance.argv_unsupported", "{bad}");
            assert!(err.message.contains("--via cargo"), "{bad}");
        }

        // Invalid or reserved profile names return conformance.profile_key.
        for bad_profile in [
            "xqua build --profile=",
            "xqua build --profile -bad",
            "xqua build --profile debug",
            "xqua build --profile doc",
            "xqua build --profile build",
            "xqua build --profile check",
            "xqua build --profile rustc",
            "xqua build --profile rustdoc",
            "xqua build --profile deps",
            "xqua build --profile examples",
            "xqua build --profile incremental",
            "xqua build --profile bad/name",
            "xqua build --profile bad.name",
        ] {
            let err = parse_engine_argv(&argv(bad_profile)).unwrap_err();
            assert_eq!(err.code, "conformance.profile_key", "{bad_profile}");
        }
    }

    #[test]
    fn test_engine_argv_target_selection() {
        for sub in ["build", "check", "test"] {
            let args = parse_engine_argv(&argv(&format!(
                "xqua {sub} --lib --bins --bin a --bin=b --tests --test t1 --test=t2 --all-targets"
            )))
            .unwrap()
            .unwrap();
            assert!(args.lib);
            assert!(args.bins);
            assert_eq!(args.bin, ["a", "b"]);
            assert!(args.tests);
            assert_eq!(args.test, ["t1", "t2"]);
            assert!(args.all_targets);
        }

        let test_args = parse_engine_argv(&argv(
            "xqua test -p pkg --no-run --no-fail-fast my_test -- --nocapture --via cargo --in foo",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(test_args.mode, Mode::Test);
        assert_eq!(test_args.packages, ["pkg"]);
        assert!(test_args.no_run);
        assert!(test_args.no_fail_fast);
        assert_eq!(test_args.test_name.as_deref(), Some("my_test"));
        assert_eq!(
            test_args.test_args,
            ["--nocapture", "--via", "cargo", "--in", "foo"]
        );

        let doc = parse_engine_argv(&argv("xqua test --doc --release"))
            .unwrap()
            .unwrap();
        assert!(doc.doc);
        assert!(doc.release);

        // --via before -- still routes to bridge.
        assert!(
            parse_engine_argv(&argv("xqua test --via cargo -- --nocapture"))
                .unwrap()
                .is_none()
        );

        // Test-only flags and positional args are refused on build and check.
        for sub in ["build", "check"] {
            for flag in ["--doc", "--no-run", "--no-fail-fast", "my_test", "--"] {
                let err = parse_engine_argv(&argv(&format!("xqua {sub} {flag}"))).unwrap_err();
                assert_eq!(err.code, "conformance.argv_unsupported", "{sub} {flag}");
                assert!(err.message.contains("--via cargo"));
            }
        }

        // Second positional TESTNAME is refused on test.
        let err = parse_engine_argv(&argv("xqua test one two")).unwrap_err();
        assert_eq!(err.code, "conformance.argv_unsupported");

        // --doc mixed with any target selector is refused.
        for sel in [
            "--lib",
            "--bins",
            "--bin x",
            "--tests",
            "--test x",
            "--all-targets",
        ] {
            let err = parse_engine_argv(&argv(&format!("xqua test --doc {sel}"))).unwrap_err();
            assert_eq!(err.code, "conformance.argv_unsupported", "{sel}");
        }
    }

    #[test]
    fn test_engine_argv_clippy() {
        let args = parse_engine_argv(&argv(
            "xqua clippy --workspace --all-targets --no-deps -- -D warnings -W clippy::pedantic -A clippy::needless-return -F unsafe_code --force-warn clippy::all --cap-lints=warn",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(args.mode, Mode::Clippy);
        assert!(args.workspace);
        assert!(args.all_targets);
        assert!(args.no_deps);
        assert_eq!(
            args.clippy_args,
            [
                "--deny=warnings",
                "--warn=clippy::pedantic",
                "--allow=clippy::needless-return",
                "--forbid=unsafe_code",
                "--force-warn=clippy::all",
                "--cap-lints=warn",
            ]
        );

        // Equivalent spellings normalize identically while preserving order.
        let s1 = parse_engine_argv(&argv("xqua clippy -- -D warnings -A clippy::all"))
            .unwrap()
            .unwrap();
        let s2 = parse_engine_argv(&argv("xqua clippy -- -Dwarnings --allow=clippy::all"))
            .unwrap()
            .unwrap();
        let s3 = parse_engine_argv(&argv("xqua clippy -- --deny=warnings -Aclippy::all"))
            .unwrap()
            .unwrap();
        assert_eq!(s1.clippy_args, s2.clippy_args);
        assert_eq!(s2.clippy_args, s3.clippy_args);

        let rev = parse_engine_argv(&argv("xqua clippy -- -A clippy::all -D warnings"))
            .unwrap()
            .unwrap();
        assert_ne!(s1.clippy_args, rev.clippy_args);

        // --no-deps is accepted after -- too, and never enters clippy_args.
        let post = parse_engine_argv(&argv("xqua clippy -- --no-deps -D warnings"))
            .unwrap()
            .unwrap();
        assert!(post.no_deps);
        assert_eq!(post.clippy_args, ["--deny=warnings"]);

        // --no-deps is refused on build, check, and test.
        for sub in ["build", "check", "test"] {
            let err = parse_engine_argv(&argv(&format!("xqua {sub} --no-deps"))).unwrap_err();
            assert_eq!(err.code, "conformance.argv_unsupported", "{sub}");
        }

        // Gate --json / --in refusal applies to clippy.
        let err = parse_engine_argv(&argv("xqua clippy --json")).unwrap_err();
        assert_eq!(err.code, "gate.bridge_argv");

        // Refused pre-`--` and post-`--` tokens on clippy.
        for bad in [
            "xqua clippy --fix",
            "xqua clippy --explain clippy::all",
            "xqua clippy --doc",
            "xqua clippy --no-run",
            "xqua clippy --no-fail-fast",
            "xqua clippy positional",
            "xqua clippy -- --fix",
            "xqua clippy -- --out-dir /tmp",
            "xqua clippy -- --emit=link",
            "xqua clippy -- -o /tmp/a",
            "xqua clippy -- -C opt-level=2",
            "xqua clippy -- --cfg foo",
            "xqua clippy -- @argfile",
            "xqua clippy -- -D -bad",
            "xqua clippy -- -D @file",
            "xqua clippy -- -D",
            "xqua clippy -- --deny=",
            "xqua clippy -- --cap-lints=bogus",
            "xqua clippy -- --cap-lints bogus",
            "xqua clippy -- bare",
        ] {
            let err = parse_engine_argv(&argv(bad)).unwrap_err();
            assert_eq!(err.code, "conformance.argv_unsupported", "{bad}");
            assert!(err.message.contains("--via cargo"), "{bad}");
        }
    }

    #[test]
    fn test_engine_args_for_exec() {
        let err = EngineArgs::for_exec(
            None,
            None,
            None,
            false,
            Vec::<String>::new(),
            false,
            false,
            Some(0),
        )
        .unwrap_err();
        assert_eq!(err.code, "exec.bad_jobs");

        let default_bins = EngineArgs::for_exec(
            Some("app".to_string()),
            None,
            None,
            true,
            ["a,b", "c d"],
            true,
            false,
            Some(4),
        )
        .unwrap();
        assert_eq!(default_bins.mode, Mode::Build);
        assert!(default_bins.release);
        assert_eq!(default_bins.packages, ["app"]);
        assert!(default_bins.bins);
        assert!(default_bins.bin.is_empty());
        assert!(!default_bins.examples);
        assert!(default_bins.example.is_empty());
        assert!(default_bins.single_bin);
        assert_eq!(default_bins.features, ["a", "b", "c", "d"]);
        assert!(default_bins.no_default_features);
        assert!(!default_bins.all_features);
        assert_eq!(default_bins.jobs, Some(4));
        assert!(!default_bins.argv.is_empty());
        assert_eq!(default_bins.argv[0], "xqua");
        assert_eq!(default_bins.argv[1], "build");

        let explicit_bin = EngineArgs::for_exec(
            None,
            Some("tool".to_string()),
            None,
            false,
            Vec::<String>::new(),
            false,
            true,
            None,
        )
        .unwrap();
        assert!(!explicit_bin.bins);
        assert_eq!(explicit_bin.bin, ["tool"]);
        assert!(explicit_bin.single_bin);
        assert!(explicit_bin.all_features);
        assert!(!explicit_bin.argv.is_empty());

        let explicit_example = EngineArgs::for_exec(
            None,
            None,
            Some("demo".to_string()),
            false,
            Vec::<String>::new(),
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!explicit_example.bins);
        assert!(explicit_example.bin.is_empty());
        assert_eq!(explicit_example.example, ["demo"]);
        assert!(explicit_example.single_bin);
    }

    #[test]
    fn test_argv_progress_quiet_and_verbose_refused() {
        let default = parse_engine_argv(&argv("xqua build")).unwrap().unwrap();
        assert!(!default.quiet());
        assert_eq!(default.progress(), ProgressMode::Auto);

        let q = parse_engine_argv(&argv("xqua build -q --quiet --progress plain"))
            .unwrap()
            .unwrap();
        assert!(q.quiet());
        assert_eq!(q.progress(), ProgressMode::Plain);

        let off = parse_engine_argv(&argv("xqua check --progress=off"))
            .unwrap()
            .unwrap();
        assert!(!off.quiet());
        assert_eq!(off.progress(), ProgressMode::Off);

        let auto = parse_engine_argv(&argv("xqua clippy --progress=auto"))
            .unwrap()
            .unwrap();
        assert_eq!(auto.progress(), ProgressMode::Auto);

        for bad in [
            "xqua build -v",
            "xqua check --verbose",
            "xqua test -vv",
            "xqua build --progress",
            "xqua build --progress=bar",
            "xqua build --progress bar",
            "xqua build --progress=plain --progress=off",
            "xqua build --progress plain --progress auto",
            "xqua build --progress=auto --progress plain",
        ] {
            let err = parse_engine_argv(&argv(bad)).unwrap_err();
            assert_eq!(err.code, "conformance.argv_unsupported", "{bad}");
            assert!(err.message.contains("--via cargo"), "{bad}");
        }
    }

    #[test]
    fn test_argv_sequential_flag() {
        let default = parse_engine_argv(&argv("xqua test")).unwrap().unwrap();
        assert!(!default.sequential());

        let seq = parse_engine_argv(&argv(
            "xqua test --sequential --doc --no-run --no-fail-fast -j 2 my_test -- --nocapture",
        ))
        .unwrap()
        .unwrap();
        assert!(seq.sequential());
        assert!(seq.doc);
        assert!(seq.no_run);
        assert!(seq.no_fail_fast);
        assert_eq!(seq.jobs, Some(2));
        assert_eq!(seq.test_name.as_deref(), Some("my_test"));
        assert_eq!(seq.test_args, ["--nocapture"]);

        assert!(
            parse_engine_argv(&argv("xqua test --sequential --via cargo"))
                .unwrap()
                .is_none()
        );

        for sub in ["build", "check", "lint", "clippy"] {
            let err = parse_engine_argv(&argv(&format!("xqua {sub} --sequential"))).unwrap_err();
            assert_eq!(err.code, "conformance.argv_unsupported", "{sub}");
            assert_eq!(err.exit, 2, "{sub}");
            assert!(err.message.contains("--via cargo"), "{sub}");
        }
    }

    #[test]
    fn test_engine_args_for_fix() {
        let err = EngineArgs::for_fix(
            false,
            vec!["".to_string()],
            Vec::new(),
            false,
            false,
            false,
            false,
            false,
            None,
            false,
            ProgressMode::Auto,
        )
        .unwrap_err();
        assert_eq!(err.code, "fix.bad_arg");
        assert_eq!(err.exit, 1);

        let err_excl_ws = EngineArgs::for_fix(
            false,
            Vec::new(),
            vec!["a".to_string()],
            false,
            false,
            false,
            false,
            false,
            None,
            false,
            ProgressMode::Auto,
        )
        .unwrap_err();
        assert_eq!(err_excl_ws.code, "build.exclude_requires_workspace");
        assert_eq!(err_excl_ws.exit, 1);

        let check = EngineArgs::for_fix(
            false,
            vec!["a".to_string()],
            Vec::new(),
            false,
            true,
            false,
            false,
            false,
            None,
            true,
            ProgressMode::Off,
        )
        .unwrap();
        assert_eq!(check.mode, Mode::Check);
        assert_eq!(check.packages, ["a"]);
        assert!(check.excludes.is_empty());
        assert!(check.all_targets);
        assert!(check.quiet);
        assert_eq!(check.progress, ProgressMode::Off);
        assert_eq!(
            check.argv,
            [
                "xqua",
                "check",
                "-p",
                "a",
                "--all-targets",
                "-q",
                "--progress",
                "off"
            ]
        );

        let clippy = EngineArgs::for_fix(
            true,
            Vec::new(),
            vec!["skipped".to_string()],
            true,
            false,
            true,
            false,
            true,
            None,
            false,
            ProgressMode::Plain,
        )
        .unwrap();
        assert_eq!(clippy.mode, Mode::Clippy);
        assert!(clippy.workspace);
        assert_eq!(clippy.excludes, ["skipped"]);
        assert!(clippy.lib);
        assert!(clippy.tests);
        assert_eq!(
            clippy.argv,
            [
                "xqua",
                "clippy",
                "--workspace",
                "--exclude",
                "skipped",
                "--lib",
                "--tests",
                "--progress",
                "plain"
            ]
        );
    }

    #[test]
    fn test_engine_argv_lint_and_exclude() {
        let lint = parse_engine_argv(&argv(
            "xqua lint --workspace --exclude a --exclude=b --all-targets --no-deps -- -D warnings",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(lint.mode, Mode::Clippy);
        assert!(lint.workspace);
        assert_eq!(lint.excludes, ["a", "b"]);
        assert!(lint.all_targets);
        assert!(lint.no_deps);
        assert_eq!(lint.clippy_args, ["--deny=warnings"]);
        assert!(
            parse_engine_argv(&argv("xqua lint --via cargo -- -D warnings"))
                .unwrap()
                .is_none()
        );

        let err_ws = parse_engine_argv(&argv("xqua check --exclude a")).unwrap_err();
        assert_eq!(err_ws.code, "build.exclude_requires_workspace");
        assert_eq!(err_ws.exit, 1);

        let err_pkg_ws = parse_engine_argv(&argv("xqua test -p b --exclude a")).unwrap_err();
        assert_eq!(err_pkg_ws.code, "build.exclude_requires_workspace");

        for bad in [
            "xqua check --workspace --exclude",
            "xqua check --workspace --exclude=",
            "xqua check --workspace --exclude -bad",
            "xqua check --workspace --exclude a*",
            "xqua check --workspace --exclude=a?",
            "xqua check --workspace --exclude=[a]",
        ] {
            let err = parse_engine_argv(&argv(bad)).unwrap_err();
            assert_eq!(err.code, "conformance.argv_unsupported", "{bad}");
            assert_eq!(err.exit, 2, "{bad}");
        }
    }

    #[test]
    fn test_engine_argv_manifest_path() {
        for sub in ["build", "check", "test", "lint", "clippy"] {
            let split = parse_engine_argv(&argv(&format!(
                "xqua {sub} --manifest-path crates/gpui/Cargo.toml"
            )))
            .unwrap()
            .unwrap();
            assert_eq!(
                split.manifest_path(),
                Some(Path::new("crates/gpui/Cargo.toml")),
                "{sub}"
            );

            let eq = parse_engine_argv(&argv(&format!(
                "xqua {sub} --manifest-path=crates/gpui/Cargo.toml"
            )))
            .unwrap()
            .unwrap();
            assert_eq!(
                eq.manifest_path(),
                Some(Path::new("crates/gpui/Cargo.toml")),
                "{sub}"
            );
        }

        for bad in [
            "xqua check --manifest-path",
            "xqua test --manifest-path --",
            "xqua check --manifest-path a/Cargo.toml --manifest-path b/Cargo.toml",
            "xqua check --manifest-path=a/Cargo.toml --manifest-path=b/Cargo.toml",
            "xqua check --manifest-path a/Cargo.toml --manifest-path=b/Cargo.toml",
        ] {
            let err = parse_engine_argv(&argv(bad)).unwrap_err();
            assert_eq!(err.code, "conformance.argv_unsupported", "{bad}");
            assert_eq!(err.exit, 2, "{bad}");
        }

        for invalid in [
            vec!["xqua".into(), "check".into(), "--manifest-path=".into()],
            vec![
                "xqua".into(),
                "check".into(),
                "--manifest-path".into(),
                String::new(),
            ],
            vec![
                "xqua".into(),
                "check".into(),
                "--manifest-path".into(),
                "a\0Cargo.toml".into(),
            ],
            vec![
                "xqua".into(),
                "check".into(),
                "--manifest-path=a\0Cargo.toml".into(),
            ],
        ] {
            let err = parse_engine_argv(&invalid).unwrap_err();
            assert_eq!(err.code, "manifest.path_invalid", "{invalid:?}");
            assert_eq!(err.exit, 1, "{invalid:?}");
        }

        let after_sep = parse_engine_argv(&argv("xqua test -- --manifest-path ignored"))
            .unwrap()
            .unwrap();
        assert_eq!(after_sep.manifest_path(), None);
        assert_eq!(after_sep.test_args, ["--manifest-path", "ignored"]);

        let mut args = parse_engine_argv(&argv("xqua test -p a -- --nocapture"))
            .unwrap()
            .unwrap();
        args.set_manifest_path(PathBuf::from("/abs/Cargo.toml"));
        assert_eq!(args.manifest_path(), Some(Path::new("/abs/Cargo.toml")));
        assert_eq!(
            args.argv(),
            [
                "xqua",
                "test",
                "-p",
                "a",
                "--manifest-path",
                "/abs/Cargo.toml",
                "--",
                "--nocapture"
            ]
        );
        args.set_manifest_path(PathBuf::from("/abs/two/Cargo.toml"));
        assert_eq!(
            args.argv(),
            [
                "xqua",
                "test",
                "-p",
                "a",
                "--manifest-path",
                "/abs/two/Cargo.toml",
                "--",
                "--nocapture"
            ]
        );

        let mut eq_args =
            parse_engine_argv(&argv("xqua check --manifest-path=rel/Cargo.toml -p a"))
                .unwrap()
                .unwrap();
        eq_args.set_manifest_path(PathBuf::from("/canon/Cargo.toml"));
        assert_eq!(
            eq_args.argv(),
            [
                "xqua",
                "check",
                "-p",
                "a",
                "--manifest-path",
                "/canon/Cargo.toml"
            ]
        );
    }

    #[test]
    fn test_engine_argv_why_rerun() {
        for sub in ["check", "build", "test", "lint", "clippy"] {
            let without = parse_engine_argv(&argv(&format!("xqua {sub}")))
                .unwrap()
                .unwrap();
            assert!(!without.why_rerun(), "{sub}");

            let with = parse_engine_argv(&argv(&format!("xqua {sub} --why-rerun")))
                .unwrap()
                .unwrap();
            assert!(with.why_rerun(), "{sub}");

            assert!(
                parse_engine_argv(&argv(&format!("xqua {sub} --why-rerun --via cargo")))
                    .unwrap()
                    .is_none()
            );
        }

        let after_test_sep = parse_engine_argv(&argv("xqua test -- --why-rerun"))
            .unwrap()
            .unwrap();
        assert!(!after_test_sep.why_rerun());
        assert_eq!(after_test_sep.test_args, ["--why-rerun"]);

        let err_clippy_tail = parse_engine_argv(&argv("xqua clippy -- --why-rerun")).unwrap_err();
        assert_eq!(err_clippy_tail.code, "conformance.argv_unsupported");

        let exec_args = EngineArgs::for_exec(
            None,
            None,
            None,
            false,
            Vec::<String>::new(),
            false,
            false,
            None,
        )
        .unwrap();
        assert!(!exec_args.why_rerun());

        let fix_args = EngineArgs::for_fix(
            false,
            Vec::new(),
            Vec::new(),
            false,
            false,
            false,
            false,
            false,
            None,
            false,
            ProgressMode::Auto,
        )
        .unwrap();
        assert!(!fix_args.why_rerun());
    }

    #[test]
    fn test_engine_argv_target_dir() {
        let args = parse_engine_argv(&argv("xqua build --target-dir out/custom"))
            .unwrap()
            .unwrap();
        assert_eq!(args.target_dir(), Some(Path::new("out/custom")));

        let eq = parse_engine_argv(&argv("xqua clippy --target-dir=out/clippy -- -D warnings"))
            .unwrap()
            .unwrap();
        assert_eq!(eq.target_dir(), Some(Path::new("out/clippy")));

        for bad in [
            "xqua build --target-dir",
            "xqua test --target-dir -- --nocapture",
            "xqua build --target-dir a --target-dir b",
            "xqua build --target-dir a --target-dir=b",
            "xqua build --target-dir=a --target-dir=b",
        ] {
            let err = parse_engine_argv(&argv(bad)).unwrap_err();
            assert_eq!(err.code, "conformance.argv_unsupported", "{bad}");
            assert_eq!(err.exit, 2);
        }

        for invalid in ["xqua build --target-dir=", "xqua build --target-dir a\0b"] {
            let tokens: Vec<String> = invalid.split(' ').map(str::to_string).collect();
            let err = parse_engine_argv(&tokens).unwrap_err();
            assert_eq!(err.code, "target_dir.path_invalid", "{invalid}");
            assert_eq!(err.exit, 1);
        }
        let empty = vec![
            "xqua".to_string(),
            "build".to_string(),
            "--target-dir".to_string(),
            String::new(),
        ];
        let err = parse_engine_argv(&empty).unwrap_err();
        assert_eq!(err.code, "target_dir.path_invalid");
        assert_eq!(err.exit, 1);

        let mut updated = parse_engine_argv(&argv("xqua test --target-dir=old/dir -- --nocapture"))
            .unwrap()
            .unwrap();
        updated.set_target_dir(PathBuf::from("/new/dir"));
        assert_eq!(updated.target_dir(), Some(Path::new("/new/dir")));
        assert_eq!(
            updated.argv(),
            [
                "xqua",
                "test",
                "--target-dir",
                "/new/dir",
                "--",
                "--nocapture"
            ]
        );
    }

    #[test]
    fn test_engine_argv_rustc() {
        let parsed = parse_engine_argv(&argv(
            "xqua rustc --release -p flow-ios --lib --crate-type staticlib,rlib --crate-type=staticlib -- --cfg custom_flag -C link-arg=-zstack-size=4096",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(parsed.mode, Mode::Rustc);
        assert!(parsed.release);
        assert_eq!(parsed.packages, ["flow-ios"]);
        assert!(parsed.lib);
        assert_eq!(parsed.crate_types, ["staticlib", "rlib"]);
        assert_eq!(
            parsed.rustc_args,
            ["--cfg", "custom_flag", "-C", "link-arg=-zstack-size=4096"]
        );

        assert!(
            parse_engine_argv(&argv("xqua rustc --via cargo -- --cfg foo"))
                .unwrap()
                .is_none()
        );

        for sub in ["build", "check", "test", "clippy"] {
            let err = parse_engine_argv(&argv(&format!("xqua {sub} --crate-type staticlib")))
                .unwrap_err();
            assert_eq!(err.code, "conformance.argv_unsupported", "{sub}");
        }

        for bad in [
            "xqua rustc --crate-type",
            "xqua rustc --crate-type=",
            "xqua rustc --crate-type staticlib,",
            "xqua rustc --crate-type bogus",
        ] {
            let err = parse_engine_argv(&argv(bad)).unwrap_err();
            assert_eq!(err.code, "conformance.argv_unsupported", "{bad}");
        }

        let err_dylib = parse_engine_argv(&argv("xqua rustc --crate-type dylib")).unwrap_err();
        assert_eq!(err_dylib.code, "conformance.target_kind");

        let err_affected = parse_engine_argv(&argv("xqua rustc --affected")).unwrap_err();
        assert_eq!(err_affected.code, "gate.affected_forbidden");
    }

    #[test]
    fn test_cache_quarantine_flags_and_gate_refusals() {
        let ok = parse_engine_argv(&argv(
            "xqua test --no-test-cache --rerun-flaky --no-test-prune my_test -- --exact",
        ))
        .unwrap()
        .unwrap();
        assert!(ok.no_test_cache());
        assert!(ok.rerun_flaky());
        assert!(ok.no_test_prune());
        assert_eq!(ok.test_name(), Some("my_test"));
        assert_eq!(ok.test_args(), ["--exact"]);

        let qlist = parse_engine_argv(&argv("xqua test --quarantine-list"))
            .unwrap()
            .unwrap();
        assert!(qlist.quarantine_list());
        assert_eq!(qlist.quarantine_clear(), None);

        let qclear = parse_engine_argv(&argv("xqua test --quarantine-clear app::test:it"))
            .unwrap()
            .unwrap();
        assert_eq!(qclear.quarantine_clear(), Some("app::test:it"));

        let qclear_eq = parse_engine_argv(&argv("xqua test --quarantine-clear=all"))
            .unwrap()
            .unwrap();
        assert_eq!(qclear_eq.quarantine_clear(), Some("all"));

        for sub in ["build", "check", "clippy", "rustc"] {
            for flag in [
                "--no-test-cache",
                "--rerun-flaky",
                "--no-test-prune",
                "--quarantine-list",
                "--quarantine-clear=all",
            ] {
                let err = parse_engine_argv(&argv(&format!("xqua {sub} {flag}"))).unwrap_err();
                assert_eq!(err.code, "conformance.argv_unsupported", "{sub} {flag}");
            }
        }

        for conflict in [
            "xqua test --quarantine-list --quarantine-clear all",
            "xqua test --quarantine-list --no-test-cache",
            "xqua test --quarantine-clear all --rerun-flaky",
            "xqua test --quarantine-list my_filter",
            "xqua test --quarantine-clear=all -- --nocapture",
            "xqua test --quarantine-clear all --quarantine-clear other",
        ] {
            let err = parse_engine_argv(&argv(conflict)).unwrap_err();
            assert_eq!(err.code, "test.conflicting_flags", "{conflict}");
            assert_eq!(err.exit, 1);
        }

        for gate_bad in [
            "xqua test --no-test-cache",
            "xqua test --rerun-flaky",
            "xqua test --no-test-prune",
            "xqua test --quarantine-list",
            "xqua test --quarantine-clear all",
            "xqua test --quarantine-clear=app::lib",
            "xqua test --via cargo --no-test-cache",
        ] {
            let err = parse_engine_argv_for_purpose(&argv(gate_bad), Purpose::Gate).unwrap_err();
            assert_eq!(err.code, "gate.override_forbidden", "{gate_bad}");
            assert_eq!(err.exit, 1);
        }
        assert!(
            parse_engine_argv_for_purpose(&argv("xqua test -- --no-test-cache"), Purpose::Gate)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn test_parse_libtest_filter() {
        let a = parse_engine_argv(&argv(
            "xqua test mod::alpha -- --exact --skip beta --skip=gamma --format json --test-threads=4 --nocapture extra",
        ))
        .unwrap()
        .unwrap();
        let f = parse_libtest_filter(&a);
        assert_eq!(f.filters, ["mod::alpha", "extra"]);
        assert!(f.exact);
        assert_eq!(f.skips, ["beta", "gamma"]);
        assert!(!f.list_only);
        assert!(!f.unknown_flag);

        let listed = parse_engine_argv(&argv("xqua test -- --list"))
            .unwrap()
            .unwrap();
        let fl = parse_libtest_filter(&listed);
        assert!(fl.list_only);

        let custom = parse_engine_argv(&argv("xqua test -- --custom-harness-flag"))
            .unwrap()
            .unwrap();
        let fc = parse_libtest_filter(&custom);
        assert!(fc.unknown_flag);
    }

    #[test]
    fn test_gate_test_cache_verified_or_confined_and_test_inputs() {
        let mut a = parse_engine_argv(&argv("xqua test")).unwrap().unwrap();
        assert!(a.test_inputs().is_empty());
        assert_eq!(a.gate_test_cache, None);
        a.set_gate_test_cache(GateTestCacheMode::VerifiedOrConfined);
        a.set_test_inputs(vec!["fixtures/**".to_string()]);
        assert_eq!(
            a.gate_test_cache,
            Some(GateTestCacheMode::VerifiedOrConfined)
        );
        assert_eq!(a.test_inputs(), ["fixtures/**"]);
    }

    #[test]
    fn test_gate_sandbox_scope_separates_only_off() {
        use SandboxMode::{Auto, Off, Require};
        for (gate, build, want) in [
            (Auto, Auto, None),
            (Require, Auto, None),
            (Auto, Require, None),
            (Require, Require, None),
            (Off, Off, None),
            (Off, Auto, Some("gate-off")),
            (Off, Require, Some("gate-off")),
            (Auto, Off, Some("gate-auto")),
            (Require, Off, Some("gate-require")),
        ] {
            assert_eq!(gate_sandbox_scope(gate, build), want, "{gate:?} {build:?}");
        }
    }

    #[test]
    fn tighten_never_weakens() {
        use SandboxMode::{Auto, Off, Require};
        for (mode, network) in [
            (CeilingMode::Auto, false),
            (CeilingMode::Auto, true),
            (CeilingMode::Require, false),
        ] {
            let ceiling = NativeCeiling { mode, network };
            let floor = os_sandbox_rank(ceiling.sandbox());
            for asked in [Off, Auto, Require] {
                let got = os_sandbox_rank(ceiling.tighten(asked));
                assert_eq!(got, floor.max(os_sandbox_rank(asked)), "{mode:?} {asked:?}");
                // Neither the config nor `--sandbox` weakens the units.
                for explicit in [None, Some(Off), Some(Auto), Some(Require)] {
                    for sub in ["build", "test"] {
                        let mut args = parse_engine_argv(&argv(&format!("xqua {sub}")))
                            .unwrap()
                            .unwrap();
                        args.set_ceiling(ceiling);
                        if let Some(explicit) = explicit {
                            args.set_sandbox_override(explicit);
                        }
                        let (got, scope) = args.unit_sandbox(asked, asked);
                        let want = floor
                            .max(os_sandbox_rank(asked))
                            .max(explicit.map_or(0, os_sandbox_rank));
                        assert_eq!(os_sandbox_rank(got), want, "{sub} {asked:?} {explicit:?}");
                        assert_eq!(scope, None);
                    }
                }
            }
            let rank = |mode| match mode {
                TestSandboxMode::Off => 0,
                TestSandboxMode::Trace => 1,
                TestSandboxMode::Auto => 2,
                TestSandboxMode::Require => 3,
            };
            for asked in [
                TestSandboxMode::Off,
                TestSandboxMode::Trace,
                TestSandboxMode::Auto,
                TestSandboxMode::Require,
            ] {
                let got = rank(ceiling.tighten_test(asked));
                assert_eq!(got, (floor + 1).max(rank(asked)), "{mode:?} {asked:?}");
            }
        }
    }

    #[test]
    fn test_unit_sandbox_and_own_keys() {
        use SandboxMode::{Auto, Off, Require};
        for (sub, explicit, configured, want) in [
            // Without the option the setting decides and keys stay shared.
            ("build", None, Off, (Off, None)),
            ("build", None, Require, (Require, None)),
            ("build", Some(Require), Off, (Require, Some("require"))),
            ("build", Some(Require), Require, (Require, Some("require"))),
            ("check", Some(Off), Auto, (Off, Some("off"))),
            ("clippy", Some(Auto), Require, (Auto, Some("auto"))),
            ("build", Some(Auto), Auto, (Auto, None)),
            ("build", Some(Off), Off, (Off, None)),
            // `test` strengthens the build and never weakens it.
            ("test", Some(Require), Off, (Require, Some("require"))),
            ("test", Some(Off), Auto, (Auto, None)),
            ("test", Some(Off), Require, (Require, None)),
            ("test", Some(Auto), Off, (Auto, Some("auto"))),
        ] {
            let mut args = parse_engine_argv(&argv(&format!("xqua {sub}")))
                .unwrap()
                .unwrap();
            if let Some(mode) = explicit {
                args.set_sandbox_override(mode);
            }
            assert_eq!(
                args.unit_sandbox(configured, configured),
                want,
                "{sub} {explicit:?} over {configured:?}"
            );
        }
    }

    #[test]
    fn flag_trace_leaves_build_sandbox_alone() {
        let mut args = parse_engine_argv(&argv("xqua test")).unwrap().unwrap();
        assert_eq!(args.test_sandbox_override(), None);
        args.set_test_sandbox_override(TestSandboxMode::Trace);
        assert_eq!(args.test_sandbox_override(), Some(TestSandboxMode::Trace));
        for configured in [SandboxMode::Auto, SandboxMode::Require, SandboxMode::Off] {
            let units = args.unit_sandbox(configured, configured);
            assert_eq!(units, (configured, None));
        }
        for (mode, build) in [
            (TestSandboxMode::Off, SandboxMode::Off),
            (TestSandboxMode::Auto, SandboxMode::Auto),
            (TestSandboxMode::Require, SandboxMode::Require),
        ] {
            let mut args = parse_engine_argv(&argv("xqua test")).unwrap().unwrap();
            args.set_test_sandbox_override(mode);
            assert_eq!(args.test_sandbox_override(), Some(mode));
            assert_eq!(args.sandbox_override(), Some(build));
        }
    }
}

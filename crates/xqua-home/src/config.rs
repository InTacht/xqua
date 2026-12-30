//! `config.toml` under the home: typed keys, unknown keys warn, wrong types
//! refuse.

use std::str::FromStr;

use toml_edit::{DocumentMut, Table};
use xqua_os::{Error, ReadPatchMode, Result, SandboxMode};

const GIB: u64 = 1024 * 1024 * 1024;

/// Default daemon idle exit timeout in seconds (`0` disables idle exit).
pub const DEFAULT_DAEMON_IDLE_TIMEOUT_SECS: u64 = 900;

/// Remote CAS access mode.
/// A later mode allows more.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum RemoteMode {
    /// Remote CAS disabled.
    #[default]
    Off,
    /// Pull-only remote cache (typical for PR CI and read-only devs).
    ReadOnly,
    /// Pull on miss and push on write (typical for main CI).
    ReadWrite,
}

impl RemoteMode {
    /// Canonical lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::ReadOnly => "read",
            Self::ReadWrite => "read-write",
        }
    }

    /// Parse `"off"`, `"read"`, or `"read-write"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "off" => Some(Self::Off),
            "read" => Some(Self::ReadOnly),
            "read-write" => Some(Self::ReadWrite),
            _ => None,
        }
    }

    /// True when remote reads/pulls are permitted.
    pub fn can_read(self) -> bool {
        matches!(self, Self::ReadOnly | Self::ReadWrite)
    }

    /// True when remote writes/pushes are permitted.
    pub fn can_write(self) -> bool {
        matches!(self, Self::ReadWrite)
    }
}

/// Maximum allowed `[test].flake_retries` value.
pub const MAX_FLAKE_RETRIES: u32 = 5;
/// Minimum allowed `[test].quarantine_threshold` value.
pub const MIN_QUARANTINE_THRESHOLD: u32 = 1;
/// Maximum allowed `[test].quarantine_threshold` value.
pub const MAX_QUARANTINE_THRESHOLD: u32 = 20;
/// Maximum allowed `[test].quarantine_ttl_secs` value (365 days).
pub const MAX_QUARANTINE_TTL_SECS: u64 = 31_536_000;
/// Default `[test].quarantine_threshold` value.
pub const DEFAULT_QUARANTINE_THRESHOLD: u32 = 2;
/// Default `[test].quarantine_ttl_secs` value (7 days).
pub const DEFAULT_QUARANTINE_TTL_SECS: u64 = 604_800;

/// Minimum allowed `[prove].fuzz_max_runs` value.
pub const MIN_PROVE_FUZZ_MAX_RUNS: u64 = 1;
/// Maximum allowed `[prove].fuzz_max_runs` value.
pub const MAX_PROVE_FUZZ_MAX_RUNS: u64 = 10_000_000;
/// Default `[prove].fuzz_max_runs` value.
pub const DEFAULT_PROVE_FUZZ_MAX_RUNS: u64 = 10_000;
/// Minimum allowed `[prove].fuzz_timeout_ms` value.
pub const MIN_PROVE_FUZZ_TIMEOUT_MS: u64 = 100;
/// Maximum allowed `[prove].fuzz_timeout_ms` value.
pub const MAX_PROVE_FUZZ_TIMEOUT_MS: u64 = 3_600_000;
/// Default `[prove].fuzz_timeout_ms` value.
pub const DEFAULT_PROVE_FUZZ_TIMEOUT_MS: u64 = 5_000;

/// Default `[watch].enabled` value.
pub const DEFAULT_WATCH_ENABLED: bool = true;
/// Default `[watch].max_roots` value.
pub const DEFAULT_WATCH_MAX_ROOTS: u32 = 16;
/// Minimum allowed `[watch].max_roots` value.
pub const MIN_WATCH_MAX_ROOTS: u32 = 1;
/// Maximum allowed `[watch].max_roots` value.
pub const MAX_WATCH_MAX_ROOTS: u32 = 256;
/// Default `[watch].max_dirs_per_root` value.
pub const DEFAULT_WATCH_MAX_DIRS_PER_ROOT: u32 = 4_096;
/// Minimum allowed `[watch].max_dirs_per_root` value.
pub const MIN_WATCH_MAX_DIRS_PER_ROOT: u32 = 64;
/// Maximum allowed `[watch].max_dirs_per_root` value.
pub const MAX_WATCH_MAX_DIRS_PER_ROOT: u32 = 65_536;
/// Default `[watch].hash_cache_bytes` value (32 MiB; `0` disables cache).
pub const DEFAULT_WATCH_HASH_CACHE_BYTES: u64 = 33_554_432;
/// Maximum allowed `[watch].hash_cache_bytes` value (1 GiB).
pub const MAX_WATCH_HASH_CACHE_BYTES: u64 = 1_073_741_824;
/// Default `[watch].hash_cache_max_entries` value (`0` disables cache).
pub const DEFAULT_WATCH_HASH_CACHE_MAX_ENTRIES: u32 = 65_536;
/// Maximum allowed `[watch].hash_cache_max_entries` value.
pub const MAX_WATCH_HASH_CACHE_MAX_ENTRIES: u32 = 1_048_576;

/// Default `[registry.npm].default_url` value.
pub const DEFAULT_NPM_REGISTRY_URL: &str = "https://registry.npmjs.org/";
/// Default `[registry.npm].metadata_ttl_secs` value.
pub const DEFAULT_NPM_METADATA_TTL_SECS: u64 = 300;

/// Home-wide `[registry.npm]` configuration in `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmRegistryConfig {
    /// Default npm registry base URL.
    pub default_url: String,
    /// Allowed npm registry and tarball hostnames.
    pub allowed_hosts: Vec<String>,
    /// Packument metadata cache TTL in seconds.
    pub metadata_ttl_secs: u64,
}

impl Default for NpmRegistryConfig {
    fn default() -> Self {
        Self {
            default_url: DEFAULT_NPM_REGISTRY_URL.to_string(),
            allowed_hosts: vec!["registry.npmjs.org".to_string()],
            metadata_ttl_secs: DEFAULT_NPM_METADATA_TTL_SECS,
        }
    }
}

/// Home-wide `[js]` configuration in `config.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JsConfig {
    /// Optional package manager override (`"npm"`, `"pnpm"`, or `"bun"`).
    pub package_manager: Option<String>,
}

/// Default `[registry.pypi].default_url` value.
pub const DEFAULT_PYPI_SIMPLE_URL: &str = "https://pypi.org/simple/";

/// Default `[registry.go].default_url` value.
pub const DEFAULT_GO_PROXY_URL: &str = "https://proxy.golang.org";

/// Home-wide `[registry.pypi]` configuration in `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PypiRegistryConfig {
    /// Default PyPI Simple Repository API URL.
    pub default_url: String,
    /// Allowed PyPI and file hostnames.
    pub allowed_hosts: Vec<String>,
}

impl Default for PypiRegistryConfig {
    fn default() -> Self {
        Self {
            default_url: DEFAULT_PYPI_SIMPLE_URL.to_string(),
            allowed_hosts: vec!["pypi.org".to_string(), "files.pythonhosted.org".to_string()],
        }
    }
}

/// Home-wide `[python]` configuration in `config.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PythonConfig {
    /// Optional package manager override (`"uv"` or `"pip"`).
    pub package_manager: Option<String>,
    /// Optional repo-relative project directories or `pyproject.toml` paths.
    pub projects: Vec<String>,
    /// Optional typechecker (`"auto"`, `"pyright"`, `"ty"`, `"mypy"`, or `"off"`).
    pub typechecker: Option<String>,
    /// Optional test runner (`"auto"`, `"pytest"`, or `"unittest"`).
    pub test_runner: Option<String>,
    /// Optional linter (`"auto"` or `"ruff"`).
    pub linter: Option<String>,
    /// Optional formatter (`"auto"` or `"ruff"`).
    pub formatter: Option<String>,
}

/// Home-wide `[registry.go]` configuration in `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoRegistryConfig {
    /// Default Go module proxy base URL.
    pub default_url: String,
    /// Allowed module proxy hostnames.
    pub allowed_hosts: Vec<String>,
}

impl Default for GoRegistryConfig {
    fn default() -> Self {
        Self {
            default_url: DEFAULT_GO_PROXY_URL.to_string(),
            allowed_hosts: vec!["proxy.golang.org".to_string()],
        }
    }
}

/// Home-wide `[go]` configuration in `config.toml`.
///
/// `cgo` defaults to false (`CGO_ENABLED=0`). `race = true` requires `cgo = true`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GoConfig {
    /// Enable cgo for Go child actions.
    pub cgo: bool,
    /// Enable the race detector. Requires [`Self::cgo`].
    pub race: bool,
}

/// `[build] incremental`: whether dev runs may compile workspace crates with
/// `-C incremental` after repeated edits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IncrementalMode {
    /// Every compile starts from nothing.
    #[default]
    Off,
    /// From the second edit of a crate on.
    Auto,
}

/// `[build] dev_codegen`: codegen backend for dev builds/tests (`llvm` or `cranelift`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DevCodegen {
    /// Standard LLVM backend (default).
    #[default]
    Llvm,
    /// Cranelift backend for dev builds/tests (`-Zcodegen-backend=cranelift`).
    Cranelift,
}

impl DevCodegen {
    /// Parse a CLI or config spelling.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "llvm" => Some(Self::Llvm),
            "cranelift" => Some(Self::Cranelift),
            _ => None,
        }
    }

    /// Stable lowercase spelling (`llvm` or `cranelift`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Llvm => "llvm",
            Self::Cranelift => "cranelift",
        }
    }
}

/// `[build] link_splice`: reversible differential binary splicer for local dev/test links.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LinkSplice {
    /// Never use the differential binary splicer.
    Off,
    /// Use the splicer for eligible local dev/test links, failing closed to the linker.
    #[default]
    Auto,
    /// Require splicing on warm local dev/test links (refuses fallback once a baseline exists).
    Require,
}

impl LinkSplice {
    /// Parse a CLI or config spelling.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "off" => Some(Self::Off),
            "auto" => Some(Self::Auto),
            "require" => Some(Self::Require),
            _ => None,
        }
    }

    /// Stable lowercase spelling (`off`, `auto`, or `require`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::Require => "require",
        }
    }
}

impl IncrementalMode {
    /// Parse a CLI or config spelling.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "off" => Some(Self::Off),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }

    /// Stable spelling (`off` or `auto`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
        }
    }
}

/// Home-wide `[prove]` configuration in `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProveConfig {
    /// Sandbox posture for `xqua prove` (`auto`, `require`, or `off`).
    pub sandbox: SandboxMode,
    /// Read-patch input verification mode for `xqua prove` (`auto`, `require`, or `off`).
    pub read_patch: ReadPatchMode,
    /// Default maximum runs for fuzz targets (`1..=10_000_000`, default `10_000`).
    pub fuzz_max_runs: u64,
    /// Default per-run timeout in milliseconds (`100..=3_600_000`, default `5_000`).
    pub fuzz_timeout_ms: u64,
}

impl Default for ProveConfig {
    fn default() -> Self {
        Self {
            sandbox: SandboxMode::Auto,
            read_patch: ReadPatchMode::Auto,
            fuzz_max_runs: DEFAULT_PROVE_FUZZ_MAX_RUNS,
            fuzz_timeout_ms: DEFAULT_PROVE_FUZZ_TIMEOUT_MS,
        }
    }
}

/// Home-wide `[watch]` configuration in `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchConfig {
    /// Enable native OS file watching in `xquad`. Default `true`.
    pub enabled: bool,
    /// Maximum concurrently watched workspace roots (`1..=256`, default `16`).
    pub max_roots: u32,
    /// Maximum watched directories per root (`64..=65_536`, default `4_096`).
    pub max_dirs_per_root: u32,
    /// Warm BLAKE3 hash cache byte budget (`0` disables cache, max `1_073_741_824`, default `33_554_432`).
    pub hash_cache_bytes: u64,
    /// Warm BLAKE3 hash cache entry cap (`0` disables cache, max `1_048_576`, default `65_536`).
    pub hash_cache_max_entries: u32,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_WATCH_ENABLED,
            max_roots: DEFAULT_WATCH_MAX_ROOTS,
            max_dirs_per_root: DEFAULT_WATCH_MAX_DIRS_PER_ROOT,
            hash_cache_bytes: DEFAULT_WATCH_HASH_CACHE_BYTES,
            hash_cache_max_entries: DEFAULT_WATCH_HASH_CACHE_MAX_ENTRIES,
        }
    }
}

impl WatchConfig {
    /// Validate bounds for all numeric `[watch]` fields.
    pub fn validate(&self) -> Result<()> {
        if !(MIN_WATCH_MAX_ROOTS..=MAX_WATCH_MAX_ROOTS).contains(&self.max_roots) {
            return Err(Error::operational(
                "config.type",
                format!(
                    "max_roots must be an integer between {MIN_WATCH_MAX_ROOTS} and {MAX_WATCH_MAX_ROOTS}"
                ),
            ));
        }
        if !(MIN_WATCH_MAX_DIRS_PER_ROOT..=MAX_WATCH_MAX_DIRS_PER_ROOT)
            .contains(&self.max_dirs_per_root)
        {
            return Err(Error::operational(
                "config.type",
                format!(
                    "max_dirs_per_root must be an integer between {MIN_WATCH_MAX_DIRS_PER_ROOT} and {MAX_WATCH_MAX_DIRS_PER_ROOT}"
                ),
            ));
        }
        if self.hash_cache_bytes > MAX_WATCH_HASH_CACHE_BYTES {
            return Err(Error::operational(
                "config.type",
                format!(
                    "hash_cache_bytes must be an integer between 0 and {MAX_WATCH_HASH_CACHE_BYTES}"
                ),
            ));
        }
        if self.hash_cache_max_entries > MAX_WATCH_HASH_CACHE_MAX_ENTRIES {
            return Err(Error::operational(
                "config.type",
                format!(
                    "hash_cache_max_entries must be an integer between 0 and {MAX_WATCH_HASH_CACHE_MAX_ENTRIES}"
                ),
            ));
        }
        Ok(())
    }
}

/// Test result caching mode (`[test].cache`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TestCacheMode {
    /// Use cached hermetic test results when verified; execute live on miss or impurity.
    #[default]
    Auto,
    /// Fail closed if hermetic caching/tracing cannot run.
    Require,
    /// Disable test result caching and replay.
    Off,
}

impl TestCacheMode {
    /// Canonical lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Require => "require",
            Self::Off => "off",
        }
    }

    /// Parse `"auto"`, `"require"`, or `"off"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(Self::Auto),
            "require" => Some(Self::Require),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Test execution filesystem confinement granularity on Seatbelt hosts (`[test].confinement`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TestConfinementMode {
    /// Confine lib/bin/doctest suites to package scope and integration tests to workspace scope.
    #[default]
    Auto,
    /// Confine all suites to package scope.
    Package,
    /// Confine all suites to workspace scope.
    Workspace,
}

impl TestConfinementMode {
    /// Canonical lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Package => "package",
            Self::Workspace => "workspace",
        }
    }

    /// Parse `"auto"`, `"package"`, or `"workspace"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(Self::Auto),
            "package" => Some(Self::Package),
            "workspace" => Some(Self::Workspace),
            _ => None,
        }
    }
}

/// Test execution sandbox posture (`[test].sandbox`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TestSandboxMode {
    /// Run with live impurity tracing (`seccomp-trace-v1` on Linux) and no sandbox.
    Trace,
    /// Enforce the sandbox where the OS supports it (default). Files hold no
    /// mode that nobody chose, so another default here reaches every home.
    #[default]
    Auto,
    /// Fail closed if enforced sandboxing is unsupported.
    Require,
    /// Disable test sandboxing and tracing (withholds caching).
    Off,
}

impl TestSandboxMode {
    /// Canonical lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Auto => "auto",
            Self::Require => "require",
            Self::Off => "off",
        }
    }

    /// Parse `"trace"`, `"auto"`, `"require"`, or `"off"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "trace" => Some(Self::Trace),
            "auto" => Some(Self::Auto),
            "require" => Some(Self::Require),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// The OS sandbox mode of the same name. `trace` has none.
    pub fn os_mode(self) -> Option<SandboxMode> {
        SandboxMode::parse(self.as_str())
    }

    /// Strictness: `off < trace < auto < require`.
    pub fn rank(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Trace => 1,
            Self::Auto => 2,
            Self::Require => 3,
        }
    }
}

impl From<SandboxMode> for TestSandboxMode {
    fn from(mode: SandboxMode) -> Self {
        match mode {
            SandboxMode::Off => Self::Off,
            SandboxMode::Auto => Self::Auto,
            SandboxMode::Require => Self::Require,
        }
    }
}

/// What the `xqua.toml` of a workspace changed in [`TestConfig::sandbox`] and
/// [`TestConfig::network`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepoPosture {
    /// `sandbox` holds the value of `xqua.toml`.
    pub sandbox: bool,
    /// `network` holds the value of `xqua.toml`.
    pub network: bool,
    /// The mode it asks for, if that would loosen the user's setting.
    pub refused_sandbox: Option<TestSandboxMode>,
    /// It asks for network access that the user's setting denies.
    pub refused_network: bool,
    /// It asks for a writable workspace, and the user's `strict_ro_workspace` is true.
    pub refused_writable_workspace: bool,
}

/// Test environment isolation mode (`[test].env_isolation`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TestEnvIsolation {
    /// Forward ambient caller env (minus `XQUA_IN_ACTION`) and fingerprint it into local keys.
    #[default]
    Fingerprint,
    /// Forward only the safe baseline plus explicit `[test].env_allowlist` keys.
    Strict,
    /// Raw passthrough escape hatch (withholds caching; forbidden in gates).
    Inherit,
}

impl TestEnvIsolation {
    /// Canonical lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fingerprint => "fingerprint",
            Self::Strict => "strict",
            Self::Inherit => "inherit",
        }
    }

    /// Parse `"fingerprint"`, `"strict"`, or `"inherit"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "fingerprint" => Some(Self::Fingerprint),
            "strict" => Some(Self::Strict),
            "inherit" => Some(Self::Inherit),
            _ => None,
        }
    }
}

/// Flake detection mode (`[test].flake_detect`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FlakeDetectMode {
    /// Disabled (default).
    #[default]
    Off,
    /// Retry failed suites to detect flakiness without auto-quarantining.
    On,
    /// Retry failed suites and auto-quarantine after reaching `quarantine_threshold`.
    Quarantine,
}

impl FlakeDetectMode {
    /// Canonical lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Quarantine => "quarantine",
        }
    }

    /// Parse `"off"`, `"on"`, or `"quarantine"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "off" => Some(Self::Off),
            "on" => Some(Self::On),
            "quarantine" => Some(Self::Quarantine),
            _ => None,
        }
    }
}

/// Quarantine enforcement mode (`[test].quarantine_mode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QuarantineMode {
    /// Quarantined failures remain uncached and still fail the run (default).
    #[default]
    Strict,
    /// Quarantined failures warn and do not fail dev runs unless `--rerun-flaky` is passed.
    Warn,
}

impl QuarantineMode {
    /// Canonical lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Warn => "warn",
        }
    }

    /// Parse `"strict"` or `"warn"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "strict" => Some(Self::Strict),
            "warn" => Some(Self::Warn),
            _ => None,
        }
    }
}

/// Home-wide `[test]` configuration in `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestConfig {
    /// Test result caching mode.
    pub cache: TestCacheMode,
    /// Test execution sandbox posture. `None` when unset or generated.
    pub sandbox: Option<TestSandboxMode>,
    /// Filesystem confinement granularity on Seatbelt hosts (`auto`, `package`, or `workspace`).
    pub confinement: TestConfinementMode,
    /// Environment isolation policy for test suites.
    pub env_isolation: TestEnvIsolation,
    /// Caller environment variable names forwarded in `strict` mode (Dev only).
    pub env_allowlist: Vec<String>,
    /// Allow network access in sandboxed test runs. `None` when unset or generated.
    pub network: Option<bool>,
    /// `config.toml` holds the `sandbox` and `network` lines that releases up
    /// to 0.10.3 wrote into every new file. They count as unset, but the network
    /// stays closed in a sandbox that somebody turns on.
    pub generated_posture: bool,
    /// What a workspace changed. Empty for the home's own config.
    pub repo: RepoPosture,
    /// Mount workspace root read-only under enforced sandboxes. Default `false`.
    pub strict_ro_workspace: bool,
    /// Built-in `-- <filter>` binary/doctest pruning in Dev. Default `true`.
    pub filter_prune: bool,
    /// Flake detection mode. Default `off`.
    pub flake_detect: FlakeDetectMode,
    /// Optional explicit retry count (`0..=5`); `None` resolves to `2` when `flake_detect != Off`, else `0`.
    pub flake_retries: Option<u32>,
    /// Flaky observations required before auto-quarantine (`1..=20`, default `2`).
    pub quarantine_threshold: u32,
    /// Auto-quarantine expiry in seconds (`0..=31_536_000`, default `604_800`).
    pub quarantine_ttl_secs: u64,
    /// Quarantine enforcement posture (`strict` or `warn`, default `strict`).
    pub quarantine_mode: QuarantineMode,
}

impl Default for TestConfig {
    fn default() -> Self {
        Self {
            cache: TestCacheMode::Auto,
            sandbox: None,
            confinement: TestConfinementMode::Auto,
            env_isolation: TestEnvIsolation::Fingerprint,
            env_allowlist: Vec::new(),
            network: None,
            generated_posture: false,
            repo: RepoPosture::default(),
            strict_ro_workspace: false,
            filter_prune: true,
            flake_detect: FlakeDetectMode::Off,
            flake_retries: None,
            quarantine_threshold: DEFAULT_QUARANTINE_THRESHOLD,
            quarantine_ttl_secs: DEFAULT_QUARANTINE_TTL_SECS,
            quarantine_mode: QuarantineMode::Strict,
        }
    }
}

impl TestConfig {
    /// Effective retry count for failed suites: explicit `flake_retries`, or `2`
    /// when `flake_detect != Off`, or `0` when `Off`.
    pub fn effective_flake_retries(&self) -> u32 {
        match self.flake_retries {
            Some(n) => n,
            None if self.flake_detect != FlakeDetectMode::Off => 2,
            None => 0,
        }
    }
}

/// Return `Some(reason)` when `key` is forbidden or malformed in `[test].env_allowlist`.
pub fn invalid_test_env_allowlist_reason(key: &str) -> Option<&'static str> {
    if key.is_empty() {
        return Some("[test].env_allowlist entries must not be empty");
    }
    if key.contains('=') {
        return Some("[test].env_allowlist entries must not contain '='");
    }
    if key.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return Some("[test].env_allowlist entries must not contain control characters");
    }
    if key.eq_ignore_ascii_case("XQUA_IN_ACTION")
        || key.eq_ignore_ascii_case("LD_PRELOAD")
        || key.eq_ignore_ascii_case("DYLD_INSERT_LIBRARIES")
    {
        return Some("reserved or unsafe key in [test].env_allowlist");
    }
    None
}

/// Home configuration, one struct for `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Total job slots.
    pub jobs_cpu: u32,
    /// Total memory budget in bytes. Unless the user set it, `Home::config`
    /// sizes it from the machine with [`machine_job_memory`].
    pub mem_bytes: u64,
    /// Memory reserved per running job in bytes.
    pub mem_per_job: u64,
    /// Where `mem_bytes` and `mem_per_job` come from.
    pub job_memory_source: JobMemorySource,
    /// Per-stream captured output ceiling in bytes.
    pub output_bytes: u64,
    /// GC disk budget in bytes. Unless the user set it, `Home::config` sizes
    /// it from the disk with [`default_gc_budget`].
    pub gc_budget_bytes: u64,
    /// Where `gc_budget_bytes` comes from.
    pub gc_budget_source: GcBudgetSource,
    /// Minimum age before an unreachable key may be swept.
    pub gc_grace_secs: u64,
    /// Whether the optional daemon may auto-start.
    pub daemon_enabled: bool,
    /// Seconds of daemon inactivity before idle exit (`0` disables idle exit).
    pub daemon_idle_timeout_secs: u64,
    /// Registry offline mode.
    pub registry_offline: bool,
    /// Index cache TTL in seconds.
    pub registry_index_ttl_secs: u64,
    /// `config.json` cache TTL in seconds.
    pub registry_config_ttl_secs: u64,
    /// Registry connect timeout.
    pub registry_connect_timeout_secs: u64,
    /// Registry read timeout.
    pub registry_read_timeout_secs: u64,
    /// Total registry request watchdog.
    pub registry_request_timeout_secs: u64,
    /// Total request attempts.
    pub registry_retries: u32,
    /// Maximum crate size.
    pub registry_max_crate_bytes: u64,
    /// Maximum index or config body size.
    pub registry_max_index_bytes: u64,
    /// Summed bridge build dir budget (bridge dirs only).
    pub build_dir_budget_bytes: u64,
    /// Summed native engine dir budget.
    pub build_engine_dir_budget_bytes: u64,
    /// Ceiling on engine dirs plus bridge build dirs together.
    pub build_joint_dir_budget_bytes: u64,
    /// Summed bridge vendor dir budget.
    pub build_vendor_budget_bytes: u64,
    /// Per-worktree target dir size that triggers a warning event.
    pub build_target_budget_bytes: u64,
    /// Free space under which the bridge evicts, then refuses.
    pub build_low_disk_bytes: u64,
    /// Budget of the shared build store (`build/shared`).
    pub build_shared_budget_bytes: u64,
    /// Seconds a shared unit waits on a busy claim before a compile bypasses
    /// it and a script run falls back to its checkout.
    pub build_shared_claim_wait_secs: u64,
    /// Seconds a forced shared GC waits for the turnstile and the store lock.
    pub build_shared_gc_wait_secs: u64,
    /// Busy skips after which shared GC enters forced mode.
    pub build_shared_gc_busy_skips: u64,
    /// Seconds after which a run does a full shared GC pass even with the
    /// ledger under budget and nothing pending.
    pub build_shared_gc_interval_secs: u64,
    /// Sandbox mode for `xqua build`, `check`, and `test`.
    pub build_sandbox: SandboxMode,
    /// Read-patch input verification mode for cached actions and native builds.
    pub build_read_patch: ReadPatchMode,
    /// Incremental compiles of workspace crates in dev runs.
    pub build_incremental: IncrementalMode,
    /// Dev-only codegen backend (`llvm` or `cranelift`).
    pub build_dev_codegen: DevCodegen,
    /// Differential binary splicer mode (`off`, `auto`, or `require`).
    pub build_link_splice: LinkSplice,
    /// Intel commit-index disk budget in bytes (0 disables caching).
    pub intel_budget_bytes: u64,
    /// Maximum cached commit indexes (0 disables caching).
    pub intel_max_commits: u32,
    /// Maximum single `.rs` file size parsed by `xqua-intel`.
    pub intel_max_file_bytes: u64,
    /// Maximum `.rs` files indexed in one workspace.
    pub intel_max_files: u32,
    /// Remote CAS URL (`None` when unset or empty).
    pub remote_url: Option<String>,
    /// Remote CAS access mode.
    pub remote_mode: RemoteMode,
    /// Environment variable name holding the remote bearer token.
    pub remote_token_env: Option<String>,
    /// Allow plaintext `http://` to non-loopback hosts.
    pub remote_allow_insecure_http: bool,
    /// Remote connect timeout in seconds.
    pub remote_connect_timeout_secs: u64,
    /// Remote read timeout in seconds.
    pub remote_read_timeout_secs: u64,
    /// Total remote request timeout in seconds.
    pub remote_request_timeout_secs: u64,
    /// Total remote request attempts.
    pub remote_retries: u32,
    /// Maximum remote blob size in bytes.
    pub remote_max_blob_bytes: u64,
    /// Maximum concurrent remote requests.
    pub remote_max_concurrency: u32,
    /// Use path-style addressing for `s3://` remotes.
    pub remote_s3_path_style: bool,
    /// Home-wide test execution, caching, and flake policy under `[test]`.
    pub test: TestConfig,
    /// Home-wide verification, fuzzing, DST, and formal policy under `[prove]`.
    pub prove: ProveConfig,
    /// Home-wide npm registry policy under `[registry.npm]`.
    pub registry_npm: NpmRegistryConfig,
    /// Home-wide JS/TS defaults under `[js]`.
    pub js: JsConfig,
    /// Home-wide PyPI registry policy under `[registry.pypi]`.
    pub registry_pypi: PypiRegistryConfig,
    /// Home-wide Python defaults under `[python]`.
    pub python: PythonConfig,
    /// Home-wide Go module proxy policy under `[registry.go]`.
    pub registry_go: GoRegistryConfig,
    /// Home-wide Go defaults under `[go]`.
    pub go: GoConfig,
    /// Home-wide watcher and warm BLAKE3 hash cache settings under `[watch]`.
    pub watch: WatchConfig,
}

impl Default for Config {
    fn default() -> Self {
        let cpu = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1);
        Self {
            jobs_cpu: cpu,
            mem_bytes: GENERATED_MEM_BYTES,
            mem_per_job: GENERATED_MEM_PER_JOB,
            job_memory_source: JobMemorySource::Default,
            output_bytes: 64 * 1024 * 1024,
            gc_budget_bytes: default_gc_budget(None),
            gc_budget_source: GcBudgetSource::Default,
            gc_grace_secs: 3600,
            daemon_enabled: true,
            daemon_idle_timeout_secs: DEFAULT_DAEMON_IDLE_TIMEOUT_SECS,
            registry_offline: false,
            registry_index_ttl_secs: 600,
            registry_config_ttl_secs: 3600,
            registry_connect_timeout_secs: 10,
            registry_read_timeout_secs: 30,
            registry_request_timeout_secs: 120,
            registry_retries: 3,
            registry_max_crate_bytes: 100 * 1024 * 1024,
            registry_max_index_bytes: 64 * 1024 * 1024,
            build_dir_budget_bytes: 100 * GIB,
            build_engine_dir_budget_bytes: 50 * GIB,
            build_joint_dir_budget_bytes: 120 * GIB,
            build_vendor_budget_bytes: 20 * GIB,
            build_target_budget_bytes: 20 * GIB,
            build_low_disk_bytes: 2 * GIB,
            build_shared_budget_bytes: 30 * GIB,
            build_shared_claim_wait_secs: 120,
            build_shared_gc_wait_secs: 30,
            build_shared_gc_busy_skips: 3,
            build_shared_gc_interval_secs: 3600,
            build_sandbox: SandboxMode::Auto,
            build_read_patch: ReadPatchMode::Auto,
            build_incremental: IncrementalMode::Off,
            build_dev_codegen: DevCodegen::Llvm,
            build_link_splice: LinkSplice::Auto,
            intel_budget_bytes: 512 * 1024 * 1024,
            intel_max_commits: 64,
            intel_max_file_bytes: 4 * 1024 * 1024,
            intel_max_files: 50_000,
            remote_url: None,
            remote_mode: RemoteMode::Off,
            remote_token_env: None,
            remote_allow_insecure_http: false,
            remote_connect_timeout_secs: 10,
            remote_read_timeout_secs: 30,
            remote_request_timeout_secs: 120,
            remote_retries: 3,
            remote_max_blob_bytes: 256 * 1024 * 1024,
            remote_max_concurrency: 8,
            remote_s3_path_style: false,
            test: TestConfig::default(),
            prove: ProveConfig::default(),
            registry_npm: NpmRegistryConfig::default(),
            js: JsConfig::default(),
            registry_pypi: PypiRegistryConfig::default(),
            python: PythonConfig::default(),
            registry_go: GoRegistryConfig::default(),
            go: GoConfig::default(),
            watch: WatchConfig::default(),
        }
    }
}

/// The `[gc] budget_bytes` value that releases up to 0.10.1 wrote into every
/// new `config.toml`. It is their default, not a user's choice.
const GENERATED_GC_BUDGET: u64 = 10 * GIB;

/// The `[jobs]` memory values that releases up to 0.11.0 wrote into every new
/// `config.toml`. Both together are their default, not a user's choice.
const GENERATED_MEM_BYTES: u64 = 8 * GIB;
const GENERATED_MEM_PER_JOB: u64 = 2 * GIB;

/// The keys that releases up to 0.10.3 wrote into the `[test]` table of every new
/// `config.toml`, next to `sandbox = "trace"` and `network = false`. 0.10.0 added
/// `confinement`. This release leaves `filter_prune` out of new files, so that the
/// list never matches one of them.
const GENERATED_TEST_KEYS: &[&str] = &[
    "cache",
    "env_isolation",
    "env_allowlist",
    "strict_ro_workspace",
    "filter_prune",
    "flake_detect",
    "quarantine_threshold",
    "quarantine_ttl_secs",
    "quarantine_mode",
];

/// Where the effective `[gc] budget_bytes` comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GcBudgetSource {
    /// Unset: sized from the disk.
    Default,
    /// `config.toml` holds the value older releases generated, which counts as
    /// unset.
    GeneratedDefault,
    /// Any other value in `config.toml`.
    User,
}

impl GcBudgetSource {
    /// The description `xqua doctor` and `xqua store gc --budget` print.
    pub fn as_str(self) -> &'static str {
        match self {
            GcBudgetSource::Default => "default, 20% of the disk within 20..120 GiB",
            GcBudgetSource::GeneratedDefault => {
                "default, 20% of the disk within 20..120 GiB; the 10737418240 in config.toml \
                 is the old generated default and is ignored"
            }
            GcBudgetSource::User => "config.toml",
        }
    }
}

/// Where the effective `[jobs]` memory limit comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobMemorySource {
    /// Unset: sized from the memory of the machine.
    Default,
    /// `config.toml` holds the pair that older releases generated, which counts
    /// as unset.
    GeneratedDefault,
    /// Any other value in `config.toml`: a hard cap.
    User,
}

impl JobMemorySource {
    /// The description `xqua doctor` prints.
    pub fn as_str(self) -> &'static str {
        match self {
            JobMemorySource::Default => {
                "default, one job per 2 GiB of memory, at least 1 (4 if memory is unknown)"
            }
            JobMemorySource::GeneratedDefault => {
                "default, one job per 2 GiB of memory, at least 1 (4 if memory is unknown); mem_bytes and mem_per_job in \
                 config.toml are generated by an earlier version, ignored"
            }
            JobMemorySource::User => "config.toml",
        }
    }
}

/// The `[jobs] mem_bytes` default for a machine or container with `memory`
/// bytes: all of it (at least one 2 GiB job) when known, or the 4-job default
/// (8 GiB) when memory is unknown.
pub fn default_job_memory(memory: Option<u64>) -> u64 {
    match memory {
        Some(bytes) => bytes.max(GENERATED_MEM_PER_JOB),
        None => GENERATED_MEM_BYTES,
    }
}

/// [`default_job_memory`] of this machine. Inside a test suite the memory is
/// not looked up, because that is a read of the machine by the suite: the
/// default is that of unknown memory there.
pub fn machine_job_memory() -> u64 {
    let memory = if xqua_os::in_suite() {
        None
    } else {
        xqua_os::usable_memory()
    };
    default_job_memory(memory)
}

/// The `[gc] budget_bytes` default: 20% of the disk that holds the home,
/// between 20 GiB and 120 GiB. An unreadable disk size gets the minimum.
pub fn default_gc_budget(disk_bytes: Option<u64>) -> u64 {
    (disk_bytes.unwrap_or(0) / 5).clamp(20 * GIB, 120 * GIB)
}

impl Config {
    /// Effective native engine dir budget, capped by `[gc] budget_bytes`.
    pub fn effective_engine_dir_budget_bytes(&self) -> u64 {
        self.build_engine_dir_budget_bytes.min(self.gc_budget_bytes)
    }

    /// Effective shared build store budget, capped by `[gc] budget_bytes`.
    pub fn effective_shared_budget_bytes(&self) -> u64 {
        self.build_shared_budget_bytes.min(self.gc_budget_bytes)
    }

    /// Effective bridge build dir budget, capped by `[gc] budget_bytes`.
    pub fn effective_build_dir_budget_bytes(&self) -> u64 {
        self.build_dir_budget_bytes.min(self.gc_budget_bytes)
    }

    /// Effective joint engine + bridge + shared budget, capped by `[gc] budget_bytes`.
    pub fn effective_joint_dir_budget_bytes(&self) -> u64 {
        self.build_joint_dir_budget_bytes.min(self.gc_budget_bytes)
    }

    /// Parse `config.toml`. Returns the config plus warnings for unknown keys.
    pub fn parse(bytes: &[u8]) -> Result<(Self, Vec<String>)> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::operational("config.utf8", "config.toml is not UTF-8"))?;
        let doc = DocumentMut::from_str(text)
            .map_err(|e| Error::operational("config.parse", e.to_string()))?;
        let mut warnings = Vec::new();
        for (key, _) in doc.iter() {
            if !matches!(
                key,
                "jobs"
                    | "gc"
                    | "daemon"
                    | "registry"
                    | "build"
                    | "intel"
                    | "remote"
                    | "test"
                    | "prove"
                    | "js"
                    | "python"
                    | "go"
                    | "watch"
                    // Read by `Home::consent`.
                    | "grants"
            ) {
                warnings.push(format!("unknown config key [{key}]"));
            }
        }
        let defaults = Self::default();
        let jobs = table(&doc, "jobs", &mut warnings)?;
        let gc = table(&doc, "gc", &mut warnings)?;
        let daemon = table(&doc, "daemon", &mut warnings)?;
        let registry = table(&doc, "registry", &mut warnings)?;
        let build = table(&doc, "build", &mut warnings)?;
        let intel = table(&doc, "intel", &mut warnings)?;
        let remote = table(&doc, "remote", &mut warnings)?;
        let test = table(&doc, "test", &mut warnings)?;
        let prove = table(&doc, "prove", &mut warnings)?;
        let js = table(&doc, "js", &mut warnings)?;
        let python = table(&doc, "python", &mut warnings)?;
        let go = table(&doc, "go", &mut warnings)?;
        let watch = table(&doc, "watch", &mut warnings)?;

        let mut config = defaults.clone();
        if let Some(jobs) = jobs {
            config.jobs_cpu = u32_field(jobs, "cpu", defaults.jobs_cpu, &mut warnings)?;
            config.mem_bytes = u64_field(jobs, "mem_bytes", defaults.mem_bytes, &mut warnings)?;
            config.mem_per_job =
                u64_field(jobs, "mem_per_job", defaults.mem_per_job, &mut warnings)?;
            config.job_memory_source = match (
                jobs.contains_key("mem_bytes"),
                jobs.contains_key("mem_per_job"),
            ) {
                (false, false) => JobMemorySource::Default,
                (true, true)
                    if config.mem_bytes == GENERATED_MEM_BYTES
                        && config.mem_per_job == GENERATED_MEM_PER_JOB =>
                {
                    JobMemorySource::GeneratedDefault
                }
                _ => JobMemorySource::User,
            };
            config.output_bytes =
                u64_field(jobs, "output_bytes", defaults.output_bytes, &mut warnings)?;
            unknown_keys(
                jobs,
                &["cpu", "mem_bytes", "mem_per_job", "output_bytes"],
                "jobs",
                &mut warnings,
            );
        }
        if let Some(gc) = gc {
            let bytes = u64_field(gc, "budget_bytes", defaults.gc_budget_bytes, &mut warnings)?;
            if bytes == GENERATED_GC_BUDGET {
                config.gc_budget_source = GcBudgetSource::GeneratedDefault;
            } else if gc.contains_key("budget_bytes") {
                config.gc_budget_bytes = bytes;
                config.gc_budget_source = GcBudgetSource::User;
            }
            config.gc_grace_secs =
                u64_field(gc, "grace_secs", defaults.gc_grace_secs, &mut warnings)?;
            unknown_keys(gc, &["budget_bytes", "grace_secs"], "gc", &mut warnings);
        }
        if let Some(daemon) = daemon {
            config.daemon_enabled =
                bool_field(daemon, "enabled", defaults.daemon_enabled, &mut warnings)?;
            config.daemon_idle_timeout_secs = u64_field(
                daemon,
                "idle_timeout_secs",
                defaults.daemon_idle_timeout_secs,
                &mut warnings,
            )?;
            unknown_keys(
                daemon,
                &["enabled", "idle_timeout_secs"],
                "daemon",
                &mut warnings,
            );
        }
        if let Some(registry) = registry {
            config.registry_offline = bool_field(
                registry,
                "offline",
                defaults.registry_offline,
                &mut warnings,
            )?;
            config.registry_index_ttl_secs = u64_field(
                registry,
                "index_ttl_secs",
                defaults.registry_index_ttl_secs,
                &mut warnings,
            )?;
            config.registry_config_ttl_secs = u64_field(
                registry,
                "config_ttl_secs",
                defaults.registry_config_ttl_secs,
                &mut warnings,
            )?;
            config.registry_connect_timeout_secs = u64_field(
                registry,
                "connect_timeout_secs",
                defaults.registry_connect_timeout_secs,
                &mut warnings,
            )?;
            config.registry_read_timeout_secs = u64_field(
                registry,
                "read_timeout_secs",
                defaults.registry_read_timeout_secs,
                &mut warnings,
            )?;
            config.registry_request_timeout_secs = u64_field(
                registry,
                "request_timeout_secs",
                defaults.registry_request_timeout_secs,
                &mut warnings,
            )?;
            config.registry_retries = u32_field(
                registry,
                "retries",
                defaults.registry_retries,
                &mut warnings,
            )?;
            config.registry_max_crate_bytes = u64_field(
                registry,
                "max_crate_bytes",
                defaults.registry_max_crate_bytes,
                &mut warnings,
            )?;
            config.registry_max_index_bytes = u64_field(
                registry,
                "max_index_bytes",
                defaults.registry_max_index_bytes,
                &mut warnings,
            )?;
            unknown_keys(
                registry,
                &[
                    "offline",
                    "index_ttl_secs",
                    "config_ttl_secs",
                    "connect_timeout_secs",
                    "read_timeout_secs",
                    "request_timeout_secs",
                    "retries",
                    "max_crate_bytes",
                    "max_index_bytes",
                    "npm",
                    "pypi",
                    "go",
                ],
                "registry",
                &mut warnings,
            );
            if let Some(npm) = subtable(registry, "npm", "registry", &mut warnings)? {
                config.registry_npm =
                    parse_npm_registry_config(npm, &defaults.registry_npm, &mut warnings)?;
            }
            if let Some(pypi) = subtable(registry, "pypi", "registry", &mut warnings)? {
                config.registry_pypi =
                    parse_pypi_registry_config(pypi, &defaults.registry_pypi, &mut warnings)?;
            }
            if let Some(go_reg) = subtable(registry, "go", "registry", &mut warnings)? {
                config.registry_go =
                    parse_go_registry_config(go_reg, &defaults.registry_go, &mut warnings)?;
            }
        }
        if let Some(build) = build {
            config.build_dir_budget_bytes = u64_field(
                build,
                "dir_budget_bytes",
                defaults.build_dir_budget_bytes,
                &mut warnings,
            )?;
            config.build_engine_dir_budget_bytes = u64_field(
                build,
                "engine_dir_budget_bytes",
                defaults.build_engine_dir_budget_bytes,
                &mut warnings,
            )?;
            config.build_joint_dir_budget_bytes = u64_field(
                build,
                "joint_dir_budget_bytes",
                defaults.build_joint_dir_budget_bytes,
                &mut warnings,
            )?;
            config.build_vendor_budget_bytes = u64_field(
                build,
                "vendor_budget_bytes",
                defaults.build_vendor_budget_bytes,
                &mut warnings,
            )?;
            config.build_target_budget_bytes = u64_field(
                build,
                "target_budget_bytes",
                defaults.build_target_budget_bytes,
                &mut warnings,
            )?;
            config.build_low_disk_bytes = u64_field(
                build,
                "low_disk_bytes",
                defaults.build_low_disk_bytes,
                &mut warnings,
            )?;
            config.build_shared_budget_bytes = u64_field(
                build,
                "shared_budget_bytes",
                defaults.build_shared_budget_bytes,
                &mut warnings,
            )?;
            config.build_shared_claim_wait_secs = u64_field(
                build,
                "shared_claim_wait_secs",
                defaults.build_shared_claim_wait_secs,
                &mut warnings,
            )?;
            config.build_shared_gc_wait_secs = u64_field(
                build,
                "shared_gc_wait_secs",
                defaults.build_shared_gc_wait_secs,
                &mut warnings,
            )?;
            config.build_shared_gc_busy_skips = u64_field(
                build,
                "shared_gc_busy_skips",
                defaults.build_shared_gc_busy_skips,
                &mut warnings,
            )?;
            config.build_shared_gc_interval_secs = u64_field(
                build,
                "shared_gc_interval_secs",
                defaults.build_shared_gc_interval_secs,
                &mut warnings,
            )?;
            config.build_sandbox =
                mode_field(build, "sandbox", SandboxMode::Auto, SandboxMode::parse)?;
            config.build_read_patch = mode_field(
                build,
                "read_patch",
                ReadPatchMode::Auto,
                ReadPatchMode::parse,
            )?;
            config.build_incremental = incremental_field(build)?;
            config.build_dev_codegen = dev_codegen_field(build)?;
            config.build_link_splice = link_splice_field(build)?;
            unknown_keys(
                build,
                &[
                    "dir_budget_bytes",
                    "engine_dir_budget_bytes",
                    "joint_dir_budget_bytes",
                    "vendor_budget_bytes",
                    "target_budget_bytes",
                    "low_disk_bytes",
                    "shared_budget_bytes",
                    "shared_claim_wait_secs",
                    "shared_gc_wait_secs",
                    "shared_gc_busy_skips",
                    "shared_gc_interval_secs",
                    "sandbox",
                    "read_patch",
                    "incremental",
                    "dev_codegen",
                    "link_splice",
                ],
                "build",
                &mut warnings,
            );
        }
        if let Some(intel) = intel {
            config.intel_budget_bytes = u64_field(
                intel,
                "budget_bytes",
                defaults.intel_budget_bytes,
                &mut warnings,
            )?;
            config.intel_max_commits = u32_field(
                intel,
                "max_commits",
                defaults.intel_max_commits,
                &mut warnings,
            )?;
            config.intel_max_file_bytes = u64_field(
                intel,
                "max_file_bytes",
                defaults.intel_max_file_bytes,
                &mut warnings,
            )?;
            config.intel_max_files =
                u32_field(intel, "max_files", defaults.intel_max_files, &mut warnings)?;
            unknown_keys(
                intel,
                &["budget_bytes", "max_commits", "max_file_bytes", "max_files"],
                "intel",
                &mut warnings,
            );
        }
        if let Some(remote) = remote {
            for forbidden in ["token", "secret", "password"] {
                if remote.contains_key(forbidden) {
                    return Err(Error::operational(
                        "config.remote_token_forbidden",
                        format!(
                            "[remote].{forbidden} is forbidden in config.toml; set token_env or XQUA_REMOTE_TOKEN instead"
                        ),
                    ));
                }
            }
            config.remote_url = optional_non_empty_str_field(remote, "url")?;
            config.remote_mode = remote_mode_field(remote, "mode", defaults.remote_mode)?;
            config.remote_token_env = optional_non_empty_str_field(remote, "token_env")?;
            if let Some(ref var) = config.remote_token_env
                && !is_valid_env_var_name(var)
            {
                return Err(Error::operational(
                    "config.type",
                    "token_env must match ^[A-Za-z_][A-Za-z0-9_]{0,127}$",
                ));
            }
            config.remote_allow_insecure_http = bool_field(
                remote,
                "allow_insecure_http",
                defaults.remote_allow_insecure_http,
                &mut warnings,
            )?;
            config.remote_connect_timeout_secs = u64_field(
                remote,
                "connect_timeout_secs",
                defaults.remote_connect_timeout_secs,
                &mut warnings,
            )?;
            config.remote_read_timeout_secs = u64_field(
                remote,
                "read_timeout_secs",
                defaults.remote_read_timeout_secs,
                &mut warnings,
            )?;
            config.remote_request_timeout_secs = u64_field(
                remote,
                "request_timeout_secs",
                defaults.remote_request_timeout_secs,
                &mut warnings,
            )?;
            config.remote_retries =
                u32_field(remote, "retries", defaults.remote_retries, &mut warnings)?;
            config.remote_max_blob_bytes = u64_field(
                remote,
                "max_blob_bytes",
                defaults.remote_max_blob_bytes,
                &mut warnings,
            )?;
            config.remote_max_concurrency = u32_field(
                remote,
                "max_concurrency",
                defaults.remote_max_concurrency,
                &mut warnings,
            )?;
            config.remote_s3_path_style = bool_field(
                remote,
                "s3_path_style",
                defaults.remote_s3_path_style,
                &mut warnings,
            )?;
            unknown_keys(
                remote,
                &[
                    "url",
                    "mode",
                    "token_env",
                    "allow_insecure_http",
                    "connect_timeout_secs",
                    "read_timeout_secs",
                    "request_timeout_secs",
                    "retries",
                    "max_blob_bytes",
                    "max_concurrency",
                    "s3_path_style",
                ],
                "remote",
                &mut warnings,
            );
        }
        if let Some(test) = test {
            config.test = parse_test_config(test, &defaults.test, &mut warnings)?;
        }
        if let Some(prove) = prove {
            config.prove = parse_prove_config(prove, &defaults.prove, &mut warnings)?;
        }
        if let Some(js) = js {
            config.js = parse_js_config(js, &mut warnings)?;
        }
        if let Some(python) = python {
            config.python = parse_python_config(python, &mut warnings)?;
        }
        if let Some(go) = go {
            config.go = parse_go_config(go, &mut warnings)?;
        }
        if let Some(watch) = watch {
            config.watch = parse_watch_config(watch, &defaults.watch, &mut warnings)?;
        }
        Ok((config, warnings))
    }

    /// Render the canonical default file.
    pub fn render(&self) -> String {
        let remote_url =
            toml_edit::Value::from(self.remote_url.as_deref().unwrap_or("")).to_string();
        let remote_token_env =
            toml_edit::Value::from(self.remote_token_env.as_deref().unwrap_or("")).to_string();
        let npm_default_url =
            toml_edit::Value::from(self.registry_npm.default_url.as_str()).to_string();
        let npm_allowed_hosts = string_array(&self.registry_npm.allowed_hosts);
        let env_allowlist = string_array(&self.test.env_allowlist);
        let job_memory_lines = if self.job_memory_source == JobMemorySource::User {
            format!(
                "mem_bytes = {}\nmem_per_job = {}\n",
                self.mem_bytes, self.mem_per_job
            )
        } else {
            "# mem_bytes and mem_per_job are unset: one job per 2 GiB of memory, at least 1 (4 if memory is unknown)\n"
                .to_string()
        };
        let gc_budget_line = if self.gc_budget_source == GcBudgetSource::User {
            format!("budget_bytes = {}\n", self.gc_budget_bytes)
        } else {
            "# budget_bytes is unset: 20% of the disk, at least 20 GiB, at most 120 GiB\n"
                .to_string()
        };
        let test_sandbox_line = match self.test.sandbox {
            Some(mode) => format!("sandbox = \"{}\"\n", mode.as_str()),
            None => "# sandbox is unset: the default of the installed version, see `xqua doctor`\n"
                .to_string(),
        };
        let test_network_line = match self.test.network {
            Some(allowed) => format!("network = {allowed}\n"),
            None => String::new(),
        };
        let filter_prune_line = if self.test.filter_prune {
            "# filter_prune is unset: true\n"
        } else {
            "filter_prune = false\n"
        };
        let flake_retries_line = match self.test.flake_retries {
            Some(n) => format!("flake_retries = {n}\n"),
            None => String::new(),
        };
        let js_package_manager_line = match self.js.package_manager.as_deref() {
            Some(pm) => format!("package_manager = {}\n", toml_edit::Value::from(pm)),
            None => String::new(),
        };
        let pypi_default_url =
            toml_edit::Value::from(self.registry_pypi.default_url.as_str()).to_string();
        let pypi_allowed_hosts = string_array(&self.registry_pypi.allowed_hosts);
        let python_lines = render_python_config(&self.python);
        let go_default_url =
            toml_edit::Value::from(self.registry_go.default_url.as_str()).to_string();
        let go_allowed_hosts = string_array(&self.registry_go.allowed_hosts);
        let go_lines = render_go_config(&self.go);
        let watch_section = render_watch_section(&self.watch);
        format!(
            "[jobs]\ncpu = {}\n{}output_bytes = {}\n\n\
             [gc]\n{}grace_secs = {}\n\n\
             [daemon]\nenabled = {}\nidle_timeout_secs = {}\n\n\
             [registry]\noffline = {}\nindex_ttl_secs = {}\nconfig_ttl_secs = {}\n\
             connect_timeout_secs = {}\nread_timeout_secs = {}\nrequest_timeout_secs = {}\n\
             retries = {}\nmax_crate_bytes = {}\nmax_index_bytes = {}\n\n\
             [registry.npm]\ndefault_url = {}\nallowed_hosts = {}\nmetadata_ttl_secs = {}\n\n\
             [registry.pypi]\ndefault_url = {}\nallowed_hosts = {}\n\n\
             [registry.go]\ndefault_url = {}\nallowed_hosts = {}\n\n\
             [build]\ndir_budget_bytes = {}\nengine_dir_budget_bytes = {}\n\
             joint_dir_budget_bytes = {}\nvendor_budget_bytes = {}\n\
             target_budget_bytes = {}\nlow_disk_bytes = {}\n\
             shared_budget_bytes = {}\nshared_claim_wait_secs = {}\n\
             shared_gc_wait_secs = {}\nshared_gc_busy_skips = {}\n\
             shared_gc_interval_secs = {}\n\
             sandbox = \"{}\"\n\
             read_patch = \"{}\"\n\
             incremental = \"{}\"\n\
             dev_codegen = \"{}\"\n\
             link_splice = \"{}\"\n\n\
             [intel]\nbudget_bytes = {}\nmax_commits = {}\n\
             max_file_bytes = {}\nmax_files = {}\n\n\
             [remote]\nurl = {}\nmode = \"{}\"\ntoken_env = {}\n\
             allow_insecure_http = {}\nconnect_timeout_secs = {}\n\
             read_timeout_secs = {}\nrequest_timeout_secs = {}\n\
             retries = {}\nmax_blob_bytes = {}\nmax_concurrency = {}\n\
             s3_path_style = {}\n\n\
             [test]\ncache = \"{}\"\n{}confinement = \"{}\"\nenv_isolation = \"{}\"\n\
             env_allowlist = {}\n{}strict_ro_workspace = {}\n\
             {}flake_detect = \"{}\"\n{}\
             quarantine_threshold = {}\nquarantine_ttl_secs = {}\n\
             quarantine_mode = \"{}\"\n\n\
             [prove]\nsandbox = \"{}\"\nread_patch = \"{}\"\n\
             fuzz_max_runs = {}\nfuzz_timeout_ms = {}\n\n\
             [js]\n{}\
             [python]\n{}\n\
             [go]\n{}\n{}",
            self.jobs_cpu,
            job_memory_lines,
            self.output_bytes,
            gc_budget_line,
            self.gc_grace_secs,
            self.daemon_enabled,
            self.daemon_idle_timeout_secs,
            self.registry_offline,
            self.registry_index_ttl_secs,
            self.registry_config_ttl_secs,
            self.registry_connect_timeout_secs,
            self.registry_read_timeout_secs,
            self.registry_request_timeout_secs,
            self.registry_retries,
            self.registry_max_crate_bytes,
            self.registry_max_index_bytes,
            npm_default_url,
            npm_allowed_hosts,
            self.registry_npm.metadata_ttl_secs,
            pypi_default_url,
            pypi_allowed_hosts,
            go_default_url,
            go_allowed_hosts,
            self.build_dir_budget_bytes,
            self.build_engine_dir_budget_bytes,
            self.build_joint_dir_budget_bytes,
            self.build_vendor_budget_bytes,
            self.build_target_budget_bytes,
            self.build_low_disk_bytes,
            self.build_shared_budget_bytes,
            self.build_shared_claim_wait_secs,
            self.build_shared_gc_wait_secs,
            self.build_shared_gc_busy_skips,
            self.build_shared_gc_interval_secs,
            self.build_sandbox.as_str(),
            self.build_read_patch.as_str(),
            self.build_incremental.as_str(),
            self.build_dev_codegen.as_str(),
            self.build_link_splice.as_str(),
            self.intel_budget_bytes,
            self.intel_max_commits,
            self.intel_max_file_bytes,
            self.intel_max_files,
            remote_url,
            self.remote_mode.as_str(),
            remote_token_env,
            self.remote_allow_insecure_http,
            self.remote_connect_timeout_secs,
            self.remote_read_timeout_secs,
            self.remote_request_timeout_secs,
            self.remote_retries,
            self.remote_max_blob_bytes,
            self.remote_max_concurrency,
            self.remote_s3_path_style,
            self.test.cache.as_str(),
            test_sandbox_line,
            self.test.confinement.as_str(),
            self.test.env_isolation.as_str(),
            env_allowlist,
            test_network_line,
            self.test.strict_ro_workspace,
            filter_prune_line,
            self.test.flake_detect.as_str(),
            flake_retries_line,
            self.test.quarantine_threshold,
            self.test.quarantine_ttl_secs,
            self.test.quarantine_mode.as_str(),
            self.prove.sandbox.as_str(),
            self.prove.read_patch.as_str(),
            self.prove.fuzz_max_runs,
            self.prove.fuzz_timeout_ms,
            js_package_manager_line,
            python_lines,
            go_lines,
            watch_section,
        )
    }
}

fn string_array(items: &[String]) -> String {
    let mut array = toml_edit::Array::new();
    for item in items {
        array.push(item.as_str());
    }
    toml_edit::Value::Array(array).to_string()
}

fn parse_npm_registry_config(
    table: &Table,
    defaults: &NpmRegistryConfig,
    warnings: &mut Vec<String>,
) -> Result<NpmRegistryConfig> {
    let default_url = match table.get("default_url") {
        None => defaults.default_url.clone(),
        Some(item) => {
            let text = item.as_str().ok_or_else(|| {
                Error::operational("config.type", "default_url must be a non-empty string")
            })?;
            if text.trim().is_empty() {
                return Err(Error::operational(
                    "config.type",
                    "default_url must be a non-empty string",
                ));
            }
            text.to_string()
        }
    };
    let allowed_hosts = match table.get("allowed_hosts") {
        None => defaults.allowed_hosts.clone(),
        Some(item) => {
            let array = item.as_array().ok_or_else(|| {
                Error::operational("config.type", "allowed_hosts must be an array of strings")
            })?;
            let mut out = Vec::with_capacity(array.len());
            for value in array.iter() {
                let host = value.as_str().ok_or_else(|| {
                    Error::operational("config.type", "allowed_hosts must contain only strings")
                })?;
                if host.trim().is_empty() {
                    return Err(Error::operational(
                        "config.type",
                        "allowed_hosts entries must not be empty",
                    ));
                }
                out.push(host.to_string());
            }
            out
        }
    };
    let metadata_ttl_secs = u64_field(
        table,
        "metadata_ttl_secs",
        defaults.metadata_ttl_secs,
        warnings,
    )?;
    unknown_keys(
        table,
        &["default_url", "allowed_hosts", "metadata_ttl_secs"],
        "registry.npm",
        warnings,
    );
    Ok(NpmRegistryConfig {
        default_url,
        allowed_hosts,
        metadata_ttl_secs,
    })
}

fn parse_js_config(table: &Table, warnings: &mut Vec<String>) -> Result<JsConfig> {
    let package_manager = optional_non_empty_str_field(table, "package_manager")?;
    unknown_keys(table, &["package_manager"], "js", warnings);
    Ok(JsConfig { package_manager })
}

fn parse_pypi_registry_config(
    table: &Table,
    defaults: &PypiRegistryConfig,
    warnings: &mut Vec<String>,
) -> Result<PypiRegistryConfig> {
    let default_url = match table.get("default_url") {
        None => defaults.default_url.clone(),
        Some(item) => {
            let text = item.as_str().ok_or_else(|| {
                Error::operational("config.type", "default_url must be a non-empty string")
            })?;
            if text.trim().is_empty() {
                return Err(Error::operational(
                    "config.type",
                    "default_url must be a non-empty string",
                ));
            }
            text.to_string()
        }
    };
    let allowed_hosts = match table.get("allowed_hosts") {
        None => defaults.allowed_hosts.clone(),
        Some(item) => {
            let array = item.as_array().ok_or_else(|| {
                Error::operational("config.type", "allowed_hosts must be an array of strings")
            })?;
            let mut out = Vec::with_capacity(array.len());
            for value in array.iter() {
                let host = value.as_str().ok_or_else(|| {
                    Error::operational("config.type", "allowed_hosts must contain only strings")
                })?;
                if host.trim().is_empty() {
                    return Err(Error::operational(
                        "config.type",
                        "allowed_hosts entries must not be empty",
                    ));
                }
                out.push(host.to_string());
            }
            out
        }
    };
    unknown_keys(
        table,
        &["default_url", "allowed_hosts"],
        "registry.pypi",
        warnings,
    );
    Ok(PypiRegistryConfig {
        default_url,
        allowed_hosts,
    })
}

fn parse_python_config(table: &Table, warnings: &mut Vec<String>) -> Result<PythonConfig> {
    let package_manager = optional_enum(table, "package_manager", &["uv", "pip"])?;
    let projects = match table.get("projects") {
        None => Vec::new(),
        Some(item) => {
            let array = item.as_array().ok_or_else(|| {
                Error::operational("config.type", "projects must be an array of strings")
            })?;
            let mut out = Vec::with_capacity(array.len());
            for value in array.iter() {
                let project = value.as_str().ok_or_else(|| {
                    Error::operational("config.type", "projects must contain only strings")
                })?;
                if !is_safe_repo_rel(project) {
                    return Err(Error::operational(
                        "config.type",
                        format!("projects entry {project:?} must be a safe repo-relative path"),
                    ));
                }
                out.push(project.to_string());
            }
            out
        }
    };
    let typechecker = optional_enum(
        table,
        "typechecker",
        &["auto", "pyright", "ty", "mypy", "off"],
    )?;
    let test_runner = optional_enum(table, "test_runner", &["auto", "pytest", "unittest"])?;
    let linter = optional_enum(table, "linter", &["auto", "ruff"])?;
    let formatter = optional_enum(table, "formatter", &["auto", "ruff"])?;
    unknown_keys(
        table,
        &[
            "package_manager",
            "projects",
            "typechecker",
            "test_runner",
            "linter",
            "formatter",
        ],
        "python",
        warnings,
    );
    Ok(PythonConfig {
        package_manager,
        projects,
        typechecker,
        test_runner,
        linter,
        formatter,
    })
}

fn optional_enum(table: &Table, key: &str, allowed: &[&str]) -> Result<Option<String>> {
    let Some(value) = optional_non_empty_str_field(table, key)? else {
        return Ok(None);
    };
    if !allowed.contains(&value.as_str()) {
        return Err(Error::operational(
            "config.type",
            format!("{key} must be one of {}", allowed.join(", ")),
        ));
    }
    Ok(Some(value))
}

fn is_safe_repo_rel(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') {
        return false;
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        return false;
    }
    !path
        .split(['/', '\\'])
        .any(|part| part.is_empty() || part == "..")
}

fn render_python_config(python: &PythonConfig) -> String {
    let mut out = String::new();
    if let Some(pm) = python.package_manager.as_deref() {
        out.push_str(&format!(
            "package_manager = {}\n",
            toml_edit::Value::from(pm)
        ));
    }
    if !python.projects.is_empty() {
        out.push_str(&format!("projects = {}\n", string_array(&python.projects)));
    }
    for (key, value) in [
        ("typechecker", python.typechecker.as_deref()),
        ("test_runner", python.test_runner.as_deref()),
        ("linter", python.linter.as_deref()),
        ("formatter", python.formatter.as_deref()),
    ] {
        if let Some(value) = value {
            out.push_str(&format!("{key} = {}\n", toml_edit::Value::from(value)));
        }
    }
    out
}

fn parse_go_registry_config(
    table: &Table,
    defaults: &GoRegistryConfig,
    warnings: &mut Vec<String>,
) -> Result<GoRegistryConfig> {
    let start = warnings.len();
    let parsed = parse_pypi_registry_config(
        table,
        &PypiRegistryConfig {
            default_url: defaults.default_url.clone(),
            allowed_hosts: defaults.allowed_hosts.clone(),
        },
        warnings,
    )?;
    for warning in &mut warnings[start..] {
        *warning = warning.replace("[registry.pypi]", "[registry.go]");
    }
    Ok(GoRegistryConfig {
        default_url: parsed.default_url,
        allowed_hosts: parsed.allowed_hosts,
    })
}

fn parse_go_config(table: &Table, warnings: &mut Vec<String>) -> Result<GoConfig> {
    let cgo = bool_field(table, "cgo", false, warnings)?;
    let race = bool_field(table, "race", false, warnings)?;
    if race && !cgo {
        return Err(Error::operational(
            "config.type",
            "[go].race = true requires [go].cgo = true",
        ));
    }
    unknown_keys(table, &["cgo", "race"], "go", warnings);
    Ok(GoConfig { cgo, race })
}

fn render_go_config(go: &GoConfig) -> String {
    let mut out = String::new();
    if go.cgo {
        out.push_str("cgo = true\n");
    }
    if go.race {
        out.push_str("race = true\n");
    }
    out
}

fn render_watch_section(watch: &WatchConfig) -> String {
    if *watch == WatchConfig::default() {
        return String::new();
    }
    format!(
        "[watch]\nenabled = {}\nmax_roots = {}\nmax_dirs_per_root = {}\n\
         hash_cache_bytes = {}\nhash_cache_max_entries = {}\n",
        watch.enabled,
        watch.max_roots,
        watch.max_dirs_per_root,
        watch.hash_cache_bytes,
        watch.hash_cache_max_entries,
    )
}

fn parse_watch_config(
    table: &Table,
    defaults: &WatchConfig,
    warnings: &mut Vec<String>,
) -> Result<WatchConfig> {
    let cfg = WatchConfig {
        enabled: bool_field(table, "enabled", defaults.enabled, warnings)?,
        max_roots: u32_field(table, "max_roots", defaults.max_roots, warnings)?,
        max_dirs_per_root: u32_field(
            table,
            "max_dirs_per_root",
            defaults.max_dirs_per_root,
            warnings,
        )?,
        hash_cache_bytes: u64_field(
            table,
            "hash_cache_bytes",
            defaults.hash_cache_bytes,
            warnings,
        )?,
        hash_cache_max_entries: u32_field(
            table,
            "hash_cache_max_entries",
            defaults.hash_cache_max_entries,
            warnings,
        )?,
    };
    cfg.validate()?;
    unknown_keys(
        table,
        &[
            "enabled",
            "max_roots",
            "max_dirs_per_root",
            "hash_cache_bytes",
            "hash_cache_max_entries",
        ],
        "watch",
        warnings,
    );
    Ok(cfg)
}

fn parse_test_config(
    table: &Table,
    defaults: &TestConfig,
    warnings: &mut Vec<String>,
) -> Result<TestConfig> {
    let cache = enum_field(
        table,
        "cache",
        defaults.cache,
        TestCacheMode::parse,
        "auto, require, or off",
    )?;
    let mut sandbox = enum_field(
        table,
        "sandbox",
        defaults.sandbox,
        |text| TestSandboxMode::parse(text).map(Some),
        "trace, auto, require, or off",
    )?;
    let confinement = enum_field(
        table,
        "confinement",
        defaults.confinement,
        TestConfinementMode::parse,
        "auto, package, or workspace",
    )?;
    let env_isolation = enum_field(
        table,
        "env_isolation",
        defaults.env_isolation,
        TestEnvIsolation::parse,
        "fingerprint, strict, or inherit",
    )?;
    let env_allowlist = test_env_allowlist_field(table, "env_allowlist")?;
    let mut network = match table.contains_key("network") {
        true => Some(bool_field(table, "network", false, warnings)?),
        false => defaults.network,
    };
    let generated_posture = sandbox == Some(TestSandboxMode::Trace)
        && network == Some(false)
        && GENERATED_TEST_KEYS
            .iter()
            .all(|key| table.contains_key(key));
    if generated_posture {
        (sandbox, network) = (None, None);
    }
    let strict_ro_workspace = bool_field(
        table,
        "strict_ro_workspace",
        defaults.strict_ro_workspace,
        warnings,
    )?;
    let filter_prune = bool_field(table, "filter_prune", defaults.filter_prune, warnings)?;
    let flake_detect = enum_field(
        table,
        "flake_detect",
        defaults.flake_detect,
        FlakeDetectMode::parse,
        "off, on, or quarantine",
    )?;
    let flake_retries = match table.get("flake_retries") {
        None => None,
        Some(item) => {
            let n = item
                .as_integer()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&v| v <= MAX_FLAKE_RETRIES)
                .ok_or_else(|| {
                    Error::operational(
                        "config.type",
                        format!(
                            "flake_retries must be an integer between 0 and {MAX_FLAKE_RETRIES}"
                        ),
                    )
                })?;
            Some(n)
        }
    };
    let quarantine_threshold = match table.get("quarantine_threshold") {
        None => defaults.quarantine_threshold,
        Some(item) => item
            .as_integer()
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| (MIN_QUARANTINE_THRESHOLD..=MAX_QUARANTINE_THRESHOLD).contains(&v))
            .ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!(
                        "quarantine_threshold must be an integer between {MIN_QUARANTINE_THRESHOLD} and {MAX_QUARANTINE_THRESHOLD}"
                    ),
                )
            })?,
    };
    let quarantine_ttl_secs = match table.get("quarantine_ttl_secs") {
        None => defaults.quarantine_ttl_secs,
        Some(item) => item
            .as_integer()
            .and_then(|v| u64::try_from(v).ok())
            .filter(|&v| v <= MAX_QUARANTINE_TTL_SECS)
            .ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!(
                        "quarantine_ttl_secs must be an integer between 0 and {MAX_QUARANTINE_TTL_SECS}"
                    ),
                )
            })?,
    };
    let quarantine_mode = enum_field(
        table,
        "quarantine_mode",
        defaults.quarantine_mode,
        QuarantineMode::parse,
        "strict or warn",
    )?;
    unknown_keys(
        table,
        &[
            "cache",
            "sandbox",
            "confinement",
            "env_isolation",
            "env_allowlist",
            "network",
            "strict_ro_workspace",
            "filter_prune",
            "flake_detect",
            "flake_retries",
            "quarantine_threshold",
            "quarantine_ttl_secs",
            "quarantine_mode",
        ],
        "test",
        warnings,
    );
    Ok(TestConfig {
        cache,
        sandbox,
        confinement,
        env_isolation,
        env_allowlist,
        network,
        generated_posture,
        repo: RepoPosture::default(),
        strict_ro_workspace,
        filter_prune,
        flake_detect,
        flake_retries,
        quarantine_threshold,
        quarantine_ttl_secs,
        quarantine_mode,
    })
}

fn parse_prove_config(
    table: &Table,
    defaults: &ProveConfig,
    warnings: &mut Vec<String>,
) -> Result<ProveConfig> {
    let sandbox = mode_field(table, "sandbox", defaults.sandbox, SandboxMode::parse)?;
    let read_patch = mode_field(
        table,
        "read_patch",
        defaults.read_patch,
        ReadPatchMode::parse,
    )?;
    let fuzz_max_runs = match table.get("fuzz_max_runs") {
        None => defaults.fuzz_max_runs,
        Some(item) => item
            .as_integer()
            .and_then(|v| u64::try_from(v).ok())
            .filter(|&v| (MIN_PROVE_FUZZ_MAX_RUNS..=MAX_PROVE_FUZZ_MAX_RUNS).contains(&v))
            .ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!(
                        "fuzz_max_runs must be an integer between {MIN_PROVE_FUZZ_MAX_RUNS} and {MAX_PROVE_FUZZ_MAX_RUNS}"
                    ),
                )
            })?,
    };
    let fuzz_timeout_ms = match table.get("fuzz_timeout_ms") {
        None => defaults.fuzz_timeout_ms,
        Some(item) => item
            .as_integer()
            .and_then(|v| u64::try_from(v).ok())
            .filter(|&v| (MIN_PROVE_FUZZ_TIMEOUT_MS..=MAX_PROVE_FUZZ_TIMEOUT_MS).contains(&v))
            .ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!(
                        "fuzz_timeout_ms must be an integer between {MIN_PROVE_FUZZ_TIMEOUT_MS} and {MAX_PROVE_FUZZ_TIMEOUT_MS}"
                    ),
                )
            })?,
    };
    unknown_keys(
        table,
        &["sandbox", "read_patch", "fuzz_max_runs", "fuzz_timeout_ms"],
        "prove",
        warnings,
    );
    Ok(ProveConfig {
        sandbox,
        read_patch,
        fuzz_max_runs,
        fuzz_timeout_ms,
    })
}

fn enum_field<T>(
    table: &Table,
    key: &str,
    default: T,
    parse: fn(&str) -> Option<T>,
    expected: &str,
) -> Result<T> {
    match table.get(key) {
        None => Ok(default),
        Some(item) => {
            let text = item.as_str().ok_or_else(|| {
                Error::operational("config.type", format!("{key} must be {expected}"))
            })?;
            parse(text).ok_or_else(|| {
                Error::operational("config.type", format!("{key} must be {expected}"))
            })
        }
    }
}

fn test_env_allowlist_field(table: &Table, key: &str) -> Result<Vec<String>> {
    let Some(item) = table.get(key) else {
        return Ok(Vec::new());
    };
    let array = item.as_array().ok_or_else(|| {
        Error::operational("config.type", format!("{key} must be an array of strings"))
    })?;
    let mut out = Vec::with_capacity(array.len());
    for value in array.iter() {
        let s = value.as_str().ok_or_else(|| {
            Error::operational("config.type", format!("{key} must contain only strings"))
        })?;
        if let Some(reason) = invalid_test_env_allowlist_reason(s) {
            return Err(Error::operational(
                "config.invalid_test_env_allowlist",
                reason,
            ));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn subtable<'a>(
    parent: &'a Table,
    name: &str,
    prefix: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<&'a Table>> {
    match parent.get(name) {
        None => Ok(None),
        Some(item) => match item.as_table() {
            Some(table) => Ok(Some(table)),
            None => {
                warnings.push(format!("[{prefix}.{name}] is not a table"));
                Err(Error::operational(
                    "config.type",
                    format!("[{prefix}.{name}] must be a table"),
                ))
            }
        },
    }
}

fn table<'a>(
    doc: &'a DocumentMut,
    name: &str,
    warnings: &mut Vec<String>,
) -> Result<Option<&'a Table>> {
    match doc.get(name) {
        None => Ok(None),
        Some(item) => match item.as_table() {
            Some(table) => Ok(Some(table)),
            None => {
                warnings.push(format!("[{name}] is not a table"));
                Err(Error::operational(
                    "config.type",
                    format!("[{name}] must be a table"),
                ))
            }
        },
    }
}

fn u64_field(table: &Table, name: &str, default: u64, _warnings: &mut [String]) -> Result<u64> {
    match table.get(name) {
        None => Ok(default),
        Some(item) => item
            .as_integer()
            .and_then(|n| u64::try_from(n).ok())
            .ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!("{name} must be a non-negative integer"),
                )
            }),
    }
}

fn u32_field(table: &Table, name: &str, default: u32, _warnings: &mut [String]) -> Result<u32> {
    match table.get(name) {
        None => Ok(default),
        Some(item) => item
            .as_integer()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!("{name} must be a non-negative 32-bit integer"),
                )
            }),
    }
}

fn bool_field(table: &Table, name: &str, default: bool, _warnings: &mut [String]) -> Result<bool> {
    match table.get(name) {
        None => Ok(default),
        Some(item) => item
            .as_bool()
            .ok_or_else(|| Error::operational("config.type", format!("{name} must be a boolean"))),
    }
}

fn mode_field<T>(table: &Table, key: &str, default: T, parse: fn(&str) -> Option<T>) -> Result<T> {
    match table.get(key) {
        None => Ok(default),
        Some(item) => {
            let text = item.as_str().ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!("{key} must be auto, require, or off"),
                )
            })?;
            parse(text).ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!("{key} must be auto, require, or off"),
                )
            })
        }
    }
}

fn incremental_field(table: &Table) -> Result<IncrementalMode> {
    let Some(item) = table.get("incremental") else {
        return Ok(IncrementalMode::default());
    };
    let mode = item.as_str().and_then(IncrementalMode::parse);
    mode.ok_or_else(|| Error::operational("config.type", "incremental must be off or auto"))
}

fn dev_codegen_field(table: &Table) -> Result<DevCodegen> {
    let Some(item) = table.get("dev_codegen") else {
        return Ok(DevCodegen::default());
    };
    let mode = item.as_str().and_then(DevCodegen::parse);
    mode.ok_or_else(|| Error::operational("config.type", "dev_codegen must be llvm or cranelift"))
}

fn link_splice_field(table: &Table) -> Result<LinkSplice> {
    let Some(item) = table.get("link_splice") else {
        return Ok(LinkSplice::default());
    };
    let mode = item.as_str().and_then(LinkSplice::parse);
    mode.ok_or_else(|| {
        Error::operational("config.type", "link_splice must be off, auto, or require")
    })
}

fn remote_mode_field(table: &Table, key: &str, default: RemoteMode) -> Result<RemoteMode> {
    match table.get(key) {
        None => Ok(default),
        Some(item) => {
            let text = item.as_str().ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!("{key} must be off, read, or read-write"),
                )
            })?;
            RemoteMode::parse(text).ok_or_else(|| {
                Error::operational(
                    "config.type",
                    format!("{key} must be off, read, or read-write"),
                )
            })
        }
    }
}

fn optional_non_empty_str_field(table: &Table, key: &str) -> Result<Option<String>> {
    match table.get(key) {
        None => Ok(None),
        Some(item) => {
            let text = item.as_str().ok_or_else(|| {
                Error::operational("config.type", format!("{key} must be a string"))
            })?;
            if text.is_empty() {
                Ok(None)
            } else {
                Ok(Some(text.to_string()))
            }
        }
    }
}

fn is_valid_env_var_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn unknown_keys(table: &Table, known: &[&str], section: &str, warnings: &mut Vec<String>) {
    for (key, _) in table.iter() {
        if !known.contains(&key) {
            warnings.push(format!("unknown config key [{section}] {key}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_home_config_shared_keys() {
        let defaults = Config::default();
        assert_eq!(defaults.build_shared_budget_bytes, 30 * GIB);
        assert_eq!(defaults.build_shared_claim_wait_secs, 120);
        assert_eq!(defaults.build_shared_gc_wait_secs, 30);
        assert_eq!(defaults.build_shared_gc_busy_skips, 3);
        assert_eq!(defaults.build_shared_gc_interval_secs, 3600);
        let (config, warnings) = Config::parse(
            b"[build]\nshared_budget_bytes = 0\nshared_claim_wait_secs = 2\nshared_gc_wait_secs = 5\nshared_gc_busy_skips = 1\n",
        )
        .expect("parse");
        assert!(warnings.is_empty(), "known keys: {warnings:?}");
        assert_eq!(config.build_shared_budget_bytes, 0);
        assert_eq!(config.build_shared_claim_wait_secs, 2);
        assert_eq!(config.build_shared_gc_wait_secs, 5);
        assert_eq!(config.build_shared_gc_busy_skips, 1);
        let (rendered, warnings) = Config::parse(defaults.render().as_bytes()).expect("render");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(rendered, defaults);
        assert!(Config::parse(b"[build]\nshared_budget_bytes = -1\n").is_err());
    }

    #[test]
    fn test_home_config_intel_keys() {
        let defaults = Config::default();
        assert_eq!(defaults.intel_budget_bytes, 512 * 1024 * 1024);
        assert_eq!(defaults.intel_max_commits, 64);
        assert_eq!(defaults.intel_max_file_bytes, 4 * 1024 * 1024);
        assert_eq!(defaults.intel_max_files, 50_000);
        let (config, warnings) = Config::parse(
            b"[intel]\nbudget_bytes = 0\nmax_commits = 2\nmax_file_bytes = 1024\nmax_files = 100\n",
        )
        .expect("parse");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(config.intel_budget_bytes, 0);
        assert_eq!(config.intel_max_commits, 2);
        assert_eq!(config.intel_max_file_bytes, 1024);
        assert_eq!(config.intel_max_files, 100);
        let (rendered, warnings) = Config::parse(defaults.render().as_bytes()).expect("render");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(rendered, defaults);
        assert!(Config::parse(b"[intel]\nbudget_bytes = -1\n").is_err());
        assert!(Config::parse(b"[intel]\nmax_commits = \"two\"\n").is_err());
    }

    #[test]
    fn test_default_gc_budget_scales_with_disk() {
        for (disk, want) in [
            (Some(0), 20 * GIB),
            (Some(50 * GIB), 20 * GIB),
            (Some(100 * GIB), 20 * GIB),
            (Some(150 * GIB), 30 * GIB),
            (Some(600 * GIB), 120 * GIB),
            (Some(8000 * GIB), 120 * GIB),
            (Some(u64::MAX), 120 * GIB),
            (None, 20 * GIB),
        ] {
            assert_eq!(default_gc_budget(disk), want, "{disk:?}");
        }
    }

    #[test]
    fn test_gc_budget_user_value_round_trips_and_default_is_not_written() {
        let rendered = Config::default().render();
        assert!(!rendered.contains("\nbudget_bytes = 21474836480"));
        let (unset, warnings) = Config::parse(rendered.as_bytes()).expect("render");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(unset.gc_budget_source, GcBudgetSource::Default);
        for bytes in [
            0,
            512,
            10_000_000_000,
            10 * GIB - 1,
            10 * GIB + 1,
            500 * GIB,
        ] {
            let text = format!("[gc]\nbudget_bytes = {bytes}\n");
            let (set, _) = Config::parse(text.as_bytes()).expect("parse");
            assert_eq!(set.gc_budget_source, GcBudgetSource::User);
            assert_eq!(set.gc_budget_bytes, bytes);
            assert_eq!(
                Config::parse(set.render().as_bytes()).expect("render").0,
                set
            );
        }
    }

    #[test]
    fn test_generated_job_memory_is_unset() {
        let parse = |jobs: &str| {
            let text = format!("[jobs]\ncpu = 16\n{jobs}");
            let (config, warnings) = Config::parse(text.as_bytes()).expect("parse");
            assert!(warnings.is_empty(), "{warnings:?}");
            assert_eq!(config.jobs_cpu, 16);
            (
                config.job_memory_source,
                config.mem_bytes,
                config.mem_per_job,
            )
        };
        let (gib8, gib2) = (8 * GIB, 2 * GIB);
        for (jobs, want) in [
            ("", (JobMemorySource::Default, gib8, gib2)),
            (
                "mem_bytes = 8589934592\nmem_per_job = 2147483648\n",
                (JobMemorySource::GeneratedDefault, gib8, gib2),
            ),
            // One of the two keys alone, or any other number, is the user's.
            (
                "mem_bytes = 8589934592\n",
                (JobMemorySource::User, gib8, gib2),
            ),
            (
                "mem_per_job = 2147483648\n",
                (JobMemorySource::User, gib8, gib2),
            ),
            (
                "mem_bytes = 8589934593\nmem_per_job = 2147483648\n",
                (JobMemorySource::User, gib8 + 1, gib2),
            ),
            (
                "mem_bytes = 8589934592\nmem_per_job = 1073741824\n",
                (JobMemorySource::User, gib8, GIB),
            ),
        ] {
            assert_eq!(parse(jobs), want, "{jobs}");
        }
    }

    #[test]
    fn test_job_memory_user_value_round_trips_and_default_is_not_written() {
        let rendered = Config::default().render();
        assert!(!rendered.contains("\nmem_bytes"), "{rendered}");
        assert!(!rendered.contains("\nmem_per_job"), "{rendered}");
        let text = b"[jobs]\nmem_bytes = 8589934593\nmem_per_job = 2147483648\n";
        let (set, _) = Config::parse(text).expect("parse");
        assert_eq!(
            Config::parse(set.render().as_bytes()).expect("render").0,
            set
        );
    }

    /// `[test]` tables as the release named by the tag wrote them.
    const WRITTEN_BY_0_5_2: &str = "[test]\ncache = \"auto\"\nsandbox = \"trace\"\n\
         env_isolation = \"fingerprint\"\nenv_allowlist = []\nnetwork = false\n\
         strict_ro_workspace = false\nfilter_prune = true\nflake_detect = \"off\"\n\
         quarantine_threshold = 2\nquarantine_ttl_secs = 604800\nquarantine_mode = \"strict\"\n";
    const WRITTEN_BY_0_10_3: &str = "[test]\ncache = \"auto\"\nsandbox = \"trace\"\n\
         confinement = \"auto\"\nenv_isolation = \"fingerprint\"\nenv_allowlist = []\n\
         network = false\nstrict_ro_workspace = false\nfilter_prune = true\n\
         flake_detect = \"off\"\nquarantine_threshold = 2\nquarantine_ttl_secs = 604800\n\
         quarantine_mode = \"strict\"\n";

    /// `(sandbox, network, generated_posture)` of a config file.
    fn posture(text: &str) -> (Option<TestSandboxMode>, Option<bool>, bool) {
        let (config, warnings) = Config::parse(text.as_bytes()).expect(text);
        assert!(warnings.is_empty(), "{warnings:?}");
        let test = config.test;
        (test.sandbox, test.network, test.generated_posture)
    }

    #[test]
    fn generated_posture_counts_as_unset() {
        // 0.6.0 to 0.9.0 wrote the same table as 0.5.2.
        for text in [WRITTEN_BY_0_5_2, WRITTEN_BY_0_10_3] {
            assert_eq!(posture(text), (None, None, true), "{text}");
        }
    }

    #[test]
    fn edited_cache_line_is_still_generated() {
        let edited = WRITTEN_BY_0_10_3.replace("cache = \"auto\"", "cache = \"off\"");
        assert_ne!(edited, WRITTEN_BY_0_10_3);
        assert_eq!(posture(&edited), (None, None, true));
    }

    #[test]
    fn trace_without_network_line_is_a_choice() {
        let trace = Some(TestSandboxMode::Trace);
        let kept = WRITTEN_BY_0_10_3.replace("network = false\n", "");
        assert_eq!(posture(&kept), (trace, None, false));
        let short = "[test]\nsandbox = \"trace\"\nnetwork = false\n";
        assert_eq!(posture(short), (trace, Some(false), false));
        let open = WRITTEN_BY_0_10_3.replace("network = false", "network = true");
        assert_eq!(posture(&open), (trace, Some(true), false));
        let auto = WRITTEN_BY_0_10_3.replace("\"trace\"", "\"auto\"");
        let want = (Some(TestSandboxMode::Auto), Some(false), false);
        assert_eq!(posture(&auto), want);
    }

    #[test]
    fn new_config_has_no_posture_lines() {
        let rendered = Config::default().render();
        let test = rendered
            .split("[test]\n")
            .nth(1)
            .and_then(|rest| rest.split("\n\n").next())
            .expect("[test]");
        for key in ["sandbox", "network", "filter_prune"] {
            assert!(!test.lines().any(|line| line.starts_with(key)), "{test}");
        }
        assert!(test.contains("# sandbox is unset: the default"), "{test}");
        // Both lines added by hand are a choice, however complete the file is.
        let edited = rendered.replace("[test]\n", "[test]\nsandbox = \"trace\"\nnetwork = false\n");
        let want = (Some(TestSandboxMode::Trace), Some(false), false);
        assert_eq!(posture(&edited), want);
    }

    #[test]
    fn test_effective_budgets_capped_by_gc_budget() {
        // A disk large enough for the maximum: each `[build]` budget applies.
        let mut cfg = Config {
            gc_budget_bytes: default_gc_budget(Some(2000 * GIB)),
            ..Config::default()
        };
        assert_eq!(cfg.effective_engine_dir_budget_bytes(), 50 * GIB);
        assert_eq!(cfg.effective_shared_budget_bytes(), 30 * GIB);
        assert_eq!(cfg.effective_build_dir_budget_bytes(), 100 * GIB);
        assert_eq!(cfg.effective_joint_dir_budget_bytes(), 120 * GIB);
        // Disk size unknown: the minimum caps all four.
        let unknown = Config::default();
        assert_eq!(unknown.effective_engine_dir_budget_bytes(), 20 * GIB);
        assert_eq!(unknown.effective_shared_budget_bytes(), 20 * GIB);
        assert_eq!(unknown.effective_build_dir_budget_bytes(), 20 * GIB);
        assert_eq!(unknown.effective_joint_dir_budget_bytes(), 20 * GIB);

        let (small_gc, _) = Config::parse(b"[gc]\nbudget_bytes = 512\n").expect("parse");
        assert_eq!(small_gc.effective_engine_dir_budget_bytes(), 512);
        assert_eq!(small_gc.effective_shared_budget_bytes(), 512);
        assert_eq!(small_gc.effective_build_dir_budget_bytes(), 512);
        assert_eq!(small_gc.effective_joint_dir_budget_bytes(), 512);

        cfg.build_engine_dir_budget_bytes = 128;
        assert_eq!(cfg.effective_engine_dir_budget_bytes(), 128);
    }

    #[test]
    fn test_home_config_read_patch() {
        let defaults = Config::default();
        assert_eq!(defaults.build_read_patch, ReadPatchMode::Auto);

        for (raw, expected) in [
            ("auto", ReadPatchMode::Auto),
            ("require", ReadPatchMode::Require),
            ("off", ReadPatchMode::Off),
        ] {
            let input = format!("[build]\nread_patch = \"{raw}\"\n");
            let (cfg, warnings) = Config::parse(input.as_bytes()).expect("valid read_patch");
            assert!(warnings.is_empty(), "known key warnings: {warnings:?}");
            assert_eq!(cfg.build_read_patch, expected);

            let (roundtrip, rt_warnings) =
                Config::parse(cfg.render().as_bytes()).expect("render roundtrip");
            assert!(
                rt_warnings.is_empty(),
                "roundtrip warnings: {rt_warnings:?}"
            );
            assert_eq!(roundtrip.build_read_patch, expected);
        }

        let (with_unknown, warnings) =
            Config::parse(b"[build]\nread_patch = \"require\"\nunknown_build_opt = true\n")
                .expect("unknown keys warn rather than fail");
        assert_eq!(with_unknown.build_read_patch, ReadPatchMode::Require);
        assert_eq!(
            warnings,
            vec!["unknown config key [build] unknown_build_opt".to_string()]
        );

        for bad in [
            b"[build]\nread_patch = \"strict\"\n".as_slice(),
            b"[build]\nread_patch = 1\n".as_slice(),
            b"[build]\nread_patch = true\n".as_slice(),
        ] {
            let err = Config::parse(bad).expect_err("invalid read_patch refused");
            assert_eq!(err.code, "config.type");
        }
    }

    #[test]
    fn test_home_config_incremental() {
        let (plain, _) = Config::parse(b"[build]\n").expect("plain");
        assert_eq!(plain.build_incremental, IncrementalMode::Off);
        for (raw, want) in [
            ("off", IncrementalMode::Off),
            ("auto", IncrementalMode::Auto),
        ] {
            let text = format!("[build]\nincremental = \"{raw}\"\n");
            let (config, warnings) = Config::parse(text.as_bytes()).expect("known");
            assert!(warnings.is_empty(), "{warnings:?}");
            assert_eq!(config.build_incremental, want);
            let (again, _) = Config::parse(config.render().as_bytes()).expect("render");
            assert_eq!(again.build_incremental, want);
        }
        for bad in ["\"on\"", "\"require\"", "true", "1"] {
            let text = format!("[build]\nincremental = {bad}\n");
            let error = Config::parse(text.as_bytes()).expect_err(bad);
            assert_eq!(error.code, "config.type");
        }
    }

    #[test]
    fn test_home_config_dev_codegen() {
        let (plain, _) = Config::parse(b"[build]\n").expect("plain");
        assert_eq!(plain.build_dev_codegen, DevCodegen::Llvm);
        for (raw, want) in [
            ("llvm", DevCodegen::Llvm),
            ("cranelift", DevCodegen::Cranelift),
        ] {
            let text = format!("[build]\ndev_codegen = \"{raw}\"\n");
            let (config, warnings) = Config::parse(text.as_bytes()).expect("known");
            assert!(warnings.is_empty(), "{warnings:?}");
            assert_eq!(config.build_dev_codegen, want);
            let (again, _) = Config::parse(config.render().as_bytes()).expect("render");
            assert_eq!(again.build_dev_codegen, want);
        }
        for bad in ["\"gcc\"", "\"miri\"", "true", "1"] {
            let text = format!("[build]\ndev_codegen = {bad}\n");
            let error = Config::parse(text.as_bytes()).expect_err(bad);
            assert_eq!(error.code, "config.type");
        }
    }

    #[test]
    fn test_home_config_daemon_defaults_and_adoption() {
        let defaults = Config::default();
        assert!(defaults.daemon_enabled);
        assert_eq!(
            defaults.daemon_idle_timeout_secs,
            DEFAULT_DAEMON_IDLE_TIMEOUT_SECS
        );
        assert_eq!(defaults.daemon_idle_timeout_secs, 900);

        let (rendered, warnings) = Config::parse(defaults.render().as_bytes()).expect("render");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(rendered, defaults);

        // Legacy config without `idle_timeout_secs` adopts 900 silently.
        let (legacy_daemon, warnings) =
            Config::parse(b"[daemon]\nenabled = false\n").expect("legacy daemon");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!legacy_daemon.daemon_enabled);
        assert_eq!(legacy_daemon.daemon_idle_timeout_secs, 900);

        // Legacy config without `[daemon]` adopts defaults silently.
        let (no_daemon, warnings) =
            Config::parse(b"[gc]\nbudget_bytes = 1024\n").expect("no daemon");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(no_daemon.daemon_enabled);
        assert_eq!(no_daemon.daemon_idle_timeout_secs, 900);

        // `idle_timeout_secs = 0` disables idle exit and round-trips cleanly.
        let (disabled_idle, warnings) =
            Config::parse(b"[daemon]\nenabled = true\nidle_timeout_secs = 0\n").expect("zero idle");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(disabled_idle.daemon_enabled);
        assert_eq!(disabled_idle.daemon_idle_timeout_secs, 0);
        let (roundtrip, rt_warnings) =
            Config::parse(disabled_idle.render().as_bytes()).expect("roundtrip zero");
        assert!(rt_warnings.is_empty(), "{rt_warnings:?}");
        assert_eq!(roundtrip, disabled_idle);

        for bad in [
            b"[daemon]\nidle_timeout_secs = -1\n".as_slice(),
            b"[daemon]\nidle_timeout_secs = \"900\"\n".as_slice(),
            b"[daemon]\nidle_timeout_secs = 1.5\n".as_slice(),
            b"[daemon]\nidle_timeout_secs = true\n".as_slice(),
        ] {
            let err = Config::parse(bad).expect_err("invalid idle_timeout_secs refused");
            assert_eq!(err.code, "config.type");
        }
    }

    #[test]
    fn test_home_config_remote_defaults_roundtrip_and_validation() {
        assert_eq!(RemoteMode::default(), RemoteMode::Off);
        assert_eq!(RemoteMode::Off.as_str(), "off");
        assert_eq!(RemoteMode::ReadOnly.as_str(), "read");
        assert_eq!(RemoteMode::ReadWrite.as_str(), "read-write");
        assert_eq!(RemoteMode::parse("off"), Some(RemoteMode::Off));
        assert_eq!(RemoteMode::parse("read"), Some(RemoteMode::ReadOnly));
        assert_eq!(RemoteMode::parse("read-write"), Some(RemoteMode::ReadWrite));
        assert_eq!(RemoteMode::parse("write"), None);
        assert!(!RemoteMode::Off.can_read());
        assert!(!RemoteMode::Off.can_write());
        assert!(RemoteMode::ReadOnly.can_read());
        assert!(!RemoteMode::ReadOnly.can_write());
        assert!(RemoteMode::ReadWrite.can_read());
        assert!(RemoteMode::ReadWrite.can_write());

        let defaults = Config::default();
        assert_eq!(defaults.remote_url, None);
        assert_eq!(defaults.remote_mode, RemoteMode::Off);
        assert_eq!(defaults.remote_token_env, None);
        assert!(!defaults.remote_allow_insecure_http);
        assert_eq!(defaults.remote_connect_timeout_secs, 10);
        assert_eq!(defaults.remote_read_timeout_secs, 30);
        assert_eq!(defaults.remote_request_timeout_secs, 120);
        assert_eq!(defaults.remote_retries, 3);
        assert_eq!(defaults.remote_max_blob_bytes, 256 * 1024 * 1024);
        assert_eq!(defaults.remote_max_concurrency, 8);
        assert!(!defaults.remote_s3_path_style);

        let (rendered, warnings) = Config::parse(defaults.render().as_bytes()).expect("render");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(rendered, defaults);

        // Legacy v2 config without [remote] parses cleanly with zero warnings.
        let (legacy, warnings) =
            Config::parse(b"[jobs]\ncpu = 2\n[gc]\nbudget_bytes = 2048\n").expect("legacy");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(legacy.remote_mode, RemoteMode::Off);
        assert_eq!(legacy.remote_url, None);
        assert_eq!(legacy.remote_token_env, None);
        assert_eq!(legacy.remote_max_blob_bytes, 256 * 1024 * 1024);

        // Explicit [remote] parses and round-trips cleanly.
        let (configured, warnings) = Config::parse(
            b"[remote]\n\
              url = \"https://cache.example.com/team\"\n\
              mode = \"read-write\"\n\
              token_env = \"_CI_TOKEN_1\"\n\
              allow_insecure_http = true\n\
              connect_timeout_secs = 5\n\
              read_timeout_secs = 15\n\
              request_timeout_secs = 60\n\
              retries = 5\n\
              max_blob_bytes = 1048576\n\
              max_concurrency = 4\n\
              s3_path_style = true\n",
        )
        .expect("configured remote");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            configured.remote_url.as_deref(),
            Some("https://cache.example.com/team")
        );
        assert_eq!(configured.remote_mode, RemoteMode::ReadWrite);
        assert_eq!(configured.remote_token_env.as_deref(), Some("_CI_TOKEN_1"));
        assert!(configured.remote_allow_insecure_http);
        assert_eq!(configured.remote_connect_timeout_secs, 5);
        assert_eq!(configured.remote_read_timeout_secs, 15);
        assert_eq!(configured.remote_request_timeout_secs, 60);
        assert_eq!(configured.remote_retries, 5);
        assert_eq!(configured.remote_max_blob_bytes, 1_048_576);
        assert_eq!(configured.remote_max_concurrency, 4);
        assert!(configured.remote_s3_path_style);

        let (rt, rt_warnings) = Config::parse(configured.render().as_bytes()).expect("roundtrip");
        assert!(rt_warnings.is_empty(), "{rt_warnings:?}");
        assert_eq!(rt, configured);

        // Empty url / token_env normalize to None.
        let (empty_opt, warnings) =
            Config::parse(b"[remote]\nurl = \"\"\nmode = \"read\"\ntoken_env = \"\"\n")
                .expect("empty optional strings");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(empty_opt.remote_url, None);
        assert_eq!(empty_opt.remote_mode, RemoteMode::ReadOnly);
        assert_eq!(empty_opt.remote_token_env, None);

        // Unknown non-secret key warns rather than fails.
        let (_, warnings) = Config::parse(b"[remote]\nfuture_opt = 1\n").expect("unknown warns");
        assert_eq!(
            warnings,
            vec!["unknown config key [remote] future_opt".to_string()]
        );

        // Raw secret keys are refused fail-closed with exit 2.
        for forbidden in ["token", "secret", "password"] {
            let input = format!("[remote]\n{forbidden} = \"raw-secret\"\n");
            let err = Config::parse(input.as_bytes()).expect_err("forbidden key refused");
            assert_eq!(err.code, "config.remote_token_forbidden");
            assert_eq!(err.exit, 2);
        }

        // Valid boundary length for token_env (128 chars).
        let max_env = "A".repeat(128);
        let (max_cfg, warnings) =
            Config::parse(format!("[remote]\ntoken_env = \"{max_env}\"\n").as_bytes())
                .expect("128-char env var");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(max_cfg.remote_token_env.as_deref(), Some(max_env.as_str()));

        // Invalid token_env, mode, and types are refused with config.type.
        let too_long_env = format!("[remote]\ntoken_env = \"{}\"\n", "A".repeat(129));
        for bad in [
            b"[remote]\ntoken_env = \"1BAD\"\n".as_slice(),
            b"[remote]\ntoken_env = \"BAD-VAR\"\n".as_slice(),
            b"[remote]\ntoken_env = \"BAD=VAR\"\n".as_slice(),
            b"[remote]\ntoken_env = \" \"\n".as_slice(),
            b"[remote]\ntoken_env = 42\n".as_slice(),
            too_long_env.as_bytes(),
            b"[remote]\nurl = 42\n".as_slice(),
            b"[remote]\nmode = \"readwrite\"\n".as_slice(),
            b"[remote]\nmode = true\n".as_slice(),
            b"[remote]\nallow_insecure_http = \"yes\"\n".as_slice(),
            b"[remote]\nretries = -1\n".as_slice(),
            b"[remote]\nmax_concurrency = -1\n".as_slice(),
            b"[remote]\ns3_path_style = 1\n".as_slice(),
        ] {
            let err = Config::parse(bad).expect_err("invalid [remote] field refused");
            assert_eq!(err.code, "config.type");
            assert_eq!(err.exit, 2);
        }
    }

    #[test]
    fn test_home_config_test_defaults_roundtrip_and_validation() {
        assert_eq!(TestCacheMode::default(), TestCacheMode::Auto);
        assert_eq!(TestCacheMode::Auto.as_str(), "auto");
        assert_eq!(TestCacheMode::Require.as_str(), "require");
        assert_eq!(TestCacheMode::Off.as_str(), "off");
        assert_eq!(TestCacheMode::parse("auto"), Some(TestCacheMode::Auto));
        assert_eq!(
            TestCacheMode::parse("require"),
            Some(TestCacheMode::Require)
        );
        assert_eq!(TestCacheMode::parse("off"), Some(TestCacheMode::Off));
        assert_eq!(TestCacheMode::parse("strict"), None);

        assert_eq!(TestSandboxMode::default(), TestSandboxMode::Auto);
        assert_eq!(TestSandboxMode::Trace.as_str(), "trace");
        assert_eq!(TestSandboxMode::Auto.as_str(), "auto");
        assert_eq!(TestSandboxMode::Require.as_str(), "require");
        assert_eq!(TestSandboxMode::Off.as_str(), "off");
        assert_eq!(
            TestSandboxMode::parse("trace"),
            Some(TestSandboxMode::Trace)
        );
        assert_eq!(TestSandboxMode::parse("auto"), Some(TestSandboxMode::Auto));
        assert_eq!(
            TestSandboxMode::parse("require"),
            Some(TestSandboxMode::Require)
        );
        assert_eq!(TestSandboxMode::parse("off"), Some(TestSandboxMode::Off));
        assert_eq!(TestSandboxMode::parse("none"), None);

        assert_eq!(TestConfinementMode::default(), TestConfinementMode::Auto);
        assert_eq!(TestConfinementMode::Auto.as_str(), "auto");
        assert_eq!(TestConfinementMode::Package.as_str(), "package");
        assert_eq!(TestConfinementMode::Workspace.as_str(), "workspace");
        assert_eq!(
            TestConfinementMode::parse("auto"),
            Some(TestConfinementMode::Auto)
        );
        assert_eq!(
            TestConfinementMode::parse("package"),
            Some(TestConfinementMode::Package)
        );
        assert_eq!(
            TestConfinementMode::parse("workspace"),
            Some(TestConfinementMode::Workspace)
        );
        assert_eq!(TestConfinementMode::parse("strict"), None);

        assert_eq!(TestEnvIsolation::default(), TestEnvIsolation::Fingerprint);
        assert_eq!(TestEnvIsolation::Fingerprint.as_str(), "fingerprint");
        assert_eq!(TestEnvIsolation::Strict.as_str(), "strict");
        assert_eq!(TestEnvIsolation::Inherit.as_str(), "inherit");
        assert_eq!(
            TestEnvIsolation::parse("fingerprint"),
            Some(TestEnvIsolation::Fingerprint)
        );
        assert_eq!(
            TestEnvIsolation::parse("strict"),
            Some(TestEnvIsolation::Strict)
        );
        assert_eq!(
            TestEnvIsolation::parse("inherit"),
            Some(TestEnvIsolation::Inherit)
        );
        assert_eq!(TestEnvIsolation::parse("off"), None);

        assert_eq!(FlakeDetectMode::default(), FlakeDetectMode::Off);
        assert_eq!(FlakeDetectMode::Off.as_str(), "off");
        assert_eq!(FlakeDetectMode::On.as_str(), "on");
        assert_eq!(FlakeDetectMode::Quarantine.as_str(), "quarantine");
        assert_eq!(FlakeDetectMode::parse("off"), Some(FlakeDetectMode::Off));
        assert_eq!(FlakeDetectMode::parse("on"), Some(FlakeDetectMode::On));
        assert_eq!(
            FlakeDetectMode::parse("quarantine"),
            Some(FlakeDetectMode::Quarantine)
        );
        assert_eq!(FlakeDetectMode::parse("auto"), None);

        assert_eq!(QuarantineMode::default(), QuarantineMode::Strict);
        assert_eq!(QuarantineMode::Strict.as_str(), "strict");
        assert_eq!(QuarantineMode::Warn.as_str(), "warn");
        assert_eq!(
            QuarantineMode::parse("strict"),
            Some(QuarantineMode::Strict)
        );
        assert_eq!(QuarantineMode::parse("warn"), Some(QuarantineMode::Warn));
        assert_eq!(QuarantineMode::parse("off"), None);

        let defaults = Config::default();
        assert_eq!(defaults.test.cache, TestCacheMode::Auto);
        assert_eq!(defaults.test.sandbox, None);
        assert_eq!(defaults.test.confinement, TestConfinementMode::Auto);
        assert_eq!(defaults.test.env_isolation, TestEnvIsolation::Fingerprint);
        assert!(defaults.test.env_allowlist.is_empty());
        assert_eq!(defaults.test.network, None);
        assert!(!defaults.test.strict_ro_workspace);
        assert!(defaults.test.filter_prune);
        assert_eq!(defaults.test.flake_detect, FlakeDetectMode::Off);
        assert_eq!(defaults.test.flake_retries, None);
        assert_eq!(defaults.test.effective_flake_retries(), 0);
        assert_eq!(defaults.test.quarantine_threshold, 2);
        assert_eq!(defaults.test.quarantine_ttl_secs, 604_800);
        assert_eq!(defaults.test.quarantine_mode, QuarantineMode::Strict);

        let mut retries_cfg = defaults.test.clone();
        retries_cfg.flake_detect = FlakeDetectMode::On;
        assert_eq!(retries_cfg.effective_flake_retries(), 2);
        retries_cfg.flake_detect = FlakeDetectMode::Quarantine;
        assert_eq!(retries_cfg.effective_flake_retries(), 2);
        retries_cfg.flake_retries = Some(0);
        assert_eq!(retries_cfg.effective_flake_retries(), 0);
        retries_cfg.flake_retries = Some(5);
        assert_eq!(retries_cfg.effective_flake_retries(), 5);
        retries_cfg.flake_detect = FlakeDetectMode::Off;
        retries_cfg.flake_retries = Some(3);
        assert_eq!(retries_cfg.effective_flake_retries(), 3);

        // Render round-trips cleanly including flake_retries = None.
        let (rendered, warnings) = Config::parse(defaults.render().as_bytes()).expect("render");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(rendered, defaults);

        // Legacy v2 config without [test] adopts cleanly with zero warnings.
        let (legacy, warnings) =
            Config::parse(b"[jobs]\ncpu = 4\n[build]\nread_patch = \"auto\"\n").expect("legacy");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(legacy.test, TestConfig::default());

        // Legacy v2 config with [test] missing confinement adopts Auto with zero warnings.
        let (legacy_test, warnings) =
            Config::parse(b"[test]\ncache = \"auto\"\nsandbox = \"trace\"\n")
                .expect("legacy [test]");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(legacy_test.test.confinement, TestConfinementMode::Auto);

        // Full [test] configuration parses and round-trips cleanly.
        let (configured, warnings) = Config::parse(
            b"[test]\n\
              cache = \"require\"\n\
              sandbox = \"auto\"\n\
              confinement = \"package\"\n\
              env_isolation = \"strict\"\n\
              env_allowlist = [\"MY_VAR\", \"TEST_MODE\"]\n\
              network = true\n\
              strict_ro_workspace = true\n\
              filter_prune = false\n\
              flake_detect = \"quarantine\"\n\
              flake_retries = 0\n\
              quarantine_threshold = 20\n\
              quarantine_ttl_secs = 0\n\
              quarantine_mode = \"warn\"\n",
        )
        .expect("configured test");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(configured.test.cache, TestCacheMode::Require);
        assert_eq!(configured.test.sandbox, Some(TestSandboxMode::Auto));
        assert_eq!(configured.test.confinement, TestConfinementMode::Package);
        assert_eq!(configured.test.env_isolation, TestEnvIsolation::Strict);
        assert_eq!(
            configured.test.env_allowlist,
            vec!["MY_VAR".to_string(), "TEST_MODE".to_string()]
        );
        assert_eq!(configured.test.network, Some(true));
        assert!(configured.test.strict_ro_workspace);
        assert!(!configured.test.filter_prune);
        assert_eq!(configured.test.flake_detect, FlakeDetectMode::Quarantine);
        assert_eq!(configured.test.flake_retries, Some(0));
        assert_eq!(configured.test.effective_flake_retries(), 0);
        assert_eq!(configured.test.quarantine_threshold, 20);
        assert_eq!(configured.test.quarantine_ttl_secs, 0);
        assert_eq!(configured.test.quarantine_mode, QuarantineMode::Warn);

        let (rt, rt_warnings) = Config::parse(configured.render().as_bytes()).expect("roundtrip");
        assert!(rt_warnings.is_empty(), "{rt_warnings:?}");
        assert_eq!(rt, configured);

        let (ws_conf, warnings) =
            Config::parse(b"[test]\nconfinement = \"workspace\"\n").expect("workspace conf");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(ws_conf.test.confinement, TestConfinementMode::Workspace);
        let (ws_rt, ws_rt_warnings) = Config::parse(ws_conf.render().as_bytes()).expect("ws rt");
        assert!(ws_rt_warnings.is_empty(), "{ws_rt_warnings:?}");
        assert_eq!(ws_rt.test.confinement, TestConfinementMode::Workspace);

        // Unknown key in [test] warns without failing.
        let (_, warnings) = Config::parse(b"[test]\nfuture_key = 1\n").expect("unknown warns");
        assert_eq!(
            warnings,
            vec!["unknown config key [test] future_key".to_string()]
        );

        // Reserved or unsafe env_allowlist keys fail with config.invalid_test_env_allowlist (exit 2).
        for bad_env in [
            b"[test]\nenv_allowlist = [\"XQUA_IN_ACTION\"]\n".as_slice(),
            b"[test]\nenv_allowlist = [\"xqua_in_action\"]\n".as_slice(),
            b"[test]\nenv_allowlist = [\"LD_PRELOAD\"]\n".as_slice(),
            b"[test]\nenv_allowlist = [\"DYLD_INSERT_LIBRARIES\"]\n".as_slice(),
            b"[test]\nenv_allowlist = [\"\"]\n".as_slice(),
            b"[test]\nenv_allowlist = [\"FOO=BAR\"]\n".as_slice(),
            b"[test]\nenv_allowlist = [\"A\\u0000B\"]\n".as_slice(),
        ] {
            let err = Config::parse(bad_env).expect_err("unsafe allowlist rejected");
            assert_eq!(err.code, "config.invalid_test_env_allowlist");
            assert_eq!(err.exit, 2);
        }

        // Invalid types, variants, and bounds fail with config.type (exit 2).
        for bad in [
            b"[test]\ncache = \"trace\"\n".as_slice(),
            b"[test]\ncache = 1\n".as_slice(),
            b"[test]\nsandbox = \"strict\"\n".as_slice(),
            b"[test]\nsandbox = false\n".as_slice(),
            b"[test]\nconfinement = \"global\"\n".as_slice(),
            b"[test]\nconfinement = true\n".as_slice(),
            b"[test]\nenv_isolation = \"off\"\n".as_slice(),
            b"[test]\nenv_allowlist = \"FOO\"\n".as_slice(),
            b"[test]\nenv_allowlist = [123]\n".as_slice(),
            b"[test]\nnetwork = \"false\"\n".as_slice(),
            b"[test]\nstrict_ro_workspace = 1\n".as_slice(),
            b"[test]\nfilter_prune = \"yes\"\n".as_slice(),
            b"[test]\nflake_detect = \"warn\"\n".as_slice(),
            b"[test]\nflake_retries = -1\n".as_slice(),
            b"[test]\nflake_retries = 6\n".as_slice(),
            b"[test]\nflake_retries = \"2\"\n".as_slice(),
            b"[test]\nquarantine_threshold = 0\n".as_slice(),
            b"[test]\nquarantine_threshold = 21\n".as_slice(),
            b"[test]\nquarantine_threshold = true\n".as_slice(),
            b"[test]\nquarantine_ttl_secs = -1\n".as_slice(),
            b"[test]\nquarantine_ttl_secs = 31536001\n".as_slice(),
            b"[test]\nquarantine_mode = \"ignore\"\n".as_slice(),
        ] {
            let err = Config::parse(bad).expect_err("invalid [test] field refused");
            assert_eq!(err.code, "config.type");
            assert_eq!(err.exit, 2);
        }
    }

    #[test]
    fn test_home_config_prove_defaults_roundtrip_and_validation() {
        let defaults = Config::default();
        assert_eq!(defaults.prove.sandbox, SandboxMode::Auto);
        assert_eq!(defaults.prove.read_patch, ReadPatchMode::Auto);
        assert_eq!(defaults.prove.fuzz_max_runs, 10_000);
        assert_eq!(defaults.prove.fuzz_timeout_ms, 5_000);

        let (rendered, warnings) = Config::parse(defaults.render().as_bytes()).expect("render");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(rendered, defaults);

        // Legacy v2 config without [prove] parses cleanly with zero warnings.
        let (legacy, warnings) =
            Config::parse(b"[jobs]\ncpu = 4\n[build]\nread_patch = \"auto\"\n").expect("legacy");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(legacy.prove, ProveConfig::default());

        // Boundary and explicit values parse and round-trip cleanly.
        let (configured, warnings) = Config::parse(
            b"[prove]\n\
              sandbox = \"require\"\n\
              read_patch = \"off\"\n\
              fuzz_max_runs = 1\n\
              fuzz_timeout_ms = 3600000\n",
        )
        .expect("configured prove");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(configured.prove.sandbox, SandboxMode::Require);
        assert_eq!(configured.prove.read_patch, ReadPatchMode::Off);
        assert_eq!(configured.prove.fuzz_max_runs, 1);
        assert_eq!(configured.prove.fuzz_timeout_ms, 3_600_000);

        let (rt, rt_warnings) = Config::parse(configured.render().as_bytes()).expect("roundtrip");
        assert!(rt_warnings.is_empty(), "{rt_warnings:?}");
        assert_eq!(rt, configured);

        let (max_cfg, warnings) = Config::parse(
            b"[prove]\nsandbox = \"off\"\nread_patch = \"require\"\nfuzz_max_runs = 10000000\nfuzz_timeout_ms = 100\n",
        )
        .expect("max/min bounds");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(max_cfg.prove.sandbox, SandboxMode::Off);
        assert_eq!(max_cfg.prove.read_patch, ReadPatchMode::Require);
        assert_eq!(max_cfg.prove.fuzz_max_runs, 10_000_000);
        assert_eq!(max_cfg.prove.fuzz_timeout_ms, 100);

        // Unknown key in [prove] warns rather than fails.
        let (_, warnings) = Config::parse(b"[prove]\nfuture_opt = 1\n").expect("unknown warns");
        assert_eq!(
            warnings,
            vec!["unknown config key [prove] future_opt".to_string()]
        );

        // Invalid types, variants, and out-of-range integers fail with config.type (exit 2).
        for bad in [
            b"[prove]\nsandbox = \"trace\"\n".as_slice(),
            b"[prove]\nsandbox = 1\n".as_slice(),
            b"[prove]\nread_patch = \"strict\"\n".as_slice(),
            b"[prove]\nread_patch = false\n".as_slice(),
            b"[prove]\nfuzz_max_runs = 0\n".as_slice(),
            b"[prove]\nfuzz_max_runs = -1\n".as_slice(),
            b"[prove]\nfuzz_max_runs = 10000001\n".as_slice(),
            b"[prove]\nfuzz_max_runs = \"100\"\n".as_slice(),
            b"[prove]\nfuzz_timeout_ms = 99\n".as_slice(),
            b"[prove]\nfuzz_timeout_ms = -5\n".as_slice(),
            b"[prove]\nfuzz_timeout_ms = 3600001\n".as_slice(),
            b"[prove]\nfuzz_timeout_ms = 1.5\n".as_slice(),
        ] {
            let err = Config::parse(bad).expect_err("invalid [prove] field refused");
            assert_eq!(err.code, "config.type");
            assert_eq!(err.exit, 2);
        }
    }

    #[test]
    fn test_home_config_npm_and_js_defaults_roundtrip_and_validation() {
        let defaults = Config::default();
        assert_eq!(
            defaults.registry_npm.default_url,
            "https://registry.npmjs.org/"
        );
        assert_eq!(
            defaults.registry_npm.allowed_hosts,
            vec!["registry.npmjs.org".to_string()]
        );
        assert_eq!(defaults.registry_npm.metadata_ttl_secs, 300);
        assert_eq!(defaults.js.package_manager, None);
        assert_eq!(defaults.registry_pypi.default_url, DEFAULT_PYPI_SIMPLE_URL);
        assert_eq!(
            defaults.registry_pypi.allowed_hosts,
            vec!["pypi.org".to_string(), "files.pythonhosted.org".to_string()]
        );
        assert_eq!(defaults.python, PythonConfig::default());

        let (rendered, warnings) = Config::parse(defaults.render().as_bytes()).expect("render");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(rendered, defaults);

        // Legacy v2 config without [registry.npm] or [js] adopts cleanly with zero warnings.
        let (legacy, warnings) =
            Config::parse(b"[jobs]\ncpu = 2\n[registry]\noffline = false\n").expect("legacy");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(legacy.registry_npm, NpmRegistryConfig::default());
        assert_eq!(legacy.js, JsConfig::default());
        assert_eq!(legacy.registry_pypi, PypiRegistryConfig::default());
        assert_eq!(legacy.python, PythonConfig::default());

        // Custom [registry.npm] and [js] parse and round-trip cleanly.
        let (configured, warnings) = Config::parse(
            b"[registry.npm]\n\
              default_url = \"http://127.0.0.1:4873/\"\n\
              allowed_hosts = [\"registry.npmjs.org\", \"npm.internal.local\"]\n\
              metadata_ttl_secs = 60\n\
              [js]\n\
              package_manager = \"npm\"\n",
        )
        .expect("configured npm/js");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(
            configured.registry_npm.default_url,
            "http://127.0.0.1:4873/"
        );
        assert_eq!(
            configured.registry_npm.allowed_hosts,
            vec![
                "registry.npmjs.org".to_string(),
                "npm.internal.local".to_string()
            ]
        );
        assert_eq!(configured.registry_npm.metadata_ttl_secs, 60);
        assert_eq!(configured.js.package_manager.as_deref(), Some("npm"));

        let (rt, rt_warnings) = Config::parse(configured.render().as_bytes()).expect("roundtrip");
        assert!(rt_warnings.is_empty(), "{rt_warnings:?}");
        assert_eq!(rt, configured);

        // Unknown keys warn rather than fail.
        let (_, warnings) =
            Config::parse(b"[registry.npm]\nfuture_npm = 1\n[js]\nfuture_js = true\n")
                .expect("unknown warns");
        assert_eq!(
            warnings,
            vec![
                "unknown config key [registry.npm] future_npm".to_string(),
                "unknown config key [js] future_js".to_string(),
            ]
        );

        // Empty [js].package_manager normalizes to None.
        let (empty_pm, warnings) =
            Config::parse(b"[js]\npackage_manager = \"\"\n").expect("empty pm");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(empty_pm.js.package_manager, None);

        // Invalid types and empty values fail with config.type (exit 2).
        for bad in [
            b"[registry]\nnpm = \"bad\"\n".as_slice(),
            b"[registry.npm]\ndefault_url = \"\"\n".as_slice(),
            b"[registry.npm]\ndefault_url = 1\n".as_slice(),
            b"[registry.npm]\nallowed_hosts = \"registry.npmjs.org\"\n".as_slice(),
            b"[registry.npm]\nallowed_hosts = [123]\n".as_slice(),
            b"[registry.npm]\nallowed_hosts = [\"\"]\n".as_slice(),
            b"[registry.npm]\nmetadata_ttl_secs = -1\n".as_slice(),
            b"[registry.npm]\nmetadata_ttl_secs = \"300\"\n".as_slice(),
            b"[js]\npackage_manager = 42\n".as_slice(),
        ] {
            let err = Config::parse(bad).expect_err("invalid [registry.npm]/[js] field refused");
            assert_eq!(err.code, "config.type");
            assert_eq!(err.exit, 2);
        }
    }

    #[test]
    fn test_home_config_go_defaults_and_race_requires_cgo() {
        let defaults = Config::default();
        assert_eq!(defaults.registry_go.default_url, DEFAULT_GO_PROXY_URL);
        assert_eq!(
            defaults.registry_go.allowed_hosts,
            vec!["proxy.golang.org".to_string()]
        );
        assert_eq!(defaults.go, GoConfig::default());
        let (rendered, warnings) = Config::parse(defaults.render().as_bytes()).expect("render");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(rendered.go, defaults.go);
        assert_eq!(rendered.registry_go, defaults.registry_go);

        let (legacy, warnings) = Config::parse(b"[jobs]\ncpu = 2\n").expect("legacy");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(legacy.go, GoConfig::default());
        assert_eq!(legacy.registry_go, GoRegistryConfig::default());

        let err = Config::parse(b"[go]\nrace = true\n").expect_err("race without cgo");
        assert_eq!(err.code, "config.type");
        assert_eq!(err.exit, 2);

        let (ok, warnings) = Config::parse(b"[go]\ncgo = true\nrace = true\n").expect("cgo race");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(ok.go.cgo && ok.go.race);
    }

    #[test]
    fn test_home_config_watch_defaults_roundtrip_and_validation() {
        let defaults = Config::default();
        assert!(defaults.watch.enabled);
        assert_eq!(defaults.watch.max_roots, 16);
        assert_eq!(defaults.watch.max_dirs_per_root, 4_096);
        assert_eq!(defaults.watch.hash_cache_bytes, 33_554_432);
        assert_eq!(defaults.watch.hash_cache_max_entries, 65_536);

        // Default render omits [watch] for v2 compatibility and round-trips cleanly.
        let rendered_default = defaults.render();
        assert!(!rendered_default.contains("[watch]"));
        let (parsed_default, warnings) =
            Config::parse(rendered_default.as_bytes()).expect("render default");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(parsed_default, defaults);

        // Legacy v2 config omitting [watch] adopts defaults with zero warnings.
        let (legacy, warnings) =
            Config::parse(b"[jobs]\ncpu = 2\n[daemon]\nenabled = true\n").expect("legacy");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(legacy.watch, WatchConfig::default());

        // Empty [watch] table adopts defaults and omits [watch] when rendered.
        let (empty_watch, warnings) = Config::parse(b"[watch]\n").expect("empty watch");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(empty_watch.watch, WatchConfig::default());
        assert!(!empty_watch.render().contains("[watch]"));

        // Custom [watch] parses, renders, and round-trips cleanly.
        let (custom, warnings) = Config::parse(
            b"[watch]\n\
              enabled = false\n\
              max_roots = 32\n\
              max_dirs_per_root = 8192\n\
              hash_cache_bytes = 67108864\n\
              hash_cache_max_entries = 131072\n",
        )
        .expect("custom watch");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!custom.watch.enabled);
        assert_eq!(custom.watch.max_roots, 32);
        assert_eq!(custom.watch.max_dirs_per_root, 8_192);
        assert_eq!(custom.watch.hash_cache_bytes, 67_108_864);
        assert_eq!(custom.watch.hash_cache_max_entries, 131_072);
        let custom_rendered = custom.render();
        assert!(custom_rendered.contains("[watch]\n"));
        let (rt, rt_warnings) = Config::parse(custom_rendered.as_bytes()).expect("roundtrip");
        assert!(rt_warnings.is_empty(), "{rt_warnings:?}");
        assert_eq!(rt, custom);

        // Lower boundary values (including 0 to disable hash cache).
        let (min_cfg, warnings) = Config::parse(
            b"[watch]\n\
              max_roots = 1\n\
              max_dirs_per_root = 64\n\
              hash_cache_bytes = 0\n\
              hash_cache_max_entries = 0\n",
        )
        .expect("min bounds");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(min_cfg.watch.enabled);
        assert_eq!(min_cfg.watch.max_roots, 1);
        assert_eq!(min_cfg.watch.max_dirs_per_root, 64);
        assert_eq!(min_cfg.watch.hash_cache_bytes, 0);
        assert_eq!(min_cfg.watch.hash_cache_max_entries, 0);

        // Upper boundary values.
        let (max_cfg, warnings) = Config::parse(
            b"[watch]\n\
              max_roots = 256\n\
              max_dirs_per_root = 65536\n\
              hash_cache_bytes = 1073741824\n\
              hash_cache_max_entries = 1048576\n",
        )
        .expect("max bounds");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(max_cfg.watch.max_roots, 256);
        assert_eq!(max_cfg.watch.max_dirs_per_root, 65_536);
        assert_eq!(max_cfg.watch.hash_cache_bytes, 1_073_741_824);
        assert_eq!(max_cfg.watch.hash_cache_max_entries, 1_048_576);

        // Unknown key warns without failing.
        let (_, warnings) = Config::parse(b"[watch]\nfuture_opt = 1\n").expect("unknown warns");
        assert_eq!(
            warnings,
            vec!["unknown config key [watch] future_opt".to_string()]
        );

        // Out-of-range values and wrong types fail with config.type (exit 2).
        for bad in [
            b"watch = true\n".as_slice(),
            b"[watch]\nenabled = \"yes\"\n".as_slice(),
            b"[watch]\nmax_roots = 0\n".as_slice(),
            b"[watch]\nmax_roots = -1\n".as_slice(),
            b"[watch]\nmax_roots = 257\n".as_slice(),
            b"[watch]\nmax_roots = \"16\"\n".as_slice(),
            b"[watch]\nmax_dirs_per_root = 63\n".as_slice(),
            b"[watch]\nmax_dirs_per_root = 65537\n".as_slice(),
            b"[watch]\nmax_dirs_per_root = 64.5\n".as_slice(),
            b"[watch]\nhash_cache_bytes = -1\n".as_slice(),
            b"[watch]\nhash_cache_bytes = 1073741825\n".as_slice(),
            b"[watch]\nhash_cache_bytes = true\n".as_slice(),
            b"[watch]\nhash_cache_max_entries = -1\n".as_slice(),
            b"[watch]\nhash_cache_max_entries = 1048577\n".as_slice(),
            b"[watch]\nhash_cache_max_entries = \"0\"\n".as_slice(),
        ] {
            let err = Config::parse(bad).expect_err("invalid [watch] field refused");
            assert_eq!(err.code, "config.type");
            assert_eq!(err.exit, 2);
        }

        // Direct WatchConfig::validate catches programmatically constructed invalid structs.
        for (label, cfg) in [
            (
                "max_roots 0",
                WatchConfig {
                    max_roots: 0,
                    ..WatchConfig::default()
                },
            ),
            (
                "dirs 63",
                WatchConfig {
                    max_dirs_per_root: 63,
                    ..WatchConfig::default()
                },
            ),
            (
                "bytes over max",
                WatchConfig {
                    hash_cache_bytes: MAX_WATCH_HASH_CACHE_BYTES + 1,
                    ..WatchConfig::default()
                },
            ),
            (
                "entries over max",
                WatchConfig {
                    hash_cache_max_entries: MAX_WATCH_HASH_CACHE_MAX_ENTRIES + 1,
                    ..WatchConfig::default()
                },
            ),
        ] {
            let err = cfg.validate().expect_err(label);
            assert_eq!(err.code, "config.type");
            assert_eq!(err.exit, 2);
        }
    }
}

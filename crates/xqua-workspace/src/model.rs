//! Workspace, member, gate, task, and checkout shapes.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use serde::{Serialize, Serializer};
use xqua_home::{DevCodegen, LinkSplice, RepoPosture, TestSandboxMode};
use xqua_os::{GrantSpec, ReadPatchMode, SandboxMode};

use crate::scope::ScopePolicy;

/// A loaded workspace: its registration root plus the shareable declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Workspace {
    /// Workspace name, unique across the home.
    pub name: String,
    /// The directory holding `xqua.toml`.
    pub root: PathBuf,
    /// Declared repository members.
    pub members: Vec<Member>,
    /// Declared gate checks.
    pub gates: Vec<GateSpec>,
    /// Names that must have evidence and an approval before landing.
    pub required: Vec<String>,
    /// Path policy frozen into work sessions at creation.
    pub scope: ScopePolicy,
    /// Gate approval signing policy frozen into work sessions at creation.
    pub signing: SigningPolicy,
    /// Declared typed tasks.
    pub tasks: Vec<TaskSpec>,
    /// Build configuration declared under `[build]`.
    pub build: BuildConfig,
    /// Remote CAS configuration declared under `[remote]`.
    pub remote: RemoteWorkspaceConfig,
    /// Test configuration declared under `[test]`.
    pub test: WorkspaceTestSpec,
    /// Workspace-wide gate test-cache policy declared under `[gates].test_cache`.
    pub gates_test_cache: GateTestCachePolicy,
    /// Verification lanes declared under `[prove]`.
    pub prove: ProveSpec,
    /// JS/TS ecosystem configuration declared under `[js]`.
    pub js: JsWorkspaceConfig,
    /// Python ecosystem configuration declared under `[python]`.
    pub python: PythonWorkspaceConfig,
    /// Go ecosystem configuration declared under `[go]`.
    pub go: GoWorkspaceConfig,
    /// Queue approval policy declared under `[sessions].queue_approvals`,
    /// frozen into work sessions at creation.
    pub queue_approvals: QueueApprovals,
    /// Read-only laws, taint/check-mutation sentinels, and autoresearch policy under `[laws]`.
    pub laws: LawsPolicy,
    /// Universal capability profiles and enforcement policy under `[capabilities]`.
    pub capabilities: CapabilitiesPolicy,
}

/// Enforcement level for `[laws].taint` and `[laws].check_mutation`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LawEnforcement {
    /// Disabled.
    #[default]
    Off,
    /// Surface findings in reports without failing gates.
    Warn,
    /// Fail closed when findings are present.
    Deny,
}

impl LawEnforcement {
    /// Canonical lowercase spelling (`"off"`, `"warn"`, or `"deny"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Deny => "deny",
        }
    }

    /// Parse `"off"`, `"warn"`, or `"deny"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "off" => Some(Self::Off),
            "warn" => Some(Self::Warn),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

/// Optimization direction for `[laws.autoresearch].direction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoresearchDirection {
    /// Higher metric values are better.
    Higher,
    /// Lower metric values are better.
    Lower,
}

impl AutoresearchDirection {
    /// Canonical lowercase spelling (`"higher"` or `"lower"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Higher => "higher",
            Self::Lower => "lower",
        }
    }

    /// Parse `"higher"` or `"lower"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "higher" => Some(Self::Higher),
            "lower" => Some(Self::Lower),
            _ => None,
        }
    }
}

/// Fixed-point decimal with 9 fractional digits (scale `1_000_000_000`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct MetricDecimal {
    /// Scaled integer value (`actual * 1_000_000_000`).
    pub scaled: i128,
}

impl MetricDecimal {
    /// Fixed-point scale (`10^9`).
    pub const SCALE: i128 = 1_000_000_000;

    /// Construct from a whole `i64`.
    pub fn from_i64(value: i64) -> Self {
        Self {
            scaled: (value as i128) * Self::SCALE,
        }
    }

    /// Parse an exact decimal string with at most 9 fractional digits (rejects rounding/truncation).
    pub fn parse(text: &str) -> xqua_os::Result<Self> {
        Self::parse_inner(text, false)
    }

    /// Parse a decimal string, rounding half-to-even at 9 fractional digits when needed.
    pub fn parse_rounded_half_even(text: &str) -> xqua_os::Result<Self> {
        Self::parse_inner(text, true)
    }

    fn parse_inner(text: &str, round_half_even: bool) -> xqua_os::Result<Self> {
        let trimmed = text.trim();
        let bad = |msg: &str| {
            xqua_os::Error::operational("workspace.invalid_metric_decimal", msg.to_string())
        };
        if trimmed.is_empty() {
            return Err(bad("metric decimal cannot be empty"));
        }
        let lower = trimmed.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "nan" | "inf" | "+inf" | "-inf" | "infinity" | "+infinity" | "-infinity"
        ) {
            return Err(bad(&format!("invalid metric decimal {trimmed:?}")));
        }
        let (neg, rest) = if let Some(r) = trimmed.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix('+') {
            (false, r)
        } else {
            (false, trimmed)
        };
        if rest.is_empty() {
            return Err(bad(&format!("invalid metric decimal {trimmed:?}")));
        }
        let (mantissa, exp_opt) = match rest.find(['e', 'E']) {
            Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
            None => (rest, None),
        };
        let explicit_exp: i64 = match exp_opt {
            Some(exp_str) => {
                if exp_str.is_empty() {
                    return Err(bad(&format!("invalid exponent in {trimmed:?}")));
                }
                exp_str
                    .parse::<i64>()
                    .map_err(|_| bad(&format!("invalid exponent in {trimmed:?}")))?
            }
            None => 0,
        };
        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((a, b)) => {
                if b.contains('.') {
                    return Err(bad(&format!("multiple decimal points in {trimmed:?}")));
                }
                (a, b)
            }
            None => (mantissa, ""),
        };
        if (int_part.is_empty() && frac_part.is_empty())
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(bad(&format!("invalid metric decimal {trimmed:?}")));
        }
        let mut digits: Vec<u8> = Vec::with_capacity(int_part.len() + frac_part.len());
        digits.extend(int_part.bytes().map(|b| b - b'0'));
        digits.extend(frac_part.bytes().map(|b| b - b'0'));
        let first_nz = digits.iter().position(|&d| d != 0);
        let Some(first_nz) = first_nz else {
            return Ok(Self { scaled: 0 });
        };
        let mut digits = digits[first_nz..].to_vec();
        let mut exp10 = explicit_exp
            .checked_sub(frac_part.len() as i64)
            .ok_or_else(|| bad(&format!("exponent underflow in {trimmed:?}")))?;
        while digits.last() == Some(&0) {
            digits.pop();
            exp10 = exp10
                .checked_add(1)
                .ok_or_else(|| bad(&format!("exponent overflow in {trimmed:?}")))?;
        }
        let shift = exp10
            .checked_add(9)
            .ok_or_else(|| bad(&format!("exponent overflow in {trimmed:?}")))?;
        let magnitude: u128 = if shift >= 0 {
            let mut val: u128 = 0;
            for &d in &digits {
                val = val
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(d as u128))
                    .ok_or_else(|| bad(&format!("metric decimal overflow in {trimmed:?}")))?;
            }
            for _ in 0..shift {
                val = val
                    .checked_mul(10)
                    .ok_or_else(|| bad(&format!("metric decimal overflow in {trimmed:?}")))?;
            }
            val
        } else {
            let drop_count = (-shift) as usize;
            if !round_half_even {
                return Err(bad(&format!(
                    "metric decimal {trimmed:?} exceeds 9 fractional digits"
                )));
            }
            if drop_count > digits.len() {
                let extra = drop_count - digits.len();
                if extra == 1
                    && (digits[0] > 5 || (digits[0] == 5 && digits[1..].iter().any(|&d| d != 0)))
                {
                    1
                } else {
                    0
                }
            } else {
                let split = digits.len() - drop_count;
                let kept = &digits[..split];
                let dropped = &digits[split..];
                let mut val: u128 = 0;
                for &d in kept {
                    val = val
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(d as u128))
                        .ok_or_else(|| bad(&format!("metric decimal overflow in {trimmed:?}")))?;
                }
                let round_up = !dropped.is_empty()
                    && (dropped[0] > 5
                        || (dropped[0] == 5
                            && (dropped[1..].iter().any(|&d| d != 0) || (val % 2 == 1))));
                if round_up {
                    val = val
                        .checked_add(1)
                        .ok_or_else(|| bad(&format!("metric decimal overflow in {trimmed:?}")))?;
                }
                val
            }
        };
        let scaled = if !neg {
            if magnitude > i128::MAX as u128 {
                return Err(bad(&format!("metric decimal overflow in {trimmed:?}")));
            }
            magnitude as i128
        } else {
            let max_neg = (i128::MAX as u128) + 1;
            if magnitude > max_neg {
                return Err(bad(&format!("metric decimal underflow in {trimmed:?}")));
            }
            if magnitude == max_neg {
                i128::MIN
            } else {
                -(magnitude as i128)
            }
        };
        Ok(Self { scaled })
    }

    /// Checked addition.
    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        self.scaled
            .checked_add(rhs.scaled)
            .map(|scaled| Self { scaled })
    }

    /// Checked subtraction.
    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        self.scaled
            .checked_sub(rhs.scaled)
            .map(|scaled| Self { scaled })
    }

    /// True when `< 0`.
    pub fn is_negative(self) -> bool {
        self.scaled < 0
    }
}

impl std::fmt::Display for MetricDecimal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.scaled == 0 {
            return f.write_str("0");
        }
        let abs = self.scaled.unsigned_abs();
        let whole = abs / (Self::SCALE as u128);
        let frac = abs % (Self::SCALE as u128);
        if self.scaled < 0 {
            f.write_str("-")?;
        }
        if frac == 0 {
            write!(f, "{whole}")
        } else {
            let frac_str = format!("{frac:09}");
            let trimmed = frac_str.trim_end_matches('0');
            write!(f, "{whole}.{trimmed}")
        }
    }
}

impl Serialize for MetricDecimal {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

/// `[laws.autoresearch]` metric-gated loop configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AutoresearchSpec {
    /// Command and arguments executed inside the OS sandbox.
    pub metric_cmd: Vec<String>,
    /// `"$stdout"` or a dot-separated JSON path in stdout.
    pub metric_key: String,
    /// Whether higher or lower metric values represent improvement.
    pub direction: AutoresearchDirection,
    /// Optional static baseline metric.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<MetricDecimal>,
    /// Minimum improvement required to mark a run as `keep`.
    pub min_delta: MetricDecimal,
    /// OS sandbox mode for running `metric_cmd`.
    #[serde(serialize_with = "serialize_sandbox_mode")]
    pub sandbox: SandboxMode,
    /// Whether `metric_cmd` may access the network.
    pub network: bool,
    /// Wall-clock timeout in seconds (`1..=3600`).
    pub timeout_secs: u64,
    /// Refuse to evaluate if laws/check-mutation/taint fail (`true` by default).
    pub require_laws_intact: bool,
}

/// `[laws]` policy declared in `xqua.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LawsPolicy {
    /// Repo-relative globs for read-only human law specs/oracles/golden tests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Repo-relative globs for implementation modules governed by laws.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub governed: Vec<String>,
    /// Taint sentinel enforcement (`off`, `warn`, `deny`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub taint: Option<LawEnforcement>,
    /// Check-mutation sentinel enforcement (`off`, `warn`, `deny`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_mutation: Option<LawEnforcement>,
    /// Optional autoresearch metric-gated configuration.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autoresearch: Option<AutoresearchSpec>,
}

impl LawsPolicy {
    /// True when no `[laws]` configuration was declared.
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
            && self.governed.is_empty()
            && self.taint.is_none()
            && self.check_mutation.is_none()
            && self.autoresearch.is_none()
    }

    /// Effective taint sentinel enforcement (`Warn` when `governed` is set and `taint` omitted).
    pub fn effective_taint(&self) -> LawEnforcement {
        match self.taint {
            Some(mode) => mode,
            None if !self.governed.is_empty() => LawEnforcement::Warn,
            None => LawEnforcement::Off,
        }
    }

    /// Effective check-mutation sentinel enforcement (`Warn` when `[laws]` is active and omitted).
    pub fn effective_check_mutation(&self) -> LawEnforcement {
        match self.check_mutation {
            Some(mode) => mode,
            None if !self.is_empty() => LawEnforcement::Warn,
            None => LawEnforcement::Off,
        }
    }
}

/// Enforcement level for `[capabilities].enforce`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityEnforcement {
    /// Disabled.
    #[default]
    Off,
    /// Surface capability findings in reports without failing gates.
    Warn,
    /// Fail closed when capability findings or unparsed governed files are present.
    Deny,
}

impl CapabilityEnforcement {
    /// Canonical lowercase spelling (`"off"`, `"warn"`, or `"deny"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Warn => "warn",
            Self::Deny => "deny",
        }
    }

    /// Parse `"off"`, `"warn"`, or `"deny"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "off" => Some(Self::Off),
            "warn" => Some(Self::Warn),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

/// Universal capability kind (`[capabilities.profiles].allow`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityKind {
    /// Filesystem read/write access.
    Fs,
    /// Network socket/HTTP access.
    Net,
    /// Wall/monotonic clock and sleep access.
    Clock,
    /// Process environment/argv/cwd access.
    Env,
    /// Child process spawning and signals.
    Process,
}

impl CapabilityKind {
    /// Canonical lowercase spelling (`"fs"`, `"net"`, `"clock"`, `"env"`, `"process"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fs => "fs",
            Self::Net => "net",
            Self::Clock => "clock",
            Self::Env => "env",
            Self::Process => "process",
        }
    }

    /// Parse `"fs"`, `"net"`, `"clock"`, `"env"`, or `"process"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "fs" => Some(Self::Fs),
            "net" => Some(Self::Net),
            "clock" => Some(Self::Clock),
            "env" => Some(Self::Env),
            "process" => Some(Self::Process),
            _ => None,
        }
    }
}

/// Named capability profile declared under `[[capabilities.profiles]]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CapabilityProfile {
    /// Unique profile name (`[a-z0-9_-]{1,64}`).
    pub name: String,
    /// Allowed capability kinds (empty means pure: no fs, net, clock, env, or process).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub allow: BTreeSet<CapabilityKind>,
    /// Repo-relative globs for source files governed by this profile.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// Optional virtual clock seed in milliseconds (`XQUA_VIRTUAL_CLOCK_MS`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub virtual_clock_ms: Option<u64>,
    /// Deterministic environment overrides injected when running under this profile.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env_overrides: BTreeMap<String, String>,
}

/// `[capabilities]` policy declared in `xqua.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct CapabilitiesPolicy {
    /// Static capability check enforcement (`off`, `warn`, `deny`).
    pub enforce: CapabilityEnforcement,
    /// Optional default profile name applied to `xqua test` when `--capability-profile` is omitted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_profile: Option<String>,
    /// Declared capability profiles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<CapabilityProfile>,
}

impl CapabilitiesPolicy {
    /// True when no `[capabilities]` configuration was declared.
    pub fn is_empty(&self) -> bool {
        self.enforce == CapabilityEnforcement::Off
            && self.default_profile.is_none()
            && self.profiles.is_empty()
    }

    /// Look up a declared capability profile by name.
    pub fn profile(&self, name: &str) -> Option<&CapabilityProfile> {
        self.profiles.iter().find(|p| p.name == name)
    }

    /// Resolve `default_profile` if set and present in `profiles`.
    pub fn effective_default_profile(&self) -> Option<&CapabilityProfile> {
        self.default_profile
            .as_deref()
            .and_then(|name| self.profile(name))
    }
}

/// Whether approvals of a session's pre-rebase subject count after a merge
/// queue rebases it (`[sessions].queue_approvals`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum QueueApprovals {
    /// A rebased subject needs its own approvals (default).
    #[default]
    Fresh,
    /// Origin approvals carry when the rebase is proven path-disjoint and the
    /// rebased subject has fresh passing gate evidence.
    CarryDisjoint,
}

impl QueueApprovals {
    /// Canonical spelling (`"fresh"` or `"carry-disjoint"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::CarryDisjoint => "carry-disjoint",
        }
    }

    /// Parse `"fresh"` or `"carry-disjoint"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "fresh" => Some(Self::Fresh),
            "carry-disjoint" => Some(Self::CarryDisjoint),
            _ => None,
        }
    }
}

/// Test-result cache policy for gate execution (`[gates].test_cache` and `[[gates.checks]].test_cache`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GateTestCachePolicy {
    /// Forbid replaying cached test results in gates (default).
    #[default]
    Off,
    /// Allow replaying only verified hermetic test records (`read_patch = "verified"`, `net_enforced = true`).
    VerifiedOnly,
    /// Allow replaying verified hermetic or Seatbelt-confined test records (`read_patch = "verified"` or `"confined"`, `net_enforced = true`).
    VerifiedOrConfined,
}

impl GateTestCachePolicy {
    /// Canonical lowercase spelling (`"off"`, `"verified_only"`, or `"verified_or_confined"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::VerifiedOnly => "verified_only",
            Self::VerifiedOrConfined => "verified_or_confined",
        }
    }

    /// Parse `"off"`, `"verified_only"`, or `"verified_or_confined"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "off" => Some(Self::Off),
            "verified_only" => Some(Self::VerifiedOnly),
            "verified_or_confined" => Some(Self::VerifiedOrConfined),
            _ => None,
        }
    }
}

/// Workspace-wide `[test]` configuration declared in `xqua.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct WorkspaceTestSpec {
    /// Optional test result caching mode override.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_test_cache_mode"
    )]
    pub cache: Option<xqua_home::TestCacheMode>,
    /// Optional test execution sandbox posture override.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_test_sandbox_mode"
    )]
    pub sandbox: Option<xqua_home::TestSandboxMode>,
    /// Optional Seatbelt test confinement granularity override.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_test_confinement_mode"
    )]
    pub confinement: Option<xqua_home::TestConfinementMode>,
    /// Optional environment isolation policy override.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_test_env_isolation"
    )]
    pub env_isolation: Option<xqua_home::TestEnvIsolation>,
    /// Additional caller environment variable names forwarded in `strict` mode (Dev only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_allowlist: Vec<String>,
    /// Optional network allowance override in sandboxed test runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<bool>,
    /// Optional strict read-only workspace mount override.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict_ro_workspace: Option<bool>,
    /// Optional `-- <filter>` binary/doctest pruning override.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter_prune: Option<bool>,
    /// Optional flake detection mode override.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_flake_detect_mode"
    )]
    pub flake_detect: Option<xqua_home::FlakeDetectMode>,
    /// Optional explicit retry count (`0..=5`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flake_retries: Option<u32>,
    /// Optional auto-quarantine threshold (`1..=20`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quarantine_threshold: Option<u32>,
    /// Optional auto-quarantine TTL in seconds (`0..=31_536_000`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quarantine_ttl_secs: Option<u64>,
    /// Optional quarantine enforcement mode (`strict` or `warn`).
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_quarantine_mode"
    )]
    pub quarantine_mode: Option<xqua_home::QuarantineMode>,
    /// Declarative quarantined suite identifiers (`pkg::kind:name`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantine: Vec<String>,
    /// Repo-relative input globs exposed during confined test execution (max 256).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<String>,
}

/// What `[test]` and `[prove]` of an `xqua.toml` may do to the sandbox settings of
/// the user, outside a gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepoMay {
    /// Replace them.
    Override,
    /// Only make them stricter: `off < trace < auto < require`, no network over
    /// network, a read-only workspace over a writable one.
    Tighten,
}

/// The rule in force.
pub const REPO_MAY: RepoMay = RepoMay::Tighten;

/// The test sandbox and network settings of the user and of `xqua.toml`, merged.
/// `flag` is the `--sandbox` of the run; it replaces the mode, not the network.
pub fn merge_posture(
    home: &xqua_home::TestConfig,
    repo: &WorkspaceTestSpec,
    flag: Option<TestSandboxMode>,
    may: RepoMay,
) -> (Option<TestSandboxMode>, Option<bool>, RepoPosture) {
    let (mut sandbox, mut network) = (home.sandbox, home.network);
    let mut changed = RepoPosture::default();
    if let (Some(asked), None) = (repo.sandbox, flag) {
        if may == RepoMay::Override || asked.rank() >= sandbox.unwrap_or_default().rank() {
            sandbox = Some(asked);
            changed.sandbox = true;
        } else {
            changed.refused_sandbox = Some(asked);
        }
    }
    if let Some(asked) = repo.network {
        // The `network = false` of older versions holds for the sandbox of the user.
        let closed = home.generated_posture
            && matches!(flag, Some(TestSandboxMode::Auto | TestSandboxMode::Require));
        if may == RepoMay::Override || !asked || home.network.unwrap_or(!closed) {
            network = Some(asked);
            changed.network = true;
        } else {
            changed.refused_network = true;
        }
    }
    (sandbox, network, changed)
}

/// The same rule for `[prove] sandbox`.
pub fn merge_sandbox(home: SandboxMode, repo: Option<SandboxMode>, may: RepoMay) -> SandboxMode {
    let rank = |mode| TestSandboxMode::from(mode).rank();
    match repo {
        Some(asked) if may == RepoMay::Override || rank(asked) >= rank(home) => asked,
        _ => home,
    }
}

impl WorkspaceTestSpec {
    /// Merge workspace `[test]` overrides over a home `TestConfig` baseline.
    /// `flag` is the `--sandbox` of the run. `may` is [`REPO_MAY`], or `Override` for a
    /// gate, whose settings come from `xqua.toml` alone where it has them.
    pub fn resolve(
        &self,
        base: &xqua_home::TestConfig,
        flag: Option<TestSandboxMode>,
        may: RepoMay,
    ) -> xqua_home::TestConfig {
        let (sandbox, network, mut repo) = merge_posture(base, self, flag, may);
        repo.refused_writable_workspace = may == RepoMay::Tighten
            && base.strict_ro_workspace
            && self.strict_ro_workspace == Some(false);
        let mut env_allowlist = base.env_allowlist.clone();
        for key in &self.env_allowlist {
            if !env_allowlist.iter().any(|existing| existing == key) {
                env_allowlist.push(key.clone());
            }
        }
        xqua_home::TestConfig {
            cache: self.cache.unwrap_or(base.cache),
            sandbox,
            confinement: self.confinement.unwrap_or(base.confinement),
            env_isolation: self.env_isolation.unwrap_or(base.env_isolation),
            env_allowlist,
            network,
            generated_posture: base.generated_posture,
            strict_ro_workspace: repo.refused_writable_workspace
                || self.strict_ro_workspace.unwrap_or(base.strict_ro_workspace),
            filter_prune: self.filter_prune.unwrap_or(base.filter_prune),
            flake_detect: self.flake_detect.unwrap_or(base.flake_detect),
            flake_retries: self.flake_retries.or(base.flake_retries),
            quarantine_threshold: self
                .quarantine_threshold
                .unwrap_or(base.quarantine_threshold),
            quarantine_ttl_secs: self.quarantine_ttl_secs.unwrap_or(base.quarantine_ttl_secs),
            quarantine_mode: self.quarantine_mode.unwrap_or(base.quarantine_mode),
            repo,
        }
    }
}

/// Workspace-wide `[build]` configuration declared in `xqua.toml`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct BuildConfig {
    /// Optional read-patch input verification mode override.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_read_patch_mode"
    )]
    pub read_patch: Option<ReadPatchMode>,
    /// Optional dev-only codegen backend override (`llvm` or `cranelift`).
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_dev_codegen"
    )]
    pub dev_codegen: Option<DevCodegen>,
    /// Optional differential binary splicer mode (`off`, `auto`, or `require`).
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_link_splice"
    )]
    pub link_splice: Option<LinkSplice>,
}

/// Workspace-wide `[js]` configuration declared in `xqua.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct JsWorkspaceConfig {
    /// Optional package manager override (currently `"npm"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_manager: Option<String>,
    /// Explicit repo-relative `tsconfig.json` project paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<String>,
    /// Optional JS/TS test runner override (`"auto"`, `"node"`, `"bun"`, `"deno"`, or `"vitest"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_runner: Option<String>,
    /// Optional JS/TS linter override (`"auto"`, `"oxlint"`, `"biome"`, or `"eslint"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linter: Option<String>,
    /// Optional JS/TS formatter override (`"auto"`, `"oxfmt"`, `"biome"`, or `"prettier"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatter: Option<String>,
}

/// Workspace-wide `[python]` configuration declared in `xqua.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PythonWorkspaceConfig {
    /// Optional package manager override (`"uv"` or `"pip"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_manager: Option<String>,
    /// Explicit repo-relative project directories or `pyproject.toml` paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<String>,
    /// Optional typechecker override (`"auto"`, `"pyright"`, `"ty"`, `"mypy"`, or `"off"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub typechecker: Option<String>,
    /// Optional test runner override (`"auto"`, `"pytest"`, or `"unittest"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_runner: Option<String>,
    /// Optional linter override (`"auto"` or `"ruff"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linter: Option<String>,
    /// Optional formatter override (`"auto"` or `"ruff"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatter: Option<String>,
}

/// Workspace-wide `[go]` configuration declared in `xqua.toml`.
///
/// `cgo` and `race` stay unset when omitted. The engine treats a missing `cgo`
/// as `CGO_ENABLED=0`. `race = true` is rejected unless `cgo = true`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct GoWorkspaceConfig {
    /// Explicit repo-relative module directories or `go.mod` paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<String>,
    /// Enable cgo (`CGO_ENABLED=1`) when `Some(true)`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgo: Option<bool>,
    /// Enable the race detector. Requires `cgo = true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub race: Option<bool>,
    /// Optional linter (`"auto"`, `"golangci-lint"`, `"staticcheck"`, `"vet"`, or `"off"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linter: Option<String>,
    /// Optional formatter (`"auto"` or `"gofmt"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatter: Option<String>,
}

/// Workspace-wide `[remote]` configuration declared in `xqua.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RemoteWorkspaceConfig {
    /// Optional remote CAS URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Optional remote CAS access mode (`"off"`, `"read"`, or `"read-write"`).
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_remote_mode"
    )]
    pub mode: Option<xqua_home::RemoteMode>,
    /// Optional environment variable name holding the bearer token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_env: Option<String>,
    /// Require Ed25519 producer attestations signed by `trusted_keys`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_attestation: bool,
    /// Trusted Ed25519 producer public keys for remote cache attestations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_keys: Vec<TrustedKey>,
}

/// Fuzzing engine for a `[[prove.fuzz]]` target.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProveFuzzEngine {
    /// Pure-Rust stable coverage/mutation/property runner.
    #[default]
    Native,
    /// Optional libFuzzer-ABI binary runner.
    Libfuzzer,
}

impl ProveFuzzEngine {
    /// Canonical lowercase spelling (`"native"` or `"libfuzzer"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Libfuzzer => "libfuzzer",
        }
    }

    /// Parse `"native"` or `"libfuzzer"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "native" => Some(Self::Native),
            "libfuzzer" => Some(Self::Libfuzzer),
            _ => None,
        }
    }
}

/// Simulation kind for a `[[prove.sim]]` target.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProveSimKind {
    /// User crate test/bin target driven with `XQUA_SIM_*` env.
    #[default]
    Workspace,
    /// Built-in `xqua-sim` suite (`qa`, `integration`, `security`, or `all`).
    Builtin,
}

impl ProveSimKind {
    /// Canonical lowercase spelling (`"workspace"` or `"builtin"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Builtin => "builtin",
        }
    }

    /// Parse `"workspace"` or `"builtin"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "workspace" => Some(Self::Workspace),
            "builtin" => Some(Self::Builtin),
            _ => None,
        }
    }
}

/// Cargo target kind for `[[prove.fuzz]]` or workspace `[[prove.sim]]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProveTargetKind {
    /// Integration/unit test target.
    #[default]
    Test,
    /// Binary target.
    Bin,
    /// Library target (requires `entry` selector when fuzzing).
    Lib,
}

impl ProveTargetKind {
    /// Canonical lowercase spelling (`"test"`, `"bin"`, or `"lib"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Bin => "bin",
            Self::Lib => "lib",
        }
    }

    /// Parse `"test"`, `"bin"`, or `"lib"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "test" => Some(Self::Test),
            "bin" => Some(Self::Bin),
            "lib" => Some(Self::Lib),
            _ => None,
        }
    }
}

/// Optional Rust formal verification backend under `[prove.formal]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RustFormalBackend {
    /// No Rust formal backend configured.
    #[default]
    None,
    /// Kani model checker.
    Kani,
    /// Anneal formal verifier.
    Anneal,
    /// SMT solver backend.
    Smt,
}

impl RustFormalBackend {
    /// Canonical lowercase spelling (`"none"`, `"kani"`, `"anneal"`, or `"smt"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Kani => "kani",
            Self::Anneal => "anneal",
            Self::Smt => "smt",
        }
    }

    /// Parse `"none"`, `"kani"`, `"anneal"`, or `"smt"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "none" => Some(Self::None),
            "kani" => Some(Self::Kani),
            "anneal" => Some(Self::Anneal),
            "smt" => Some(Self::Smt),
            _ => None,
        }
    }
}

/// One `[[prove.fuzz]]` target specification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProveFuzzSpec {
    /// Unique target name matching `^[A-Za-z0-9_-]{1,64}$`.
    pub name: String,
    /// Workspace package containing the fuzz target.
    pub package: String,
    /// Target kind (`test`, `bin`, or `lib`).
    pub target_kind: ProveTargetKind,
    /// Target name within `package`.
    pub target: String,
    /// Optional test/entry selector (required when `target_kind == Lib`).
    pub entry: Option<String>,
    /// Fuzzing engine (`native` or `libfuzzer`).
    pub engine: ProveFuzzEngine,
    /// Maximum iterations (`1..=10_000_000`, default `10_000`).
    pub max_runs: u64,
    /// Maximum input length in bytes (`1..=16_777_216`, default `65_536`).
    pub max_input_bytes: usize,
    /// Per-target wall-clock timeout in milliseconds (`100..=3_600_000`, default `5_000`).
    pub timeout_ms: u64,
    /// Optional 64-bit seed (`u64` decimal or `0x`-prefixed hex).
    pub seed: Option<String>,
    /// Safe repo-relative POSIX promotion directory (default `"tests/regressions"`).
    pub promote_dir: String,
    /// Validated repo-relative input globs for `--affected`.
    pub inputs: Vec<String>,
}

/// One `[[prove.sim]]` target specification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProveSimSpec {
    /// Unique target name matching `^[A-Za-z0-9_-]{1,64}$`.
    pub name: String,
    /// Simulation kind (`workspace` or `builtin`).
    pub kind: ProveSimKind,
    /// Workspace package (required iff `kind == Workspace`).
    pub package: Option<String>,
    /// Cargo target kind (`test` or `bin` when `kind == Workspace`).
    pub target_kind: ProveTargetKind,
    /// Target name (required iff `kind == Workspace`).
    pub target: Option<String>,
    /// Built-in suite name (`qa`, `integration`, `security`, or `all` when `kind == Builtin`).
    pub suite: Option<String>,
    /// Number of seeds per campaign (`1..=100_000`, default `4`).
    pub seeds: usize,
    /// Simulation ticks per seed (`1..=1_000_000`, default `16`).
    pub ticks: u64,
    /// Simulated nodes (`1..=64`, default `2`).
    pub nodes: usize,
    /// Optional 64-bit root seed (`u64` decimal or `0x`-prefixed hex).
    pub seed: Option<String>,
    /// Whether to double-run each seed for determinism checking (default `true`).
    pub check_determinism: bool,
}

/// Default standard Lean 4 axioms permitted when `allowed_axioms` is omitted.
pub const DEFAULT_PROVE_ALLOWED_AXIOMS: &[&str] = &["propext", "Classical.choice", "Quot.sound"];

/// `[prove.formal]` configuration declared in `xqua.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProveFormalSpec {
    /// Optional Lean toolchain channel override (e.g. `"leanprover/lean4:v4.14.0"`).
    pub lean_toolchain: Option<String>,
    /// Optional safe repo-relative directory containing `lakefile.*`.
    pub lake_dir: Option<String>,
    /// Lean Lake targets to build and audit.
    pub lean_targets: Vec<String>,
    /// Reject any `sorry` / `sorryAx` usage (default `true`).
    pub forbid_sorry: bool,
    /// Axioms allowed in audited Lean declarations.
    pub allowed_axioms: Vec<String>,
    /// Optional Rust formal verification backend (default `None`).
    pub rust_backend: RustFormalBackend,
    /// Workspace Rust packages scoped for `rust_backend`.
    pub rust_packages: Vec<String>,
    /// Fail closed if configured formal tools are unavailable (default `false`).
    pub require_verified: bool,
}

impl Default for ProveFormalSpec {
    fn default() -> Self {
        Self {
            lean_toolchain: None,
            lake_dir: None,
            lean_targets: Vec::new(),
            forbid_sorry: true,
            allowed_axioms: DEFAULT_PROVE_ALLOWED_AXIOMS
                .iter()
                .map(|axiom| (*axiom).to_string())
                .collect(),
            rust_backend: RustFormalBackend::None,
            rust_packages: Vec::new(),
            require_verified: false,
        }
    }
}

/// Model-checking backend kind for a `[[prove.model]]` target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProveModelKind {
    /// Declarative JSON state-machine spec (`xqua.model_spec.v1`).
    Spec,
    /// Compiled workspace harness binary driven via `XQUA_PROVE_MODEL_REQ`/`XQUA_PROVE_MODEL_RESP`.
    Harness,
}

impl ProveModelKind {
    /// Canonical lowercase spelling (`"spec"` or `"harness"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Spec => "spec",
            Self::Harness => "harness",
        }
    }

    /// Parse `"spec"` or `"harness"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "spec" => Some(Self::Spec),
            "harness" => Some(Self::Harness),
            _ => None,
        }
    }
}

/// Graph search order for bounded model checking.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProveModelSearch {
    /// Breadth-first search (shortest counterexample guaranteed).
    #[default]
    Bfs,
    /// Depth-first search.
    Dfs,
}

impl ProveModelSearch {
    /// Canonical lowercase spelling (`"bfs"` or `"dfs"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bfs => "bfs",
            Self::Dfs => "dfs",
        }
    }

    /// Parse `"bfs"` or `"dfs"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "bfs" => Some(Self::Bfs),
            "dfs" => Some(Self::Dfs),
            _ => None,
        }
    }
}

/// One `[[prove.model]]` target specification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProveModelSpec {
    /// Unique target name matching `^[A-Za-z0-9_-]{1,64}$`.
    pub name: String,
    /// Model backend kind (`spec` or `harness`).
    pub kind: ProveModelKind,
    /// Safe repo-relative spec path (required iff `kind == Spec`).
    pub spec: Option<String>,
    /// Workspace package (required iff `kind == Harness`).
    pub package: Option<String>,
    /// Target kind (`test`, `bin`, or `lib`, default `test`).
    pub target_kind: ProveTargetKind,
    /// Target name within `package` (required iff `kind == Harness`).
    pub target: Option<String>,
    /// Optional test/entry selector (required when `kind == Harness` and `target_kind == Lib`).
    pub entry: Option<String>,
    /// Exploration search order (`bfs` or `dfs`, default `bfs`).
    pub search: ProveModelSearch,
    /// Maximum distinct states to explore (`1..=1_000_000`, default `10_000`).
    pub max_states: usize,
    /// Maximum exploration depth (`1..=4_096`, default `64`).
    pub max_depth: usize,
    /// Fail on non-terminal states with zero outgoing transitions (default `true`).
    pub check_deadlock: bool,
    /// Per-step wall-clock timeout in milliseconds (`100..=3_600_000`, default `30_000`).
    pub timeout_ms: u64,
    /// Validated repo-relative input globs for `--affected`.
    pub inputs: Vec<String>,
}

/// Workspace-wide `[prove]` configuration declared in `xqua.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ProveSpec {
    /// Optional OS sandbox override for prove executions.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_sandbox_mode"
    )]
    pub sandbox: Option<SandboxMode>,
    /// Optional ReadPatch tracing override for prove executions.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_read_patch_mode"
    )]
    pub read_patch: Option<ReadPatchMode>,
    /// Fail closed if any verification lane emits unverified items.
    pub fail_on_unverified: bool,
    /// Declared `[[prove.fuzz]]` targets.
    pub fuzz: Vec<ProveFuzzSpec>,
    /// Declared `[[prove.sim]]` targets.
    pub sim: Vec<ProveSimSpec>,
    /// Declared `[prove.formal]` configuration.
    pub formal: ProveFormalSpec,
    /// Declared `[[prove.model]]` targets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model: Vec<ProveModelSpec>,
}

/// One trusted Ed25519 public key declared under `[[gates.signing.trusted_keys]]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TrustedKey {
    /// Sixteen lowercase hex key id (`pubkey_id(public)`).
    pub id: String,
    /// Sixty-four lowercase hex Ed25519 public key bytes.
    pub public: String,
    /// Optional human-readable label.
    pub label: String,
}

/// Gate approval signing policy declared under `[gates.signing]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SigningPolicy {
    /// True when required gates must carry trusted Ed25519 approval signatures.
    pub required: bool,
    /// Trusted public keys frozen into new work sessions.
    pub trusted_keys: Vec<TrustedKey>,
}

impl Workspace {
    /// The check declared for `name`, if any.
    pub fn gate(&self, name: &str) -> Option<&GateSpec> {
        self.gates.iter().find(|gate| gate.name == name)
    }

    /// The task declared for `name`, if any.
    pub fn task(&self, name: &str) -> Option<&TaskSpec> {
        self.tasks.iter().find(|task| task.name == name)
    }

    /// The member whose repository id is `repo`.
    pub fn member(&self, repo: &str) -> Option<&Member> {
        self.members.iter().find(|member| member.repo == repo)
    }

    /// Every declared check name.
    pub fn gate_names(&self) -> Vec<String> {
        self.gates.iter().map(|gate| gate.name.clone()).collect()
    }

    /// Effective test-result cache policy for `check_name`: check-level
    /// `[[gates.checks]].test_cache` overrides `[gates].test_cache`, which
    /// defaults to `GateTestCachePolicy::Off`.
    pub fn effective_test_cache(&self, check_name: &str) -> GateTestCachePolicy {
        self.gate(check_name)
            .and_then(|gate| gate.test_cache)
            .unwrap_or(self.gates_test_cache)
    }
}

/// Supported parameter types for typed `[[tasks]]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskParamType {
    /// Arbitrary UTF-8 string without NUL bytes.
    String,
    /// Canonical `"true"` or `"false"`.
    Bool,
    /// Signed 64-bit integer.
    Int,
    /// Exact membership in `TaskParamSpec::values`.
    Enum,
}

/// One typed parameter declared under `[[tasks.params]]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TaskParamSpec {
    /// Parameter identifier (`[A-Za-z0-9_-]+`).
    pub name: String,
    /// Declared value type.
    #[serde(rename = "type")]
    pub kind: TaskParamType,
    /// Allowed values when `kind == TaskParamType::Enum`.
    pub values: Vec<String>,
    /// Canonical default value when optional.
    pub default: Option<String>,
    /// Whether callers must supply a value.
    pub required: bool,
}

/// One `[[tasks]]` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TaskSpec {
    /// Unique task identifier.
    pub name: String,
    /// Optional human summary.
    pub description: Option<String>,
    /// Argument vector, executed without a shell.
    pub argv: Vec<String>,
    /// Prerequisite task names (deduplicated, acyclic).
    pub depends_on: Vec<String>,
    /// Repo-relative input globs.
    pub inputs: Vec<String>,
    /// Repo-relative concrete output paths or directory prefixes.
    pub outputs: Vec<String>,
    /// Optional relative working directory template.
    pub cwd: Option<String>,
    /// Declared static or templated environment variables.
    pub env: BTreeMap<String, String>,
    /// Caller environment variable names injected ephemerally at runtime.
    pub secrets: Vec<String>,
    /// Whether CAS caching is enabled.
    pub cache: bool,
    /// Stage declared inputs into an isolated directory before execution. Default false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub stage_inputs: bool,
    /// Whether the task has external side effects.
    pub side_effect: bool,
    /// Allow TCP bind and connect for this task. Default false.
    pub network: bool,
    /// Sandbox mode for this task. Default `auto`.
    #[serde(serialize_with = "serialize_sandbox_mode")]
    pub sandbox: SandboxMode,
    /// Optional read-patch input verification mode override for this task.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_read_patch_mode"
    )]
    pub read_patch: Option<ReadPatchMode>,
    /// Typed parameters accepted by this task.
    pub params: Vec<TaskParamSpec>,
    /// Paths outside the workspace that the task asks to read. They apply only if
    /// the user allows them in the config of the xqua home.
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "serialize_grants"
    )]
    pub ro_paths: Vec<GrantSpec>,
    /// Paths outside the workspace that the task asks to read and write.
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "serialize_grants"
    )]
    pub rw_paths: Vec<GrantSpec>,
}

impl TaskSpec {
    /// Whether results of this task may be stored and replayed.
    pub fn is_cacheable(&self) -> bool {
        self.cache && self.secrets.is_empty() && !self.side_effect && !self.has_grants()
    }

    /// Whether the task asks for paths outside the workspace.
    pub fn has_grants(&self) -> bool {
        !self.ro_paths.is_empty() || !self.rw_paths.is_empty()
    }
}

fn serialize_grants<S: Serializer>(
    grants: &[GrantSpec],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.collect_seq(grants.iter().map(GrantSpec::declared))
}

/// One `[workspace].members` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Member {
    /// Repository id (32 lowercase hex characters).
    pub repo: String,
    /// Branch pin or `commit:<hex>`.
    pub pin: String,
}

/// One `[[gates.checks]]` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GateSpec {
    /// Gate name.
    pub name: String,
    /// Argument vector, run without a shell.
    pub argv: Vec<String>,
    /// `argv_digest(argv)` under `xqua/argv/v1`.
    pub argv_digest: String,
    /// Allow TCP bind and connect for this gate. Default false.
    pub network: bool,
    /// Sandbox mode for this gate. Default `auto`.
    #[serde(serialize_with = "serialize_sandbox_mode")]
    pub sandbox: SandboxMode,
    /// Optional read-patch input verification mode override for this gate.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_opt_read_patch_mode"
    )]
    pub read_patch: Option<ReadPatchMode>,
    /// Optional test-result cache policy override for this gate check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_cache: Option<GateTestCachePolicy>,
    /// Allow this gate check to execute when quarantined suites exist. Default false.
    #[serde(skip_serializing_if = "is_false")]
    pub allow_quarantined: bool,
    /// Optional capability profile name bound to this gate check.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capability_profile: Option<String>,
    /// Paths outside the workspace that the gate asks to read. They apply only if
    /// the user allows them in the config of the xqua home.
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        serialize_with = "serialize_grants"
    )]
    pub ro_paths: Vec<GrantSpec>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn serialize_sandbox_mode<S: Serializer>(
    mode: &SandboxMode,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(mode.as_str())
}

fn serialize_opt_sandbox_mode<S: Serializer>(
    mode: &Option<SandboxMode>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match mode {
        Some(mode) => serializer.serialize_str(mode.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_opt_read_patch_mode<S: Serializer>(
    mode: &Option<ReadPatchMode>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match mode {
        Some(mode) => serializer.serialize_str(mode.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_opt_dev_codegen<S: Serializer>(
    mode: &Option<DevCodegen>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match mode {
        Some(mode) => serializer.serialize_str(mode.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_opt_link_splice<S: Serializer>(
    mode: &Option<LinkSplice>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match mode {
        Some(mode) => serializer.serialize_str(mode.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_opt_remote_mode<S: Serializer>(
    mode: &Option<xqua_home::RemoteMode>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match mode {
        Some(mode) => serializer.serialize_str(mode.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_opt_test_cache_mode<S: Serializer>(
    mode: &Option<xqua_home::TestCacheMode>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match mode {
        Some(mode) => serializer.serialize_str(mode.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_opt_test_sandbox_mode<S: Serializer>(
    mode: &Option<xqua_home::TestSandboxMode>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match mode {
        Some(mode) => serializer.serialize_str(mode.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_opt_test_confinement_mode<S: Serializer>(
    mode: &Option<xqua_home::TestConfinementMode>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match mode {
        Some(mode) => serializer.serialize_str(mode.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_opt_test_env_isolation<S: Serializer>(
    mode: &Option<xqua_home::TestEnvIsolation>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match mode {
        Some(mode) => serializer.serialize_str(mode.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_opt_flake_detect_mode<S: Serializer>(
    mode: &Option<xqua_home::FlakeDetectMode>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match mode {
        Some(mode) => serializer.serialize_str(mode.as_str()),
        None => serializer.serialize_none(),
    }
}

fn serialize_opt_quarantine_mode<S: Serializer>(
    mode: &Option<xqua_home::QuarantineMode>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match mode {
        Some(mode) => serializer.serialize_str(mode.as_str()),
        None => serializer.serialize_none(),
    }
}

/// How a checkout record came to exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckoutKind {
    /// An existing clone added with `repo add`.
    Adopted,
    /// A worktree created for a session.
    SessionWorktree,
    /// A checkout xqua created itself.
    Created,
}

impl CheckoutKind {
    /// The stable lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            CheckoutKind::Adopted => "adopted",
            CheckoutKind::SessionWorktree => "session-worktree",
            CheckoutKind::Created => "created",
        }
    }

    /// Parse a stored spelling.
    pub fn parse(text: &str) -> crate::Result<Self> {
        match text {
            "adopted" => Ok(CheckoutKind::Adopted),
            "session-worktree" => Ok(CheckoutKind::SessionWorktree),
            "created" => Ok(CheckoutKind::Created),
            other => Err(crate::Error::invariant(
                "checkout.corrupt",
                format!("unknown checkout kind {other}"),
            )),
        }
    }
}

/// One record under `<home>/checkouts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CheckoutRecord {
    /// Thirty-two lowercase hex characters.
    pub checkout_id: String,
    /// Target repository id.
    pub repo_id: String,
    /// Canonical worktree path.
    pub path: PathBuf,
    /// How the checkout exists.
    pub kind: CheckoutKind,
    /// Wall time in Unix milliseconds, as a decimal string.
    pub added_at: String,
}

/// One member's live status.
#[derive(Clone, Debug, Serialize)]
pub struct MemberStatus {
    /// Repository id.
    pub repo: String,
    /// Declared pin.
    pub pin: String,
    /// The resolved local branch tip, when the pin resolves.
    pub tip: Option<String>,
    /// Checkout records for this repository.
    pub checkouts: Vec<CheckoutRecord>,
    /// True when every adopted checkout is clean; `None` without a checkout.
    pub clean: Option<bool>,
}

/// One workspace's live status.
#[derive(Clone, Debug, Serialize)]
pub struct WorkspaceStatus {
    /// Workspace name.
    pub name: String,
    /// Registration root.
    pub root: String,
    /// Member statuses.
    pub members: Vec<MemberStatus>,
    /// Session ids bound to this workspace.
    pub sessions: Vec<String>,
}

#[cfg(test)]
mod tests {
    use xqua_home::TestConfig;

    use super::*;

    type Mode = Option<TestSandboxMode>;
    const TRACE: Mode = Some(TestSandboxMode::Trace);
    const OFF: Mode = Some(TestSandboxMode::Off);
    const AUTO: Mode = Some(TestSandboxMode::Auto);
    const REQUIRE: Mode = Some(TestSandboxMode::Require);

    fn merged(
        home: (Mode, Option<bool>),
        repo: (Mode, Option<bool>),
        flag: Mode,
        may: RepoMay,
    ) -> (Mode, Option<bool>, RepoPosture) {
        let home = TestConfig {
            sandbox: home.0,
            network: home.1,
            ..TestConfig::default()
        };
        let repo = WorkspaceTestSpec {
            sandbox: repo.0,
            network: repo.1,
            ..WorkspaceTestSpec::default()
        };
        merge_posture(&home, &repo, flag, may)
    }

    #[test]
    fn repo_cannot_loosen() {
        for (home, repo, want) in [
            (None, OFF, None),
            (None, TRACE, None),
            (AUTO, TRACE, AUTO),
            (REQUIRE, AUTO, REQUIRE),
            (TRACE, OFF, TRACE),
        ] {
            let (mode, _, changed) = merged((home, None), (repo, None), None, RepoMay::Tighten);
            assert_eq!(mode, want, "{home:?} {repo:?}");
            assert_eq!(changed.refused_sandbox, repo, "{home:?} {repo:?}");
            assert!(!changed.sandbox);
        }
        for (home, repo) in [
            (None, AUTO),
            (None, REQUIRE),
            (AUTO, AUTO),
            (AUTO, REQUIRE),
            (TRACE, AUTO),
            (OFF, TRACE),
        ] {
            let (mode, _, changed) = merged((home, None), (repo, None), None, RepoMay::Tighten);
            assert_eq!((mode, changed.sandbox), (repo, true), "{home:?} {repo:?}");
            assert_eq!(changed.refused_sandbox, None);
        }

        // The network opens only where the user did not close it.
        for (home, repo_mode, flag, want) in [
            ((None, None), None, None, Some(true)),
            ((None, None), AUTO, None, Some(true)),
            ((None, None), None, TRACE, Some(true)),
            ((AUTO, Some(true)), None, None, Some(true)),
            ((None, None), None, AUTO, Some(true)),
            ((AUTO, None), None, None, Some(true)),
            ((TRACE, None), AUTO, None, Some(true)),
            ((None, Some(false)), None, None, Some(false)),
            ((AUTO, Some(false)), None, None, Some(false)),
            ((TRACE, Some(false)), AUTO, None, Some(false)),
        ] {
            let repo = (repo_mode, Some(true));
            let (_, network, changed) = merged(home, repo, flag, RepoMay::Tighten);
            assert_eq!(network, want, "{home:?} {repo_mode:?} {flag:?}");
            assert_eq!(changed.refused_network, want != Some(true));
        }
        for home in [(None, None), (AUTO, Some(true)), (TRACE, Some(false))] {
            let repo = (None, Some(false));
            let (_, network, changed) = merged(home, repo, None, RepoMay::Tighten);
            assert_eq!((network, changed.network), (Some(false), true));
        }
    }

    /// 0.5.2 to 0.10.3 wrote `network = false`, and it closed the network of
    /// `--sandbox auto`.
    #[test]
    fn repo_cannot_open_the_network_of_a_flag_in_an_old_home() {
        let home = TestConfig {
            generated_posture: true,
            ..TestConfig::default()
        };
        let repo = WorkspaceTestSpec {
            sandbox: AUTO,
            network: Some(true),
            ..WorkspaceTestSpec::default()
        };
        for (flag, refused) in [(None, false), (TRACE, false), (AUTO, true), (REQUIRE, true)] {
            let (_, network, changed) = merge_posture(&home, &repo, flag, RepoMay::Tighten);
            assert_eq!(changed.refused_network, refused, "{flag:?}");
            assert_eq!(network, (!refused).then_some(true), "{flag:?}");
        }
    }

    #[test]
    fn repo_overrides() {
        for home in [None, TRACE, OFF, AUTO, REQUIRE] {
            for repo in [TRACE, OFF, AUTO, REQUIRE] {
                for network in [true, false] {
                    let (mode, open, changed) = merged(
                        (home, Some(!network)),
                        (repo, Some(network)),
                        None,
                        RepoMay::Override,
                    );
                    assert_eq!((mode, open), (repo, Some(network)));
                    let want = RepoPosture {
                        sandbox: true,
                        network: true,
                        ..RepoPosture::default()
                    };
                    assert_eq!(changed, want);
                }
            }
        }
    }

    #[test]
    fn flag_replaces_the_mode_of_the_repo_without_a_refusal() {
        for may in [RepoMay::Tighten, RepoMay::Override] {
            let (_, _, changed) = merged((AUTO, None), (TRACE, None), TRACE, may);
            assert_eq!(changed, RepoPosture::default());
        }
    }

    #[test]
    fn read_only_workspace_follows_the_same_rule() {
        for (home, repo, tightened, overridden) in [
            (true, Some(false), true, false),
            (false, Some(true), true, true),
            (true, None, true, true),
            (false, Some(false), false, false),
        ] {
            let base = TestConfig {
                strict_ro_workspace: home,
                ..TestConfig::default()
            };
            let spec = WorkspaceTestSpec {
                strict_ro_workspace: repo,
                ..WorkspaceTestSpec::default()
            };
            let resolved = spec.resolve(&base, None, RepoMay::Tighten);
            assert_eq!(resolved.strict_ro_workspace, tightened, "{home} {repo:?}");
            let refused = tightened != overridden;
            assert_eq!(resolved.repo.refused_writable_workspace, refused);
            let resolved = spec.resolve(&base, None, RepoMay::Override);
            assert_eq!(resolved.strict_ro_workspace, overridden, "{home} {repo:?}");
            assert!(!resolved.repo.refused_writable_workspace);
        }
    }

    #[test]
    fn prove_sandbox_follows_the_same_rule() {
        use SandboxMode::{Auto, Off, Require};
        for (home, repo, tightened) in [
            (Auto, Some(Off), Auto),
            (Require, Some(Auto), Require),
            (Off, Some(Auto), Auto),
            (Auto, Some(Require), Require),
            (Off, Some(Off), Off),
        ] {
            assert_eq!(merge_sandbox(home, repo, RepoMay::Tighten), tightened);
            assert_eq!(merge_sandbox(home, repo, RepoMay::Override), repo.unwrap());
        }
        assert_eq!(merge_sandbox(Require, None, RepoMay::Tighten), Require);
        assert_eq!(merge_sandbox(Off, None, RepoMay::Override), Off);
    }

    #[test]
    fn metric_decimal_edge_cases() {
        assert_eq!(
            MetricDecimal::parse("10000000000000000000000000000000000000000e-40")
                .expect("40-digit sci notation"),
            MetricDecimal::from_i64(1)
        );
        assert_eq!(
            MetricDecimal::parse("0.0000000000000000000000000000000000000000").expect("40 zeros"),
            MetricDecimal::default()
        );
        assert!(MetricDecimal::parse("0.1234567891").is_err());
        assert_eq!(
            MetricDecimal::parse_rounded_half_even("0.30000000000000004")
                .expect("rounded half even")
                .to_string(),
            "0.3"
        );
        let min_dec = MetricDecimal { scaled: i128::MIN };
        assert!(min_dec.to_string().starts_with('-'));
    }
}

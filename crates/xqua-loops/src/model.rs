//! Domain types, validated newtypes, and serialization schemas for `xqua-loops`.

use std::{collections::BTreeMap, fmt};

use serde::{Deserialize, Serialize};
use xqua_os::{Error, Result};

/// Maximum number of files permitted in a single loop pack.
pub const MAX_PACK_FILES: usize = 2_048;
/// Maximum byte length of a single file in a loop pack (1 MiB).
pub const MAX_SINGLE_FILE_BYTES: u64 = 1_048_576;
/// Maximum directory nesting depth inside a loop pack.
pub const MAX_DIR_DEPTH: usize = 16;
/// Maximum size of `<home>/loops/index.json` (16 MiB).
pub const MAX_INDEX_BYTES: u64 = 16_777_216;
/// Maximum configurable byte budget (64 MiB), also used as cumulative ingest cap.
pub const MAX_CONFIGURABLE_BUDGET: u64 = 67_108_864;
/// SHA-256 domain separation string for loop pack content digests.
pub const PACK_HASH_DOMAIN: &str = "xqua/loop-pack/v1";

/// Validated 64-character lowercase hexadecimal SHA-256 digest.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackHash(String);

impl PackHash {
    /// Parse a 64-character lowercase hex SHA-256 digest.
    pub fn parse(raw: impl Into<String>) -> Result<Self> {
        let s = raw.into();
        if !xqua_cas::hash::is_hex64(&s) {
            return Err(Error::usage(
                "loops.bad_hash",
                format!("expected 64 lowercase hex characters, got {s:?}"),
            ));
        }
        Ok(Self(s))
    }

    /// Borrow the 64-hex string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// First 2 hex characters used as the rank-34 shard key.
    pub fn shard(&self) -> &str {
        &self.0[..2]
    }
}

impl TryFrom<String> for PackHash {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        if !xqua_cas::hash::is_hex64(&value) {
            return Err(format!(
                "invalid pack sha256: expected 64 lowercase hex chars, got {value:?}"
            ));
        }
        Ok(Self(value))
    }
}

impl From<PackHash> for String {
    fn from(value: PackHash) -> Self {
        value.0
    }
}

impl fmt::Display for PackHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated pack or agent name: `[a-z0-9][a-z0-9._-]{0,63}`, never containing `".."`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PackName(String);

impl PackName {
    /// Parse a pack or agent name, failing with `loops.bad_name` (exit 1).
    pub fn parse(raw: impl Into<String>) -> Result<Self> {
        let s = raw.into();
        validate_pack_name(&s).map_err(|msg| Error::usage("loops.bad_name", msg))?;
        Ok(Self(s))
    }

    /// Borrow the validated name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_pack_name(s: &str) -> std::result::Result<(), String> {
    if s.is_empty() || s.len() > 64 {
        return Err(format!(
            "invalid name {s:?}: must be 1..=64 ASCII characters"
        ));
    }
    if s.contains("..") {
        return Err(format!("invalid name {s:?}: must not contain '..'"));
    }
    let bytes = s.as_bytes();
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "invalid name {s:?}: must start with lowercase ASCII letter or digit"
        ));
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid name {s:?}: allowed characters are [a-z0-9._-]"
        ));
    }
    Ok(())
}

impl TryFrom<String> for PackName {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        validate_pack_name(&value)?;
        Ok(Self(value))
    }
}

impl From<PackName> for String {
    fn from(value: PackName) -> Self {
        value.0
    }
}

impl fmt::Display for PackName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated relative POSIX UTF-8 path safe across Linux, macOS, and Windows.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RelPosixPath(String);

impl RelPosixPath {
    /// Validate a relative POSIX path, failing with `loops.invalid_path` (exit 2).
    pub fn parse(raw: impl Into<String>) -> Result<Self> {
        let s = raw.into();
        validate_rel_posix_path(&s).map_err(|msg| Error::operational("loops.invalid_path", msg))?;
        Ok(Self(s))
    }

    /// Borrow the validated POSIX path.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Split into POSIX path segments.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    /// True when the path starts with `<dir>/`.
    pub fn under(&self, dir: &str) -> bool {
        self.0
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
    }
}

fn is_windows_reserved_device_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub(crate) fn validate_rel_posix_path(s: &str) -> std::result::Result<(), String> {
    if s.is_empty() {
        return Err("path must not be empty".to_string());
    }
    if s.starts_with('/') || s.ends_with('/') {
        return Err(format!(
            "path {s:?} must be relative without leading or trailing '/'"
        ));
    }
    if s.contains('\\') {
        return Err(format!("path {s:?} must not contain backslashes"));
    }
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("path {s:?} contains NUL or ASCII control bytes"));
    }
    for segment in s.split('/') {
        if segment.is_empty() {
            return Err(format!("path {s:?} contains an empty segment"));
        }
        if segment == "." || segment == ".." {
            return Err(format!("path {s:?} contains traversal segment {segment:?}"));
        }
        if segment.ends_with('.') || segment.ends_with(' ') {
            return Err(format!(
                "path {s:?} segment {segment:?} ends with '.' or space"
            ));
        }
        if is_windows_reserved_device_name(segment) {
            return Err(format!(
                "path {s:?} segment {segment:?} is a Windows reserved device name"
            ));
        }
    }
    Ok(())
}

impl TryFrom<String> for RelPosixPath {
    type Error = String;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        validate_rel_posix_path(&value)?;
        Ok(Self(value))
    }
}

impl From<RelPosixPath> for String {
    fn from(value: RelPosixPath) -> Self {
        value.0
    }
}

impl fmt::Display for RelPosixPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated non-zero byte budget in `1..=MAX_CONFIGURABLE_BUDGET` (`64 MiB`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct BudgetBytes(u64);

impl BudgetBytes {
    /// Construct a validated byte budget.
    pub fn new(value: u64) -> std::result::Result<Self, String> {
        if value == 0 || value > MAX_CONFIGURABLE_BUDGET {
            return Err(format!(
                "byte budget {value} out of range 1..={MAX_CONFIGURABLE_BUDGET}"
            ));
        }
        Ok(Self(value))
    }

    /// Construct from a known-valid compile-time constant.
    pub const fn from_const(value: u64) -> Self {
        assert!(value >= 1 && value <= MAX_CONFIGURABLE_BUDGET);
        Self(value)
    }

    /// Return the raw byte ceiling.
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl TryFrom<u64> for BudgetBytes {
    type Error = String;

    fn try_from(value: u64) -> std::result::Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<BudgetBytes> for u64 {
    fn from(value: BudgetBytes) -> Self {
        value.0
    }
}

/// Configurable byte ceilings across all seven budget categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByteBudgets {
    /// Maximum bytes for each `prompts/**/*.md` file.
    pub max_prompt_bytes: BudgetBytes,
    /// Maximum bytes for each `skills/<name>/SKILL.md` file.
    pub max_skill_bytes: BudgetBytes,
    /// Maximum total bytes under a single `skills/<name>/` directory.
    pub max_skill_total_bytes: BudgetBytes,
    /// Maximum bytes for each canonical or projected agent `.md` file.
    pub max_agent_bytes: BudgetBytes,
    /// Maximum bytes for each canonical, workspace, or projected rule file.
    pub max_rule_bytes: BudgetBytes,
    /// Maximum bytes for pack/workspace `AGENTS.md` and rendered `CLAUDE.md`.
    pub max_agents_md_bytes: BudgetBytes,
    /// Maximum cumulative bytes across all payload files in a pack.
    pub max_pack_total_bytes: BudgetBytes,
}

impl Default for ByteBudgets {
    fn default() -> Self {
        Self {
            max_prompt_bytes: BudgetBytes::from_const(16_384),
            max_skill_bytes: BudgetBytes::from_const(24_576),
            max_skill_total_bytes: BudgetBytes::from_const(131_072),
            max_agent_bytes: BudgetBytes::from_const(16_384),
            max_rule_bytes: BudgetBytes::from_const(24_000),
            max_agents_md_bytes: BudgetBytes::from_const(24_000),
            max_pack_total_bytes: BudgetBytes::from_const(2_097_152),
        }
    }
}

/// Optional per-field overrides merged on top of a base `ByteBudgets`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BudgetOverrides {
    pub max_prompt_bytes: Option<BudgetBytes>,
    pub max_skill_bytes: Option<BudgetBytes>,
    pub max_skill_total_bytes: Option<BudgetBytes>,
    pub max_agent_bytes: Option<BudgetBytes>,
    pub max_rule_bytes: Option<BudgetBytes>,
    pub max_agents_md_bytes: Option<BudgetBytes>,
    pub max_pack_total_bytes: Option<BudgetBytes>,
}

impl BudgetOverrides {
    /// Merge non-`None` overrides onto `base`.
    pub fn apply(self, base: ByteBudgets) -> ByteBudgets {
        ByteBudgets {
            max_prompt_bytes: self.max_prompt_bytes.unwrap_or(base.max_prompt_bytes),
            max_skill_bytes: self.max_skill_bytes.unwrap_or(base.max_skill_bytes),
            max_skill_total_bytes: self
                .max_skill_total_bytes
                .unwrap_or(base.max_skill_total_bytes),
            max_agent_bytes: self.max_agent_bytes.unwrap_or(base.max_agent_bytes),
            max_rule_bytes: self.max_rule_bytes.unwrap_or(base.max_rule_bytes),
            max_agents_md_bytes: self.max_agents_md_bytes.unwrap_or(base.max_agents_md_bytes),
            max_pack_total_bytes: self
                .max_pack_total_bytes
                .unwrap_or(base.max_pack_total_bytes),
        }
    }
}

/// Supported workspace projection targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectionTarget {
    Claude,
    Cursor,
    AgentsMd,
    Copilot,
}

impl ProjectionTarget {
    /// Parse a single target token (`claude`, `cursor`, `agents-md`, `copilot`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "claude" => Ok(Self::Claude),
            "cursor" => Ok(Self::Cursor),
            "agents-md" => Ok(Self::AgentsMd),
            "copilot" => Ok(Self::Copilot),
            other => Err(Error::usage(
                "loops.bad_target",
                format!("unknown target {other:?}; expected claude, cursor, agents-md, or copilot"),
            )),
        }
    }

    /// Canonical kebab-case target name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::AgentsMd => "agents-md",
            Self::Copilot => "copilot",
        }
    }
}

/// Management mode for root `AGENTS.md`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentsMdMode {
    /// Seed `AGENTS.md` only when absent; preserve user edits when present.
    #[default]
    Seed,
    /// Strictly manage `AGENTS.md` from the installed pack.
    Managed,
}

impl AgentsMdMode {
    /// Parse `seed` or `managed`.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "seed" => Ok(Self::Seed),
            "managed" => Ok(Self::Managed),
            other => Err(Error::usage(
                "loops.bad_agents_md_mode",
                format!("invalid agents_md mode {other:?}; expected seed or managed"),
            )),
        }
    }

    /// Canonical snake_case representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Seed => "seed",
            Self::Managed => "managed",
        }
    }
}

/// Agent tool profile in `agents/*.md` frontmatter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolsProfile {
    #[default]
    Readonly,
    Verify,
    Full,
}

impl ToolsProfile {
    /// Parse `readonly`, `verify`, or `full`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "readonly" => Some(Self::Readonly),
            "verify" => Some(Self::Verify),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// Rule trigger kind in `rules/*.md` frontmatter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTrigger {
    AlwaysOn,
    Glob,
}

impl RuleTrigger {
    /// Parse `always_on` or `glob`.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "always_on" => Some(Self::AlwaysOn),
            "glob" => Some(Self::Glob),
            _ => None,
        }
    }
}

/// Budget enforcement category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetCategory {
    Prompt,
    Skill,
    SkillTotal,
    Agent,
    Rule,
    AgentsMd,
    PackTotal,
}

impl BudgetCategory {
    /// Canonical string label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prompt => "prompt",
            Self::Skill => "skill",
            Self::SkillTotal => "skill_total",
            Self::Agent => "agent",
            Self::Rule => "rule",
            Self::AgentsMd => "agents_md",
            Self::PackTotal => "pack_total",
        }
    }
}

/// One byte-budget ceiling overrun.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetViolation {
    pub path: String,
    pub category: BudgetCategory,
    pub actual_bytes: u64,
    pub budget_bytes: u64,
}

/// Per-file authenticated inventory entry inside `pack.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileManifestEntry {
    pub len: u64,
    pub sha256: PackHash,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPackManifest {
    schema: u32,
    name: PackName,
    version: String,
    description: String,
    sha256: PackHash,
    budgets: ByteBudgets,
    files: BTreeMap<RelPosixPath, FileManifestEntry>,
}

/// Sealed pack manifest written as `<home>/loops/packs/<sha256>/pack.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawPackManifest")]
pub struct PackManifest {
    pub schema: u32,
    pub name: PackName,
    pub version: String,
    pub description: String,
    pub sha256: PackHash,
    pub budgets: ByteBudgets,
    pub files: BTreeMap<RelPosixPath, FileManifestEntry>,
}

impl TryFrom<RawPackManifest> for PackManifest {
    type Error = String;

    fn try_from(raw: RawPackManifest) -> std::result::Result<Self, Self::Error> {
        if raw.schema != 1 {
            return Err(format!(
                "unsupported pack.json schema {}; only 1 is supported",
                raw.schema
            ));
        }
        if raw.version.trim().is_empty() {
            return Err("pack.json version must be non-empty".to_string());
        }
        Ok(Self {
            schema: raw.schema,
            name: raw.name,
            version: raw.version,
            description: raw.description,
            sha256: raw.sha256,
            budgets: raw.budgets,
            files: raw.files,
        })
    }
}

/// One pack entry in `<home>/loops/index.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexPackEntry {
    pub name: PackName,
    pub version: String,
    pub sha256: PackHash,
    pub installed_ms: u64,
    pub file_count: u32,
    pub total_bytes: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLoopsIndex {
    schema: u32,
    packs: BTreeMap<PackHash, IndexPackEntry>,
    aliases: BTreeMap<PackName, PackHash>,
}

/// Registry of installed packs and aliases at `<home>/loops/index.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawLoopsIndex")]
pub struct LoopsIndex {
    pub schema: u32,
    pub packs: BTreeMap<PackHash, IndexPackEntry>,
    pub aliases: BTreeMap<PackName, PackHash>,
}

impl Default for LoopsIndex {
    fn default() -> Self {
        Self {
            schema: 1,
            packs: BTreeMap::new(),
            aliases: BTreeMap::new(),
        }
    }
}

impl TryFrom<RawLoopsIndex> for LoopsIndex {
    type Error = String;

    fn try_from(raw: RawLoopsIndex) -> std::result::Result<Self, Self::Error> {
        if raw.schema != 1 {
            return Err(format!(
                "unsupported index.json schema {}; only 1 is supported",
                raw.schema
            ));
        }
        for (key, entry) in &raw.packs {
            if &entry.sha256 != key {
                return Err(format!(
                    "index.json pack key {key} disagrees with entry sha256 {}",
                    entry.sha256
                ));
            }
            if entry.version.trim().is_empty() {
                return Err(format!("index.json pack {key} has empty version"));
            }
        }
        Ok(Self {
            schema: raw.schema,
            packs: raw.packs,
            aliases: raw.aliases,
        })
    }
}

/// Item counts inside an installed pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallCounts {
    pub skills: usize,
    pub agents: usize,
    pub rules: usize,
    pub prompts: usize,
    pub files: usize,
}

/// Result of `xqua loops install`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallReport {
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub already_installed: bool,
    pub store_path: String,
    pub pinned_workspace: Option<String>,
    pub counts: InstallCounts,
    pub total_bytes: u64,
}

/// One row of `xqua loops ls`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListPackItem {
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub aliases: Vec<String>,
    pub file_count: u32,
    pub total_bytes: u64,
    pub installed_ms: u64,
}

/// Result of `xqua loops ls`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListReport {
    pub packs: Vec<ListPackItem>,
}

/// Verification outcome for one pack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyPackResult {
    pub name: String,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
    pub integrity_ok: bool,
    pub budgets_ok: bool,
    pub tampered_files: Vec<String>,
    pub missing_files: Vec<String>,
    pub extra_files: Vec<String>,
    pub symlinks: Vec<String>,
    pub budget_violations: Vec<BudgetViolation>,
}

/// Result of `xqua loops verify`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub verified_count: usize,
    pub failed_count: usize,
    pub results: Vec<VerifyPackResult>,
}

impl VerifyReport {
    /// Exit code (`0` pass, `4` integrity/corruption failure, `2` budget failure).
    pub fn exit_code(&self) -> i32 {
        if self.failed_count == 0 {
            xqua_os::EXIT_OK
        } else if self.results.iter().any(|r| !r.integrity_ok) {
            xqua_os::EXIT_INVARIANT
        } else {
            xqua_os::EXIT_OPERATIONAL
        }
    }
}

/// Drift kind for workspace projection `--check` (symlinks abort immediately).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    Missing,
    Modified,
    Extra,
}

/// One detected drift entry under `xqua agents sync --check`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftEntry {
    pub kind: DriftKind,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_sha256: Option<String>,
}

/// Result of `xqua agents sync` (write or `--check`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub mode: String,
    pub in_sync: bool,
    pub pack_name: String,
    pub pack_sha256: String,
    pub targets: Vec<ProjectionTarget>,
    pub agents_md_mode: AgentsMdMode,
    pub active_profile: Option<String>,
    pub written: Vec<String>,
    pub removed: Vec<String>,
    pub unchanged: usize,
    pub drift: Vec<DriftEntry>,
    pub budget_violations: Vec<BudgetViolation>,
}

impl SyncReport {
    /// Exit code (`0` in sync and within budget, `2` drift or budget violation).
    pub fn exit_code(&self) -> i32 {
        if self.in_sync && self.budget_violations.is_empty() {
            xqua_os::EXIT_OK
        } else {
            xqua_os::EXIT_OPERATIONAL
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rel_posix_path_validation() {
        assert!(RelPosixPath::parse("rules/core-loop.md").is_ok());
        assert!(RelPosixPath::parse("skills/loop/SKILL.md").is_ok());
        for bad in [
            "",
            "/abs.md",
            "trailing/",
            "a\\b.md",
            "../escape.md",
            "a/../b.md",
            "./dot.md",
            "a//b.md",
            "a\0b.md",
            "a\nb.md",
            "rules/trailing ",
            "rules/dir /a.md",
            "rules/bad.",
            "rules/CON.md",
            "skills/nul/SKILL.md",
            "rules/lpt9.txt",
            "rules/Com1",
        ] {
            let err = RelPosixPath::parse(bad).expect_err(bad);
            assert_eq!(err.code, "loops.invalid_path", "input {bad:?}");
        }
    }

    #[test]
    fn test_pack_name_validation() {
        assert!(PackName::parse("loops").is_ok());
        assert!(PackName::parse("a.b_c-1").is_ok());
        for bad in ["", "Upper", "-dash", ".dot", "a..b", "a/b", "a b"] {
            let err = PackName::parse(bad).expect_err(bad);
            assert_eq!(err.code, "loops.bad_name", "input {bad:?}");
        }
        assert!(PackName::parse("a".repeat(65)).is_err());
    }

    #[test]
    fn test_serde_rejects_invalid_manifest_and_budgets() {
        let zero_budget = r#"{"max_prompt_bytes":0,"max_skill_bytes":1,"max_skill_total_bytes":1,"max_agent_bytes":1,"max_rule_bytes":1,"max_agents_md_bytes":1,"max_pack_total_bytes":1}"#;
        assert!(serde_json::from_str::<ByteBudgets>(zero_budget).is_err());

        let over_budget = format!(
            r#"{{"max_prompt_bytes":{},"max_skill_bytes":1,"max_skill_total_bytes":1,"max_agent_bytes":1,"max_rule_bytes":1,"max_agents_md_bytes":1,"max_pack_total_bytes":1}}"#,
            MAX_CONFIGURABLE_BUDGET + 1
        );
        assert!(serde_json::from_str::<ByteBudgets>(&over_budget).is_err());

        let bad_manifest = r#"{"schema":1,"name":"loops","version":"1.0.0","description":"","sha256":"0000000000000000000000000000000000000000000000000000000000000000","budgets":{"max_prompt_bytes":1,"max_skill_bytes":1,"max_skill_total_bytes":1,"max_agent_bytes":1,"max_rule_bytes":1,"max_agents_md_bytes":1,"max_pack_total_bytes":1},"files":{"../escape":{"len":1,"sha256":"0000000000000000000000000000000000000000000000000000000000000000"}}}"#;
        assert!(serde_json::from_str::<PackManifest>(bad_manifest).is_err());

        let unknown_field = r#"{"schema":1,"packs":{},"aliases":{},"extra":1}"#;
        assert!(serde_json::from_str::<LoopsIndex>(unknown_field).is_err());
    }
}

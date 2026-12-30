//! Data shapes, constants, and cross-platform POSIX path normalization for `xqua-intel`.

use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use xqua_git::DiffStatus;
use xqua_os::{Error, Result};

/// On-disk base index schema version.
///
/// Epoch 5 adds Go packages. Readers treat any other schema as a cache miss.
pub const INDEX_SCHEMA: u32 = 5;
/// Parser version tag included in base index keys.
///
/// Change it when an index of the same commit gets other content, such as other
/// workspace members (`members-v2`) or targets. Each version keeps its own files.
pub const PARSER_VERSION: &str = "syn-3.0.10-js-v3-go-v2-members-v2";
/// Maximum serialized base index size accepted on read (64 MiB).
pub const MAX_INDEX_FILE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum `mod` recursion depth before conservative widening.
pub const MAX_MOD_DEPTH: usize = 64;
/// Default `xqua intel symbols --limit`.
pub const DEFAULT_SYMBOLS_LIMIT: usize = 200;
/// Maximum `xqua intel symbols --limit`.
pub const MAX_SYMBOLS_LIMIT: usize = 10_000;
/// Default byte budget for `build_context`.
pub const DEFAULT_CONTEXT_BUDGET_BYTES: usize = 16_384;
/// Minimum byte budget for `build_context`.
pub const MIN_CONTEXT_BUDGET_BYTES: usize = 1_024;
/// Maximum byte budget for `build_context`.
pub const MAX_CONTEXT_BUDGET_BYTES: usize = 65_536;
/// Default reference cone hop depth for `build_context`.
pub const DEFAULT_CONTEXT_HOPS: u8 = 1;
/// Maximum reference cone hop depth for `build_context`.
pub const MAX_CONTEXT_HOPS: u8 = 2;
/// Maximum extracted symbol references retained per [`FileSymbol`].
pub const MAX_SYMBOL_REFS: usize = 128;
/// Maximum lines emitted for data/value `Signature` items before truncation marker.
pub const MAX_TYPE_SIG_LINES: u32 = 40;

/// Hash domain for base index cache keys (`32` lowercase hex).
pub const DOMAIN_INTEL_BASE: &str = "xqua/intel-base/v1";
/// Hash domain for base index payload integrity digests (`64` lowercase hex).
pub const DOMAIN_INTEL_PAYLOAD: &str = "xqua/intel-payload/v1";
/// Hash domain for raw source file content digests (`64` lowercase hex).
pub const DOMAIN_INTEL_FILE: &str = "xqua/intel-file/v1";
/// Hash domain for non-`#[cfg(test)]` AST fingerprints (`64` lowercase hex).
pub const DOMAIN_INTEL_NONTEST: &str = "xqua/intel-nontest/v1";

/// On-disk immutable base index file under `<home>/intel/commits/<key>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseIndexFile {
    pub schema: u32,
    pub parser: String,
    pub key: String,
    pub commit_oid: String,
    pub tree_oid: String,
    pub workspace_rel: String,
    pub payload_hash: String,
    pub payload: BaseIndexPayload,
}

/// Source language of an indexed file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    #[default]
    Rust,
    Ts,
    Js,
    /// Serialized as `"py"` on the MCP and CLI wire.
    #[serde(rename = "py")]
    Python,
    /// Serialized as `"go"` on the MCP and CLI wire.
    #[serde(rename = "go")]
    Go,
}

impl Language {
    /// Parse `xqua intel symbols --lang` (`rust`, `js`, `ts`, `py`, or `go`).
    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "rust" => Ok(Language::Rust),
            "js" => Ok(Language::Js),
            "ts" => Ok(Language::Ts),
            "py" => Ok(Language::Python),
            "go" => Ok(Language::Go),
            other => Err(Error::usage(
                "intel.bad_lang",
                format!("unknown language {other:?}; expected rust, js, ts, py, or go"),
            )),
        }
    }
}

/// Cross-language producer-consumer task edge extracted from `xqua.toml` `[[tasks]]`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CrossLangEdge {
    pub task_name: String,
    pub producer_files: Vec<String>,
    pub consumer_outputs: Vec<String>,
    pub target_packages: Vec<String>,
}

/// Node in the bounded cross-language impact traversal.
///
/// `visited: BTreeSet<IntelGraphNode>` makes multi-hop Rust, task, and TS/JS
/// chains terminate on cyclic `[[tasks]]` graphs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IntelGraphNode {
    RustPkg(String),
    JsPkg(String),
    TsProject(String),
    Task(String),
    PyPkg(String),
    GoPkg(String),
}

/// One `replace` directive retained for Go import resolution.
///
/// `local_dir` is workspace-relative. A remote replace keeps `local` false.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedGoReplace {
    pub old_path: String,
    pub local_dir: String,
    pub local: bool,
}

/// One workspace Go module discovered from `go.mod` or `go.work`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedGoModule {
    pub path: String,
    pub dir: String,
    pub manifest_path: String,
    pub replaces: Vec<IndexedGoReplace>,
}

/// One Go package (a directory of `.go` files) inside a workspace module.
///
/// `name` and `import_path` are the same import path. That string is the
/// [`IntelGraphNode::GoPkg`] key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedGoPackage {
    pub name: String,
    pub import_path: String,
    pub module_path: String,
    pub dir: String,
    pub manifest_path: String,
    pub local_deps: Vec<String>,
    pub owned_files: Vec<String>,
    pub test_files: Vec<String>,
    /// `//go:embed` patterns from non-test files, relative to [`Self::dir`].
    pub embed_patterns: Vec<String>,
    /// `//go:embed` patterns from `_test.go` files. They do not propagate.
    pub test_embed_patterns: Vec<String>,
    pub conservative_wide: bool,
    pub wide_reasons: Vec<String>,
}

/// One workspace Python package discovered from `pyproject.toml` or source layout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedPyPackage {
    pub name: String,
    pub import_name: String,
    pub dir: String,
    pub manifest_path: String,
    pub src_root: String,
    pub local_deps: Vec<String>,
    pub owned_files: Vec<String>,
    pub test_files: Vec<String>,
    pub conservative_wide: bool,
    pub wide_reasons: Vec<String>,
}

/// One workspace JS/TS package discovered from `package.json`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IndexedJsPackage {
    pub name: String,
    pub dir: String,
    pub manifest_path: String,
    pub local_deps: Vec<String>,
    pub local_dev_deps: Vec<String>,
    pub tsconfigs: Vec<String>,
}

/// One TypeScript project discovered from `tsconfig.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedTsProject {
    pub path: String,
    pub dir: String,
    pub package: String,
    pub extends: Vec<String>,
    pub references: Vec<String>,
    pub base_url: Option<String>,
    pub paths: BTreeMap<String, Vec<String>>,
    pub owned_files: Vec<String>,
    pub test_files: Vec<String>,
    pub conservative_wide: bool,
    pub wide_reasons: Vec<String>,
}

/// Canonical indexed workspace payload for one commit tree.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseIndexPayload {
    pub packages: Vec<IndexedPackage>,
    pub external_deps: Vec<IndexedExternalDep>,
    pub files: BTreeMap<String, FileIndex>,
    #[serde(default)]
    pub js_packages: Vec<IndexedJsPackage>,
    #[serde(default)]
    pub ts_projects: Vec<IndexedTsProject>,
    #[serde(default)]
    pub cross_lang_edges: Vec<CrossLangEdge>,
    #[serde(default)]
    pub js_config_errors: Vec<String>,
    #[serde(default)]
    pub py_packages: Vec<IndexedPyPackage>,
    #[serde(default)]
    pub py_config_errors: Vec<String>,
    #[serde(default)]
    pub go_modules: Vec<IndexedGoModule>,
    #[serde(default)]
    pub go_work_replaces: Vec<IndexedGoReplace>,
    #[serde(default)]
    pub go_packages: Vec<IndexedGoPackage>,
    #[serde(default)]
    pub go_config_errors: Vec<String>,
}

/// One workspace member package in the index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedPackage {
    pub name: String,
    pub version: String,
    /// Workspace-relative POSIX directory, `"."` for the root package.
    pub dir: String,
    /// Workspace-relative POSIX path to `Cargo.toml`.
    pub manifest_path: String,
    pub proc_macro: bool,
    pub build_script: Option<String>,
    pub targets: Vec<IndexedTarget>,
    /// Direct workspace member normal dependencies (sorted, deduped).
    pub normal_deps: Vec<String>,
    /// Direct workspace member dev dependencies (sorted, deduped).
    pub dev_deps: Vec<String>,
    /// Direct workspace member build dependencies (sorted, deduped).
    pub build_deps: Vec<String>,
    /// Direct path dependency directories (members and non-member external path deps).
    pub normal_dep_dirs: Vec<String>,
    /// Direct dev path dependency directories.
    pub dev_dep_dirs: Vec<String>,
    /// Direct build path dependency directories.
    pub build_dep_dirs: Vec<String>,
}

/// A reachable non-member path dependency recorded as an intermediate graph node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedExternalDep {
    pub name: String,
    /// Workspace-relative POSIX directory if inside workspace, else normalized POSIX path.
    pub dir: String,
    pub manifest_path: String,
    pub normal_dep_dirs: Vec<String>,
    pub dev_dep_dirs: Vec<String>,
    pub build_dep_dirs: Vec<String>,
}

/// Kind of indexed Cargo target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Lib,
    Bin,
    Test,
    BuildScript,
}

/// One Cargo target inside a workspace member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedTarget {
    pub kind: TargetKind,
    pub name: String,
    pub root_path: String,
    pub test: bool,
    pub doctest: bool,
    pub rust_linkable: bool,
    pub owned_files: Vec<String>,
    /// Module path prefix for each owned `.rs` file (empty for target root).
    pub file_mod_paths: BTreeMap<String, Vec<String>>,
    pub conservative_wide: bool,
    pub wide_reasons: Vec<String>,
}

/// Outcome of parsing a `.rs` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseStatus {
    Ok,
    SyntaxError,
    NonUtf8,
    TooLarge,
    Symlink,
}

impl ParseStatus {
    /// Stable lowercase spelling for JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            ParseStatus::Ok => "ok",
            ParseStatus::SyntaxError => "syntax_error",
            ParseStatus::NonUtf8 => "non_utf8",
            ParseStatus::TooLarge => "too_large",
            ParseStatus::Symlink => "symlink",
        }
    }
}

/// One enclosing inline `mod a { ... }` step, preserving any `#[path = "..."]` attribute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineModStep {
    pub name: String,
    pub explicit_path: Option<String>,
    pub non_literal_path: bool,
}

/// One out-of-line `mod foo;` declaration inside a `.rs` file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModDecl {
    pub name: String,
    pub explicit_path: Option<String>,
    pub non_literal_path: bool,
    pub inline_steps: Vec<InlineModStep>,
    pub in_cfg_test: bool,
}

/// One `#[test]` function discovered inside a `.rs` file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ParsedTestFn {
    /// Item path inside this file (enclosing inline `mod` names + `fn` name).
    pub path: String,
    /// 1-based starting line of the `#[test]` function.
    pub line: u32,
}

/// Per-file parsed metadata (package-agnostic so shared files project cleanly).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIndex {
    pub content_hash: String,
    pub parse_status: ParseStatus,
    pub symbols: Vec<FileSymbol>,
    pub mod_decls: Vec<ModDecl>,
    pub static_includes: Vec<String>,
    pub has_dynamic_include: bool,
    pub non_test_hash: Option<String>,
    /// All `#[test]` functions found inside this file with their file-local item path and line.
    #[serde(default)]
    pub test_fns: Vec<ParsedTestFn>,
    /// True when conservative AST analysis saw macros or non-allowlisted attributes that may generate `#[test]`s.
    #[serde(default)]
    pub has_dynamic_tests: bool,
    /// True when any doc comment in this file contains a fenced or indented doc-test code block.
    #[serde(default)]
    pub has_doc_blocks: bool,
    /// True when non-literal `#[doc = ...]` attributes/macros prevent enumerating doc blocks statically.
    #[serde(default)]
    pub has_dynamic_doctests: bool,
    /// Extracted doc-test candidate names in `"<rel_file> - <sym_path> (line <N>)"` format
    /// (or `"<rel_file> - (line <N>)"` for file/crate-level docs).
    #[serde(default)]
    pub doc_test_candidates: Vec<String>,
    /// Source language of this file (`rust`, `ts`, `js`, `py`, or `go`).
    #[serde(default)]
    pub language: Language,
    /// Normalized import/re-export specifiers extracted from JS/TS source.
    #[serde(default)]
    pub js_imports: Vec<String>,
    /// True when JS/TS source contains a non-literal `import(...)` or `require(...)`.
    #[serde(default)]
    pub has_dynamic_import: bool,
}

/// Symbol category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Fn,
    Method,
    Struct,
    Enum,
    Trait,
    Impl,
    TypeAlias,
    Const,
    Static,
    Mod,
    Macro,
    Class,
    Interface,
    Variable,
    Namespace,
}

impl SymbolKind {
    /// Parse a CLI `--kind` value.
    pub fn parse(text: &str) -> Result<Self> {
        match text {
            "fn" => Ok(SymbolKind::Fn),
            "method" => Ok(SymbolKind::Method),
            "struct" => Ok(SymbolKind::Struct),
            "enum" => Ok(SymbolKind::Enum),
            "trait" => Ok(SymbolKind::Trait),
            "impl" => Ok(SymbolKind::Impl),
            "type_alias" => Ok(SymbolKind::TypeAlias),
            "const" => Ok(SymbolKind::Const),
            "static" => Ok(SymbolKind::Static),
            "mod" => Ok(SymbolKind::Mod),
            "macro" => Ok(SymbolKind::Macro),
            "class" => Ok(SymbolKind::Class),
            "interface" => Ok(SymbolKind::Interface),
            "variable" => Ok(SymbolKind::Variable),
            "namespace" => Ok(SymbolKind::Namespace),
            other => Err(Error::usage(
                "intel.bad_kind",
                format!(
                    "unknown symbol kind {other:?}; expected one of fn, method, struct, enum, trait, impl, type_alias, const, static, mod, macro, class, interface, variable, namespace"
                ),
            )),
        }
    }

    /// Stable lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            SymbolKind::Fn => "fn",
            SymbolKind::Method => "method",
            SymbolKind::Struct => "struct",
            SymbolKind::Enum => "enum",
            SymbolKind::Trait => "trait",
            SymbolKind::Impl => "impl",
            SymbolKind::TypeAlias => "type_alias",
            SymbolKind::Const => "const",
            SymbolKind::Static => "static",
            SymbolKind::Mod => "mod",
            SymbolKind::Macro => "macro",
            SymbolKind::Class => "class",
            SymbolKind::Interface => "interface",
            SymbolKind::Variable => "variable",
            SymbolKind::Namespace => "namespace",
        }
    }
}

/// Rust visibility tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Visibility {
    Public,
    Restricted,
    Private,
}

/// Package-agnostic symbol stored inside `FileIndex`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FileSymbol {
    pub qualified_name: String,
    pub name: String,
    pub kind: SymbolKind,
    pub visibility: Visibility,
    pub start_line: u32,
    pub end_line: u32,
    pub is_test: bool,
    pub is_test_fn: bool,
    /// Span-independent 16-hex token fingerprint of this item for symbol diffing.
    pub token_hash: String,
    /// Last 1-based line of the symbol header/signature (`start_line..=end_line`).
    #[serde(default)]
    pub sig_end_line: u32,
    /// Deduplicated, bounded identifier/path references extracted from this symbol.
    #[serde(default)]
    pub refs: Vec<String>,
}

/// Projected symbol entry emitted by `xqua intel symbols`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SymbolEntry {
    pub package: String,
    pub qualified_name: String,
    pub name: String,
    pub kind: SymbolKind,
    pub visibility: Visibility,
    pub file: String,
    pub start_line: u32,
    pub end_line: u32,
    pub is_test: bool,
    pub is_test_fn: bool,
    /// `"base"` or `"overlay"`.
    pub source: String,
}

/// One parse error entry reported by `xqua intel index`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ParseErrorEntry {
    pub file: String,
    pub status: ParseStatus,
}

/// Report returned by `index_workspace`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexReport {
    pub workspace_root: String,
    pub base_commit: Option<String>,
    pub base_tree: Option<String>,
    pub index_key: Option<String>,
    pub schema: u32,
    pub parser: String,
    pub cached: bool,
    pub rebuilt_from_corrupt: bool,
    pub packages: usize,
    pub files: usize,
    pub overlay_files: usize,
    pub symbols: usize,
    pub parse_errors: Vec<ParseErrorEntry>,
    pub fallback_reasons: Vec<String>,
}

/// Query parameters for `query_symbols`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolQuery {
    pub query: Option<String>,
    pub packages: Vec<String>,
    pub kinds: Vec<SymbolKind>,
    pub file: Option<String>,
    pub language: Option<Language>,
    pub public_only: bool,
    pub limit: usize,
}

/// Report returned by `query_symbols`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolsReport {
    pub base_commit: Option<String>,
    pub overlay_files: usize,
    pub total_matched: usize,
    pub truncated: bool,
    pub symbols: Vec<SymbolEntry>,
}

/// How the impact diff base was selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaseSource {
    Flag,
    Session,
    Head,
    Files,
    None,
}

impl BaseSource {
    /// Stable lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            BaseSource::Flag => "flag",
            BaseSource::Session => "session",
            BaseSource::Head => "head",
            BaseSource::Files => "files",
            BaseSource::None => "none",
        }
    }
}

/// Conservative widening tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WideningScope {
    None,
    Package,
    Workspace,
}

impl WideningScope {
    /// Stable lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            WideningScope::None => "none",
            WideningScope::Package => "package",
            WideningScope::Workspace => "workspace",
        }
    }
}

/// Kind of affected test target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AffectedTargetKind {
    Lib,
    Bin,
    Test,
    Doctest,
}

/// One affected Cargo test target.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AffectedTarget {
    pub package: String,
    pub kind: AffectedTargetKind,
    pub name: String,
}

/// Kind of affected Cargo check/clippy target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckTargetKind {
    Lib,
    LibTest,
    Bin,
    BinTest,
    Test,
}

/// One affected Cargo check/clippy target.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AffectedCheckTarget {
    pub package: String,
    pub kind: CheckTargetKind,
    pub name: String,
}

/// One changed file in `ImpactReport`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedFile {
    pub path: String,
    pub status: String,
    pub cfg_test_only: bool,
}

/// One changed symbol in `ImpactReport`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ChangedSymbol {
    pub package: String,
    pub qualified_name: String,
    pub kind: SymbolKind,
    pub change: String,
    pub file: String,
}

/// Test granularity for `xqua test --affected`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestGranularity {
    #[default]
    Target,
    Test,
}

/// Per-target test selection produced by `compute_test_reachability`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SelectedTargetTests {
    pub package: String,
    pub target_kind: AffectedTargetKind,
    pub target_name: String,
    /// Exact `libtest` test paths (`--exact`) when `!wide_target`.
    pub tests: Vec<String>,
    /// True when conservative widening requires running the whole target.
    pub wide_target: bool,
    pub wide_reasons: Vec<String>,
}

/// Per-test reachability plan across Rust and polyglot targets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestReachabilityPlan {
    pub per_target: Vec<SelectedTargetTests>,
    /// JS/TS project root -> affected test files (workspace-relative POSIX paths).
    pub js_test_files: BTreeMap<String, Vec<String>>,
    /// Python package name -> affected test files (workspace-relative POSIX paths).
    pub py_test_files: BTreeMap<String, Vec<String>>,
    /// Go package import path -> affected `Test*` names.
    pub go_test_patterns: BTreeMap<String, Vec<String>>,
}

/// Request options for `compute_impact`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactRequest {
    /// Explicit `--base <ref>`.
    pub base_ref: Option<String>,
    /// Active session's `RepoRecord.base_commit`, when inside a session worktree.
    pub session_base_commit: Option<String>,
    /// Explicit `--files <path>...` what-if list.
    pub files: Option<Vec<String>>,
}

/// Report returned by `compute_impact`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactReport {
    pub workspace_root: String,
    pub base_commit: Option<String>,
    pub base_source: BaseSource,
    pub widened: WideningScope,
    pub fallback_reasons: Vec<String>,
    pub changed_files: Vec<ChangedFile>,
    pub changed_symbols: Vec<ChangedSymbol>,
    pub affected_packages: Vec<String>,
    pub affected_targets: Vec<AffectedTarget>,
    /// Affected targets with `test = false`. Only a command that names one runs it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_targets: Vec<AffectedTarget>,
    pub affected_check_packages: Vec<String>,
    pub affected_check_targets: Vec<AffectedCheckTarget>,
}

/// Role of an item in a [`ContextReport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextRole {
    Primary,
    Dependency,
    Caller,
}

/// Source representation mode for a [`ContextItem`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextRepresentation {
    Full,
    Signature,
}

/// Request options for `build_context`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextRequest {
    pub query: Option<String>,
    pub packages: Vec<String>,
    pub file: Option<String>,
    pub affected: bool,
    pub base_ref: Option<String>,
    pub session_base_commit: Option<String>,
    pub budget_bytes: usize,
    pub hops: u8,
    pub include_tests: bool,
}

/// One packed symbol item inside [`ContextReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextItem {
    pub package: String,
    pub qualified_name: String,
    pub kind: SymbolKind,
    pub visibility: Visibility,
    pub file: String,
    pub start_line: u32,
    pub end_line: u32,
    pub sig_end_line: u32,
    pub role: ContextRole,
    pub representation: ContextRepresentation,
    pub hop: u8,
    pub source: String,
    pub content: String,
    pub content_bytes: usize,
}

/// Byte-budgeted context cone report returned by `build_context`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextReport {
    pub workspace_root: String,
    pub base_commit: Option<String>,
    pub overlay_files: usize,
    pub budget_bytes: usize,
    pub used_bytes: usize,
    pub hops: u8,
    pub include_tests: bool,
    pub truncated: bool,
    pub omitted_items: usize,
    pub items: Vec<ContextItem>,
}

/// Minimum byte budget for `build_failure_context`.
pub const MIN_FAILURE_CONTEXT_BUDGET_BYTES: usize = 1_024;
/// Default byte budget for `build_failure_context`.
pub const DEFAULT_FAILURE_CONTEXT_BUDGET_BYTES: usize = 8_192;
/// Maximum byte budget for `build_failure_context`.
pub const MAX_FAILURE_CONTEXT_BUDGET_BYTES: usize = 32_768;
/// Maximum distinct failing tests resolved per report.
pub const MAX_FAILURE_CONTEXT_ITEMS: usize = 8;
/// Line radius of a fallback window around a failing line outside indexed symbols.
pub const FALLBACK_SNIPPET_RADIUS_LINES: u32 = 12;

/// Input seed extracted from one failing test assertion or panic.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FailureSeed {
    pub suite: String,
    pub test: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right: Option<String>,
}

/// Request sent to `build_failure_context` / `IntelRpcRequest::FailureContext`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureContextRequest {
    pub seeds: Vec<FailureSeed>,
    pub budget_bytes: usize,
}

/// How the primary source block for a failing frame was resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureFrameKind {
    /// Indexed symbol enclosing `(file, line)` or matching the test name.
    EnclosingSymbol,
    /// Bounded line window when `(file, line)` is outside indexed symbols.
    LineWindow,
    /// No workspace-contained source file could be resolved.
    AssertionOnly,
}

/// One 1-hop production callee signature referenced by a failing frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureCalleeSlice {
    pub package: String,
    pub qualified_name: String,
    pub kind: SymbolKind,
    pub file: String,
    pub start_line: u32,
    pub sig_end_line: u32,
    pub content: String,
    pub content_bytes: usize,
}

/// One resolved failure frame: assertion diff, primary code, and 1-hop callees.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureFrameContext {
    pub suite: String,
    pub test: String,
    pub frame_kind: FailureFrameKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    pub content_bytes: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub callees: Vec<FailureCalleeSlice>,
}

/// `failure_context` payload attached to non-zero `xqua test` runs.
///
/// `used_bytes` counts raw `content` bytes (frames plus callees), not JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureContextReport {
    /// `"ok"` when resolved, or `"unavailable"` on non-fatal intel fallback.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    pub overlay_files: usize,
    pub budget_bytes: usize,
    pub used_bytes: usize,
    pub truncated: bool,
    pub omitted_failures: usize,
    pub omitted_callees: usize,
    pub frames: Vec<FailureFrameContext>,
}

impl FailureContextReport {
    /// Non-fatal degraded report: the test exit code stays authoritative.
    pub fn unavailable(reason_code: &str, budget_bytes: usize) -> Self {
        Self {
            status: "unavailable".to_string(),
            reason_code: Some(reason_code.to_string()),
            base_commit: None,
            overlay_files: 0,
            budget_bytes: clamp_failure_budget(budget_bytes),
            used_bytes: 0,
            truncated: false,
            omitted_failures: 0,
            omitted_callees: 0,
            frames: Vec::new(),
        }
    }
}

/// Clamp a requested failure-context budget into its supported range.
pub fn clamp_failure_budget(budget_bytes: usize) -> usize {
    budget_bytes.clamp(
        MIN_FAILURE_CONTEXT_BUDGET_BYTES,
        MAX_FAILURE_CONTEXT_BUDGET_BYTES,
    )
}

/// Normalize a filesystem path lexically, stripping Windows verbatim prefixes.
pub fn normalize_fs_path(path: &Path) -> PathBuf {
    let simplified = xqua_os::simplify_windows_verbatim(path.to_path_buf());
    let mut out = PathBuf::new();
    for component in simplified.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Convert a path string (supporting Windows `\\?\` verbatim and `\` separators)
/// into a normalized workspace-relative POSIX path, or `None` if it escapes `ws_root`.
pub fn normalize_posix_rel(ws_root: &str, path: &str) -> Option<String> {
    let strip_verbatim = |raw: &str| -> String {
        let p = xqua_os::simplify_windows_verbatim(PathBuf::from(raw));
        let s = p.to_string_lossy().replace('\\', "/");
        if let Some(rest) = s.strip_prefix("//?/") {
            rest.to_string()
        } else {
            s
        }
    };
    let root_norm = collapse_posix(&strip_verbatim(ws_root))?;
    let path_clean = strip_verbatim(path);
    let is_abs = path_clean.starts_with('/')
        || (path_clean.len() >= 2
            && path_clean.as_bytes()[0].is_ascii_alphabetic()
            && path_clean.as_bytes()[1] == b':');
    let rel = if is_abs {
        let abs = collapse_posix(&path_clean)?;
        let root_trim = root_norm.trim_end_matches('/');
        if abs == root_trim {
            return Some(".".to_string());
        }
        let prefix = format!("{root_trim}/");
        abs.strip_prefix(&prefix)?.to_string()
    } else {
        collapse_rel_posix(&path_clean)?
    };
    if rel.is_empty() {
        Some(".".to_string())
    } else {
        Some(rel)
    }
}

/// Convert an absolute or relative `Path` to a workspace-relative POSIX string.
pub fn to_workspace_rel(ws_root: &Path, path: &Path) -> Option<String> {
    let ws = normalize_fs_path(ws_root);
    let p = normalize_fs_path(path);
    normalize_posix_rel(&ws.to_string_lossy(), &p.to_string_lossy())
}

/// Validate a user-supplied `--files` workspace-relative path (R13).
pub fn validate_rel_input(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Err(Error::usage(
            "intel.bad_path",
            "file path must not be empty",
        ));
    }
    let posix = raw.replace('\\', "/");
    if posix.starts_with('/')
        || (posix.len() >= 2
            && posix.as_bytes()[0].is_ascii_alphabetic()
            && posix.as_bytes()[1] == b':')
    {
        return Err(Error::usage(
            "intel.bad_path",
            format!("file path {raw:?} must be workspace-relative, not absolute"),
        ));
    }
    let Some(rel) = collapse_rel_posix(&posix) else {
        return Err(Error::usage(
            "intel.bad_path",
            format!("file path {raw:?} escapes the workspace root"),
        ));
    };
    if rel.is_empty() || rel == "." {
        return Err(Error::usage(
            "intel.bad_path",
            format!("file path {raw:?} must name a file inside the workspace"),
        ));
    }
    Ok(rel)
}

/// Join a workspace-relative POSIX directory and a relative subpath, rejecting escapes above root.
pub fn join_rel_posix(base_dir: &str, rel: &str) -> Option<String> {
    let rel_clean = rel.replace('\\', "/");
    if rel_clean.starts_with('/')
        || (rel_clean.len() >= 2
            && rel_clean.as_bytes()[0].is_ascii_alphabetic()
            && rel_clean.as_bytes()[1] == b':')
    {
        return None;
    }
    let combined = if base_dir.is_empty() || base_dir == "." {
        rel_clean
    } else {
        format!("{base_dir}/{rel_clean}")
    };
    collapse_rel_posix(&combined)
}

/// Parent directory of a workspace-relative POSIX path (`""` for top-level files).
pub fn parent_rel_posix(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some((parent, _)) => parent,
        None => "",
    }
}

/// Collapse an absolute POSIX path (`/` or drive-letter prefixed), normalizing `.` and `..`.
fn collapse_posix(path: &str) -> Option<String> {
    let (prefix, rest) = if path.len() >= 2
        && path.as_bytes()[0].is_ascii_alphabetic()
        && path.as_bytes()[1] == b':'
    {
        let drive = path[..2].to_ascii_uppercase();
        let tail = path[2..].trim_start_matches('/');
        (format!("{drive}/"), tail)
    } else if let Some(tail) = path.strip_prefix('/') {
        ("/".to_string(), tail)
    } else {
        return collapse_rel_posix(path);
    };
    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
        } else {
            stack.push(seg);
        }
    }
    Some(format!("{prefix}{}", stack.join("/")))
}

/// Collapse a relative POSIX path; returns `None` if `..` escapes above the root.
pub fn collapse_rel_posix(path: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop()?;
        } else {
            stack.push(seg);
        }
    }
    Some(stack.join("/"))
}

/// Map a `DiffStatus` to its stable JSON status string.
pub fn diff_status_str(status: DiffStatus) -> &'static str {
    status.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_windows_verbatim_and_backslash_normalization() {
        assert_eq!(
            normalize_posix_rel(r"\\?\C:\repo", r"\\?\C:\repo\crates\a\src\lib.rs").as_deref(),
            Some("crates/a/src/lib.rs")
        );
        assert_eq!(
            normalize_posix_rel(r"C:\repo", r"crates\a\src\lib.rs").as_deref(),
            Some("crates/a/src/lib.rs")
        );
        assert_eq!(
            normalize_posix_rel("/repo", "/repo/crates/a/./src/../src/lib.rs").as_deref(),
            Some("crates/a/src/lib.rs")
        );
        assert_eq!(normalize_posix_rel("/repo", "/other/lib.rs"), None);
        assert_eq!(normalize_posix_rel("/repo", "../escape.rs"), None);
        assert_eq!(
            validate_rel_input(r"crates\a\src\lib.rs").expect("rel"),
            "crates/a/src/lib.rs"
        );
        assert_eq!(
            validate_rel_input("/abs/path.rs").expect_err("abs").code,
            "intel.bad_path"
        );
        assert_eq!(
            validate_rel_input("../escape.rs").expect_err("escape").code,
            "intel.bad_path"
        );
        assert_eq!(
            validate_rel_input("").expect_err("empty").code,
            "intel.bad_path"
        );
        assert_eq!(
            validate_rel_input("crates/a/").expect("trailing slash"),
            "crates/a"
        );
    }

    #[test]
    fn test_v1_base_index_deserializes_with_defaults() {
        let v1_json = r#"{
            "schema": 1,
            "parser": "syn-3.0.10-v1",
            "key": "0123456789abcdef0123456789abcdef",
            "commit_oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "tree_oid": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "workspace_rel": ".",
            "payload_hash": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "payload": {
                "packages": [],
                "external_deps": [],
                "files": {
                    "src/lib.rs": {
                        "content_hash": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                        "parse_status": "ok",
                        "symbols": [
                            {
                                "qualified_name": "alpha",
                                "name": "alpha",
                                "kind": "fn",
                                "visibility": "public",
                                "start_line": 1,
                                "end_line": 3,
                                "is_test": false,
                                "is_test_fn": false,
                                "token_hash": "0123456789abcdef"
                            }
                        ],
                        "mod_decls": [],
                        "static_includes": [],
                        "has_dynamic_include": false,
                        "non_test_hash": null
                    }
                }
            }
        }"#;
        let parsed: BaseIndexFile = serde_json::from_str(v1_json)
            .expect("v1 BaseIndexFile deserializes via serde(default)");
        let file = &parsed.payload.files["src/lib.rs"];
        assert!(file.test_fns.is_empty());
        assert!(!file.has_dynamic_tests);
        assert!(!file.has_doc_blocks);
        assert!(!file.has_dynamic_doctests);
        assert!(file.doc_test_candidates.is_empty());
        assert_eq!(file.language, Language::Rust);
        assert!(file.js_imports.is_empty());
        assert!(!file.has_dynamic_import);
        assert!(parsed.payload.js_packages.is_empty());
        assert!(parsed.payload.ts_projects.is_empty());
        assert!(parsed.payload.cross_lang_edges.is_empty());
        assert!(parsed.payload.py_packages.is_empty());
        assert!(parsed.payload.py_config_errors.is_empty());
        assert!(parsed.payload.go_modules.is_empty());
        assert!(parsed.payload.go_work_replaces.is_empty());
        assert!(parsed.payload.go_packages.is_empty());
        assert!(parsed.payload.go_config_errors.is_empty());
        let sym = &file.symbols[0];
        assert_eq!(sym.sig_end_line, 0);
        assert!(sym.refs.is_empty());
        assert_eq!(PARSER_VERSION, "syn-3.0.10-js-v3-go-v2-members-v2");
        assert_eq!(INDEX_SCHEMA, 5);
        assert_eq!(Language::parse("go").unwrap(), Language::Go);
    }
}

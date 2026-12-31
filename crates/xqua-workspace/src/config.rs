//! Parse, validate, and edit the shareable `xqua.toml`.
//!
//! Defined tables are typed; reserved tables are accepted and preserved through
//! `toml_edit`; unknown top-level tables and unknown keys in defined tables are
//! refused. Editing a member never rewrites comments or reserved tables.

use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};

use toml_edit::{
    Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, TableLike, Value, value,
};
use xqua_cas::hash::{argv_digest, hex_decode_32, is_hex16, pubkey_id};
use xqua_git::{GitRef, RepoId, validate_oid};
use xqua_home::{
    DevCodegen, FlakeDetectMode, LinkSplice, MAX_FLAKE_RETRIES, MAX_QUARANTINE_THRESHOLD,
    MAX_QUARANTINE_TTL_SECS, MIN_QUARANTINE_THRESHOLD, QuarantineMode, RemoteMode, TestCacheMode,
    TestConfinementMode, TestEnvIsolation, TestSandboxMode, invalid_test_env_allowlist_reason,
};
use xqua_os::{Error, GrantAccess, GrantSpec, MAX_GRANTS, ReadPatchMode, Result, SandboxMode};

use crate::{
    gate::GateKind,
    model::{
        AutoresearchDirection, AutoresearchSpec, BuildConfig, CapabilitiesPolicy,
        CapabilityEnforcement, CapabilityKind, CapabilityProfile, GateSpec, GateTestCachePolicy,
        GoWorkspaceConfig, JsWorkspaceConfig, LawEnforcement, LawsPolicy, Member, MetricDecimal,
        ProveFormalSpec, ProveFuzzEngine, ProveFuzzSpec, ProveModelKind, ProveModelSearch,
        ProveModelSpec, ProveSimKind, ProveSimSpec, ProveSpec, ProveTargetKind,
        PythonWorkspaceConfig, QueueApprovals, RemoteWorkspaceConfig, RustFormalBackend,
        SigningPolicy, TaskParamSpec, TaskParamType, TaskSpec, TrustedKey, WorkspaceTestSpec,
    },
    scope::{ScopePolicy, validate_glob},
};

/// Tables xqua parses with types.
const DEFINED_TABLES: &[&str] = &[
    "workspace",
    "sessions",
    "gates",
    "scope",
    "laws",
    "capabilities",
    "tasks",
    "build",
    "remote",
    "test",
    "prove",
    "js",
    "python",
    "go",
];
/// Tables xqua accepts and preserves but does not interpret.
pub const RESERVED_TABLES: &[&str] = &["toolchains", "packages", "loops", "intel", "sim"];
/// Task table keys accepted in `[[tasks]]`.
const TASK_KEYS: &[&str] = &[
    "name",
    "description",
    "argv",
    "depends_on",
    "inputs",
    "outputs",
    "cwd",
    "env",
    "secrets",
    "cache",
    "stage_inputs",
    "side_effect",
    "network",
    "sandbox",
    "read_patch",
    "params",
    "ro_paths",
    "rw_paths",
];
/// Param table keys accepted in `[[tasks.params]]`.
const TASK_PARAM_KEYS: &[&str] = &["name", "type", "values", "default", "required"];
/// Maximum number of glob entries allowed in `[test].inputs`.
const MAX_TEST_INPUTS: usize = 256;

/// `default_env` keys that cannot be declared as task secrets.
const RESERVED_SECRET_ENV_KEYS: &[&str] = &[
    "HOME",
    "PATH",
    "TERM",
    "LANG",
    "LC_ALL",
    "TZ",
    "CARGO_HOME",
    "RUSTUP_HOME",
];

/// The typed content of one `xqua.toml`, without a root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceConfig {
    /// `[workspace].name`.
    pub name: String,
    /// `[workspace].members`.
    pub members: Vec<Member>,
    /// Declared checks.
    pub gates: Vec<GateSpec>,
    /// `[gates].required`.
    pub required: Vec<String>,
    /// `[scope]`, empty when the table is absent.
    pub scope: ScopePolicy,
    /// `[gates.signing]`, default when absent.
    pub signing: SigningPolicy,
    /// Declared typed tasks.
    pub tasks: Vec<TaskSpec>,
    /// `[build]`, default when the table is absent.
    pub build: BuildConfig,
    /// `[remote]`, default when the table is absent.
    pub remote: RemoteWorkspaceConfig,
    /// `[test]`, default when the table is absent.
    pub test: WorkspaceTestSpec,
    /// `[gates].test_cache`, default `Off` when absent.
    pub gates_test_cache: GateTestCachePolicy,
    /// `[prove]`, default when the table is absent.
    pub prove: ProveSpec,
    /// `[js]`, default when the table is absent.
    pub js: JsWorkspaceConfig,
    /// `[python]`, default when the table is absent.
    pub python: PythonWorkspaceConfig,
    /// `[go]`, default when the table is absent.
    pub go: GoWorkspaceConfig,
    /// `[sessions].queue_approvals`, `Fresh` when absent.
    pub queue_approvals: QueueApprovals,
    /// `[laws]`, empty when absent.
    pub laws: LawsPolicy,
    /// `[capabilities]`, empty when absent.
    pub capabilities: CapabilitiesPolicy,
}

impl WorkspaceConfig {
    /// Effective test-result cache policy for `check_name`: check-level
    /// `[[gates.checks]].test_cache` overrides `[gates].test_cache`, which
    /// defaults to `GateTestCachePolicy::Off`.
    pub fn effective_test_cache(&self, check_name: &str) -> GateTestCachePolicy {
        self.gates
            .iter()
            .find(|gate| gate.name == check_name)
            .and_then(|gate| gate.test_cache)
            .unwrap_or(self.gates_test_cache)
    }
}

/// Parse a document that has already been read.
pub fn parse_document(doc: &DocumentMut) -> Result<WorkspaceConfig> {
    for (key, _) in doc.iter() {
        if !DEFINED_TABLES.contains(&key) && !RESERVED_TABLES.contains(&key) {
            return Err(Error::operational(
                "workspace.unknown_table",
                format!("unknown table [{key}] in xqua.toml"),
            ));
        }
    }

    let workspace = doc
        .get("workspace")
        .and_then(Item::as_table)
        .ok_or_else(|| {
            Error::operational("workspace.invalid_schema", "xqua.toml needs [workspace]")
        })?;
    check_keys(workspace, &["schema", "name", "members"], "workspace")?;
    let schema = workspace
        .get("schema")
        .and_then(Item::as_integer)
        .ok_or_else(|| {
            Error::operational(
                "workspace.invalid_schema",
                "[workspace].schema must be the integer 1",
            )
        })?;
    if schema != 1 {
        return Err(Error::operational(
            "workspace.invalid_schema",
            format!("[workspace].schema is {schema}; only 1 is understood"),
        ));
    }
    let name = workspace
        .get("name")
        .and_then(Item::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| {
            Error::operational(
                "workspace.invalid_schema",
                "[workspace].name must be a non-empty string",
            )
        })?
        .to_string();
    let members = parse_members(workspace.get("members"))?;

    let mut queue_approvals = QueueApprovals::Fresh;
    if let Some(sessions) = doc.get("sessions") {
        let sessions = sessions.as_table().ok_or_else(|| {
            Error::operational("workspace.invalid_schema", "[sessions] must be a table")
        })?;
        check_keys(sessions, &["landing", "queue_approvals"], "sessions")?;
        queue_approvals = optional_enum(
            sessions.get("queue_approvals"),
            QueueApprovals::parse,
            "[sessions].queue_approvals must be \"fresh\" or \"carry-disjoint\"",
        )?
        .unwrap_or_default();
        if let Some(landing) = sessions.get("landing") {
            let landing = landing.as_str().ok_or_else(|| {
                Error::operational(
                    "workspace.invalid_schema",
                    "[sessions].landing must be a string",
                )
            })?;
            if landing != "gated" {
                return Err(Error::operational(
                    "workspace.invalid_schema",
                    format!("[sessions].landing must be \"gated\", not {landing:?}"),
                ));
            }
        }
    }

    let mut required = Vec::new();
    let mut gates = Vec::new();
    let mut signing = SigningPolicy::default();
    let mut gates_test_cache = GateTestCachePolicy::Off;
    if let Some(item) = doc.get("gates") {
        let gates_table = item.as_table().ok_or_else(|| {
            Error::operational("workspace.invalid_schema", "[gates] must be a table")
        })?;
        check_keys(
            gates_table,
            &["required", "checks", "signing", "test_cache"],
            "gates",
        )?;
        if let Some(item) = gates_table.get("required") {
            let array = item.as_array().ok_or_else(|| {
                Error::operational(
                    "workspace.invalid_schema",
                    "[gates].required must be an array of strings",
                )
            })?;
            for value in array.iter() {
                required.push(
                    value
                        .as_str()
                        .ok_or_else(|| {
                            Error::operational(
                                "workspace.invalid_schema",
                                "[gates].required must contain only strings",
                            )
                        })?
                        .to_string(),
                );
            }
        }
        if let Some(item) = gates_table.get("checks") {
            parse_checks(item, &mut gates)?;
        }
        signing = parse_signing(gates_table.get("signing"))?;
        gates_test_cache =
            optional_gate_test_cache_item(gates_table.get("test_cache"), "gates.test_cache")?
                .unwrap_or(GateTestCachePolicy::Off);
    }

    let mut seen = std::collections::BTreeSet::new();
    for gate in &gates {
        if !seen.insert(gate.name.clone()) {
            return Err(Error::operational(
                "workspace.gate_duplicate",
                format!("gate {} is declared more than once", gate.name),
            ));
        }
    }
    for name in &required {
        let count = gates.iter().filter(|gate| &gate.name == name).count();
        if count != 1 {
            return Err(Error::operational(
                "workspace.gate_required_missing",
                format!("required gate {name} needs exactly one [[gates.checks]] entry"),
            ));
        }
    }

    let scope = parse_scope(doc.get("scope"))?;
    if !scope.high_risk.is_empty() && required.is_empty() {
        return Err(Error::operational(
            "workspace.high_risk_needs_gate",
            "scope.high_risk needs at least one [gates].required entry",
        ));
    }
    let laws = parse_laws(doc.get("laws"))?;
    let capabilities = parse_capabilities(doc.get("capabilities"))?;
    if let Some(default_name) = &capabilities.default_profile
        && capabilities.profile(default_name).is_none()
    {
        return Err(Error::operational(
            "workspace.unknown_capability_profile",
            format!(
                "[capabilities].default_profile {default_name:?} is not declared in [[capabilities.profiles]]"
            ),
        ));
    }
    for gate in &gates {
        if let Some(profile_name) = &gate.capability_profile
            && capabilities.profile(profile_name).is_none()
        {
            return Err(Error::operational(
                "workspace.unknown_capability_profile",
                format!(
                    "gate {:?} references unknown capability_profile {profile_name:?}",
                    gate.name
                ),
            ));
        }
        if gate.kind() == GateKind::Test {
            let effective_profile = gate
                .capability_profile
                .as_deref()
                .and_then(|name| capabilities.profile(name))
                .or_else(|| capabilities.effective_default_profile());
            if let Some(profile) = effective_profile {
                if gate.network && !profile.allow.contains(&CapabilityKind::Net) {
                    return Err(Error::operational(
                        "workspace.capability_profile_conflict",
                        format!(
                            "gate {:?} enables network = true, which conflicts with capability profile {:?} (missing \"net\")",
                            gate.name, profile.name
                        ),
                    ));
                }
                if gate.sandbox == SandboxMode::Off
                    && (!profile.allow.contains(&CapabilityKind::Fs)
                        || !profile.allow.contains(&CapabilityKind::Net)
                        || !profile.allow.contains(&CapabilityKind::Process))
                {
                    return Err(Error::operational(
                        "workspace.capability_profile_conflict",
                        format!(
                            "gate {:?} sets sandbox = \"off\", which conflicts with capability profile {:?} (requires \"fs\", \"net\", and \"process\")",
                            gate.name, profile.name
                        ),
                    ));
                }
            }
        }
    }
    let tasks = parse_tasks(doc.get("tasks"))?;
    let build = parse_build(doc.get("build"))?;
    let remote = parse_remote(doc.get("remote"))?;
    let test = parse_test(doc.get("test"))?;
    let prove = parse_prove(doc.get("prove"))?;
    let js = parse_js(doc.get("js"))?;
    let python = parse_python(doc.get("python"))?;
    let go = parse_go(doc.get("go"))?;

    Ok(WorkspaceConfig {
        name,
        members,
        gates,
        required,
        scope,
        signing,
        tasks,
        build,
        remote,
        test,
        gates_test_cache,
        prove,
        js,
        python,
        go,
        queue_approvals,
        laws,
        capabilities,
    })
}

fn parse_prove(item: Option<&Item>) -> Result<ProveSpec> {
    let Some(item) = item else {
        return Ok(ProveSpec::default());
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| invalid_schema("[prove] must be a table"))?;
    check_keys(
        table,
        &[
            "sandbox",
            "read_patch",
            "fail_on_unverified",
            "fuzz",
            "sim",
            "formal",
            "model",
        ],
        "prove",
    )?;
    let sandbox = optional_enum(
        table.get("sandbox"),
        SandboxMode::parse,
        "[prove].sandbox must be auto, require, or off",
    )?;
    let read_patch = optional_read_patch_item(table.get("read_patch"), "[prove].read_patch")?;
    let fail_on_unverified = optional_bool(
        table.get("fail_on_unverified"),
        "[prove].fail_on_unverified",
    )?;
    let fuzz = parse_prove_fuzz(table.get("fuzz"))?;
    let sim = parse_prove_sim(table.get("sim"))?;
    let formal = parse_prove_formal(table.get("formal"))?;
    let model = parse_prove_model(table.get("model"))?;
    Ok(ProveSpec {
        sandbox,
        read_patch,
        fail_on_unverified,
        fuzz,
        sim,
        formal,
        model,
    })
}

fn parse_prove_fuzz(item: Option<&Item>) -> Result<Vec<ProveFuzzSpec>> {
    let tables = table_array(item, "[[prove.fuzz]]")?;
    let mut seen_names = BTreeSet::new();
    let mut out = Vec::with_capacity(tables.len());
    for table in tables {
        check_keys(
            table,
            &[
                "name",
                "package",
                "target_kind",
                "target",
                "entry",
                "engine",
                "max_runs",
                "max_input_bytes",
                "timeout_ms",
                "seed",
                "promote_dir",
                "inputs",
            ],
            "prove.fuzz",
        )?;
        let name = required_prove_target_name(table.get("name"), "prove.fuzz.name")?;
        if !seen_names.insert(name.clone()) {
            return Err(Error::operational(
                "workspace.prove_duplicate_target",
                format!("prove.fuzz target {name} is declared more than once"),
            ));
        }
        let package = required_no_ctrl_str(table.get("package"), "prove.fuzz.package")?;
        let target_kind = optional_enum(
            table.get("target_kind"),
            ProveTargetKind::parse,
            "prove.fuzz.target_kind must be test, bin, or lib",
        )?
        .unwrap_or(ProveTargetKind::Test);
        let target = required_no_ctrl_str(table.get("target"), "prove.fuzz.target")?;
        let entry = optional_no_ctrl_str(table.get("entry"), "prove.fuzz.entry")?;
        if target_kind == ProveTargetKind::Lib && entry.is_none() {
            return Err(invalid_schema(format!(
                "prove.fuzz target {name} with target_kind = \"lib\" requires entry"
            )));
        }
        let engine = optional_enum(
            table.get("engine"),
            ProveFuzzEngine::parse,
            "prove.fuzz.engine must be native or libfuzzer",
        )?
        .unwrap_or(ProveFuzzEngine::Native);
        let max_runs =
            optional_u64_range(table.get("max_runs"), 1, 10_000_000, "prove.fuzz.max_runs")?
                .unwrap_or(10_000);
        let max_input_bytes = optional_usize_range(
            table.get("max_input_bytes"),
            1,
            16_777_216,
            "prove.fuzz.max_input_bytes",
        )?
        .unwrap_or(65_536);
        let timeout_ms = optional_u64_range(
            table.get("timeout_ms"),
            100,
            3_600_000,
            "prove.fuzz.timeout_ms",
        )?
        .unwrap_or(5_000);
        let seed = optional_prove_seed(table.get("seed"), "prove.fuzz.seed")?;
        let promote_dir = match table.get("promote_dir") {
            None => "tests/regressions".to_string(),
            Some(item) => validate_prove_rel_dir_item(item, "prove.fuzz.promote_dir")?,
        };
        let inputs = optional_strings(table.get("inputs"), "prove.fuzz.inputs")?;
        for pattern in &inputs {
            validate_glob(pattern)?;
        }
        out.push(ProveFuzzSpec {
            name,
            package,
            target_kind,
            target,
            entry,
            engine,
            max_runs,
            max_input_bytes,
            timeout_ms,
            seed,
            promote_dir,
            inputs,
        });
    }
    Ok(out)
}

fn parse_prove_sim(item: Option<&Item>) -> Result<Vec<ProveSimSpec>> {
    let tables = table_array(item, "[[prove.sim]]")?;
    let mut seen_names = BTreeSet::new();
    let mut out = Vec::with_capacity(tables.len());
    for table in tables {
        check_keys(
            table,
            &[
                "name",
                "kind",
                "package",
                "target_kind",
                "target",
                "suite",
                "seeds",
                "ticks",
                "nodes",
                "seed",
                "check_determinism",
            ],
            "prove.sim",
        )?;
        let name = required_prove_target_name(table.get("name"), "prove.sim.name")?;
        if !seen_names.insert(name.clone()) {
            return Err(Error::operational(
                "workspace.prove_duplicate_target",
                format!("prove.sim target {name} is declared more than once"),
            ));
        }
        let kind = optional_enum(
            table.get("kind"),
            ProveSimKind::parse,
            "prove.sim.kind must be workspace or builtin",
        )?
        .unwrap_or(ProveSimKind::Workspace);
        let package = optional_no_ctrl_str(table.get("package"), "prove.sim.package")?;
        let target_kind = optional_enum(
            table.get("target_kind"),
            ProveTargetKind::parse,
            "prove.sim.target_kind must be test or bin",
        )?
        .unwrap_or(ProveTargetKind::Test);
        if target_kind == ProveTargetKind::Lib {
            return Err(invalid_schema(format!(
                "prove.sim target {name} target_kind must be test or bin"
            )));
        }
        let target = optional_no_ctrl_str(table.get("target"), "prove.sim.target")?;
        let suite = optional_no_ctrl_str(table.get("suite"), "prove.sim.suite")?;
        match kind {
            ProveSimKind::Workspace => {
                if package.is_none() || target.is_none() {
                    return Err(invalid_schema(format!(
                        "prove.sim target {name} with kind = \"workspace\" requires package and target"
                    )));
                }
                if suite.is_some() {
                    return Err(invalid_schema(format!(
                        "prove.sim target {name} with kind = \"workspace\" must not set suite"
                    )));
                }
            }
            ProveSimKind::Builtin => {
                if package.is_some() || target.is_some() {
                    return Err(invalid_schema(format!(
                        "prove.sim target {name} with kind = \"builtin\" must not set package or target"
                    )));
                }
                if let Some(ref s) = suite
                    && !matches!(s.as_str(), "qa" | "integration" | "security" | "all")
                {
                    return Err(invalid_schema(format!(
                        "prove.sim target {name} suite must be qa, integration, security, or all"
                    )));
                }
            }
        }
        let seeds =
            optional_usize_range(table.get("seeds"), 1, 100_000, "prove.sim.seeds")?.unwrap_or(4);
        let ticks =
            optional_u64_range(table.get("ticks"), 1, 1_000_000, "prove.sim.ticks")?.unwrap_or(16);
        let nodes =
            optional_usize_range(table.get("nodes"), 1, 64, "prove.sim.nodes")?.unwrap_or(2);
        let seed = optional_prove_seed(table.get("seed"), "prove.sim.seed")?;
        let check_determinism = optional_opt_bool(
            table.get("check_determinism"),
            "prove.sim.check_determinism",
        )?
        .unwrap_or(true);
        out.push(ProveSimSpec {
            name,
            kind,
            package,
            target_kind,
            target,
            suite,
            seeds,
            ticks,
            nodes,
            seed,
            check_determinism,
        });
    }
    Ok(out)
}

fn parse_prove_formal(item: Option<&Item>) -> Result<ProveFormalSpec> {
    let Some(item) = item else {
        return Ok(ProveFormalSpec::default());
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| invalid_schema("[prove.formal] must be a table"))?;
    check_keys(
        table,
        &[
            "lean_toolchain",
            "lake_dir",
            "lean_targets",
            "forbid_sorry",
            "allowed_axioms",
            "rust_backend",
            "rust_packages",
            "require_verified",
        ],
        "prove.formal",
    )?;
    let lean_toolchain =
        optional_no_ctrl_str(table.get("lean_toolchain"), "prove.formal.lean_toolchain")?;
    let lake_dir = match table.get("lake_dir") {
        None => None,
        Some(item) => Some(validate_prove_rel_dir_item(item, "prove.formal.lake_dir")?),
    };
    let lean_targets =
        optional_no_ctrl_strings(table.get("lean_targets"), "prove.formal.lean_targets")?;
    let forbid_sorry =
        optional_opt_bool(table.get("forbid_sorry"), "prove.formal.forbid_sorry")?.unwrap_or(true);
    let allowed_axioms = match table.get("allowed_axioms") {
        None => ProveFormalSpec::default().allowed_axioms,
        Some(item) => optional_no_ctrl_strings(Some(item), "prove.formal.allowed_axioms")?,
    };
    let rust_backend = optional_enum(
        table.get("rust_backend"),
        RustFormalBackend::parse,
        "prove.formal.rust_backend must be none, kani, anneal, or smt",
    )?
    .unwrap_or(RustFormalBackend::None);
    let rust_packages =
        optional_no_ctrl_strings(table.get("rust_packages"), "prove.formal.rust_packages")?;
    let require_verified = optional_bool(
        table.get("require_verified"),
        "prove.formal.require_verified",
    )?;
    Ok(ProveFormalSpec {
        lean_toolchain,
        lake_dir,
        lean_targets,
        forbid_sorry,
        allowed_axioms,
        rust_backend,
        rust_packages,
        require_verified,
    })
}

fn parse_prove_model(item: Option<&Item>) -> Result<Vec<ProveModelSpec>> {
    let tables = table_array(item, "[[prove.model]]")?;
    let mut seen_names = BTreeSet::new();
    let mut out = Vec::with_capacity(tables.len());
    for table in tables {
        check_keys(
            table,
            &[
                "name",
                "kind",
                "spec",
                "package",
                "target_kind",
                "target",
                "entry",
                "search",
                "max_states",
                "max_depth",
                "check_deadlock",
                "timeout_ms",
                "inputs",
            ],
            "prove.model",
        )?;
        let name = required_prove_target_name(table.get("name"), "prove.model.name")?;
        if !seen_names.insert(name.clone()) {
            return Err(Error::operational(
                "workspace.prove_duplicate_target",
                format!("prove.model target {name} is declared more than once"),
            ));
        }
        let kind = optional_enum(
            table.get("kind"),
            ProveModelKind::parse,
            "prove.model.kind must be spec or harness",
        )?
        .ok_or_else(|| {
            invalid_schema(format!(
                "prove.model target {name} requires kind (spec or harness)"
            ))
        })?;
        let spec = optional_no_ctrl_str(table.get("spec"), "prove.model.spec")?;
        if let Some(ref spec_path) = spec
            && (!is_rel_path_safe(spec_path)
                || spec_path.ends_with('/')
                || spec_path.contains('*')
                || spec_path.contains('?'))
        {
            return Err(invalid_schema(format!(
                "prove.model.spec {spec_path:?} must be a safe repo-relative path"
            )));
        }
        let package = optional_no_ctrl_str(table.get("package"), "prove.model.package")?;
        let target_kind = optional_enum(
            table.get("target_kind"),
            ProveTargetKind::parse,
            "prove.model.target_kind must be test, bin, or lib",
        )?
        .unwrap_or(ProveTargetKind::Test);
        let target = optional_no_ctrl_str(table.get("target"), "prove.model.target")?;
        let entry = optional_no_ctrl_str(table.get("entry"), "prove.model.entry")?;
        match kind {
            ProveModelKind::Spec => {
                if spec.is_none() {
                    return Err(invalid_schema(format!(
                        "prove.model target {name} with kind = \"spec\" requires spec"
                    )));
                }
                if package.is_some() || target.is_some() || entry.is_some() {
                    return Err(invalid_schema(format!(
                        "prove.model target {name} with kind = \"spec\" must not set package, target, or entry"
                    )));
                }
            }
            ProveModelKind::Harness => {
                if spec.is_some() {
                    return Err(invalid_schema(format!(
                        "prove.model target {name} with kind = \"harness\" must not set spec"
                    )));
                }
                if package.is_none() || target.is_none() {
                    return Err(invalid_schema(format!(
                        "prove.model target {name} with kind = \"harness\" requires package and target"
                    )));
                }
                if target_kind == ProveTargetKind::Lib && entry.is_none() {
                    return Err(invalid_schema(format!(
                        "prove.model target {name} with target_kind = \"lib\" requires entry"
                    )));
                }
            }
        }
        let search = optional_enum(
            table.get("search"),
            ProveModelSearch::parse,
            "prove.model.search must be bfs or dfs",
        )?
        .unwrap_or(ProveModelSearch::Bfs);
        let max_states = optional_usize_range(
            table.get("max_states"),
            1,
            1_000_000,
            "prove.model.max_states",
        )?
        .unwrap_or(10_000);
        let max_depth =
            optional_usize_range(table.get("max_depth"), 1, 4_096, "prove.model.max_depth")?
                .unwrap_or(64);
        let check_deadlock =
            optional_opt_bool(table.get("check_deadlock"), "prove.model.check_deadlock")?
                .unwrap_or(true);
        let timeout_ms = optional_u64_range(
            table.get("timeout_ms"),
            100,
            3_600_000,
            "prove.model.timeout_ms",
        )?
        .unwrap_or(30_000);
        let inputs = optional_strings(table.get("inputs"), "prove.model.inputs")?;
        for pattern in &inputs {
            validate_glob(pattern)?;
        }
        out.push(ProveModelSpec {
            name,
            kind,
            spec,
            package,
            target_kind,
            target,
            entry,
            search,
            max_states,
            max_depth,
            check_deadlock,
            timeout_ms,
            inputs,
        });
    }
    Ok(out)
}

fn parse_test(item: Option<&Item>) -> Result<WorkspaceTestSpec> {
    let Some(item) = item else {
        return Ok(WorkspaceTestSpec::default());
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| invalid_schema("[test] must be a table"))?;
    check_keys(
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
            "quarantine",
            "inputs",
        ],
        "test",
    )?;

    let cache = optional_enum(
        table.get("cache"),
        TestCacheMode::parse,
        "[test].cache must be auto, require, or off",
    )?;
    let sandbox = optional_enum(
        table.get("sandbox"),
        TestSandboxMode::parse,
        "[test].sandbox must be trace, auto, require, or off",
    )?;
    let confinement = optional_enum(
        table.get("confinement"),
        TestConfinementMode::parse,
        "[test].confinement must be auto, package, or workspace",
    )?;
    let env_isolation = optional_enum(
        table.get("env_isolation"),
        TestEnvIsolation::parse,
        "[test].env_isolation must be fingerprint, strict, or inherit",
    )?;
    let env_allowlist = optional_strings(table.get("env_allowlist"), "[test].env_allowlist")?;
    for key in &env_allowlist {
        if let Some(reason) = invalid_test_env_allowlist_reason(key) {
            return Err(Error::operational(
                "workspace.invalid_test_env_allowlist",
                reason,
            ));
        }
    }
    let network = optional_opt_bool(table.get("network"), "[test].network")?;
    let strict_ro_workspace = optional_opt_bool(
        table.get("strict_ro_workspace"),
        "[test].strict_ro_workspace",
    )?;
    let filter_prune = optional_opt_bool(table.get("filter_prune"), "[test].filter_prune")?;
    let flake_detect = optional_enum(
        table.get("flake_detect"),
        FlakeDetectMode::parse,
        "[test].flake_detect must be off, on, or quarantine",
    )?;
    let flake_retries = optional_u32_range(
        table.get("flake_retries"),
        0,
        MAX_FLAKE_RETRIES,
        "[test].flake_retries",
    )?;
    let quarantine_threshold = optional_u32_range(
        table.get("quarantine_threshold"),
        MIN_QUARANTINE_THRESHOLD,
        MAX_QUARANTINE_THRESHOLD,
        "[test].quarantine_threshold",
    )?;
    let quarantine_ttl_secs = optional_u64_range(
        table.get("quarantine_ttl_secs"),
        0,
        MAX_QUARANTINE_TTL_SECS,
        "[test].quarantine_ttl_secs",
    )?;
    let quarantine_mode = optional_enum(
        table.get("quarantine_mode"),
        QuarantineMode::parse,
        "[test].quarantine_mode must be strict or warn",
    )?;
    let quarantine = optional_strings(table.get("quarantine"), "[test].quarantine")?;
    for entry in &quarantine {
        if entry.is_empty() || entry.chars().any(|ch| (ch as u32) < 0x20 || ch == '\u{7f}') {
            return Err(invalid_schema(
                "[test].quarantine entries must be non-empty strings without control characters",
            ));
        }
    }
    let inputs = optional_strings(table.get("inputs"), "[test].inputs")?;
    if inputs.len() > MAX_TEST_INPUTS {
        return Err(invalid_schema(format!(
            "[test].inputs accepts at most {MAX_TEST_INPUTS} entries, got {}",
            inputs.len()
        )));
    }
    for pattern in &inputs {
        validate_test_input(pattern)?;
    }

    Ok(WorkspaceTestSpec {
        cache,
        sandbox,
        confinement,
        env_isolation,
        env_allowlist,
        network,
        strict_ro_workspace,
        filter_prune,
        flake_detect,
        flake_retries,
        quarantine_threshold,
        quarantine_ttl_secs,
        quarantine_mode,
        quarantine,
        inputs,
    })
}

fn validate_test_input(pattern: &str) -> Result<()> {
    validate_glob(pattern).map_err(|err| {
        invalid_schema(format!("[test].inputs entry {pattern:?}: {}", err.message))
    })?;
    let body = pattern.strip_suffix('/').unwrap_or(pattern);
    let first = body.split('/').next().unwrap_or("");
    if first == ".git" || first == "target" {
        return Err(invalid_schema(format!(
            "[test].inputs entry {pattern:?} must not reference .git or target"
        )));
    }
    Ok(())
}

fn parse_build(item: Option<&Item>) -> Result<BuildConfig> {
    let Some(item) = item else {
        return Ok(BuildConfig::default());
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| invalid_schema("[build] must be a table"))?;
    check_keys(
        table,
        &["read_patch", "dev_codegen", "link_splice"],
        "build",
    )?;
    let read_patch = optional_read_patch_item(table.get("read_patch"), "build.read_patch")?;
    let dev_codegen = optional_enum(
        table.get("dev_codegen"),
        DevCodegen::parse,
        "build.dev_codegen must be llvm or cranelift",
    )?;
    let link_splice = optional_enum(
        table.get("link_splice"),
        LinkSplice::parse,
        "build.link_splice must be off, auto, or require",
    )?;
    Ok(BuildConfig {
        read_patch,
        dev_codegen,
        link_splice,
    })
}

fn parse_js(item: Option<&Item>) -> Result<JsWorkspaceConfig> {
    let Some(item) = item else {
        return Ok(JsWorkspaceConfig::default());
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| invalid_schema("[js] must be a table"))?;
    check_keys(
        table,
        &[
            "package_manager",
            "projects",
            "test_runner",
            "linter",
            "formatter",
        ],
        "js",
    )?;
    let package_manager = optional_enum_str(
        table.get("package_manager"),
        "[js].package_manager",
        &["npm", "pnpm", "bun", "yarn", "deno"],
    )?;
    let projects = optional_strings(table.get("projects"), "[js].projects")?;
    for project in &projects {
        if !is_rel_path_safe(project)
            || project.ends_with('/')
            || project.contains('*')
            || project.contains('?')
        {
            return Err(invalid_schema(format!(
                "[js].projects entry {project:?} must be a safe repo-relative path"
            )));
        }
    }
    let test_runner = optional_enum_str(
        table.get("test_runner"),
        "[js].test_runner",
        &["auto", "node", "bun", "deno", "vitest"],
    )?;
    let linter = optional_enum_str(
        table.get("linter"),
        "[js].linter",
        &["auto", "oxlint", "biome", "eslint"],
    )?;
    let formatter = optional_enum_str(
        table.get("formatter"),
        "[js].formatter",
        &["auto", "oxfmt", "biome", "prettier"],
    )?;
    Ok(JsWorkspaceConfig {
        package_manager,
        projects,
        test_runner,
        linter,
        formatter,
    })
}

fn parse_python(item: Option<&Item>) -> Result<PythonWorkspaceConfig> {
    let Some(item) = item else {
        return Ok(PythonWorkspaceConfig::default());
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| invalid_schema("[python] must be a table"))?;
    check_keys(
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
    )?;
    let package_manager = optional_enum_str(
        table.get("package_manager"),
        "[python].package_manager",
        &["uv", "pip"],
    )?;
    let projects = optional_strings(table.get("projects"), "[python].projects")?;
    for project in &projects {
        if !is_rel_path_safe(project)
            || project.ends_with('/')
            || project.contains('*')
            || project.contains('?')
        {
            return Err(invalid_schema(format!(
                "[python].projects entry {project:?} must be a safe repo-relative path"
            )));
        }
    }
    let typechecker = optional_enum_str(
        table.get("typechecker"),
        "[python].typechecker",
        &["auto", "pyright", "ty", "mypy", "off"],
    )?;
    let test_runner = optional_enum_str(
        table.get("test_runner"),
        "[python].test_runner",
        &["auto", "pytest", "unittest"],
    )?;
    let linter = optional_enum_str(table.get("linter"), "[python].linter", &["auto", "ruff"])?;
    let formatter = optional_enum_str(
        table.get("formatter"),
        "[python].formatter",
        &["auto", "ruff"],
    )?;
    Ok(PythonWorkspaceConfig {
        package_manager,
        projects,
        typechecker,
        test_runner,
        linter,
        formatter,
    })
}

fn parse_go(item: Option<&Item>) -> Result<GoWorkspaceConfig> {
    let Some(item) = item else {
        return Ok(GoWorkspaceConfig::default());
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| invalid_schema("[go] must be a table"))?;
    check_keys(
        table,
        &["projects", "cgo", "race", "linter", "formatter"],
        "go",
    )?;
    let projects = optional_strings(table.get("projects"), "[go].projects")?;
    for project in &projects {
        if !is_rel_path_safe(project)
            || project.ends_with('/')
            || project.contains('*')
            || project.contains('?')
        {
            return Err(invalid_schema(format!(
                "[go].projects entry {project:?} must be a safe repo-relative path"
            )));
        }
    }
    let cgo = optional_flag(table.get("cgo"), "[go].cgo")?;
    let race = optional_flag(table.get("race"), "[go].race")?;
    if race == Some(true) && cgo != Some(true) {
        return Err(invalid_schema("[go].race = true requires [go].cgo = true"));
    }
    let linter = optional_enum_str(
        table.get("linter"),
        "[go].linter",
        &["auto", "golangci-lint", "staticcheck", "vet", "off"],
    )?;
    let formatter =
        optional_enum_str(table.get("formatter"), "[go].formatter", &["auto", "gofmt"])?;
    Ok(GoWorkspaceConfig {
        projects,
        cgo,
        race,
        linter,
        formatter,
    })
}

fn optional_flag(item: Option<&Item>, what: &str) -> Result<Option<bool>> {
    let Some(item) = item else {
        return Ok(None);
    };
    item.as_bool()
        .map(Some)
        .ok_or_else(|| invalid_schema(format!("{what} must be a boolean")))
}

fn optional_enum_str(item: Option<&Item>, what: &str, allowed: &[&str]) -> Result<Option<String>> {
    let Some(item) = item else {
        return Ok(None);
    };
    let raw = item
        .as_str()
        .ok_or_else(|| invalid_schema(format!("{what} must be a string")))?;
    if !allowed.contains(&raw) {
        return Err(invalid_schema(format!(
            "{what} must be one of {}, got {raw:?}",
            allowed.join(", ")
        )));
    }
    Ok(Some(raw.to_string()))
}

fn parse_remote(item: Option<&Item>) -> Result<RemoteWorkspaceConfig> {
    let Some(item) = item else {
        return Ok(RemoteWorkspaceConfig::default());
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| invalid_schema("[remote] must be a table"))?;
    for forbidden in [
        "token",
        "secret",
        "password",
        "access_key",
        "secret_key",
        "aws_secret_access_key",
    ] {
        if table.contains_key(forbidden) {
            return Err(Error::operational(
                "workspace.remote_token_forbidden",
                format!(
                    "[remote].{forbidden} is forbidden in xqua.toml; set token_env or XQUA_REMOTE_TOKEN instead"
                ),
            ));
        }
    }
    check_keys(
        table,
        &[
            "url",
            "mode",
            "token_env",
            "require_attestation",
            "trusted_keys",
        ],
        "remote",
    )?;

    let url = match table.get("url") {
        None => None,
        Some(item) => {
            let raw = item
                .as_str()
                .ok_or_else(|| invalid_schema("[remote].url must be a string"))?;
            if raw.trim().is_empty() || raw.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
                return Err(invalid_schema(
                    "[remote].url must be a non-empty string without control characters",
                ));
            }
            reject_embedded_remote_credentials(raw)?;
            Some(raw.to_string())
        }
    };

    let mode = match table.get("mode") {
        None => None,
        Some(item) => {
            let raw = item
                .as_str()
                .ok_or_else(|| invalid_schema("[remote].mode must be off, read, or read-write"))?;
            let parsed = RemoteMode::parse(raw)
                .ok_or_else(|| invalid_schema("[remote].mode must be off, read, or read-write"))?;
            Some(parsed)
        }
    };

    let token_env = match table.get("token_env") {
        None => None,
        Some(item) => {
            let raw = item
                .as_str()
                .ok_or_else(|| invalid_schema("[remote].token_env must be a string"))?;
            if !is_valid_env_var_name(raw) {
                return Err(invalid_schema(
                    "[remote].token_env must match ^[A-Za-z_][A-Za-z0-9_]{0,127}$",
                ));
            }
            Some(raw.to_string())
        }
    };

    let require_attestation = optional_bool(
        table.get("require_attestation"),
        "remote.require_attestation",
    )?;
    let trusted_keys = parse_trusted_keys(table.get("trusted_keys"), "remote.trusted_keys")?;
    if require_attestation && trusted_keys.is_empty() {
        return Err(Error::operational(
            "workspace.remote_attestation_no_trusted_keys",
            "[remote].require_attestation = true needs at least one [[remote.trusted_keys]] entry",
        ));
    }

    Ok(RemoteWorkspaceConfig {
        url,
        mode,
        token_env,
        require_attestation,
        trusted_keys,
    })
}

fn reject_embedded_remote_credentials(url: &str) -> Result<()> {
    if url.contains('?') || url.contains('#') {
        return Err(Error::operational(
            "workspace.remote_token_forbidden",
            "[remote].url must not contain query parameters or fragments",
        ));
    }
    let lower = url.to_ascii_lowercase();
    if (lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("s3://"))
        && url.contains('@')
    {
        return Err(Error::operational(
            "workspace.remote_token_forbidden",
            "[remote].url must not contain embedded credentials",
        ));
    }
    if lower.starts_with("ssh://") {
        let rest = &url[6..];
        let authority = rest.split('/').next().unwrap_or(rest);
        if let Some((userinfo, _)) = authority.rsplit_once('@')
            && userinfo.contains(':')
        {
            return Err(Error::operational(
                "workspace.remote_token_forbidden",
                "[remote].url must not contain an embedded ssh password",
            ));
        }
    }
    Ok(())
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

fn parse_signing(item: Option<&Item>) -> Result<SigningPolicy> {
    let Some(item) = item else {
        return Ok(SigningPolicy::default());
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| invalid_schema("[gates.signing] must be a table"))?;
    check_keys(table, &["required", "trusted_keys"], "gates.signing")?;
    let required = optional_bool(table.get("required"), "gates.signing.required")?;
    let trusted_keys = parse_trusted_keys(table.get("trusted_keys"), "gates.signing.trusted_keys")?;
    if required && trusted_keys.is_empty() {
        return Err(Error::operational(
            "workspace.signing_no_trusted_keys",
            "[gates.signing].required = true needs at least one trusted_keys entry",
        ));
    }
    Ok(SigningPolicy {
        required,
        trusted_keys,
    })
}

fn parse_trusted_keys(item: Option<&Item>, table_name: &str) -> Result<Vec<TrustedKey>> {
    let tables = table_array(item, &format!("[[{table_name}]]"))?;
    let mut seen_ids = BTreeSet::new();
    let mut trusted_keys = Vec::with_capacity(tables.len());
    for entry in tables {
        check_keys(entry, &["id", "public", "label"], table_name)?;
        let id = entry
            .get("id")
            .and_then(Item::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| invalid_schema("trusted key id must be a non-empty string"))?
            .to_string();
        if !is_hex16(&id) {
            return Err(invalid_schema(format!(
                "trusted key id {id:?} must be 16 lowercase hex characters"
            )));
        }
        let public = entry
            .get("public")
            .and_then(Item::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| invalid_schema("trusted key public must be a non-empty string"))?
            .to_string();
        let pub32 = hex_decode_32(&public).map_err(|_| {
            invalid_schema(format!(
                "trusted key {id} public must be 64 lowercase hex characters"
            ))
        })?;
        if pubkey_id(&pub32) != id {
            return Err(invalid_schema(format!(
                "trusted key id {id} does not match public key"
            )));
        }
        let label = match entry.get("label") {
            None => String::new(),
            Some(item) => {
                let s = item
                    .as_str()
                    .ok_or_else(|| invalid_schema("trusted key label must be a string"))?;
                if s.contains('\0') {
                    return Err(invalid_schema("trusted key label must not contain NUL"));
                }
                s.to_string()
            }
        };
        if !seen_ids.insert(id.clone()) {
            return Err(invalid_schema(format!(
                "trusted key {id} is declared more than once"
            )));
        }
        trusted_keys.push(TrustedKey { id, public, label });
    }
    Ok(trusted_keys)
}

fn parse_scope(item: Option<&Item>) -> Result<ScopePolicy> {
    let Some(item) = item else {
        return Ok(ScopePolicy::default());
    };
    let table = item
        .as_table()
        .ok_or_else(|| Error::operational("workspace.invalid_schema", "[scope] must be a table"))?;
    check_keys(table, &["protected", "high_risk"], "scope")?;
    let protected = optional_strings(table.get("protected"), "scope.protected")?;
    let high_risk = optional_strings(table.get("high_risk"), "scope.high_risk")?;
    for pattern in protected.iter().chain(high_risk.iter()) {
        validate_glob(pattern)?;
    }
    Ok(ScopePolicy {
        protected,
        high_risk,
    })
}

const MAX_LAWS_GLOBS: usize = 256;

fn parse_laws(item: Option<&Item>) -> Result<LawsPolicy> {
    let Some(item) = item else {
        return Ok(LawsPolicy::default());
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| invalid_schema("[laws] must be a table"))?;
    check_keys(
        table,
        &[
            "paths",
            "governed",
            "taint",
            "check_mutation",
            "autoresearch",
        ],
        "laws",
    )?;
    let paths = optional_strings(table.get("paths"), "[laws].paths")?;
    if paths.len() > MAX_LAWS_GLOBS {
        return Err(invalid_schema(format!(
            "[laws].paths accepts at most {MAX_LAWS_GLOBS} entries"
        )));
    }
    for pattern in &paths {
        validate_glob(pattern)?;
    }
    let governed = optional_strings(table.get("governed"), "[laws].governed")?;
    if governed.len() > MAX_LAWS_GLOBS {
        return Err(invalid_schema(format!(
            "[laws].governed accepts at most {MAX_LAWS_GLOBS} entries"
        )));
    }
    for pattern in &governed {
        validate_glob(pattern)?;
    }
    let taint = optional_enum(
        table.get("taint"),
        LawEnforcement::parse,
        "[laws].taint must be off, warn, or deny",
    )?;
    let check_mutation = optional_enum(
        table.get("check_mutation"),
        LawEnforcement::parse,
        "[laws].check_mutation must be off, warn, or deny",
    )?;
    let autoresearch = parse_autoresearch(table.get("autoresearch"))?;
    Ok(LawsPolicy {
        paths,
        governed,
        taint,
        check_mutation,
        autoresearch,
    })
}

const MAX_CAPABILITY_PATHS: usize = 256;
const RESERVED_CAPABILITY_ENV_KEYS: &[&str] = &[
    "HOME",
    "USERPROFILE",
    "XQUA_HOME",
    "XQUA_GATE_COMMAND",
    "XQUA_NATIVE_REMOTE",
    "XQUA_VIRTUAL_CLOCK_MS",
    "XQUA_CAPABILITY_PROFILE",
    "LD_LIBRARY_PATH",
    "DYLD_LIBRARY_PATH",
    "RUSTC",
    "RUSTC_WRAPPER",
    "PATH",
];

fn parse_capabilities(item: Option<&Item>) -> Result<CapabilitiesPolicy> {
    let Some(item) = item else {
        return Ok(CapabilitiesPolicy::default());
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| invalid_schema("[capabilities] must be a table"))?;
    check_keys(
        table,
        &["enforce", "default_profile", "profiles"],
        "capabilities",
    )?;
    let enforce = optional_enum(
        table.get("enforce"),
        CapabilityEnforcement::parse,
        "[capabilities].enforce must be off, warn, or deny",
    )?
    .unwrap_or_default();
    let default_profile = optional_no_ctrl_str(
        table.get("default_profile"),
        "[capabilities].default_profile",
    )?;
    let mut profiles = Vec::new();
    if let Some(profiles_item) = table.get("profiles") {
        match profiles_item {
            Item::ArrayOfTables(tables) => {
                for entry in tables.iter() {
                    profiles.push(parse_capability_profile(entry)?);
                }
            }
            Item::Value(Value::Array(array)) => {
                for value in array.iter() {
                    let entry = value.as_inline_table().ok_or_else(|| {
                        invalid_schema("[[capabilities.profiles]] entries must be tables")
                    })?;
                    profiles.push(parse_capability_profile(entry)?);
                }
            }
            _ => {
                return Err(invalid_schema(
                    "[[capabilities.profiles]] must be an array of tables",
                ));
            }
        }
    }
    let mut seen = BTreeSet::new();
    for profile in &profiles {
        if !seen.insert(profile.name.clone()) {
            return Err(Error::operational(
                "workspace.duplicate_capability_profile",
                format!(
                    "capability profile {:?} is declared more than once",
                    profile.name
                ),
            ));
        }
    }
    Ok(CapabilitiesPolicy {
        enforce,
        default_profile,
        profiles,
    })
}

fn parse_capability_profile(table: &dyn TableLike) -> Result<CapabilityProfile> {
    check_keys(
        table,
        &[
            "name",
            "allow",
            "paths",
            "virtual_clock_ms",
            "env_overrides",
        ],
        "capabilities.profiles",
    )?;
    let name = required_str(table.get("name"), "[capabilities.profiles].name")?;
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(invalid_schema(
            "[capabilities.profiles].name must match ^[a-z0-9_-]{1,64}$",
        ));
    }
    let allow_raw = optional_strings(table.get("allow"), "[capabilities.profiles].allow")?;
    let mut allow = BTreeSet::new();
    for entry in allow_raw {
        let kind = CapabilityKind::parse(&entry).ok_or_else(|| {
            invalid_schema(format!(
                "[capabilities.profiles].allow entry {entry:?} must be fs, net, clock, env, or process"
            ))
        })?;
        allow.insert(kind);
    }
    let paths = optional_strings(table.get("paths"), "[capabilities.profiles].paths")?;
    if paths.len() > MAX_CAPABILITY_PATHS {
        return Err(invalid_schema(format!(
            "[capabilities.profiles].paths accepts at most {MAX_CAPABILITY_PATHS} entries"
        )));
    }
    for pattern in &paths {
        validate_glob(pattern)?;
    }
    let virtual_clock_ms = match table.get("virtual_clock_ms") {
        None => None,
        Some(item) => {
            let raw = item.as_integer().ok_or_else(|| {
                invalid_schema(
                    "[capabilities.profiles].virtual_clock_ms must be a non-negative integer",
                )
            })?;
            let ms = u64::try_from(raw).map_err(|_| {
                invalid_schema(
                    "[capabilities.profiles].virtual_clock_ms must be a non-negative integer",
                )
            })?;
            Some(ms)
        }
    };
    let mut env_overrides = BTreeMap::new();
    if let Some(env_item) = table.get("env_overrides") {
        let env_table = env_item.as_table_like().ok_or_else(|| {
            invalid_schema("[capabilities.profiles].env_overrides must be a table")
        })?;
        for (key, value_item) in env_table.iter() {
            if let Some(reason) = invalid_test_env_allowlist_reason(key) {
                return Err(Error::operational(
                    "workspace.invalid_capability_env",
                    reason,
                ));
            }
            if RESERVED_CAPABILITY_ENV_KEYS
                .iter()
                .any(|reserved| key.eq_ignore_ascii_case(reserved))
            {
                return Err(Error::operational(
                    "workspace.invalid_capability_env",
                    format!(
                        "[capabilities.profiles].env_overrides key {key:?} is reserved and cannot be overridden"
                    ),
                ));
            }
            let val = value_item.as_str().ok_or_else(|| {
                invalid_schema("[capabilities.profiles].env_overrides values must be strings")
            })?;
            env_overrides.insert(key.to_string(), val.to_string());
        }
    }
    Ok(CapabilityProfile {
        name,
        allow,
        paths,
        virtual_clock_ms,
        env_overrides,
    })
}

fn parse_autoresearch(item: Option<&Item>) -> Result<Option<AutoresearchSpec>> {
    let Some(item) = item else {
        return Ok(None);
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| invalid_schema("[laws.autoresearch] must be a table"))?;
    check_keys(
        table,
        &[
            "metric_cmd",
            "metric_key",
            "direction",
            "baseline",
            "min_delta",
            "sandbox",
            "network",
            "timeout_secs",
            "require_laws_intact",
        ],
        "laws.autoresearch",
    )?;
    let metric_cmd = optional_strings(table.get("metric_cmd"), "[laws.autoresearch].metric_cmd")?;
    if metric_cmd.is_empty()
        || metric_cmd
            .iter()
            .any(|arg| arg.is_empty() || arg.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}'))
    {
        return Err(invalid_schema(
            "[laws.autoresearch].metric_cmd must be a non-empty array of non-empty strings without control characters",
        ));
    }
    let metric_key = required_str(table.get("metric_key"), "[laws.autoresearch].metric_key")?;
    if metric_key
        .chars()
        .any(|c| (c as u32) < 0x20 || c == '\u{7f}')
    {
        return Err(invalid_schema(
            "[laws.autoresearch].metric_key must not contain control characters",
        ));
    }
    let direction = optional_enum(
        table.get("direction"),
        AutoresearchDirection::parse,
        "[laws.autoresearch].direction must be higher or lower",
    )?
    .ok_or_else(|| invalid_schema("[laws.autoresearch].direction is required"))?;
    let baseline = match table.get("baseline") {
        None => None,
        Some(item) => Some(parse_metric_decimal_item(
            item,
            "[laws.autoresearch].baseline",
        )?),
    };
    let min_delta = match table.get("min_delta") {
        None => MetricDecimal::default(),
        Some(item) => {
            let val = parse_metric_decimal_item(item, "[laws.autoresearch].min_delta")?;
            if val.is_negative() {
                return Err(invalid_schema(
                    "[laws.autoresearch].min_delta must be non-negative",
                ));
            }
            val
        }
    };
    let sandbox = optional_sandbox(table.get("sandbox"), "[laws.autoresearch].sandbox")?;
    let network = optional_bool(table.get("network"), "[laws.autoresearch].network")?;
    let timeout_secs = match table.get("timeout_secs") {
        None => 300,
        Some(item) => {
            let raw = item.as_integer().ok_or_else(|| {
                invalid_schema("[laws.autoresearch].timeout_secs must be an integer")
            })?;
            if !(1..=3600).contains(&raw) {
                return Err(invalid_schema(
                    "[laws.autoresearch].timeout_secs must be in 1..=3600",
                ));
            }
            raw as u64
        }
    };
    let require_laws_intact = optional_flag(
        table.get("require_laws_intact"),
        "[laws.autoresearch].require_laws_intact",
    )?
    .unwrap_or(true);
    Ok(Some(AutoresearchSpec {
        metric_cmd,
        metric_key,
        direction,
        baseline,
        min_delta,
        sandbox,
        network,
        timeout_secs,
        require_laws_intact,
    }))
}

fn parse_metric_decimal_item(item: &Item, what: &str) -> Result<MetricDecimal> {
    if let Some(i) = item.as_integer() {
        return Ok(MetricDecimal::from_i64(i));
    }
    if let Some(f) = item.as_float() {
        if !f.is_finite() {
            return Err(invalid_schema(format!("{what} must be finite")));
        }
        return MetricDecimal::parse(&f.to_string())
            .map_err(|err| invalid_schema(format!("{what}: {}", err.message)));
    }
    if let Some(s) = item.as_str() {
        return MetricDecimal::parse(s)
            .map_err(|err| invalid_schema(format!("{what}: {}", err.message)));
    }
    Err(invalid_schema(format!(
        "{what} must be a number or decimal string"
    )))
}

fn optional_strings(item: Option<&Item>, name: &str) -> Result<Vec<String>> {
    let Some(item) = item else {
        return Ok(Vec::new());
    };
    let array = item.as_array().ok_or_else(|| {
        Error::operational(
            "workspace.invalid_schema",
            format!("{name} must be an array of strings"),
        )
    })?;
    let mut out = Vec::new();
    for value in array.iter() {
        out.push(
            value
                .as_str()
                .ok_or_else(|| {
                    Error::operational(
                        "workspace.invalid_schema",
                        format!("{name} must contain only strings"),
                    )
                })?
                .to_string(),
        );
    }
    Ok(out)
}

/// Parse `xqua.toml` text.
pub fn parse(text: &str) -> Result<WorkspaceConfig> {
    let doc = DocumentMut::from_str(text)
        .map_err(|error| Error::operational("workspace.parse", error.to_string()))?;
    parse_document(&doc)
}

/// Render a minimal `xqua.toml` for `name`.
pub fn init_text(name: &str) -> String {
    let mut doc = DocumentMut::new();
    let mut workspace = Table::new();
    workspace["schema"] = value(1);
    workspace["name"] = value(name);
    workspace["members"] = Item::Value(Value::Array(Array::new()));
    doc["workspace"] = Item::Table(workspace);
    let mut sessions = Table::new();
    sessions["landing"] = value("gated");
    doc["sessions"] = Item::Table(sessions);
    let mut gates = Table::new();
    gates["required"] = Item::Value(Value::Array(Array::new()));
    doc["gates"] = Item::Table(gates);
    doc.to_string()
}

/// Insert or replace one member without disturbing comments or reserved tables.
pub fn insert_member(doc: &mut DocumentMut, repo: &str, pin: &str) -> Result<()> {
    let workspace = doc
        .get_mut("workspace")
        .and_then(Item::as_table_mut)
        .ok_or_else(|| {
            Error::operational("workspace.invalid_schema", "xqua.toml needs [workspace]")
        })?;
    match workspace.get_mut("members") {
        Some(Item::Value(Value::Array(array))) => {
            let mut kept = Array::new();
            for value in array.iter() {
                let same = value
                    .as_inline_table()
                    .and_then(|table| table.get("repo"))
                    .and_then(Value::as_str)
                    == Some(repo);
                if !same {
                    kept.push(value.clone());
                }
            }
            kept.push(Value::InlineTable(member_inline(repo, pin)));
            *array = kept;
        }
        Some(Item::ArrayOfTables(tables)) => {
            let mut kept = ArrayOfTables::new();
            for table in tables.iter() {
                if table.get("repo").and_then(Item::as_str) != Some(repo) {
                    kept.push(table.clone());
                }
            }
            kept.push(member_table(repo, pin));
            *tables = kept;
        }
        None => {
            let mut array = Array::new();
            array.push(Value::InlineTable(member_inline(repo, pin)));
            workspace["members"] = Item::Value(Value::Array(array));
        }
        Some(_) => {
            return Err(Error::operational(
                "workspace.invalid_schema",
                "[workspace].members must be an array",
            ));
        }
    }
    Ok(())
}

fn check_keys(table: &dyn TableLike, allowed: &[&str], section: &str) -> Result<()> {
    for (key, _) in table.iter() {
        if !allowed.contains(&key) {
            return Err(Error::operational(
                "workspace.unknown_key",
                format!("unknown key {key} in [{section}]"),
            ));
        }
    }
    Ok(())
}

fn parse_members(item: Option<&Item>) -> Result<Vec<Member>> {
    match item {
        None => Ok(Vec::new()),
        Some(Item::ArrayOfTables(tables)) => tables.iter().map(member_from_table).collect(),
        Some(Item::Value(Value::Array(array))) => array
            .iter()
            .map(|value| {
                let table = value.as_inline_table().ok_or_else(|| {
                    Error::operational(
                        "workspace.invalid_schema",
                        "[workspace].members entries must be tables",
                    )
                })?;
                member_from_inline(table)
            })
            .collect(),
        Some(_) => Err(Error::operational(
            "workspace.invalid_schema",
            "[workspace].members must be an array of tables",
        )),
    }
}

fn member_from_table(table: &Table) -> Result<Member> {
    for (key, _) in table.iter() {
        if !matches!(key, "repo" | "pin") {
            return Err(Error::operational(
                "workspace.unknown_key",
                format!("unknown key {key} in a workspace member"),
            ));
        }
    }
    Ok(Member {
        repo: valid_repo(required_str(table.get("repo"), "member repo")?)?,
        pin: valid_pin(required_str(table.get("pin"), "member pin")?)?,
    })
}

fn member_from_inline(table: &InlineTable) -> Result<Member> {
    for (key, _) in table.iter() {
        if !matches!(key, "repo" | "pin") {
            return Err(Error::operational(
                "workspace.unknown_key",
                format!("unknown key {key} in a workspace member"),
            ));
        }
    }
    Ok(Member {
        repo: valid_repo(required_inline_str(table.get("repo"), "member repo")?)?,
        pin: valid_pin(required_inline_str(table.get("pin"), "member pin")?)?,
    })
}

/// A member repository id must be a real 32-hex id, never a path fragment.
fn valid_repo(repo: String) -> Result<String> {
    RepoId::parse(repo.as_str()).map_err(|error| {
        Error::usage(
            error.code,
            format!(
                "[workspace].members has repo = {repo:?}, but {}; remove that member, then run \
                 `xqua workspace add <path or URL>` here, which writes the id",
                error.message
            ),
        )
    })?;
    Ok(repo)
}

/// A member pin is a branch name or `commit:<hex>`, validated before git sees it.
fn valid_pin(pin: String) -> Result<String> {
    if let Some(hex) = pin.strip_prefix("commit:") {
        validate_oid(hex)?;
    } else {
        GitRef::parse(pin.clone())?;
    }
    Ok(pin)
}

fn parse_checks(item: &Item, out: &mut Vec<GateSpec>) -> Result<()> {
    match item {
        Item::ArrayOfTables(tables) => {
            for table in tables.iter() {
                out.push(gate_from_table(table)?);
            }
            Ok(())
        }
        Item::Value(Value::Array(array)) => {
            for value in array.iter() {
                let table = value.as_inline_table().ok_or_else(|| {
                    Error::operational(
                        "workspace.invalid_schema",
                        "[[gates.checks]] entries must be tables",
                    )
                })?;
                out.push(gate_from_inline(table)?);
            }
            Ok(())
        }
        _ => Err(Error::operational(
            "workspace.invalid_schema",
            "[gates].checks must be an array of tables",
        )),
    }
}

fn gate_from_table(table: &Table) -> Result<GateSpec> {
    check_gate_keys(table.iter().map(|(key, _)| key), "gate check")?;
    let name = required_str(table.get("name"), "gate name")?;
    let argv = argv_from_item(table.get("argv"))?;
    let network = optional_bool_item(table.get("network"), "gate network")?;
    let sandbox = optional_sandbox_item(table.get("sandbox"))?;
    let read_patch = optional_read_patch_item(table.get("read_patch"), "gate read_patch")?;
    let test_cache = optional_gate_test_cache_item(table.get("test_cache"), "gate test_cache")?;
    let allow_quarantined =
        optional_bool_item(table.get("allow_quarantined"), "gate allow_quarantined")?;
    let capability_profile =
        optional_str_item(table.get("capability_profile"), "gate capability_profile")?;
    let gate = gate(
        name,
        argv,
        network,
        sandbox,
        read_patch,
        test_cache,
        allow_quarantined,
        capability_profile,
    );
    with_gate_grants(gate, table.get("ro_paths"), table.contains_key("rw_paths"))
}

fn gate_from_inline(table: &InlineTable) -> Result<GateSpec> {
    check_gate_keys(table.iter().map(|(key, _)| key), "gate check")?;
    let name = required_inline_str(table.get("name"), "gate name")?;
    let argv = argv_from_inline(table.get("argv"))?;
    let network = optional_bool_value(table.get("network"), "gate network")?;
    let sandbox = optional_sandbox_value(table.get("sandbox"))?;
    let read_patch = optional_read_patch_value(table.get("read_patch"), "gate read_patch")?;
    let test_cache = optional_gate_test_cache_value(table.get("test_cache"), "gate test_cache")?;
    let allow_quarantined =
        optional_bool_value(table.get("allow_quarantined"), "gate allow_quarantined")?;
    let capability_profile =
        optional_str_value(table.get("capability_profile"), "gate capability_profile")?;
    let gate = gate(
        name,
        argv,
        network,
        sandbox,
        read_patch,
        test_cache,
        allow_quarantined,
        capability_profile,
    );
    let ro_paths = table.get("ro_paths").cloned().map(Item::Value);
    with_gate_grants(gate, ro_paths.as_ref(), table.contains_key("rw_paths"))
}

/// Add the requested paths to `gate`, if a gate like it can have them.
fn with_gate_grants(
    mut gate: GateSpec,
    ro_paths: Option<&Item>,
    has_rw_paths: bool,
) -> Result<GateSpec> {
    let refuse = |code: &str, why: String| {
        Err(Error::operational(
            code,
            format!("gate {:?} {why}", gate.name),
        ))
    };
    if has_rw_paths {
        return refuse(
            "workspace.gate_path_grant_rw",
            "cannot have rw_paths: what it writes there could decide the gate for another commit. Use ro_paths, and fill the directory with a task"
                .to_string(),
        );
    }
    let ro_paths = path_grants(ro_paths, "gate", &gate.name, GrantAccess::ReadOnly)?;
    if ro_paths.is_empty() {
        return Ok(gate);
    }
    if ro_paths.len() > MAX_GRANTS {
        return refuse(
            "grant.bad_syntax",
            format!("can have at most {MAX_GRANTS} paths in ro_paths"),
        );
    }
    if let Some(name) = ro_paths.iter().find_map(GrantSpec::variable) {
        return refuse(
            "workspace.gate_path_grant_variable",
            format!(
                "cannot use ${name} in ro_paths, because the evidence would not say which path it was. Use an absolute path or ~/"
            ),
        );
    }
    if gate.sandbox == SandboxMode::Off {
        return refuse(
            "workspace.gate_path_grant_sandbox_off",
            "has ro_paths, which mean nothing with sandbox = \"off\"".to_string(),
        );
    }
    if !gate.can_have_path_grants() {
        return refuse(
            "workspace.gate_path_grant_unsupported",
            "has ro_paths, but of the xqua commands only [\"xqua\", \"exec\", ...] can have them, for the run of its binary"
                .to_string(),
        );
    }
    gate.ro_paths = ro_paths;
    Ok(gate)
}

fn optional_bool_item(item: Option<&Item>, what: &str) -> Result<bool> {
    match item {
        None => Ok(false),
        Some(item) => item
            .as_bool()
            .ok_or_else(|| invalid_schema(format!("{what} must be a boolean"))),
    }
}

fn optional_bool_value(item: Option<&Value>, what: &str) -> Result<bool> {
    match item {
        None => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| invalid_schema(format!("{what} must be a boolean"))),
    }
}

fn optional_str_item(item: Option<&Item>, what: &str) -> Result<Option<String>> {
    match item {
        None => Ok(None),
        Some(item) => item
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .map(Some)
            .ok_or_else(|| invalid_schema(format!("{what} must be a non-empty string"))),
    }
}

fn optional_str_value(value: Option<&Value>, what: &str) -> Result<Option<String>> {
    match value {
        None => Ok(None),
        Some(value) => value
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .map(Some)
            .ok_or_else(|| invalid_schema(format!("{what} must be a non-empty string"))),
    }
}

fn optional_sandbox_item(item: Option<&Item>) -> Result<SandboxMode> {
    match item {
        None => Ok(SandboxMode::Auto),
        Some(item) => parse_sandbox(item.as_str()),
    }
}

fn optional_sandbox_value(item: Option<&Value>) -> Result<SandboxMode> {
    match item {
        None => Ok(SandboxMode::Auto),
        Some(value) => parse_sandbox(value.as_str()),
    }
}

fn parse_sandbox(text: Option<&str>) -> Result<SandboxMode> {
    let Some(text) = text else {
        return Err(Error::operational(
            "workspace.invalid_schema",
            "gate sandbox must be auto, require, or off",
        ));
    };
    SandboxMode::parse(text).ok_or_else(|| {
        Error::operational(
            "workspace.invalid_schema",
            "gate sandbox must be auto, require, or off",
        )
    })
}

fn check_gate_keys<'a>(keys: impl Iterator<Item = &'a str>, what: &str) -> Result<()> {
    for key in keys {
        if !matches!(
            key,
            "name"
                | "argv"
                | "network"
                | "sandbox"
                | "read_patch"
                | "test_cache"
                | "allow_quarantined"
                | "capability_profile"
                | "ro_paths"
                | "rw_paths"
        ) {
            return Err(Error::operational(
                "workspace.unknown_key",
                format!("unknown key {key} in a {what}"),
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn gate(
    name: String,
    argv: Vec<String>,
    network: bool,
    sandbox: SandboxMode,
    read_patch: Option<ReadPatchMode>,
    test_cache: Option<GateTestCachePolicy>,
    allow_quarantined: bool,
    capability_profile: Option<String>,
) -> GateSpec {
    GateSpec {
        argv_digest: argv_digest(&argv),
        name,
        argv,
        network,
        sandbox,
        read_patch,
        test_cache,
        allow_quarantined,
        capability_profile,
        ro_paths: Vec::new(),
    }
}

fn argv_from_item(item: Option<&Item>) -> Result<Vec<String>> {
    let item = item
        .ok_or_else(|| Error::operational("workspace.invalid_schema", "a gate check needs argv"))?;
    let array = item.as_array().ok_or_else(|| {
        Error::operational("workspace.invalid_schema", "gate argv must be an array")
    })?;
    let argv: Vec<String> = array
        .iter()
        .map(|value| {
            value.as_str().map(str::to_string).ok_or_else(|| {
                Error::operational(
                    "workspace.invalid_schema",
                    "gate argv must contain only strings",
                )
            })
        })
        .collect::<Result<_>>()?;
    non_empty_argv(argv)
}

fn argv_from_inline(item: Option<&Value>) -> Result<Vec<String>> {
    let value = item
        .ok_or_else(|| Error::operational("workspace.invalid_schema", "a gate check needs argv"))?;
    let array = value.as_array().ok_or_else(|| {
        Error::operational("workspace.invalid_schema", "gate argv must be an array")
    })?;
    let argv: Vec<String> = array
        .iter()
        .map(|value| {
            value.as_str().map(str::to_string).ok_or_else(|| {
                Error::operational(
                    "workspace.invalid_schema",
                    "gate argv must contain only strings",
                )
            })
        })
        .collect::<Result<_>>()?;
    non_empty_argv(argv)
}

fn non_empty_argv(argv: Vec<String>) -> Result<Vec<String>> {
    if argv.is_empty() {
        return Err(Error::operational(
            "workspace.invalid_schema",
            "gate argv must not be empty",
        ));
    }
    Ok(argv)
}

fn required_str(item: Option<&Item>, what: &str) -> Result<String> {
    item.and_then(Item::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            Error::operational(
                "workspace.invalid_schema",
                format!("{what} must be a non-empty string"),
            )
        })
}

fn required_inline_str(item: Option<&Value>, what: &str) -> Result<String> {
    item.and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            Error::operational(
                "workspace.invalid_schema",
                format!("{what} must be a non-empty string"),
            )
        })
}

fn member_inline(repo: &str, pin: &str) -> InlineTable {
    let mut table = InlineTable::new();
    table.insert("repo", Value::from(repo));
    table.insert("pin", Value::from(pin));
    table
}

fn member_table(repo: &str, pin: &str) -> Table {
    let mut table = Table::new();
    table["repo"] = value(repo);
    table["pin"] = value(pin);
    table
}

fn invalid_schema(message: impl Into<String>) -> Error {
    Error::operational("workspace.invalid_schema", message.into())
}

fn unknown_param(message: String) -> Error {
    Error::operational("workspace.task_unknown_param", message)
}

fn optional_bool(item: Option<&Item>, what: &str) -> Result<bool> {
    match item {
        None => Ok(false),
        Some(item) => item
            .as_bool()
            .ok_or_else(|| invalid_schema(format!("{what} must be a boolean"))),
    }
}

fn optional_sandbox(item: Option<&Item>, what: &str) -> Result<SandboxMode> {
    match item {
        None => Ok(SandboxMode::Auto),
        Some(item) => {
            let text = item
                .as_str()
                .ok_or_else(|| invalid_schema(format!("{what} must be auto, require, or off")))?;
            SandboxMode::parse(text)
                .ok_or_else(|| invalid_schema(format!("{what} must be auto, require, or off")))
        }
    }
}

fn optional_read_patch_item(item: Option<&Item>, what: &str) -> Result<Option<ReadPatchMode>> {
    match item {
        None => Ok(None),
        Some(item) => parse_read_patch(item.as_str(), what).map(Some),
    }
}

fn optional_read_patch_value(value: Option<&Value>, what: &str) -> Result<Option<ReadPatchMode>> {
    match value {
        None => Ok(None),
        Some(value) => parse_read_patch(value.as_str(), what).map(Some),
    }
}

fn parse_read_patch(text: Option<&str>, what: &str) -> Result<ReadPatchMode> {
    let Some(text) = text else {
        return Err(invalid_schema(format!(
            "{what} must be auto, require, or off"
        )));
    };
    ReadPatchMode::parse(text)
        .ok_or_else(|| invalid_schema(format!("{what} must be auto, require, or off")))
}

fn optional_gate_test_cache_item(
    item: Option<&Item>,
    what: &str,
) -> Result<Option<GateTestCachePolicy>> {
    match item {
        None => Ok(None),
        Some(item) => parse_gate_test_cache(item.as_str(), what).map(Some),
    }
}

fn optional_gate_test_cache_value(
    value: Option<&Value>,
    what: &str,
) -> Result<Option<GateTestCachePolicy>> {
    match value {
        None => Ok(None),
        Some(value) => parse_gate_test_cache(value.as_str(), what).map(Some),
    }
}

fn parse_gate_test_cache(text: Option<&str>, what: &str) -> Result<GateTestCachePolicy> {
    let Some(text) = text else {
        return Err(invalid_schema(format!(
            "{what} must be off, verified_only, or verified_or_confined"
        )));
    };
    GateTestCachePolicy::parse(text).ok_or_else(|| {
        invalid_schema(format!(
            "{what} must be off, verified_only, or verified_or_confined"
        ))
    })
}

fn optional_enum<T>(
    item: Option<&Item>,
    parse: fn(&str) -> Option<T>,
    msg: &str,
) -> Result<Option<T>> {
    let Some(item) = item else {
        return Ok(None);
    };
    let text = item.as_str().ok_or_else(|| invalid_schema(msg))?;
    parse(text).map(Some).ok_or_else(|| invalid_schema(msg))
}

fn optional_opt_bool(item: Option<&Item>, what: &str) -> Result<Option<bool>> {
    let Some(item) = item else {
        return Ok(None);
    };
    item.as_bool()
        .map(Some)
        .ok_or_else(|| invalid_schema(format!("{what} must be a boolean")))
}

fn optional_u32_range(item: Option<&Item>, min: u32, max: u32, what: &str) -> Result<Option<u32>> {
    let Some(item) = item else {
        return Ok(None);
    };
    item.as_integer()
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| (min..=max).contains(&v))
        .map(Some)
        .ok_or_else(|| invalid_schema(format!("{what} must be an integer between {min} and {max}")))
}

fn optional_u64_range(item: Option<&Item>, min: u64, max: u64, what: &str) -> Result<Option<u64>> {
    let Some(item) = item else {
        return Ok(None);
    };
    item.as_integer()
        .and_then(|v| u64::try_from(v).ok())
        .filter(|&v| (min..=max).contains(&v))
        .map(Some)
        .ok_or_else(|| invalid_schema(format!("{what} must be an integer between {min} and {max}")))
}

fn optional_usize_range(
    item: Option<&Item>,
    min: usize,
    max: usize,
    what: &str,
) -> Result<Option<usize>> {
    let Some(item) = item else {
        return Ok(None);
    };
    item.as_integer()
        .and_then(|v| usize::try_from(v).ok())
        .filter(|&v| (min..=max).contains(&v))
        .map(Some)
        .ok_or_else(|| invalid_schema(format!("{what} must be an integer between {min} and {max}")))
}

fn has_control_char(text: &str) -> bool {
    text.chars().any(|ch| (ch as u32) < 0x20 || ch == '\u{7f}')
}

fn required_no_ctrl_str(item: Option<&Item>, what: &str) -> Result<String> {
    item.and_then(Item::as_str)
        .filter(|s| !s.is_empty() && !has_control_char(s))
        .map(str::to_string)
        .ok_or_else(|| {
            invalid_schema(format!(
                "{what} must be a non-empty string without control characters"
            ))
        })
}

fn optional_no_ctrl_str(item: Option<&Item>, what: &str) -> Result<Option<String>> {
    let Some(item) = item else {
        return Ok(None);
    };
    required_no_ctrl_str(Some(item), what).map(Some)
}

fn optional_no_ctrl_strings(item: Option<&Item>, what: &str) -> Result<Vec<String>> {
    let items = optional_strings(item, what)?;
    for entry in &items {
        if entry.is_empty() || has_control_char(entry) {
            return Err(invalid_schema(format!(
                "{what} entries must be non-empty strings without control characters"
            )));
        }
    }
    Ok(items)
}

fn required_prove_target_name(item: Option<&Item>, what: &str) -> Result<String> {
    let name = item
        .and_then(Item::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 64 && is_valid_ident(s))
        .ok_or_else(|| invalid_schema(format!("{what} must match ^[A-Za-z0-9_-]{{1,64}}$")))?;
    Ok(name.to_string())
}

fn optional_prove_seed(item: Option<&Item>, what: &str) -> Result<Option<String>> {
    let Some(item) = item else {
        return Ok(None);
    };
    let raw = item
        .as_str()
        .ok_or_else(|| invalid_schema(format!("{what} must be a u64 decimal or 0x hex string")))?;
    let valid = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        !hex.is_empty()
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && u64::from_str_radix(hex, 16).is_ok()
    } else {
        !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) && raw.parse::<u64>().is_ok()
    };
    if !valid {
        return Err(invalid_schema(format!(
            "{what} {raw:?} must parse as u64 decimal or 0x-prefixed hex"
        )));
    }
    Ok(Some(raw.to_string()))
}

fn validate_prove_rel_dir_item(item: &Item, what: &str) -> Result<String> {
    let raw = item
        .as_str()
        .ok_or_else(|| invalid_schema(format!("{what} must be a string")))?;
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    if !is_rel_path_safe(trimmed)
        || trimmed.ends_with('/')
        || trimmed.contains('*')
        || trimmed.contains('?')
    {
        return Err(invalid_schema(format!(
            "{what} {raw:?} must be a safe repo-relative directory path"
        )));
    }
    Ok(trimmed.to_string())
}

fn is_valid_task_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_valid_ident(ident: &str) -> bool {
    !ident.is_empty()
        && ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_rel_path_safe(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains("//")
        && !path.chars().any(|ch| (ch as u32) < 0x20 || ch == '\u{7f}')
        && !path.split('/').any(|seg| seg == "." || seg == "..")
}

fn validate_cwd(cwd: &str) -> Result<()> {
    if cwd.is_empty()
        || cwd.starts_with('/')
        || cwd.contains('\\')
        || cwd.chars().any(|ch| (ch as u32) < 0x20 || ch == '\u{7f}')
        || cwd.split('/').any(|seg| seg == "..")
    {
        return Err(invalid_schema(format!(
            "task cwd {cwd:?} must be a non-empty relative path without `..` or control chars"
        )));
    }
    Ok(())
}

fn env_key_eq(a: &str, b: &str) -> bool {
    #[cfg(windows)]
    {
        a.eq_ignore_ascii_case(b)
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

/// Validate and normalize one typed task parameter value.
pub fn validate_task_param_value(spec: &TaskParamSpec, raw: &str) -> Result<String> {
    match spec.kind {
        TaskParamType::String => {
            if raw.contains('\0') {
                return Err(Error::usage(
                    "task.bad_param",
                    format!("param {} must not contain NUL", spec.name),
                ));
            }
            Ok(raw.to_string())
        }
        TaskParamType::Bool => match raw {
            "true" => Ok("true".to_string()),
            "false" => Ok("false".to_string()),
            _ => Err(Error::usage(
                "task.bad_param",
                format!(
                    "param {} expects \"true\" or \"false\", got {raw:?}",
                    spec.name
                ),
            )),
        },
        TaskParamType::Int => raw.parse::<i64>().map(|n| n.to_string()).map_err(|_| {
            Error::usage(
                "task.bad_param",
                format!(
                    "param {} expects signed 64-bit integer, got {raw:?}",
                    spec.name
                ),
            )
        }),
        TaskParamType::Enum => {
            if spec.values.iter().any(|v| v == raw) {
                Ok(raw.to_string())
            } else {
                Err(Error::usage(
                    "task.bad_param",
                    format!(
                        "param {} must be one of {:?}, got {raw:?}",
                        spec.name, spec.values
                    ),
                ))
            }
        }
    }
}

fn scan_template(
    template: &str,
    mut on_part: impl FnMut(&str, bool) -> Result<()>,
    bad_syntax: fn(String) -> Error,
) -> Result<()> {
    let bytes = template.as_bytes();
    let mut lit_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"{{") {
            if i > lit_start {
                on_part(&template[lit_start..i], false)?;
            }
            let start = i + 2;
            if bytes.get(start) == Some(&b'{') {
                return Err(bad_syntax(format!(
                    "nested `{{{{{{` in template {template:?}"
                )));
            }
            let mut j = start;
            let mut found_close = None;
            while j < bytes.len() {
                if bytes[j] == b'{' {
                    return Err(bad_syntax(format!(
                        "nested `{{` inside placeholder in template {template:?}"
                    )));
                }
                if bytes[j..].starts_with(b"}}") {
                    found_close = Some(j);
                    break;
                }
                j += 1;
            }
            let Some(end) = found_close else {
                return Err(bad_syntax(format!(
                    "unclosed `{{{{` in template {template:?}"
                )));
            };
            let ident = &template[start..end];
            if ident.is_empty() {
                return Err(bad_syntax(format!(
                    "empty `{{{{}}}}` placeholder in template {template:?}"
                )));
            }
            if !is_valid_ident(ident) {
                return Err(bad_syntax(format!(
                    "malformed placeholder `{{{{{ident}}}}}` in template {template:?}"
                )));
            }
            on_part(ident, true)?;
            i = end + 2;
            lit_start = i;
        } else {
            i += 1;
        }
    }
    if lit_start < bytes.len() {
        on_part(&template[lit_start..], false)?;
    }
    Ok(())
}

fn validate_task_template(template: &str, param_names: &BTreeSet<&str>) -> Result<()> {
    scan_template(
        template,
        |part, is_param| {
            if !is_param || param_names.contains(part) {
                Ok(())
            } else {
                Err(unknown_param(format!(
                    "template {template:?} references unknown param {part:?}"
                )))
            }
        },
        unknown_param,
    )
}

/// Render a task template in a single pass without re-scanning substituted values.
pub fn render_task_template(template: &str, resolved: &BTreeMap<String, String>) -> Result<String> {
    let mut out = String::with_capacity(template.len());
    scan_template(
        template,
        |part, is_param| {
            if !is_param {
                out.push_str(part);
                return Ok(());
            }
            let value = resolved.get(part).ok_or_else(|| {
                Error::usage(
                    "task.bad_param",
                    format!("missing resolved param {part:?} for template {template:?}"),
                )
            })?;
            out.push_str(value);
            Ok(())
        },
        |msg| Error::usage("task.bad_param", msg),
    )?;
    Ok(out)
}

fn table_array<'a>(item: Option<&'a Item>, what: &str) -> Result<Vec<&'a dyn TableLike>> {
    let Some(item) = item else {
        return Ok(Vec::new());
    };
    let mut tables: Vec<&dyn TableLike> = Vec::new();
    match item {
        Item::ArrayOfTables(array) => {
            for table in array.iter() {
                tables.push(table);
            }
        }
        Item::Value(Value::Array(array)) => {
            for value in array.iter() {
                let table = value
                    .as_inline_table()
                    .ok_or_else(|| invalid_schema(format!("{what} entries must be tables")))?;
                tables.push(table);
            }
        }
        _ => return Err(invalid_schema(format!("{what} must be an array of tables"))),
    }
    Ok(tables)
}

fn parse_tasks(item: Option<&Item>) -> Result<Vec<TaskSpec>> {
    let tables = table_array(item, "[[tasks]]")?;
    if tables.is_empty() {
        return Ok(Vec::new());
    }

    let mut seen_names = BTreeSet::new();
    let mut tasks = Vec::with_capacity(tables.len());
    for table in tables {
        tasks.push(parse_task(table, &mut seen_names)?);
    }

    for task in &mut tasks {
        let mut seen_deps = BTreeSet::new();
        task.depends_on.retain(|dep| seen_deps.insert(dep.clone()));
    }
    let mut name_to_idx: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, task) in tasks.iter().enumerate() {
        name_to_idx.insert(task.name.as_str(), idx);
    }
    for task in &tasks {
        for dep in &task.depends_on {
            if !name_to_idx.contains_key(dep.as_str()) {
                return Err(Error::operational(
                    "workspace.task_unknown_dep",
                    format!("task {} depends on unknown task {dep}", task.name),
                ));
            }
        }
    }

    let n = tasks.len();
    let mut color = vec![0u8; n];
    for idx in 0..n {
        if color[idx] == 0 {
            check_task_cycles(idx, &tasks, &name_to_idx, &mut color)?;
        }
    }

    let mut reach = vec![vec![false; n]; n];
    for (u, reach_u) in reach.iter_mut().enumerate() {
        let mut stack: Vec<usize> = tasks[u]
            .depends_on
            .iter()
            .map(|dep| name_to_idx[dep.as_str()])
            .collect();
        while let Some(v) = stack.pop() {
            if !reach_u[v] {
                reach_u[v] = true;
                for dep in &tasks[v].depends_on {
                    stack.push(name_to_idx[dep.as_str()]);
                }
            }
        }
    }

    for (a, task_a) in tasks.iter().enumerate() {
        for (b, task_b) in tasks.iter().enumerate().skip(a + 1) {
            if !reach[a][b] && !reach[b][a] {
                for p in &task_a.outputs {
                    for q in &task_b.outputs {
                        if outputs_overlap(p, q) {
                            return Err(Error::operational(
                                "workspace.task_output_conflict",
                                format!(
                                    "tasks {} and {} declare overlapping outputs {p:?} and {q:?}",
                                    task_a.name, task_b.name
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }

    Ok(tasks)
}

fn parse_task(table: &dyn TableLike, seen_names: &mut BTreeSet<String>) -> Result<TaskSpec> {
    check_keys(table, TASK_KEYS, "tasks")?;

    let name = table
        .get("name")
        .and_then(Item::as_str)
        .filter(|s| is_valid_task_name(s))
        .ok_or_else(|| invalid_schema("task name must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}"))?
        .to_string();
    if !seen_names.insert(name.clone()) {
        return Err(Error::operational(
            "workspace.task_duplicate",
            format!("task {name} is declared more than once"),
        ));
    }

    let description = match table.get("description") {
        None => None,
        Some(item) => Some(
            item.as_str()
                .ok_or_else(|| invalid_schema("task description must be a string"))?
                .to_string(),
        ),
    };

    let argv_item = table
        .get("argv")
        .ok_or_else(|| invalid_schema(format!("task {name} requires argv")))?;
    let argv_array = argv_item
        .as_array()
        .ok_or_else(|| invalid_schema("task argv must be an array of strings"))?;
    let mut argv = Vec::with_capacity(argv_array.len());
    for value in argv_array.iter() {
        argv.push(
            value
                .as_str()
                .ok_or_else(|| invalid_schema("task argv must contain only strings"))?
                .to_string(),
        );
    }
    if argv.is_empty() || argv[0].is_empty() {
        return Err(invalid_schema(
            "task argv must be non-empty with a non-empty program",
        ));
    }

    let params = parse_task_params(table.get("params"))?;
    let depends_on = optional_strings(table.get("depends_on"), "task depends_on")?;

    let inputs = optional_strings(table.get("inputs"), "task inputs")?;
    for pattern in &inputs {
        validate_glob(pattern)?;
    }

    let outputs = optional_strings(table.get("outputs"), "task outputs")?;
    for out in &outputs {
        validate_glob(out)?;
        if out.contains('*') || out.contains('?') {
            return Err(invalid_schema(format!(
                "task output {out:?} must not contain wildcards"
            )));
        }
        let trimmed = out.strip_suffix('/').unwrap_or(out);
        if !is_rel_path_safe(trimmed) {
            return Err(invalid_schema(format!(
                "task output {out:?} is not a valid relative path"
            )));
        }
    }

    let cwd = match table.get("cwd") {
        None => None,
        Some(item) => {
            let s = item
                .as_str()
                .ok_or_else(|| invalid_schema("task cwd must be a string"))?;
            validate_cwd(s)?;
            Some(s.to_string())
        }
    };

    let mut env = BTreeMap::new();
    if let Some(env_item) = table.get("env") {
        let env_table = env_item
            .as_table_like()
            .ok_or_else(|| invalid_schema("task env must be a table"))?;
        for (key, value_item) in env_table.iter() {
            if key.is_empty() || key.contains('=') || key.contains('\0') {
                return Err(invalid_schema(format!(
                    "task env key {key:?} must be non-empty without '=' or NUL"
                )));
            }
            let val = value_item
                .as_str()
                .ok_or_else(|| invalid_schema("task env values must be strings"))?;
            env.insert(key.to_string(), val.to_string());
        }
    }

    let secrets = optional_strings(table.get("secrets"), "task secrets")?;
    let mut seen_secrets: Vec<&str> = Vec::with_capacity(secrets.len());
    for secret in &secrets {
        if secret.is_empty() || secret.contains('=') || secret.contains('\0') {
            return Err(invalid_schema(format!(
                "task secret {secret:?} must be non-empty without '=' or NUL"
            )));
        }
        if seen_secrets
            .iter()
            .any(|existing| env_key_eq(existing, secret))
        {
            return Err(invalid_schema(format!(
                "task secret {secret:?} is declared more than once"
            )));
        }
        if RESERVED_SECRET_ENV_KEYS
            .iter()
            .any(|reserved| env_key_eq(secret, reserved))
        {
            return Err(invalid_schema(format!(
                "task secret {secret:?} collides with reserved default_env key"
            )));
        }
        if env.keys().any(|env_key| env_key_eq(secret, env_key)) {
            return Err(invalid_schema(format!(
                "task secret {secret:?} collides with declared env key"
            )));
        }
        seen_secrets.push(secret.as_str());
    }

    let side_effect = optional_bool(table.get("side_effect"), "task side_effect")?;
    let explicit_cache = match table.get("cache") {
        None => None,
        Some(item) => Some(
            item.as_bool()
                .ok_or_else(|| invalid_schema("task cache must be a boolean"))?,
        ),
    };
    let ro_paths = path_grants(table.get("ro_paths"), "task", &name, GrantAccess::ReadOnly)?;
    let rw_paths = path_grants(table.get("rw_paths"), "task", &name, GrantAccess::ReadWrite)?;
    if ro_paths.len() + rw_paths.len() > MAX_GRANTS {
        return Err(Error::operational(
            "grant.bad_syntax",
            format!("task {name} can have at most {MAX_GRANTS} paths in ro_paths and rw_paths"),
        ));
    }
    let has_grants = !ro_paths.is_empty() || !rw_paths.is_empty();
    let cache = match explicit_cache {
        Some(true) if !secrets.is_empty() => {
            return Err(Error::operational(
                "workspace.task_secret_cache_forbidden",
                format!("task {name} cannot enable cache with secrets"),
            ));
        }
        Some(true) if side_effect => {
            return Err(Error::operational(
                "workspace.task_side_effect_cache_forbidden",
                format!("task {name} cannot enable cache with side_effect = true"),
            ));
        }
        Some(true) if has_grants => {
            return Err(Error::operational(
                "workspace.task_path_grant_cache_forbidden",
                format!("task {name} cannot enable cache with ro_paths or rw_paths"),
            ));
        }
        Some(val) => val,
        None => secrets.is_empty() && !side_effect && !has_grants,
    };
    let stage_inputs = optional_bool(table.get("stage_inputs"), "task stage_inputs")?;
    if stage_inputs && (!cache || side_effect || !secrets.is_empty()) {
        return Err(Error::operational(
            "workspace.task_stage_inputs_requires_cache",
            format!(
                "task {name} requires cache = true, side_effect = false, and no secrets when stage_inputs = true"
            ),
        ));
    }

    let network = optional_bool(table.get("network"), "task network")?;
    let sandbox = optional_sandbox(table.get("sandbox"), "task sandbox")?;
    if has_grants && sandbox == SandboxMode::Off {
        return Err(Error::operational(
            "workspace.task_path_grant_sandbox_off",
            format!(
                "task {name} has ro_paths or rw_paths, which mean nothing with sandbox = \"off\""
            ),
        ));
    }
    let read_patch = optional_read_patch_item(table.get("read_patch"), "task read_patch")?;

    let param_names: BTreeSet<&str> = params.iter().map(|p| p.name.as_str()).collect();
    for arg in &argv {
        validate_task_template(arg, &param_names)?;
    }
    for val in env.values() {
        validate_task_template(val, &param_names)?;
    }
    if let Some(ref cwd_str) = cwd {
        validate_task_template(cwd_str, &param_names)?;
    }

    Ok(TaskSpec {
        name,
        description,
        argv,
        depends_on,
        inputs,
        outputs,
        cwd,
        env,
        secrets,
        cache,
        stage_inputs,
        side_effect,
        network,
        sandbox,
        read_patch,
        params,
        ro_paths,
        rw_paths,
    })
}

/// The grants that the `owner` (a task or gate) called `name` asks for.
fn path_grants(
    item: Option<&Item>,
    owner: &str,
    name: &str,
    access: GrantAccess,
) -> Result<Vec<GrantSpec>> {
    optional_strings(item, &format!("{owner} {}_paths", access.as_str()))?
        .iter()
        .map(|path| {
            GrantSpec::parse(access, path)
                .map_err(|e| Error::operational(e.code, format!("{owner} {name}: {}", e.message)))
        })
        .collect()
}

fn parse_task_params(item: Option<&Item>) -> Result<Vec<TaskParamSpec>> {
    let tables = table_array(item, "task params")?;
    if tables.is_empty() {
        return Ok(Vec::new());
    }

    let mut seen_names = BTreeSet::new();
    let mut params = Vec::with_capacity(tables.len());
    for table in tables {
        check_keys(table, TASK_PARAM_KEYS, "tasks.params")?;
        let param_name = table
            .get("name")
            .and_then(Item::as_str)
            .filter(|s| is_valid_ident(s))
            .ok_or_else(|| invalid_schema("task param name must match [A-Za-z0-9_-]+"))?
            .to_string();
        if !seen_names.insert(param_name.clone()) {
            return Err(Error::operational(
                "workspace.task_param_duplicate",
                format!("task param {param_name} is declared more than once"),
            ));
        }

        let kind = match table.get("type").and_then(Item::as_str) {
            Some("string") => TaskParamType::String,
            Some("bool") => TaskParamType::Bool,
            Some("int") => TaskParamType::Int,
            Some("enum") => TaskParamType::Enum,
            _ => {
                return Err(invalid_schema(format!(
                    "task param {param_name} type must be string, bool, int, or enum"
                )));
            }
        };

        let values = optional_strings(table.get("values"), "task param values")?;
        if kind == TaskParamType::Enum {
            if values.is_empty() {
                return Err(invalid_schema(format!(
                    "enum task param {param_name} requires non-empty values"
                )));
            }
            let mut seen_values = BTreeSet::new();
            for value in &values {
                if !seen_values.insert(value.as_str()) {
                    return Err(invalid_schema(format!(
                        "enum task param {param_name} has duplicate value {value:?}"
                    )));
                }
            }
        } else if !values.is_empty() {
            return Err(invalid_schema(format!(
                "non-enum task param {param_name} must not declare values"
            )));
        }

        let probe_spec = TaskParamSpec {
            name: param_name.clone(),
            kind,
            values: values.clone(),
            default: None,
            required: false,
        };
        let default = match table.get("default") {
            None => None,
            Some(def_item) => {
                let raw = if let Some(s) = def_item.as_str() {
                    s.to_string()
                } else if kind == TaskParamType::Bool
                    && let Some(b) = def_item.as_bool()
                {
                    if b { "true" } else { "false" }.to_string()
                } else if kind == TaskParamType::Int
                    && let Some(i) = def_item.as_integer()
                {
                    i.to_string()
                } else {
                    return Err(invalid_schema(format!(
                        "task param {param_name} default has incompatible type"
                    )));
                };
                let normalized = validate_task_param_value(&probe_spec, &raw)
                    .map_err(|err| invalid_schema(err.message))?;
                Some(normalized)
            }
        };

        let required = match table.get("required") {
            None => default.is_none(),
            Some(req_item) => req_item
                .as_bool()
                .ok_or_else(|| invalid_schema("task param required must be a boolean"))?,
        };
        if (required && default.is_some()) || (!required && default.is_none()) {
            return Err(invalid_schema(format!(
                "task param {param_name} required={required} conflicts with default"
            )));
        }

        params.push(TaskParamSpec {
            name: param_name,
            kind,
            values,
            default,
            required,
        });
    }
    Ok(params)
}

fn check_task_cycles(
    node: usize,
    tasks: &[TaskSpec],
    name_to_idx: &BTreeMap<&str, usize>,
    color: &mut [u8],
) -> Result<()> {
    color[node] = 1;
    for dep in &tasks[node].depends_on {
        let next = name_to_idx[dep.as_str()];
        match color[next] {
            1 => {
                return Err(Error::operational(
                    "workspace.task_cycle",
                    format!("task dependency cycle involving {}", tasks[next].name),
                ));
            }
            0 => check_task_cycles(next, tasks, name_to_idx, color)?,
            _ => {}
        }
    }
    color[node] = 2;
    Ok(())
}

fn outputs_overlap(a: &str, b: &str) -> bool {
    let a = a.strip_suffix('/').unwrap_or(a);
    let b = b.strip_suffix('/').unwrap_or(b);
    a == b
        || (b.len() > a.len() && b.as_bytes()[a.len()] == b'/' && b.starts_with(a))
        || (a.len() > b.len() && a.as_bytes()[b.len()] == b'/' && a.starts_with(b))
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, path::PathBuf};

    use super::{
        RESERVED_TABLES, init_text, parse, render_task_template, validate_task_param_value,
    };
    use crate::{
        model::{
            BuildConfig, GoWorkspaceConfig, JsWorkspaceConfig, ProveModelKind, ProveModelSearch,
            ProveTargetKind, PythonWorkspaceConfig, QueueApprovals, RemoteWorkspaceConfig,
            TaskParamSpec, TaskParamType, TaskSpec, Workspace,
        },
        scope::ScopePolicy,
    };

    fn with_scope(scope: &str) -> String {
        format!(
            "[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n\n\
             [gates]\nrequired = [\"check\"]\n\
             [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n{scope}"
        )
    }

    fn with_tasks(tasks: &str) -> String {
        format!("[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n\n{tasks}")
    }

    #[test]
    fn sessions_queue_approvals_default_fresh_rejects_unknown() {
        assert_eq!(
            parse(&with_tasks("")).expect("absent").queue_approvals,
            QueueApprovals::Fresh
        );
        assert_eq!(
            parse(&with_tasks("[sessions]\nlanding = \"gated\"\n"))
                .expect("landing only")
                .queue_approvals,
            QueueApprovals::Fresh
        );
        for (text, expected) in [
            ("fresh", QueueApprovals::Fresh),
            ("carry-disjoint", QueueApprovals::CarryDisjoint),
        ] {
            let cfg = parse(&with_tasks(&format!(
                "[sessions]\nqueue_approvals = \"{text}\"\n"
            )))
            .expect("known policy");
            assert_eq!(cfg.queue_approvals, expected);
            assert_eq!(expected.as_str(), text);
        }
        for bad in [
            "queue_approvals = \"carry\"",
            "queue_approvals = \"carry_disjoint\"",
            "queue_approvals = \"Fresh\"",
            "queue_approvals = true",
        ] {
            let error = parse(&with_tasks(&format!("[sessions]\n{bad}\n"))).expect_err(bad);
            assert_eq!(error.code, "workspace.invalid_schema", "{bad}");
        }
        let error = parse(&with_tasks("[sessions]\nqueue = \"fresh\"\n")).expect_err("unknown key");
        assert_eq!(error.code, "workspace.unknown_key");
    }

    #[test]
    fn scope_config_validates_globs_and_gate_requirement() {
        let parsed = parse(&with_scope(
            "\n[scope]\nprotected = [\"secrets/**\", \"dir/\"]\nhigh_risk = [\"crates/xqua-os/**\"]\n",
        ))
        .expect("valid scope");
        assert_eq!(
            parsed.scope.protected,
            vec!["secrets/**".to_string(), "dir/".to_string()]
        );
        assert_eq!(
            parsed.scope.high_risk,
            vec!["crates/xqua-os/**".to_string()]
        );

        let missing_gate = parse(
            "[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n\n\
             [scope]\nhigh_risk = [\"crates/**\"]\n",
        )
        .expect_err("high_risk needs a required gate");
        assert_eq!(missing_gate.code, "workspace.high_risk_needs_gate");

        let bad_glob = parse(&with_scope("\n[scope]\nprotected = [\"../secret\"]\n"))
            .expect_err("traversal glob");
        assert_eq!(bad_glob.code, "workspace.invalid_glob");

        let unknown = parse(&with_scope("\n[scope]\nextra = []\n")).expect_err("unknown key");
        assert_eq!(unknown.code, "workspace.unknown_key");

        let not_strings =
            parse(&with_scope("\n[scope]\nprotected = [1]\n")).expect_err("not strings");
        assert_eq!(not_strings.code, "workspace.invalid_schema");

        let absent = parse(&with_scope("")).expect("no scope table");
        assert!(absent.scope.protected.is_empty());
        assert!(absent.scope.high_risk.is_empty());
        assert!(absent.tasks.is_empty());
    }

    #[test]
    fn backward_compatible_init_text_and_unknown_table() {
        let parsed = parse(&init_text("app")).expect("init_text parses");
        assert!(parsed.tasks.is_empty());

        let err = parse(&with_tasks("[bogus]\na = 1\n")).expect_err("unknown table");
        assert_eq!(err.code, "workspace.unknown_table");

        let bad_tasks_type =
            parse(&with_tasks("[tasks]\nname = \"a\"\n")).expect_err("tasks table not array");
        assert_eq!(bad_tasks_type.code, "workspace.invalid_schema");
    }

    #[test]
    fn task_parsing_params_defaults_and_workspace_lookup() {
        let doc = with_tasks(
            "[[tasks]]\n\
             name = \"build\"\n\
             description = \"Compile\"\n\
             argv = [\"cargo\", \"build\", \"--jobs\", \"{{jobs}}\", \"--flag\", \"{{flag}}\", \"{{target}}\", \"{\\\"a\\\":1}\"]\n\
             depends_on = [\"gen\", \"gen\"]\n\
             inputs = [\"src/**\"]\n\
             outputs = [\"dist/\"]\n\
             cwd = \"crates/{{pkg}}\"\n\
             sandbox = \"require\"\n\
             network = false\n\
             [tasks.env]\n\
             TARGET = \"{{target}}\"\n\
             LITERAL = \"a}}b\"\n\
             [[tasks.params]]\n\
             name = \"target\"\n\
             type = \"enum\"\n\
             values = [\"dev\", \"prod\"]\n\
             default = \"dev\"\n\
             [[tasks.params]]\n\
             name = \"jobs\"\n\
             type = \"int\"\n\
             default = 4\n\
             [[tasks.params]]\n\
             name = \"flag\"\n\
             type = \"bool\"\n\
             default = true\n\
             [[tasks.params]]\n\
             name = \"pkg\"\n\
             type = \"string\"\n\
             \n\
             [[tasks]]\n\
             name = \"gen\"\n\
             argv = [\"echo\", \"ok\"]\n\
             outputs = [\"dist/gen.rs\"]\n",
        );
        let cfg = parse(&doc).expect("valid tasks");
        assert_eq!(cfg.tasks.len(), 2);
        let build = &cfg.tasks[0];
        assert!(build.cache);
        assert!(!build.side_effect);
        assert_eq!(build.depends_on, vec!["gen".to_string()]);
        assert_eq!(build.params[0].kind, TaskParamType::Enum);
        assert_eq!(build.params[0].default.as_deref(), Some("dev"));
        assert!(!build.params[0].required);
        assert_eq!(build.params[1].kind, TaskParamType::Int);
        assert_eq!(build.params[1].default.as_deref(), Some("4"));
        assert_eq!(build.params[2].kind, TaskParamType::Bool);
        assert_eq!(build.params[2].default.as_deref(), Some("true"));
        assert_eq!(build.params[3].kind, TaskParamType::String);
        assert!(build.params[3].required);
        assert_eq!(build.params[3].default, None);

        let ws = Workspace {
            name: cfg.name,
            root: PathBuf::from("/tmp/ws"),
            members: cfg.members,
            gates: cfg.gates,
            required: cfg.required,
            scope: ScopePolicy::default(),
            signing: cfg.signing,
            tasks: cfg.tasks,
            build: cfg.build,
            remote: cfg.remote,
            test: cfg.test,
            gates_test_cache: cfg.gates_test_cache,
            prove: cfg.prove,
            js: cfg.js,
            python: cfg.python,
            go: cfg.go,
            queue_approvals: cfg.queue_approvals,
            laws: Default::default(),
            capabilities: Default::default(),
        };
        assert_eq!(ws.task("build").map(|t| t.name.as_str()), Some("build"));
        assert_eq!(ws.task("missing"), None);
    }

    #[test]
    fn task_inline_syntax_and_param_validation_helpers() {
        let doc = "tasks = [{ name = \"t1\", argv = [\"echo\", \"{{n}}\"], env = { K = \"v\" }, \
             params = [{ name = \"n\", type = \"int\", default = \"+42\" }] }]\n\n\
             [workspace]\nschema = 1\nname = \"g\"\nmembers = []\n";
        let cfg = parse(doc).expect("inline tasks");
        assert_eq!(cfg.tasks[0].params[0].default.as_deref(), Some("42"));

        let str_spec = TaskParamSpec {
            name: "s".to_string(),
            kind: TaskParamType::String,
            values: vec![],
            default: None,
            required: true,
        };
        assert_eq!(
            validate_task_param_value(&str_spec, "ok").expect("str"),
            "ok"
        );
        assert_eq!(
            validate_task_param_value(&str_spec, "a\0b")
                .expect_err("nul")
                .code,
            "task.bad_param"
        );

        let bool_spec = TaskParamSpec {
            name: "b".to_string(),
            kind: TaskParamType::Bool,
            values: vec![],
            default: None,
            required: true,
        };
        assert_eq!(
            validate_task_param_value(&bool_spec, "false").expect("bool"),
            "false"
        );
        assert_eq!(
            validate_task_param_value(&bool_spec, "yes")
                .expect_err("bad bool")
                .code,
            "task.bad_param"
        );

        let int_spec = TaskParamSpec {
            name: "i".to_string(),
            kind: TaskParamType::Int,
            values: vec![],
            default: None,
            required: true,
        };
        assert_eq!(
            validate_task_param_value(&int_spec, "-007").expect("int"),
            "-7"
        );
        assert_eq!(
            validate_task_param_value(&int_spec, "1.5")
                .expect_err("bad int")
                .code,
            "task.bad_param"
        );

        let enum_spec = TaskParamSpec {
            name: "e".to_string(),
            kind: TaskParamType::Enum,
            values: vec!["dev".to_string(), "prod".to_string()],
            default: None,
            required: true,
        };
        assert_eq!(
            validate_task_param_value(&enum_spec, "prod").expect("enum"),
            "prod"
        );
        assert_eq!(
            validate_task_param_value(&enum_spec, "stage")
                .expect_err("bad enum")
                .code,
            "task.bad_param"
        );
    }

    #[test]
    fn task_param_schema_errors() {
        let empty_enum = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\n\
             [[tasks.params]]\nname = \"e\"\ntype = \"enum\"\n",
        ))
        .expect_err("empty enum values");
        assert_eq!(empty_enum.code, "workspace.invalid_schema");

        let dup_enum = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\n\
             [[tasks.params]]\nname = \"e\"\ntype = \"enum\"\nvalues = [\"a\", \"a\"]\n",
        ))
        .expect_err("duplicate enum values");
        assert_eq!(dup_enum.code, "workspace.invalid_schema");

        let non_enum_values = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\n\
             [[tasks.params]]\nname = \"s\"\ntype = \"string\"\nvalues = [\"a\"]\n",
        ))
        .expect_err("values on non-enum");
        assert_eq!(non_enum_values.code, "workspace.invalid_schema");

        let bad_default = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\n\
             [[tasks.params]]\nname = \"n\"\ntype = \"int\"\ndefault = \"abc\"\n",
        ))
        .expect_err("bad int default");
        assert_eq!(bad_default.code, "workspace.invalid_schema");

        let wrong_toml_default = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\n\
             [[tasks.params]]\nname = \"s\"\ntype = \"string\"\ndefault = true\n",
        ))
        .expect_err("bool default on string param");
        assert_eq!(wrong_toml_default.code, "workspace.invalid_schema");

        let req_mismatch = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\n\
             [[tasks.params]]\nname = \"s\"\ntype = \"string\"\nrequired = false\n",
        ))
        .expect_err("required=false without default");
        assert_eq!(req_mismatch.code, "workspace.invalid_schema");

        let req_with_default = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\n\
             [[tasks.params]]\nname = \"s\"\ntype = \"string\"\ndefault = \"x\"\nrequired = true\n",
        ))
        .expect_err("required=true with default");
        assert_eq!(req_with_default.code, "workspace.invalid_schema");

        let dup_param = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\n\
             [[tasks.params]]\nname = \"x\"\ntype = \"string\"\n\
             [[tasks.params]]\nname = \"x\"\ntype = \"int\"\n",
        ))
        .expect_err("duplicate param");
        assert_eq!(dup_param.code, "workspace.task_param_duplicate");

        let unknown_param_key = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\n\
             [[tasks.params]]\nname = \"x\"\ntype = \"string\"\nextra = 1\n",
        ))
        .expect_err("unknown param key");
        assert_eq!(unknown_param_key.code, "workspace.unknown_key");
    }

    #[test]
    fn task_cache_side_effect_and_secret_rules() {
        let secret_cache = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\nsecrets = [\"API_KEY\"]\ncache = true\n",
        ))
        .expect_err("cache=true with secrets");
        assert_eq!(secret_cache.code, "workspace.task_secret_cache_forbidden");

        let side_effect_cache = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\nside_effect = true\ncache = true\n",
        ))
        .expect_err("cache=true with side_effect");
        assert_eq!(
            side_effect_cache.code,
            "workspace.task_side_effect_cache_forbidden"
        );

        let auto_defaults = parse(&with_tasks(
            "[[tasks]]\nname = \"a\"\nargv = [\"true\"]\nsecrets = [\"API_KEY\"]\n\
             [[tasks]]\nname = \"b\"\nargv = [\"true\"]\nside_effect = true\n\
             [[tasks]]\nname = \"c\"\nargv = [\"true\"]\n",
        ))
        .expect("auto cache defaults");
        assert!(!auto_defaults.tasks[0].cache);
        assert!(!auto_defaults.tasks[1].cache);
        assert!(auto_defaults.tasks[2].cache);

        // R2: duplicate secret, default_env collision, env collision
        let dup_secret = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\nsecrets = [\"TOK\", \"TOK\"]\n",
        ))
        .expect_err("duplicate secret");
        assert_eq!(dup_secret.code, "workspace.invalid_schema");

        for reserved in [
            "HOME",
            "PATH",
            "TERM",
            "LANG",
            "LC_ALL",
            "TZ",
            "CARGO_HOME",
            "RUSTUP_HOME",
        ] {
            let err = parse(&with_tasks(&format!(
                "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\nsecrets = [{reserved:?}]\n"
            )))
            .expect_err("reserved default_env secret");
            assert_eq!(err.code, "workspace.invalid_schema");
        }

        let env_overlap = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\nsecrets = [\"TOKEN\"]\n\
             [tasks.env]\nTOKEN = \"x\"\n",
        ))
        .expect_err("env/secrets overlap");
        assert_eq!(env_overlap.code, "workspace.invalid_schema");
    }

    #[test]
    fn task_grant_forbids_cache_and_stage() {
        let task = |extra: &str| {
            parse(&with_tasks(&format!(
                "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\n{extra}\n"
            )))
            .map(|config| config.tasks.into_iter().next().expect("task"))
        };
        let granted = task("ro_paths = [\"~/.cache/x\"]\nrw_paths = [\"$DATA/y\"]").unwrap();
        assert!(!granted.cache && !granted.is_cacheable());
        assert_eq!(granted.ro_paths[0].declared(), "~/.cache/x");
        assert_eq!(granted.rw_paths[0].declared(), "$DATA/y");
        // A spec that the parser did not make is not cached either.
        let built = TaskSpec {
            cache: true,
            ..granted
        };
        assert!(!built.is_cacheable());
        assert!(task("").unwrap().is_cacheable());
        assert!(!task("cache = false").unwrap().is_cacheable());

        for key in ["ro_paths", "rw_paths"] {
            for (extra, code) in [
                ("cache = true", "workspace.task_path_grant_cache_forbidden"),
                (
                    "stage_inputs = true",
                    "workspace.task_stage_inputs_requires_cache",
                ),
                ("sandbox = \"off\"", "workspace.task_path_grant_sandbox_off"),
            ] {
                let error = task(&format!("{key} = [\"/a/b\"]\n{extra}")).unwrap_err();
                assert_eq!((error.code.as_str(), error.exit), (code, 2));
            }
            for path in ["../x", "x", "/a/{{p}}", "/a/*"] {
                let error = task(&format!("{key} = [\"{path}\"]")).unwrap_err();
                assert_eq!((error.code.as_str(), error.exit), ("grant.bad_syntax", 2));
            }
        }
        let many = vec!["\"/a/b\""; xqua_os::MAX_GRANTS + 1].join(",");
        let error = task(&format!("ro_paths = [{many}]")).unwrap_err();
        assert_eq!(error.code, "grant.bad_syntax");
    }

    #[test]
    fn taskspec_json_unchanged_without_grants() {
        let text = |extra: &str| {
            let config = parse(&with_tasks(&format!(
                "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\ncache = false\n{extra}\n"
            )))
            .unwrap();
            String::from_utf8(xqua_cas::canonical_json(&config.tasks[0]).unwrap()).unwrap()
        };
        assert_eq!(
            text(""),
            r#"{"argv":["true"],"cache":false,"cwd":null,"depends_on":[],"description":null,"env":{},"inputs":[],"name":"t","network":false,"outputs":[],"params":[],"sandbox":"auto","secrets":[],"side_effect":false}"#
        );
        assert!(text("ro_paths = [\"/a/b\"]").contains(r#","ro_paths":["/a/b"],"#));
    }

    #[test]
    fn gate_grant_parse_rules() {
        let gates = |argv: &str, extra: &str| {
            let table = format!("[[gates.checks]]\nname = \"g\"\nargv = {argv}\n{extra}\n");
            let inline = extra.trim().replace('\n', ", ");
            let inline =
                format!("[gates]\nchecks = [{{ name = \"g\", argv = {argv}, {inline} }}]\n");
            [table, inline].map(|text| {
                parse(&with_tasks(&text)).map(|config| config.gates.into_iter().next().unwrap())
            })
        };
        let plain = "[\"make\", \"check\"]";
        for argv in [
            plain,
            "[\"xqua\", \"exec\", \"-p\", \"t\"]",
            "[\"sh\", \"xqua\", \"test\"]",
        ] {
            for gate in gates(argv, "ro_paths = [\"~/.cache/x\", \"/a/b\"]") {
                let gate = gate.unwrap();
                let paths: Vec<&str> = gate.ro_paths.iter().map(|spec| spec.declared()).collect();
                assert_eq!(paths, ["~/.cache/x", "/a/b"], "{argv}");
                let json = xqua_cas::canonical_json(&gate).unwrap();
                let json = String::from_utf8(json).unwrap();
                assert!(
                    json.contains(r#""ro_paths":["~/.cache/x","/a/b"]"#),
                    "{json}"
                );
            }
        }
        // An empty list asks for nothing, so nothing changes.
        for (empty, none) in gates("[\"xqua\", \"test\"]", "ro_paths = []")
            .into_iter()
            .zip(gates("[\"xqua\", \"test\"]", "network = false"))
        {
            assert_eq!(empty.unwrap(), none.unwrap());
        }

        let ro = "ro_paths = [\"/a/b\"]";
        let off = format!("{ro}\nsandbox = \"off\"");
        let many = vec!["\"/a/b\""; xqua_os::MAX_GRANTS + 1].join(",");
        let many = format!("ro_paths = [{many}]");
        let mut refused = vec![
            (
                plain,
                "rw_paths = [\"/a/b\"]",
                "workspace.gate_path_grant_rw",
            ),
            (plain, "rw_paths = []", "workspace.gate_path_grant_rw"),
            (
                plain,
                "ro_paths = [\"$DATA/b\"]",
                "workspace.gate_path_grant_variable",
            ),
            (
                plain,
                "ro_paths = [\"${DATA}/b\"]",
                "workspace.gate_path_grant_variable",
            ),
            (plain, off.as_str(), "workspace.gate_path_grant_sandbox_off"),
            (plain, many.as_str(), "grant.bad_syntax"),
            (plain, "ro_paths = [\"../x\"]", "grant.bad_syntax"),
            (plain, "ro_paths = \"/a/b\"", "workspace.invalid_schema"),
        ];
        for argv in [
            "[\"xqua\"]",
            "[\"xqua\", \"build\"]",
            "[\"xqua\", \"test\"]",
            "[\"xqua\", \"check\", \"--via\", \"cargo\"]",
            "[\"xqua\", \"prove\"]",
            "[\"xqua\", \"fmt\", \"--check\"]",
            "[\"xqua\", \"sim\"]",
            "[\"xqua\", \"task\", \"run\", \"t\"]",
            // These start a second xqua, whose build would get the grants.
            "[\"xqua\", \"--lock-timeout\", \"5\", \"exec\"]",
            "[\"./bin/xqua\", \"exec\"]",
            "[\"XQUA.EXE\", \"exec\"]",
        ] {
            refused.push((argv, ro, "workspace.gate_path_grant_unsupported"));
        }
        for (argv, extra, code) in refused {
            for gate in gates(argv, extra) {
                let error = gate.unwrap_err();
                assert_eq!(
                    (error.code.as_str(), error.exit),
                    (code, 2),
                    "{argv} {extra}"
                );
            }
        }
    }

    #[test]
    fn task_stage_inputs_defaults_and_validation() {
        let parsed = parse(&with_tasks(
            "[[tasks]]\nname = \"plain\"\nargv = [\"true\"]\n\
             [[tasks]]\nname = \"staged\"\nargv = [\"true\"]\nstage_inputs = true\n",
        ))
        .expect("valid stage_inputs");
        assert!(!parsed.tasks[0].stage_inputs);
        assert!(parsed.tasks[1].stage_inputs);
        assert!(parsed.tasks[1].cache);

        let staged_json =
            String::from_utf8(xqua_cas::canonical_json(&parsed.tasks[1]).expect("canon"))
                .expect("utf8");
        let plain_json =
            String::from_utf8(xqua_cas::canonical_json(&parsed.tasks[0]).expect("canon"))
                .expect("utf8");
        assert!(staged_json.contains("\"stage_inputs\":true"));
        assert!(!plain_json.contains("stage_inputs"));

        for bad in [
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\ncache = false\nstage_inputs = true\n",
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\nside_effect = true\nstage_inputs = true\n",
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\nsecrets = [\"API_KEY\"]\nstage_inputs = true\n",
        ] {
            let err = parse(&with_tasks(bad)).expect_err("stage_inputs requires cache");
            assert_eq!(
                err.code, "workspace.task_stage_inputs_requires_cache",
                "case: {bad}"
            );
            assert_eq!(err.exit, 2);
        }

        let bad_type = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\nstage_inputs = \"yes\"\n",
        ))
        .expect_err("bad stage_inputs type");
        assert_eq!(bad_type.code, "workspace.invalid_schema");
        assert_eq!(bad_type.exit, 2);
    }

    #[test]
    fn task_templates_r1_literals_validation_and_single_pass_render() {
        let valid = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\n\
             argv = [\"cmd\", \"{\\\"a\\\":{\\\"b\\\":1}}\", \"{{x}}}\", \"a}}b\", \"c}d{e\"]\n\
             cwd = \"sub/{{x}}\"\n\
             [tasks.env]\nJSON = \"{\\\"k\\\":\\\"{{x}}\\\"}\"\n\
             [[tasks.params]]\nname = \"x\"\ntype = \"string\"\n",
        ))
        .expect("valid R1 literals and placeholders");
        assert_eq!(valid.tasks.len(), 1);

        for bad in [
            "\"{{\"",
            "\"{{unclosed\"",
            "\"{{}}\"",
            "\"{{{x}}}\"",
            "\"{{a{b}}}\"",
            "\"{{foo bar}}\"",
            "\"{{foo.bar}}\"",
            "\"{{foo}bar}}\"",
            "\"{{unknown}}\"",
        ] {
            let err = parse(&with_tasks(&format!(
                "[[tasks]]\nname = \"t\"\nargv = [\"cmd\", {bad}]\n\
                 [[tasks.params]]\nname = \"x\"\ntype = \"string\"\n"
            )))
            .expect_err("invalid template");
            assert_eq!(err.code, "workspace.task_unknown_param", "template {bad}");
        }

        let env_bad = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"cmd\"]\n[tasks.env]\nK = \"{{missing}}\"\n",
        ))
        .expect_err("unknown param in env");
        assert_eq!(env_bad.code, "workspace.task_unknown_param");

        let cwd_bad = parse(&with_tasks(
            "[[tasks]]\nname = \"t\"\nargv = [\"cmd\"]\ncwd = \"{{missing}}\"\n",
        ))
        .expect_err("unknown param in cwd");
        assert_eq!(cwd_bad.code, "workspace.task_unknown_param");

        let mut resolved = BTreeMap::new();
        resolved.insert("a".to_string(), "{{b}}".to_string());
        resolved.insert("b".to_string(), "BOOM".to_string());
        let rendered = render_task_template("{\"v\":\"{{a}}\"}}}", &resolved).expect("render");
        assert_eq!(rendered, "{\"v\":\"{{b}}\"}}}");

        assert_eq!(
            render_task_template("{{missing}}", &resolved)
                .expect_err("missing key")
                .code,
            "task.bad_param"
        );
        assert_eq!(
            render_task_template("{{bad", &resolved)
                .expect_err("unclosed")
                .code,
            "task.bad_param"
        );
    }

    #[test]
    fn task_schema_paths_duplicates_deps_cycles_and_output_conflicts_r3() {
        let dup = parse(&with_tasks(
            "[[tasks]]\nname = \"a\"\nargv = [\"true\"]\n\
             [[tasks]]\nname = \"a\"\nargv = [\"true\"]\n",
        ))
        .expect_err("duplicate task");
        assert_eq!(dup.code, "workspace.task_duplicate");

        let unknown_key = parse(&with_tasks(
            "[[tasks]]\nname = \"a\"\nargv = [\"true\"]\nunknown = 1\n",
        ))
        .expect_err("unknown task key");
        assert_eq!(unknown_key.code, "workspace.unknown_key");

        let bad_name = parse(&with_tasks(
            "[[tasks]]\nname = \"-bad\"\nargv = [\"true\"]\n",
        ))
        .expect_err("bad task name");
        assert_eq!(bad_name.code, "workspace.invalid_schema");

        let empty_argv =
            parse(&with_tasks("[[tasks]]\nname = \"a\"\nargv = []\n")).expect_err("empty argv");
        assert_eq!(empty_argv.code, "workspace.invalid_schema");

        let empty_prog = parse(&with_tasks("[[tasks]]\nname = \"a\"\nargv = [\"\"]\n"))
            .expect_err("empty argv[0]");
        assert_eq!(empty_prog.code, "workspace.invalid_schema");

        for bad_out in ["\"dist/*\"", "\"dist/**\"", "\"dist/?\""] {
            let err = parse(&with_tasks(&format!(
                "[[tasks]]\nname = \"a\"\nargv = [\"true\"]\noutputs = [{bad_out}]\n"
            )))
            .expect_err("wildcard output");
            assert_eq!(err.code, "workspace.invalid_schema");
        }

        let bad_glob_out = parse(&with_tasks(
            "[[tasks]]\nname = \"a\"\nargv = [\"true\"]\noutputs = [\"../out\"]\n",
        ))
        .expect_err("traversal output");
        assert_eq!(bad_glob_out.code, "workspace.invalid_glob");

        for bad_cwd in ["\"\"", "\"/abs\"", "\"a\\\\b\"", "\"a/../b\"", "\"a\\nb\""] {
            let err = parse(&with_tasks(&format!(
                "[[tasks]]\nname = \"a\"\nargv = [\"true\"]\ncwd = {bad_cwd}\n"
            )))
            .expect_err("bad cwd");
            assert_eq!(err.code, "workspace.invalid_schema");
        }

        let unknown_dep = parse(&with_tasks(
            "[[tasks]]\nname = \"a\"\nargv = [\"true\"]\ndepends_on = [\"nope\"]\n",
        ))
        .expect_err("unknown dep");
        assert_eq!(unknown_dep.code, "workspace.task_unknown_dep");

        let self_cycle = parse(&with_tasks(
            "[[tasks]]\nname = \"a\"\nargv = [\"true\"]\ndepends_on = [\"a\"]\n",
        ))
        .expect_err("self cycle");
        assert_eq!(self_cycle.code, "workspace.task_cycle");

        let three_cycle = parse(&with_tasks(
            "[[tasks]]\nname = \"a\"\nargv = [\"true\"]\ndepends_on = [\"b\"]\n\
             [[tasks]]\nname = \"b\"\nargv = [\"true\"]\ndepends_on = [\"c\"]\n\
             [[tasks]]\nname = \"c\"\nargv = [\"true\"]\ndepends_on = [\"a\"]\n",
        ))
        .expect_err("3-node cycle");
        assert_eq!(three_cycle.code, "workspace.task_cycle");

        // R3: unordered tasks with overlapping outputs -> conflict
        let conflict_exact = parse(&with_tasks(
            "[[tasks]]\nname = \"a\"\nargv = [\"true\"]\noutputs = [\"dist\"]\n\
             [[tasks]]\nname = \"b\"\nargv = [\"true\"]\noutputs = [\"dist/\"]\n",
        ))
        .expect_err("exact output conflict");
        assert_eq!(conflict_exact.code, "workspace.task_output_conflict");

        let conflict_prefix = parse(&with_tasks(
            "[[tasks]]\nname = \"a\"\nargv = [\"true\"]\noutputs = [\"dist/\"]\n\
             [[tasks]]\nname = \"b\"\nargv = [\"true\"]\noutputs = [\"dist/app\"]\n",
        ))
        .expect_err("prefix output conflict");
        assert_eq!(conflict_prefix.code, "workspace.task_output_conflict");

        // Sibling prefix ("dist" vs "dist2") is NOT a segment-prefix overlap
        let sibling_ok = parse(&with_tasks(
            "[[tasks]]\nname = \"a\"\nargv = [\"true\"]\noutputs = [\"dist\"]\n\
             [[tasks]]\nname = \"b\"\nargv = [\"true\"]\noutputs = [\"dist2/app\"]\n",
        ))
        .expect("non-overlapping sibling prefix");
        assert_eq!(sibling_ok.tasks.len(), 2);

        // DAG-ordered tasks (transitive dependency) may overlap outputs
        let ordered_ok = parse(&with_tasks(
            "[[tasks]]\nname = \"a\"\nargv = [\"true\"]\noutputs = [\"dist/gen.rs\"]\n\
             [[tasks]]\nname = \"b\"\nargv = [\"true\"]\ndepends_on = [\"a\"]\n\
             [[tasks]]\nname = \"c\"\nargv = [\"true\"]\ndepends_on = [\"b\"]\noutputs = [\"dist/\"]\n",
        ))
        .expect("transitively ordered tasks allowed");
        assert_eq!(ordered_ok.tasks.len(), 3);
    }

    #[test]
    fn gates_signing_validation() {
        use xqua_cas::hash::{hex_encode, pubkey_id};

        let key_a = [0x11u8; 32];
        let id_a = pubkey_id(&key_a);
        let pub_a = hex_encode(&key_a);
        let key_b = [0x22u8; 32];
        let id_b = pubkey_id(&key_b);
        let pub_b = hex_encode(&key_b);

        // Legacy xqua.toml without [gates.signing]
        let legacy = parse(&with_scope("")).expect("legacy without signing");
        assert!(!legacy.signing.required);
        assert!(legacy.signing.trusted_keys.is_empty());

        // Valid table array syntax with optional label omitted
        let table_cfg = parse(&format!(
            "[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n\n\
             [gates]\nrequired = [\"check\"]\n\
             [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n\
             [gates.signing]\nrequired = true\n\
             [[gates.signing.trusted_keys]]\nid = \"{id_a}\"\npublic = \"{pub_a}\"\nlabel = \"ci\"\n\
             [[gates.signing.trusted_keys]]\nid = \"{id_b}\"\npublic = \"{pub_b}\"\n"
        ))
        .expect("valid signing table array");
        assert!(table_cfg.signing.required);
        assert_eq!(table_cfg.signing.trusted_keys.len(), 2);
        assert_eq!(table_cfg.signing.trusted_keys[0].label, "ci");
        assert_eq!(table_cfg.signing.trusted_keys[1].label, "");

        // Valid inline table syntax with required = false
        let inline_cfg = parse(&format!(
            "[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n\n\
             [gates]\nrequired = []\n\
             signing = {{ required = false, trusted_keys = [{{ id = \"{id_a}\", public = \"{pub_a}\" }}] }}\n"
        ))
        .expect("valid inline signing");
        assert!(!inline_cfg.signing.required);
        assert_eq!(inline_cfg.signing.trusted_keys.len(), 1);

        // required = true without trusted_keys -> workspace.signing_no_trusted_keys
        for missing in [
            "[gates.signing]\nrequired = true\n",
            "[gates.signing]\nrequired = true\ntrusted_keys = []\n",
        ] {
            let err = parse(&format!(
                "[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n\n\
                 [gates]\nrequired = []\n{missing}"
            ))
            .expect_err("required=true without trusted keys");
            assert_eq!(err.code, "workspace.signing_no_trusted_keys");
        }

        // Bad id, bad public hex, mismatched id, duplicate id, NUL label, non-bool required
        for bad in [
            "[gates.signing]\nrequired = \"yes\"\ntrusted_keys = []\n".to_string(),
            format!(
                "[gates.signing]\nrequired = true\n\
                 [[gates.signing.trusted_keys]]\nid = \"short\"\npublic = \"{pub_a}\"\n"
            ),
            format!(
                "[gates.signing]\nrequired = true\n\
                 [[gates.signing.trusted_keys]]\nid = \"{id_a}\"\npublic = \"not-hex\"\n"
            ),
            format!(
                "[gates.signing]\nrequired = true\n\
                 [[gates.signing.trusted_keys]]\nid = \"{id_b}\"\npublic = \"{pub_a}\"\n"
            ),
            format!(
                "[gates.signing]\nrequired = true\n\
                 [[gates.signing.trusted_keys]]\nid = \"{id_a}\"\npublic = \"{pub_a}\"\n\
                 [[gates.signing.trusted_keys]]\nid = \"{id_a}\"\npublic = \"{pub_a}\"\n"
            ),
            format!(
                "[gates.signing]\nrequired = true\n\
                 [[gates.signing.trusted_keys]]\nid = \"{id_a}\"\npublic = \"{pub_a}\"\nlabel = \"a\\u0000b\"\n"
            ),
        ] {
            let err = parse(&format!(
                "[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n\n\
                 [gates]\nrequired = []\n{bad}"
            ))
            .expect_err("invalid signing schema");
            assert_eq!(err.code, "workspace.invalid_schema", "case: {bad}");
        }

        // Unknown keys
        let unknown_section_key = parse(
            "[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n\n\
             [gates]\nrequired = []\n\
             [gates.signing]\nrequired = false\nextra = 1\n",
        )
        .expect_err("unknown key in [gates.signing]");
        assert_eq!(unknown_section_key.code, "workspace.unknown_key");

        let unknown_entry_key = parse(&format!(
            "[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n\n\
             [gates]\nrequired = []\n\
             [gates.signing]\nrequired = false\n\
             [[gates.signing.trusted_keys]]\nid = \"{id_a}\"\npublic = \"{pub_a}\"\nextra = 1\n"
        ))
        .expect_err("unknown key in trusted_keys entry");
        assert_eq!(unknown_entry_key.code, "workspace.unknown_key");
    }

    #[test]
    fn build_tasks_and_gates_read_patch_validation() {
        use xqua_home::{DevCodegen, LinkSplice};
        use xqua_os::ReadPatchMode;

        assert!(!RESERVED_TABLES.contains(&"build"));

        let absent = parse(&with_tasks("")).expect("absent [build]");
        assert_eq!(
            absent.build,
            BuildConfig {
                read_patch: None,
                dev_codegen: None,
                link_splice: None,
            }
        );

        let empty_build = parse(&with_tasks("[build]\n")).expect("empty [build]");
        assert_eq!(
            empty_build.build,
            BuildConfig {
                read_patch: None,
                dev_codegen: None,
                link_splice: None,
            }
        );

        for (raw, expected) in [
            ("auto", ReadPatchMode::Auto),
            ("require", ReadPatchMode::Require),
            ("off", ReadPatchMode::Off),
        ] {
            let parsed =
                parse(&with_tasks(&format!("[build]\nread_patch = \"{raw}\"\n"))).expect("build");
            assert_eq!(
                parsed.build,
                BuildConfig {
                    read_patch: Some(expected),
                    dev_codegen: None,
                    link_splice: None,
                }
            );
        }

        let cg = parse(&with_tasks("[build]\ndev_codegen = \"cranelift\"\n")).expect("dev_codegen");
        assert_eq!(
            cg.build,
            BuildConfig {
                read_patch: None,
                dev_codegen: Some(DevCodegen::Cranelift),
                link_splice: None,
            }
        );
        let bad_cg = parse(&with_tasks("[build]\ndev_codegen = \"gcc\"\n"))
            .expect_err("invalid dev_codegen");
        assert_eq!(bad_cg.code, "workspace.invalid_schema");

        let ls = parse(&with_tasks("[build]\nlink_splice = \"require\"\n")).expect("link_splice");
        assert_eq!(
            ls.build,
            BuildConfig {
                read_patch: None,
                dev_codegen: None,
                link_splice: Some(LinkSplice::Require),
            }
        );

        let inline_build = parse(&format!(
            "build = {{ read_patch = \"require\" }}\n\n{}",
            with_tasks("")
        ))
        .expect("inline build");
        assert_eq!(
            inline_build.build,
            BuildConfig {
                read_patch: Some(ReadPatchMode::Require),
                dev_codegen: None,
                link_splice: None,
            }
        );

        let unknown_build_key =
            parse(&with_tasks("[build]\nsandbox = \"off\"\n")).expect_err("unknown build key");
        assert_eq!(unknown_build_key.code, "workspace.unknown_key");

        let scalar_build = parse(&format!("build = \"auto\"\n\n{}", with_tasks("")))
            .expect_err("invalid scalar build");
        assert_eq!(scalar_build.code, "workspace.invalid_schema");
        for bad in [
            "[build]\nread_patch = \"strict\"\n",
            "[build]\nread_patch = 123\n",
            "[build]\nread_patch = true\n",
        ] {
            let err = parse(&with_tasks(bad)).expect_err("invalid [build]");
            assert_eq!(err.code, "workspace.invalid_schema", "case: {bad}");
        }

        let with_task_and_gate = parse(&with_tasks(
            "[gates]\nrequired = [\"g1\"]\n\
             [[gates.checks]]\nname = \"g1\"\nargv = [\"true\"]\nread_patch = \"require\"\n\
             [[gates.checks]]\nname = \"g2\"\nargv = [\"true\"]\n\
             [[tasks]]\nname = \"t1\"\nargv = [\"true\"]\nread_patch = \"off\"\n\
             [[tasks]]\nname = \"t2\"\nargv = [\"true\"]\n",
        ))
        .expect("task and gate read_patch");
        assert_eq!(
            with_task_and_gate.gates[0].read_patch,
            Some(ReadPatchMode::Require)
        );
        assert_eq!(with_task_and_gate.gates[1].read_patch, None);
        assert_eq!(
            with_task_and_gate.tasks[0].read_patch,
            Some(ReadPatchMode::Off)
        );
        assert_eq!(with_task_and_gate.tasks[1].read_patch, None);

        let inline_task_and_gate = parse(&format!(
            "tasks = [{{ name = \"t\", argv = [\"true\"], read_patch = \"require\" }}]\n\n{}",
            with_tasks(
                "[gates]\nrequired = []\n\
                 checks = [{ name = \"g\", argv = [\"true\"], read_patch = \"auto\" }]\n"
            )
        ))
        .expect("inline task and gate read_patch");
        assert_eq!(
            inline_task_and_gate.gates[0].read_patch,
            Some(ReadPatchMode::Auto)
        );
        assert_eq!(
            inline_task_and_gate.tasks[0].read_patch,
            Some(ReadPatchMode::Require)
        );

        for bad in [
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\nread_patch = \"bad\"\n",
            "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\nread_patch = 1\n",
            "[gates]\nrequired = []\n[[gates.checks]]\nname = \"g\"\nargv = [\"true\"]\nread_patch = \"bad\"\n",
            "[gates]\nrequired = []\n[[gates.checks]]\nname = \"g\"\nargv = [\"true\"]\nread_patch = false\n",
            "[gates]\nrequired = []\nchecks = [{ name = \"g\", argv = [\"true\"], read_patch = 7 }]\n",
        ] {
            let err = parse(&with_tasks(bad)).expect_err("invalid read_patch");
            assert_eq!(err.code, "workspace.invalid_schema", "case: {bad}");
        }
    }

    #[test]
    fn remote_workspace_config_validation_and_security_guards() {
        use xqua_home::RemoteMode;

        assert!(!RESERVED_TABLES.contains(&"remote"));

        let absent = parse(&with_tasks("")).expect("absent [remote]");
        assert_eq!(absent.remote, RemoteWorkspaceConfig::default());

        let empty = parse(&with_tasks("[remote]\n")).expect("empty [remote]");
        assert_eq!(empty.remote, RemoteWorkspaceConfig::default());

        for (raw, expected) in [
            ("off", RemoteMode::Off),
            ("read", RemoteMode::ReadOnly),
            ("read-write", RemoteMode::ReadWrite),
        ] {
            let parsed = parse(&with_tasks(&format!(
                "[remote]\nurl = \"https://cache.example.com/ci\"\nmode = \"{raw}\"\ntoken_env = \"CI_REMOTE_TOKEN\"\n"
            )))
            .expect("valid [remote]");
            assert_eq!(
                parsed.remote,
                RemoteWorkspaceConfig {
                    url: Some("https://cache.example.com/ci".to_string()),
                    mode: Some(expected),
                    token_env: Some("CI_REMOTE_TOKEN".to_string()),
                    require_attestation: false,
                    trusted_keys: Vec::new(),
                }
            );
        }

        // Inline table and allowed SSH user@host and file:// and s3:// URLs.
        let inline = parse(&format!(
            "remote = {{ url = \"ssh://builder@cache.internal:2222/var/cache\", mode = \"read\", token_env = \"_TOK\" }}\n\n{}",
            with_tasks("")
        ))
        .expect("inline remote");
        assert_eq!(
            inline.remote.url.as_deref(),
            Some("ssh://builder@cache.internal:2222/var/cache")
        );
        assert_eq!(inline.remote.mode, Some(RemoteMode::ReadOnly));
        assert_eq!(inline.remote.token_env.as_deref(), Some("_TOK"));

        let err = parse(&with_tasks(
            "[remote]\nurl = \"https://cache.example.com\"\nrequire_attestation = true\n",
        ))
        .expect_err("require_attestation without trusted_keys");
        assert_eq!(err.code, "workspace.remote_attestation_no_trusted_keys");

        let pub_a = {
            let bytes = [7u8; 32];
            (
                xqua_cas::hash::pubkey_id(&bytes),
                xqua_cas::hash::hex_encode(&bytes),
            )
        };
        let attested = parse(&with_tasks(&format!(
            "[remote]\nurl = \"https://cache.example.com\"\nrequire_attestation = true\n\
             [[remote.trusted_keys]]\nid = \"{}\"\npublic = \"{}\"\nlabel = \"seed\"\n",
            pub_a.0, pub_a.1
        )))
        .expect("valid remote attestation config");
        assert!(attested.remote.require_attestation);
        assert_eq!(attested.remote.trusted_keys.len(), 1);
        assert_eq!(attested.remote.trusted_keys[0].id, pub_a.0);

        for allowed_url in [
            "file:///var/cache/xqua",
            "http://127.0.0.1:7878/prefix",
            "https://cache.example.com/v1",
            "s3://team-cache-bucket/prefix",
            "ssh://cache.internal/srv/xqua",
            "ssh://ci@cache.internal/srv/xqua",
            "ssh://ci@cache.internal:2222/srv/xqua",
        ] {
            let parsed = parse(&with_tasks(&format!("[remote]\nurl = \"{allowed_url}\"\n")))
                .expect("allowed url");
            assert_eq!(parsed.remote.url.as_deref(), Some(allowed_url));
        }

        // Forbidden credential keys fail closed with exit 2.
        for key in [
            "token",
            "secret",
            "password",
            "access_key",
            "secret_key",
            "aws_secret_access_key",
        ] {
            let err = parse(&with_tasks(&format!("[remote]\n{key} = \"raw\"\n")))
                .expect_err("forbidden secret key");
            assert_eq!(err.code, "workspace.remote_token_forbidden");
            assert_eq!(err.exit, 2);
        }

        // Embedded credential URLs fail closed with exit 2.
        for bad_url in [
            "http://user@cache.example.com",
            "https://user:pass@cache.example.com/v1",
            "HTTP://token@127.0.0.1:7878",
            "s3://AKIA123:secret@bucket/prefix",
            "ssh://user:pass@cache.internal/srv/xqua",
            "SSH://user:pass@cache.internal:2222/srv/xqua",
            "https://cache.example.com/v1?token=abc",
            "https://cache.example.com/v1#secret",
            "file:///var/cache/xqua?x=1",
        ] {
            let err = parse(&with_tasks(&format!("[remote]\nurl = \"{bad_url}\"\n")))
                .expect_err("embedded credential url refused");
            assert_eq!(
                err.code, "workspace.remote_token_forbidden",
                "url: {bad_url}"
            );
            assert_eq!(err.exit, 2);
        }

        // Unknown keys in [remote].
        let unknown = parse(&with_tasks("[remote]\nallow_insecure_http = true\n"))
            .expect_err("unknown remote key");
        assert_eq!(unknown.code, "workspace.unknown_key");
        assert_eq!(unknown.exit, 2);

        // Invalid schema / types / token_env / mode.
        let too_long = format!("[remote]\ntoken_env = \"{}\"\n", "A".repeat(129));
        for bad in [
            "remote = \"https://cache.example.com\"\n",
            "[remote]\nurl = 123\n",
            "[remote]\nurl = \"\"\n",
            "[remote]\nurl = \"   \"\n",
            "[remote]\nurl = \"https://cache.example.com\\n\"\n",
            "[remote]\nmode = \"write\"\n",
            "[remote]\nmode = true\n",
            "[remote]\ntoken_env = \"\"\n",
            "[remote]\ntoken_env = \"1BAD\"\n",
            "[remote]\ntoken_env = \"BAD-ENV\"\n",
            "[remote]\ntoken_env = 7\n",
            &too_long,
        ] {
            let doc = if bad.starts_with("remote =") {
                format!("{bad}\n{}", with_tasks(""))
            } else {
                with_tasks(bad)
            };
            let err = parse(&doc).expect_err("invalid [remote] schema");
            assert_eq!(err.code, "workspace.invalid_schema", "case: {bad}");
            assert_eq!(err.exit, 2);
        }
    }

    #[test]
    fn workspace_test_section_validation_precedence_and_compat() {
        use xqua_home::{
            FlakeDetectMode, QuarantineMode, TestCacheMode, TestConfig, TestConfinementMode,
            TestEnvIsolation, TestSandboxMode,
        };

        use super::DEFINED_TABLES;
        use crate::model::WorkspaceTestSpec;

        assert!(DEFINED_TABLES.contains(&"test"));
        assert!(!RESERVED_TABLES.contains(&"test"));

        // Legacy xqua.toml without [test] adopts cleanly.
        let absent = parse(&with_tasks("")).expect("absent [test]");
        assert_eq!(absent.test, WorkspaceTestSpec::default());

        let empty = parse(&with_tasks("[test]\n")).expect("empty [test]");
        assert_eq!(empty.test, WorkspaceTestSpec::default());

        // Full [test] configuration parses cleanly.
        let full = parse(&with_tasks(
            "[test]\n\
             cache = \"require\"\n\
             sandbox = \"auto\"\n\
             confinement = \"workspace\"\n\
             env_isolation = \"strict\"\n\
             env_allowlist = [\"APP_ENV\", \"CUSTOM_FLAG\"]\n\
             network = true\n\
             strict_ro_workspace = true\n\
             filter_prune = false\n\
             flake_detect = \"quarantine\"\n\
             flake_retries = 0\n\
             quarantine_threshold = 5\n\
             quarantine_ttl_secs = 31536000\n\
             quarantine_mode = \"warn\"\n\
             quarantine = [\"app::test:net_it\", \"util::lib\"]\n\
             inputs = [\"fixtures/**\", \".github/workflows/ci.yml\", \"tests/target/sample.txt\"]\n",
        ))
        .expect("full [test]");
        assert_eq!(full.test.cache, Some(TestCacheMode::Require));
        assert_eq!(full.test.sandbox, Some(TestSandboxMode::Auto));
        assert_eq!(full.test.confinement, Some(TestConfinementMode::Workspace));
        assert_eq!(full.test.env_isolation, Some(TestEnvIsolation::Strict));
        assert_eq!(
            full.test.env_allowlist,
            vec!["APP_ENV".to_string(), "CUSTOM_FLAG".to_string()]
        );
        assert_eq!(full.test.network, Some(true));
        assert_eq!(full.test.strict_ro_workspace, Some(true));
        assert_eq!(full.test.filter_prune, Some(false));
        assert_eq!(full.test.flake_detect, Some(FlakeDetectMode::Quarantine));
        assert_eq!(full.test.flake_retries, Some(0));
        assert_eq!(full.test.quarantine_threshold, Some(5));
        assert_eq!(full.test.quarantine_ttl_secs, Some(31_536_000));
        assert_eq!(full.test.quarantine_mode, Some(QuarantineMode::Warn));
        assert_eq!(
            full.test.quarantine,
            vec!["app::test:net_it".to_string(), "util::lib".to_string()]
        );
        assert_eq!(
            full.test.inputs,
            vec![
                "fixtures/**".to_string(),
                ".github/workflows/ci.yml".to_string(),
                "tests/target/sample.txt".to_string(),
            ]
        );

        // Max boundary for [test].inputs (256 accepted, 257 rejected).
        let exact_256 = (0..256)
            .map(|i| format!("\"f{i}.txt\""))
            .collect::<Vec<_>>()
            .join(", ");
        let ok_256 = parse(&with_tasks(&format!("[test]\ninputs = [{exact_256}]\n")))
            .expect("256 inputs accepted");
        assert_eq!(ok_256.test.inputs.len(), 256);
        let too_many_257 = (0..257)
            .map(|i| format!("\"f{i}.txt\""))
            .collect::<Vec<_>>()
            .join(", ");
        let err_257 = parse(&with_tasks(&format!("[test]\ninputs = [{too_many_257}]\n")))
            .expect_err("257 inputs rejected");
        assert_eq!(err_257.code, "workspace.invalid_schema");
        assert_eq!(err_257.exit, 2);

        // Inline table and sparse Option<u32> flake_retries precedence over home config.
        let sparse = parse(&format!(
            "test = {{ env_allowlist = [\"WS_VAR\", \"HOME_VAR\"], flake_detect = \"on\" }}\n\n{}",
            with_tasks("")
        ))
        .expect("sparse inline [test]");
        assert_eq!(sparse.test.flake_retries, None);
        let mut home_base = TestConfig {
            cache: TestCacheMode::Off,
            env_allowlist: vec!["HOME_VAR".to_string()],
            flake_retries: Some(4),
            ..TestConfig::default()
        };
        let resolved = sparse.test.resolve(&home_base, None, crate::REPO_MAY);
        assert_eq!(resolved.cache, TestCacheMode::Off);
        assert_eq!(resolved.flake_detect, FlakeDetectMode::On);
        assert_eq!(resolved.flake_retries, Some(4));
        assert_eq!(resolved.effective_flake_retries(), 4);
        assert_eq!(
            resolved.env_allowlist,
            vec!["HOME_VAR".to_string(), "WS_VAR".to_string()]
        );

        home_base.flake_retries = None;
        let resolved_default_retries = sparse.test.resolve(&home_base, None, crate::REPO_MAY);
        assert_eq!(resolved_default_retries.flake_retries, None);
        assert_eq!(resolved_default_retries.effective_flake_retries(), 2);

        // Reserved / unsafe env_allowlist keys fail with workspace.invalid_test_env_allowlist (exit 2).
        for bad_env in [
            "[test]\nenv_allowlist = [\"XQUA_IN_ACTION\"]\n",
            "[test]\nenv_allowlist = [\"xqua_in_action\"]\n",
            "[test]\nenv_allowlist = [\"LD_PRELOAD\"]\n",
            "[test]\nenv_allowlist = [\"DYLD_INSERT_LIBRARIES\"]\n",
            "[test]\nenv_allowlist = [\"\"]\n",
            "[test]\nenv_allowlist = [\"K=V\"]\n",
            "[test]\nenv_allowlist = [\"A\\u0000B\"]\n",
        ] {
            let err = parse(&with_tasks(bad_env)).expect_err("unsafe allowlist refused");
            assert_eq!(err.code, "workspace.invalid_test_env_allowlist");
            assert_eq!(err.exit, 2);
        }

        // Unknown key in [test] fails with workspace.unknown_key (exit 2).
        let unknown = parse(&with_tasks("[test]\nextra = true\n")).expect_err("unknown [test] key");
        assert_eq!(unknown.code, "workspace.unknown_key");
        assert_eq!(unknown.exit, 2);

        // Invalid types, variants, and bounds fail with workspace.invalid_schema (exit 2).
        for bad in [
            "test = \"auto\"\n",
            "[test]\ncache = \"trace\"\n",
            "[test]\ncache = 1\n",
            "[test]\nsandbox = \"strict\"\n",
            "[test]\nconfinement = \"invalid\"\n",
            "[test]\nconfinement = 1\n",
            "[test]\nenv_isolation = \"off\"\n",
            "[test]\nenv_allowlist = \"FOO\"\n",
            "[test]\nenv_allowlist = [1]\n",
            "[test]\nnetwork = \"no\"\n",
            "[test]\nstrict_ro_workspace = 0\n",
            "[test]\nfilter_prune = \"true\"\n",
            "[test]\nflake_detect = \"warn\"\n",
            "[test]\nflake_retries = -1\n",
            "[test]\nflake_retries = 6\n",
            "[test]\nflake_retries = \"2\"\n",
            "[test]\nquarantine_threshold = 0\n",
            "[test]\nquarantine_threshold = 21\n",
            "[test]\nquarantine_ttl_secs = -1\n",
            "[test]\nquarantine_ttl_secs = 31536001\n",
            "[test]\nquarantine_mode = \"ignore\"\n",
            "[test]\nquarantine = \"app::lib\"\n",
            "[test]\nquarantine = [\"\"]\n",
            "[test]\nquarantine = [\"app::test\\u0000it\"]\n",
            "[test]\ninputs = \"fixtures/**\"\n",
            "[test]\ninputs = [\"\"]\n",
            "[test]\ninputs = [\"/etc/passwd\"]\n",
            "[test]\ninputs = [\"a\\\\b\"]\n",
            "[test]\ninputs = [\"..\"]\n",
            "[test]\ninputs = [\"../outside\"]\n",
            "[test]\ninputs = [\"a/../b\"]\n",
            "[test]\ninputs = [\"a\\u0000b\"]\n",
            "[test]\ninputs = [\"a\\nb\"]\n",
            "[test]\ninputs = [\".\"]\n",
            "[test]\ninputs = [\"./fixtures\"]\n",
            "[test]\ninputs = [\".git\"]\n",
            "[test]\ninputs = [\".git/\"]\n",
            "[test]\ninputs = [\".git/**\"]\n",
            "[test]\ninputs = [\".git/HEAD\"]\n",
            "[test]\ninputs = [\"target\"]\n",
            "[test]\ninputs = [\"target/\"]\n",
            "[test]\ninputs = [\"target/**\"]\n",
            "[test]\ninputs = [\"target/debug/app\"]\n",
        ] {
            let doc = if bad.starts_with("test =") {
                format!("{bad}\n{}", with_tasks(""))
            } else {
                with_tasks(bad)
            };
            let err = parse(&doc).expect_err("invalid [test] schema");
            assert_eq!(err.code, "workspace.invalid_schema", "case: {bad}");
            assert_eq!(err.exit, 2);
        }
    }

    #[test]
    fn gates_test_cache_allow_quarantined_and_canonical_json_compat() {
        use xqua_cas::canonical_json;
        use xqua_os::SandboxMode;

        use crate::model::{GateSpec, GateTestCachePolicy};

        assert_eq!(GateTestCachePolicy::default(), GateTestCachePolicy::Off);
        assert_eq!(GateTestCachePolicy::Off.as_str(), "off");
        assert_eq!(GateTestCachePolicy::VerifiedOnly.as_str(), "verified_only");
        assert_eq!(
            GateTestCachePolicy::VerifiedOrConfined.as_str(),
            "verified_or_confined"
        );
        assert_eq!(
            GateTestCachePolicy::parse("off"),
            Some(GateTestCachePolicy::Off)
        );
        assert_eq!(
            GateTestCachePolicy::parse("verified_only"),
            Some(GateTestCachePolicy::VerifiedOnly)
        );
        assert_eq!(
            GateTestCachePolicy::parse("verified_or_confined"),
            Some(GateTestCachePolicy::VerifiedOrConfined)
        );
        assert_eq!(GateTestCachePolicy::parse("auto"), None);

        // Absent [gates].test_cache and check-level fields default cleanly and preserve canonical JSON.
        let legacy = parse(&with_scope("")).expect("legacy gates");
        assert_eq!(legacy.gates_test_cache, GateTestCachePolicy::Off);
        assert_eq!(legacy.gates[0].test_cache, None);
        assert!(!legacy.gates[0].allow_quarantined);
        assert_eq!(
            legacy.effective_test_cache("check"),
            GateTestCachePolicy::Off
        );
        assert_eq!(
            legacy.effective_test_cache("unknown"),
            GateTestCachePolicy::Off
        );

        let canon_bytes = canonical_json(&legacy.gates[0]).expect("canonical gate");
        let canon_str = String::from_utf8(canon_bytes).expect("utf8");
        assert!(!canon_str.contains("test_cache"), "{canon_str}");
        assert!(!canon_str.contains("allow_quarantined"), "{canon_str}");
        #[derive(serde::Serialize)]
        struct LegacyGateWire<'a> {
            name: &'a str,
            argv: &'a [String],
            argv_digest: &'a str,
            network: bool,
            sandbox: &'a str,
        }
        let expected_legacy_bytes = canonical_json(&LegacyGateWire {
            name: "check",
            argv: &["true".to_string()],
            argv_digest: &legacy.gates[0].argv_digest,
            network: false,
            sandbox: SandboxMode::Auto.as_str(),
        })
        .expect("legacy canonical");
        assert_eq!(canon_str.as_bytes(), expected_legacy_bytes.as_slice());

        // [gates].test_cache = "verified_only" inherited by check without override, overridden by check = "off".
        let parsed = parse(&with_tasks(
            "[gates]\n\
             required = [\"unit\", \"e2e\"]\n\
             test_cache = \"verified_only\"\n\
             [[gates.checks]]\n\
             name = \"unit\"\n\
             argv = [\"xqua\", \"test\"]\n\
             [[gates.checks]]\n\
             name = \"e2e\"\n\
             argv = [\"xqua\", \"test\", \"--test\", \"e2e\"]\n\
             test_cache = \"off\"\n\
             allow_quarantined = true\n",
        ))
        .expect("gate overrides");
        assert_eq!(parsed.gates_test_cache, GateTestCachePolicy::VerifiedOnly);
        assert_eq!(parsed.gates[0].test_cache, None);
        assert!(!parsed.gates[0].allow_quarantined);
        assert_eq!(parsed.gates[1].test_cache, Some(GateTestCachePolicy::Off));
        assert!(parsed.gates[1].allow_quarantined);
        assert_eq!(
            parsed.effective_test_cache("unit"),
            GateTestCachePolicy::VerifiedOnly
        );
        assert_eq!(parsed.effective_test_cache("e2e"), GateTestCachePolicy::Off);
        assert_eq!(
            parsed.effective_test_cache("missing"),
            GateTestCachePolicy::VerifiedOnly
        );

        let ws = Workspace {
            name: parsed.name.clone(),
            root: PathBuf::from("/tmp/ws"),
            members: parsed.members.clone(),
            gates: parsed.gates.clone(),
            required: parsed.required.clone(),
            scope: parsed.scope.clone(),
            signing: parsed.signing.clone(),
            tasks: parsed.tasks.clone(),
            build: parsed.build,
            remote: parsed.remote.clone(),
            test: parsed.test.clone(),
            gates_test_cache: parsed.gates_test_cache,
            prove: parsed.prove.clone(),
            js: parsed.js.clone(),
            python: parsed.python.clone(),
            go: parsed.go.clone(),
            queue_approvals: parsed.queue_approvals,
            laws: Default::default(),
            capabilities: Default::default(),
        };
        assert_eq!(
            ws.effective_test_cache("unit"),
            GateTestCachePolicy::VerifiedOnly
        );
        assert_eq!(ws.effective_test_cache("e2e"), GateTestCachePolicy::Off);

        // Inline check-level test_cache = "verified_only" overrides [gates].test_cache = "off".
        let inline = parse(&with_tasks(
            "[gates]\n\
             required = [\"fast\"]\n\
             test_cache = \"off\"\n\
             checks = [{ name = \"fast\", argv = [\"true\"], test_cache = \"verified_only\", allow_quarantined = true }]\n",
        ))
        .expect("inline gate test_cache");
        assert_eq!(
            inline.effective_test_cache("fast"),
            GateTestCachePolicy::VerifiedOnly
        );
        let inline_json =
            String::from_utf8(canonical_json(&inline.gates[0]).expect("canon")).expect("utf8");
        assert!(inline_json.contains("\"test_cache\":\"verified_only\""));
        assert!(inline_json.contains("\"allow_quarantined\":true"));

        // Ensure GateSpec type compiles with explicit test_cache serialization when Off and VerifiedOrConfined.
        let explicit_off = GateSpec {
            test_cache: Some(GateTestCachePolicy::Off),
            ..inline.gates[0].clone()
        };
        let off_json =
            String::from_utf8(canonical_json(&explicit_off).expect("canon")).expect("utf8");
        assert!(off_json.contains("\"test_cache\":\"off\""));

        let confined = parse(&with_tasks(
            "[gates]\n\
             required = [\"mac\"]\n\
             test_cache = \"verified_or_confined\"\n\
             [[gates.checks]]\n\
             name = \"mac\"\n\
             argv = [\"xqua\", \"test\"]\n",
        ))
        .expect("verified_or_confined gate");
        assert_eq!(
            confined.gates_test_cache,
            GateTestCachePolicy::VerifiedOrConfined
        );
        assert_eq!(
            confined.effective_test_cache("mac"),
            GateTestCachePolicy::VerifiedOrConfined
        );
        let explicit_confined = GateSpec {
            test_cache: Some(GateTestCachePolicy::VerifiedOrConfined),
            ..inline.gates[0].clone()
        };
        let confined_json =
            String::from_utf8(canonical_json(&explicit_confined).expect("canon")).expect("utf8");
        assert!(confined_json.contains("\"test_cache\":\"verified_or_confined\""));

        // Invalid values fail with workspace.invalid_schema (exit 2).
        for bad in [
            "[gates]\nrequired = []\ntest_cache = \"auto\"\n",
            "[gates]\nrequired = []\ntest_cache = true\n",
            "[gates]\nrequired = []\n[[gates.checks]]\nname = \"c\"\nargv = [\"true\"]\ntest_cache = \"auto\"\n",
            "[gates]\nrequired = []\n[[gates.checks]]\nname = \"c\"\nargv = [\"true\"]\ntest_cache = 1\n",
            "[gates]\nrequired = []\n[[gates.checks]]\nname = \"c\"\nargv = [\"true\"]\nallow_quarantined = \"yes\"\n",
            "[gates]\nrequired = []\nchecks = [{ name = \"c\", argv = [\"true\"], test_cache = \"bad\" }]\n",
            "[gates]\nrequired = []\nchecks = [{ name = \"c\", argv = [\"true\"], allow_quarantined = 1 }]\n",
        ] {
            let err = parse(&with_tasks(bad)).expect_err("invalid gate test_cache schema");
            assert_eq!(err.code, "workspace.invalid_schema", "case: {bad}");
            assert_eq!(err.exit, 2);
        }
    }

    #[test]
    fn js_workspace_config_defaults_and_validation() {
        let omitted = parse(&with_scope("")).expect("omitted [js]");
        assert_eq!(omitted.js, JsWorkspaceConfig::default());

        let valid = parse(&with_tasks(
            "[js]\n\
             package_manager = \"npm\"\n\
             projects = [\"examples/starter/tsconfig.json\", \"examples/play/tsconfig.json\"]\n\
             test_runner = \"node\"\n\
             linter = \"oxlint\"\n\
             formatter = \"oxfmt\"\n",
        ))
        .expect("valid [js]");
        assert_eq!(valid.js.package_manager.as_deref(), Some("npm"));
        assert_eq!(
            valid.js.projects,
            vec![
                "examples/starter/tsconfig.json".to_string(),
                "examples/play/tsconfig.json".to_string()
            ]
        );
        assert_eq!(valid.js.test_runner.as_deref(), Some("node"));
        assert_eq!(valid.js.linter.as_deref(), Some("oxlint"));
        assert_eq!(valid.js.formatter.as_deref(), Some("oxfmt"));

        for pm in ["npm", "pnpm", "bun", "yarn", "deno"] {
            let parsed = parse(&with_tasks(&format!("[js]\npackage_manager = \"{pm}\"\n")))
                .expect("supported [js].package_manager");
            assert_eq!(parsed.js.package_manager.as_deref(), Some(pm));
        }

        let unknown_key =
            parse(&with_tasks("[js]\nunknown = true\n")).expect_err("unknown [js] key rejected");
        assert_eq!(unknown_key.code, "workspace.unknown_key");

        for bad in [
            "[js]\npackage_manager = \"unknown\"\n",
            "[js]\ntest_runner = \"jest\"\n",
            "[js]\nlinter = \"tslint\"\n",
            "[js]\nformatter = \"dprint\"\n",
            "[js]\nprojects = [\"../escape/tsconfig.json\"]\n",
            "[js]\nprojects = [\"/abs/tsconfig.json\"]\n",
            "[js]\nprojects = [\"examples/*/tsconfig.json\"]\n",
        ] {
            let err = parse(&with_tasks(bad)).expect_err("invalid [js] schema");
            assert_eq!(err.code, "workspace.invalid_schema", "case: {bad}");
            assert_eq!(err.exit, 2);
        }
    }

    #[test]
    fn python_workspace_config_defaults_and_validation() {
        let omitted = parse(&with_scope("")).expect("omitted [python]");
        assert_eq!(omitted.python, PythonWorkspaceConfig::default());

        let empty = parse(&with_tasks("[python]\n")).expect("empty [python]");
        assert_eq!(empty.python, PythonWorkspaceConfig::default());

        let valid = parse(&with_tasks(
            "[python]\n\
             package_manager = \"uv\"\n\
             projects = [\"services/api\", \"libs/core/pyproject.toml\"]\n\
             typechecker = \"pyright\"\n\
             test_runner = \"pytest\"\n\
             linter = \"ruff\"\n\
             formatter = \"ruff\"\n",
        ))
        .expect("valid [python]");
        assert_eq!(valid.python.package_manager.as_deref(), Some("uv"));
        assert_eq!(
            valid.python.projects,
            vec![
                "services/api".to_string(),
                "libs/core/pyproject.toml".to_string()
            ]
        );
        assert_eq!(valid.python.typechecker.as_deref(), Some("pyright"));
        assert_eq!(valid.python.test_runner.as_deref(), Some("pytest"));
        assert_eq!(valid.python.linter.as_deref(), Some("ruff"));
        assert_eq!(valid.python.formatter.as_deref(), Some("ruff"));

        let pip = parse(&with_tasks(
            "[python]\n\
             package_manager = \"pip\"\n\
             typechecker = \"off\"\n\
             test_runner = \"unittest\"\n\
             linter = \"auto\"\n\
             formatter = \"auto\"\n",
        ))
        .expect("pip [python]");
        assert_eq!(pip.python.package_manager.as_deref(), Some("pip"));
        assert_eq!(pip.python.typechecker.as_deref(), Some("off"));
        assert_eq!(pip.python.test_runner.as_deref(), Some("unittest"));
        assert!(pip.python.projects.is_empty());

        let unknown_key = parse(&with_tasks("[python]\nunknown = true\n"))
            .expect_err("unknown [python] key rejected");
        assert_eq!(unknown_key.code, "workspace.unknown_key");

        for bad in [
            "[python]\npackage_manager = \"poetry\"\n",
            "[python]\ntypechecker = \"basedpyright\"\n",
            "[python]\ntest_runner = \"nose\"\n",
            "[python]\nlinter = \"flake8\"\n",
            "[python]\nformatter = \"black\"\n",
            "[python]\nprojects = [\"../escape/pyproject.toml\"]\n",
            "[python]\nprojects = [\"/abs/pyproject.toml\"]\n",
            "[python]\nprojects = [\"services/*/pyproject.toml\"]\n",
            "[python]\nprojects = [\"services/?/pyproject.toml\"]\n",
        ] {
            let err = parse(&with_tasks(bad)).expect_err("invalid [python] schema");
            assert_eq!(err.code, "workspace.invalid_schema", "case: {bad}");
            assert_eq!(err.exit, 2);
        }
    }

    #[test]
    fn go_workspace_config_defaults_and_validation() {
        let omitted = parse(&with_scope("")).expect("omitted [go]");
        assert_eq!(omitted.go, GoWorkspaceConfig::default());

        let empty = parse(&with_tasks("[go]\n")).expect("empty [go]");
        assert_eq!(empty.go, GoWorkspaceConfig::default());

        let valid = parse(&with_tasks(
            "[go]\n\
             projects = [\"services/api\", \"libs/core/go.mod\"]\n\
             cgo = true\n\
             race = true\n\
             linter = \"golangci-lint\"\n\
             formatter = \"gofmt\"\n",
        ))
        .expect("valid [go]");
        assert_eq!(
            valid.go.projects,
            vec!["services/api".to_string(), "libs/core/go.mod".to_string()]
        );
        assert_eq!(valid.go.cgo, Some(true));
        assert_eq!(valid.go.race, Some(true));
        assert_eq!(valid.go.linter.as_deref(), Some("golangci-lint"));
        assert_eq!(valid.go.formatter.as_deref(), Some("gofmt"));

        let staticcheck = parse(&with_tasks(
            "[go]\n\
             cgo = false\n\
             race = false\n\
             linter = \"staticcheck\"\n\
             formatter = \"auto\"\n",
        ))
        .expect("staticcheck [go]");
        assert_eq!(staticcheck.go.cgo, Some(false));
        assert_eq!(staticcheck.go.race, Some(false));
        assert_eq!(staticcheck.go.linter.as_deref(), Some("staticcheck"));
        assert!(staticcheck.go.projects.is_empty());

        let unknown_key =
            parse(&with_tasks("[go]\nunknown = true\n")).expect_err("unknown [go] key rejected");
        assert_eq!(unknown_key.code, "workspace.unknown_key");

        let race_without_cgo =
            parse(&with_tasks("[go]\nrace = true\n")).expect_err("race requires cgo");
        assert_eq!(race_without_cgo.code, "workspace.invalid_schema");
        assert!(
            race_without_cgo
                .message
                .contains("[go].race = true requires [go].cgo = true")
        );

        for bad in [
            "[go]\ncgo = \"yes\"\n",
            "[go]\nrace = \"yes\"\n",
            "[go]\ncgo = false\nrace = true\n",
            "[go]\nlinter = \"revive\"\n",
            "[go]\nformatter = \"goimports\"\n",
            "[go]\nprojects = [\"../escape/go.mod\"]\n",
            "[go]\nprojects = [\"/abs/go.mod\"]\n",
            "[go]\nprojects = [\"services/*/go.mod\"]\n",
            "[go]\nprojects = [\"services/?/go.mod\"]\n",
        ] {
            let err = parse(&with_tasks(bad)).expect_err("invalid [go] schema");
            assert_eq!(err.code, "workspace.invalid_schema", "case: {bad}");
            assert_eq!(err.exit, 2);
        }
    }

    #[test]
    fn capabilities_policy_parsing_and_validation() {
        use std::collections::BTreeSet;

        use crate::model::{CapabilityEnforcement, CapabilityKind};
        let omitted = parse(&with_scope("")).expect("omitted [capabilities]");
        assert!(omitted.capabilities.is_empty());
        assert_eq!(omitted.capabilities.enforce, CapabilityEnforcement::Off);
        assert_eq!(omitted.capabilities.effective_default_profile(), None);

        let valid = parse(&with_tasks(
            "[capabilities]\n\
             enforce = \"deny\"\n\
             default_profile = \"pure_core\"\n\
             [[capabilities.profiles]]\n\
             name = \"pure_core\"\n\
             allow = [\"clock\", \"clock\"]\n\
             paths = [\"crates/core/**\"]\n\
             virtual_clock_ms = 1700000000000\n\
             env_overrides = { TZ = \"UTC\", APP_MODE = \"test\" }\n\
             [[capabilities.profiles]]\n\
             name = \"net_worker\"\n\
             allow = [\"fs\", \"net\", \"process\"]\n\
             paths = [\"crates/net/**\"]\n\
             [[gates.checks]]\n\
             name = \"unit\"\n\
             argv = [\"xqua\", \"test\"]\n\
             [[gates.checks]]\n\
             name = \"integration\"\n\
             argv = [\"xqua\", \"test\", \"--all\"]\n\
             network = true\n\
             sandbox = \"off\"\n\
             capability_profile = \"net_worker\"\n",
        ))
        .expect("valid [capabilities]");
        assert_eq!(valid.capabilities.enforce, CapabilityEnforcement::Deny);
        assert_eq!(
            valid.capabilities.default_profile.as_deref(),
            Some("pure_core")
        );
        let pure = valid
            .capabilities
            .effective_default_profile()
            .expect("default profile");
        assert_eq!(pure.name, "pure_core");
        assert_eq!(pure.allow, BTreeSet::from([CapabilityKind::Clock]));
        assert_eq!(pure.virtual_clock_ms, Some(1_700_000_000_000));
        assert_eq!(
            pure.env_overrides.get("TZ").map(String::as_str),
            Some("UTC")
        );
        assert_eq!(
            valid.gates[1].capability_profile.as_deref(),
            Some("net_worker")
        );

        let dup = parse(&with_tasks(
            "[capabilities]\n\
             [[capabilities.profiles]]\nname = \"p1\"\nallow = []\n\
             [[capabilities.profiles]]\nname = \"p1\"\nallow = [\"fs\"]\n",
        ))
        .expect_err("duplicate profile");
        assert_eq!(dup.code, "workspace.duplicate_capability_profile");

        let unknown_default = parse(&with_tasks(
            "[capabilities]\ndefault_profile = \"missing\"\n",
        ))
        .expect_err("unknown default_profile");
        assert_eq!(unknown_default.code, "workspace.unknown_capability_profile");

        let unknown_gate = parse(&with_tasks(
            "[[gates.checks]]\nname = \"g\"\nargv = [\"xqua\", \"test\"]\ncapability_profile = \"missing\"\n",
        ))
        .expect_err("unknown gate capability_profile");
        assert_eq!(unknown_gate.code, "workspace.unknown_capability_profile");

        for reserved in [
            "HOME",
            "home",
            "USERPROFILE",
            "XQUA_HOME",
            "XQUA_GATE_COMMAND",
            "XQUA_NATIVE_REMOTE",
            "XQUA_VIRTUAL_CLOCK_MS",
            "XQUA_CAPABILITY_PROFILE",
            "LD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH",
            "RUSTC",
            "RUSTC_WRAPPER",
            "PATH",
        ] {
            let err = parse(&with_tasks(&format!(
                "[capabilities]\n\
                 [[capabilities.profiles]]\n\
                 name = \"p\"\n\
                 env_overrides = {{ {reserved} = \"x\" }}\n"
            )))
            .expect_err("reserved env_overrides key");
            assert_eq!(err.code, "workspace.invalid_capability_env", "{reserved}");
        }

        let net_conflict = parse(&with_tasks(
            "[capabilities]\n\
             default_profile = \"pure\"\n\
             [[capabilities.profiles]]\nname = \"pure\"\nallow = [\"fs\"]\n\
             [[gates.checks]]\nname = \"t\"\nargv = [\"xqua\", \"test\"]\nnetwork = true\n",
        ))
        .expect_err("network=true without net capability");
        assert_eq!(net_conflict.code, "workspace.capability_profile_conflict");

        let sandbox_conflict = parse(&with_tasks(
            "[capabilities]\n\
             [[capabilities.profiles]]\nname = \"no_proc\"\nallow = [\"fs\", \"net\"]\n\
             [[gates.checks]]\nname = \"t\"\nargv = [\"xqua\", \"test\"]\nsandbox = \"off\"\ncapability_profile = \"no_proc\"\n",
        ))
        .expect_err("sandbox=off without process capability");
        assert_eq!(
            sandbox_conflict.code,
            "workspace.capability_profile_conflict"
        );

        for bad in [
            "[capabilities]\nenforce = \"strict\"\n",
            "[capabilities]\n[[capabilities.profiles]]\nname = \"BadName\"\n",
            "[capabilities]\n[[capabilities.profiles]]\nname = \"\"\n",
            "[capabilities]\n[[capabilities.profiles]]\nname = \"p\"\nallow = [\"gpu\"]\n",
            "[capabilities]\n[[capabilities.profiles]]\nname = \"p\"\nvirtual_clock_ms = -1\n",
        ] {
            let err = parse(&with_tasks(bad)).expect_err("invalid [capabilities] schema");
            assert_eq!(err.code, "workspace.invalid_schema", "case: {bad}");
        }

        let bad_glob = parse(&with_tasks(
            "[capabilities]\n[[capabilities.profiles]]\nname = \"p\"\npaths = [\"../escape\"]\n",
        ))
        .expect_err("invalid glob");
        assert_eq!(bad_glob.code, "workspace.invalid_glob");
    }

    #[test]
    fn parses_and_validates_prove_model() {
        let valid = parse(&with_tasks(
            "[[prove.model]]\n\
             name = \"lock_spec\"\n\
             kind = \"spec\"\n\
             spec = \"specs/lock.json\"\n\
             inputs = [\"specs/**\"]\n\
             [[prove.model]]\n\
             name = \"raft_harness\"\n\
             kind = \"harness\"\n\
             package = \"raft\"\n\
             target_kind = \"lib\"\n\
             target = \"raft\"\n\
             entry = \"model_harness\"\n\
             search = \"dfs\"\n\
             max_states = 500\n\
             max_depth = 32\n\
             check_deadlock = false\n\
             timeout_ms = 5000\n",
        ))
        .expect("valid [[prove.model]]");

        assert_eq!(valid.prove.model.len(), 2);
        let spec_m = &valid.prove.model[0];
        assert_eq!(spec_m.name, "lock_spec");
        assert_eq!(spec_m.kind, ProveModelKind::Spec);
        assert_eq!(spec_m.spec.as_deref(), Some("specs/lock.json"));
        assert_eq!(spec_m.search, ProveModelSearch::Bfs);
        assert_eq!(spec_m.max_states, 10_000);
        assert_eq!(spec_m.max_depth, 64);
        assert!(spec_m.check_deadlock);
        assert_eq!(spec_m.timeout_ms, 30_000);
        assert_eq!(spec_m.inputs, vec!["specs/**"]);

        let harness_m = &valid.prove.model[1];
        assert_eq!(harness_m.name, "raft_harness");
        assert_eq!(harness_m.kind, ProveModelKind::Harness);
        assert_eq!(harness_m.package.as_deref(), Some("raft"));
        assert_eq!(harness_m.target_kind, ProveTargetKind::Lib);
        assert_eq!(harness_m.target.as_deref(), Some("raft"));
        assert_eq!(harness_m.entry.as_deref(), Some("model_harness"));
        assert_eq!(harness_m.search, ProveModelSearch::Dfs);
        assert_eq!(harness_m.max_states, 500);
        assert_eq!(harness_m.max_depth, 32);
        assert!(!harness_m.check_deadlock);
        assert_eq!(harness_m.timeout_ms, 5_000);

        let dup = parse(&with_tasks(
            "[[prove.model]]\nname = \"m\"\nkind = \"spec\"\nspec = \"a.json\"\n\
             [[prove.model]]\nname = \"m\"\nkind = \"spec\"\nspec = \"b.json\"\n",
        ))
        .expect_err("duplicate target");
        assert_eq!(dup.code, "workspace.prove_duplicate_target");

        let bad_glob = parse(&with_tasks(
            "[[prove.model]]\nname = \"m\"\nkind = \"spec\"\nspec = \"a.json\"\ninputs = [\"../x\"]\n",
        ))
        .expect_err("bad glob");
        assert_eq!(bad_glob.code, "workspace.invalid_glob");

        for bad in [
            "[[prove.model]]\nname = \"m\"\nkind = \"spec\"\nspec = \"../a.json\"\n",
            "[[prove.model]]\nname = \"m\"\nkind = \"spec\"\nspec = \"/abs/a.json\"\n",
            "[[prove.model]]\nname = \"m\"\nkind = \"spec\"\n",
            "[[prove.model]]\nname = \"m\"\nkind = \"spec\"\nspec = \"a.json\"\npackage = \"p\"\n",
            "[[prove.model]]\nname = \"m\"\nkind = \"harness\"\nspec = \"a.json\"\npackage = \"p\"\ntarget = \"t\"\n",
            "[[prove.model]]\nname = \"m\"\nkind = \"harness\"\npackage = \"p\"\n",
            "[[prove.model]]\nname = \"m\"\nkind = \"harness\"\npackage = \"p\"\ntarget_kind = \"lib\"\ntarget = \"t\"\n",
            "[[prove.model]]\nname = \"m\"\nkind = \"spec\"\nspec = \"a.json\"\nmax_states = 0\n",
            "[[prove.model]]\nname = \"m\"\nkind = \"spec\"\nspec = \"a.json\"\nmax_depth = 5000\n",
            "[[prove.model]]\nname = \"m\"\nkind = \"spec\"\nspec = \"a.json\"\ntimeout_ms = 50\n",
        ] {
            let err = parse(&with_tasks(bad)).expect_err("invalid [[prove.model]]");
            assert_eq!(err.code, "workspace.invalid_schema", "case: {bad}");
        }
        let extra = parse(&with_tasks(
            "[[prove.model]]\nname = \"m\"\nkind = \"spec\"\nspec = \"a.json\"\nextra = 1\n",
        ))
        .expect_err("unknown key");
        assert_eq!(extra.code, "workspace.unknown_key");
    }
}

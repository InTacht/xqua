//! Parse, validate, and edit the shareable `xqua.toml`.
//!
//! Defined tables are typed; reserved tables are accepted and preserved through
//! `toml_edit`; unknown top-level tables and unknown keys in defined tables are
//! refused. Editing a member never rewrites comments or reserved tables.

use std::str::FromStr;

use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, Value, value};
use xqua_cas::hash::argv_digest;
use xqua_git::{GitRef, RepoId, validate_oid};
use xqua_os::{Error, Result, SandboxMode};

use crate::{
    model::{GateSpec, Member},
    scope::{ScopePolicy, validate_glob},
};

/// Tables xqua parses with types.
const DEFINED_TABLES: &[&str] = &["workspace", "sessions", "gates", "scope"];
/// Tables xqua accepts and preserves but does not interpret.
pub const RESERVED_TABLES: &[&str] = &["toolchains", "build", "packages", "loops", "intel", "sim"];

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

    if let Some(sessions) = doc.get("sessions") {
        let sessions = sessions.as_table().ok_or_else(|| {
            Error::operational("workspace.invalid_schema", "[sessions] must be a table")
        })?;
        check_keys(sessions, &["landing"], "sessions")?;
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
    if let Some(item) = doc.get("gates") {
        let gates_table = item.as_table().ok_or_else(|| {
            Error::operational("workspace.invalid_schema", "[gates] must be a table")
        })?;
        check_keys(gates_table, &["required", "checks"], "gates")?;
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

    Ok(WorkspaceConfig {
        name,
        members,
        gates,
        required,
        scope,
    })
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

fn check_keys(table: &Table, allowed: &[&str], section: &str) -> Result<()> {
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
        None => Err(Error::operational(
            "workspace.invalid_schema",
            "[workspace].members is required; write `members = []` for none",
        )),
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
    RepoId::parse(repo.clone())?;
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
    let network = optional_bool_item(table.get("network"))?;
    let sandbox = optional_sandbox_item(table.get("sandbox"))?;
    Ok(gate(name, argv, network, sandbox))
}

fn gate_from_inline(table: &InlineTable) -> Result<GateSpec> {
    check_gate_keys(table.iter().map(|(key, _)| key), "gate check")?;
    let name = required_inline_str(table.get("name"), "gate name")?;
    let argv = argv_from_inline(table.get("argv"))?;
    let network = optional_bool_value(table.get("network"))?;
    let sandbox = optional_sandbox_value(table.get("sandbox"))?;
    Ok(gate(name, argv, network, sandbox))
}

fn optional_bool_item(item: Option<&Item>) -> Result<bool> {
    match item {
        None => Ok(false),
        Some(item) => item.as_bool().ok_or_else(|| {
            Error::operational("workspace.invalid_schema", "gate network must be a boolean")
        }),
    }
}

fn optional_bool_value(item: Option<&Value>) -> Result<bool> {
    match item {
        None => Ok(false),
        Some(value) => value.as_bool().ok_or_else(|| {
            Error::operational("workspace.invalid_schema", "gate network must be a boolean")
        }),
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
        if !matches!(key, "name" | "argv" | "network" | "sandbox") {
            return Err(Error::operational(
                "workspace.unknown_key",
                format!("unknown key {key} in a {what}"),
            ));
        }
    }
    Ok(())
}

fn gate(name: String, argv: Vec<String>, network: bool, sandbox: SandboxMode) -> GateSpec {
    GateSpec {
        argv_digest: argv_digest(&argv),
        name,
        argv,
        network,
        sandbox,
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

#[cfg(test)]
mod tests {
    use super::parse;

    fn with_scope(scope: &str) -> String {
        format!(
            "[workspace]\nschema = 1\nname = \"g\"\nmembers = []\n\n\
             [gates]\nrequired = [\"check\"]\n\
             [[gates.checks]]\nname = \"check\"\nargv = [\"true\"]\n{scope}"
        )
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
    }
}

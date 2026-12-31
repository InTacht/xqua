#![forbid(unsafe_code)]
//! Rust ecosystem identity and file formats for xqua.
//!
//! This crate owns workspace discovery, the `Cargo.toml` scope fetch and lock consume,
//! the `Cargo.lock` v3 and v4 model with a byte-identical writer, the strict
//! `xqua.lock` schema, toolchain adoption, and the build view of a manifest
//! (targets, features, platform-gated edges, lints, profiles) for the native engine. It reads and writes files only
//! through the injected [`xqua_os::Host`] seams.
//!
//! [`xqua_cas`] is used for the shared hash function alone, the same
//! deliberate edge `xqua-git` already has; no CAS write is exposed here.

pub mod build_manifest;
pub mod cfg;
pub mod ids;
pub mod lock;
pub mod manifest;
pub mod metadata;
pub mod outline;
pub mod resolve;
pub mod toolchain;
pub mod toolchain_cache;
pub mod xqua_lock;

pub use lock::{CargoLock, GitRef, LockPackage, LockSource, LockVersion, PackageId, PatchUnused};
pub use manifest::{Dependency, Manifest, Member, PatchSpec, Workspace, is_crates_io_patch_source};
pub use toolchain::{
    CargoVersion, LeanProbe, LeanToolchainSource, RealProbe, ResolvedLeanToolchain, RustcVersion,
    ToolchainIdentity, ToolchainInput, ToolchainProbe, check_lean_locked, lean_lib_digest,
    read_lean_toolchain_file, resolve_lean,
};
pub use xqua_lock::{LeanToolchainPin, ToolchainPin, XquaLock};

/// The host triple this binary was built for, determined at compile time from
/// target `cfg` attributes without a build script.
pub const HOST_TRIPLE: &str = {
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "linux", target_env = "musl"))]
    {
        "x86_64-unknown-linux-musl"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux", target_env = "gnu"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux", target_env = "musl"))]
    {
        "aarch64-unknown-linux-musl"
    }
    #[cfg(all(target_arch = "riscv64", target_os = "linux", target_env = "gnu"))]
    {
        "riscv64gc-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "riscv64", target_os = "linux", target_env = "musl"))]
    {
        "riscv64gc-unknown-linux-musl"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "macos"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows", target_env = "msvc"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows", target_env = "gnu"))]
    {
        "x86_64-pc-windows-gnu"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "windows", target_env = "msvc"))]
    {
        "aarch64-pc-windows-msvc"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "windows", target_env = "gnu"))]
    {
        "aarch64-pc-windows-gnullvm"
    }
    #[cfg(all(target_arch = "x86", target_os = "windows", target_env = "msvc"))]
    {
        "i686-pc-windows-msvc"
    }
    #[cfg(all(target_arch = "x86", target_os = "windows", target_env = "gnu"))]
    {
        "i686-pc-windows-gnu"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "freebsd"))]
    {
        "x86_64-unknown-freebsd"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "freebsd"))]
    {
        "aarch64-unknown-freebsd"
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_os = "linux", target_env = "gnu"),
        all(target_arch = "x86_64", target_os = "linux", target_env = "musl"),
        all(target_arch = "aarch64", target_os = "linux", target_env = "gnu"),
        all(target_arch = "aarch64", target_os = "linux", target_env = "musl"),
        all(target_arch = "riscv64", target_os = "linux", target_env = "gnu"),
        all(target_arch = "riscv64", target_os = "linux", target_env = "musl"),
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "windows", target_env = "msvc"),
        all(target_arch = "x86_64", target_os = "windows", target_env = "gnu"),
        all(target_arch = "aarch64", target_os = "windows", target_env = "msvc"),
        all(target_arch = "aarch64", target_os = "windows", target_env = "gnu"),
        all(target_arch = "x86", target_os = "windows", target_env = "msvc"),
        all(target_arch = "x86", target_os = "windows", target_env = "gnu"),
        all(target_arch = "x86_64", target_os = "freebsd"),
        all(target_arch = "aarch64", target_os = "freebsd"),
    )))]
    {
        compile_error!("unsupported host target for xqua_eco_rust::HOST_TRIPLE");
    }
};

/// Compare base and head `xqua.toml` bytes and return human-readable reasons if
/// any verification gate, law policy, quarantine, or prove constraint was weakened.
pub fn xqua_toml_weakening_reasons(base_bytes: &[u8], head_bytes: &[u8]) -> Vec<String> {
    use std::{
        collections::{BTreeMap, BTreeSet},
        str::FromStr,
    };

    use toml_edit::{DocumentMut, Item, TableLike, Value};

    let (Ok(base_str), Ok(head_str)) = (
        std::str::from_utf8(base_bytes),
        std::str::from_utf8(head_bytes),
    ) else {
        return Vec::new();
    };
    let (Ok(base_doc), Ok(head_doc)) = (
        DocumentMut::from_str(base_str),
        DocumentMut::from_str(head_str),
    ) else {
        return Vec::new();
    };

    fn str_set(item: Option<&Item>) -> BTreeSet<String> {
        item.and_then(Item::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }
    fn enforcement_rank(item: Option<&Item>) -> u8 {
        match item.and_then(Item::as_str) {
            Some("deny") => 2,
            Some("warn") => 1,
            _ => 0,
        }
    }
    fn aot_len(item: Option<&Item>) -> usize {
        item.and_then(Item::as_array_of_tables)
            .map_or(0, |a| a.len())
    }

    let mut reasons = Vec::new();
    let base_gates_req = str_set(base_doc.get("gates").and_then(|g| g.get("required")));
    let head_gates_req = str_set(head_doc.get("gates").and_then(|g| g.get("required")));
    for missing in base_gates_req.difference(&head_gates_req) {
        reasons.push(format!("removed required gate `{missing}`"));
    }

    let base_laws = base_doc.get("laws");
    let head_laws = head_doc.get("laws");
    let base_law_paths = str_set(base_laws.and_then(|l| l.get("paths")));
    let head_law_paths = str_set(head_laws.and_then(|l| l.get("paths")));
    for missing in base_law_paths.difference(&head_law_paths) {
        reasons.push(format!("removed [laws].paths glob `{missing}`"));
    }
    let base_gov = str_set(base_laws.and_then(|l| l.get("governed")));
    let head_gov = str_set(head_laws.and_then(|l| l.get("governed")));
    for missing in base_gov.difference(&head_gov) {
        reasons.push(format!("removed [laws].governed glob `{missing}`"));
    }
    if enforcement_rank(head_laws.and_then(|l| l.get("taint")))
        < enforcement_rank(base_laws.and_then(|l| l.get("taint")))
    {
        reasons.push("weakened [laws].taint enforcement".to_string());
    }
    if enforcement_rank(head_laws.and_then(|l| l.get("check_mutation")))
        < enforcement_rank(base_laws.and_then(|l| l.get("check_mutation")))
    {
        reasons.push("weakened [laws].check_mutation enforcement".to_string());
    }

    let base_q = str_set(base_doc.get("test").and_then(|t| t.get("quarantine")));
    let head_q = str_set(head_doc.get("test").and_then(|t| t.get("quarantine")));
    for added in head_q.difference(&base_q) {
        reasons.push(format!("added [test].quarantine entry `{added}`"));
    }

    let base_prove = base_doc.get("prove");
    let head_prove = head_doc.get("prove");
    if base_prove
        .and_then(|p| p.get("fail_on_unverified"))
        .and_then(Item::as_bool)
        == Some(true)
        && head_prove
            .and_then(|p| p.get("fail_on_unverified"))
            .and_then(Item::as_bool)
            != Some(true)
    {
        reasons.push("disabled [prove].fail_on_unverified".to_string());
    }
    if aot_len(head_prove.and_then(|p| p.get("fuzz")))
        < aot_len(base_prove.and_then(|p| p.get("fuzz")))
    {
        reasons.push("removed [[prove.fuzz]] target".to_string());
    }
    if aot_len(head_prove.and_then(|p| p.get("sim")))
        < aot_len(base_prove.and_then(|p| p.get("sim")))
    {
        reasons.push("removed [[prove.sim]] target".to_string());
    }
    if aot_len(head_prove.and_then(|p| p.get("model")))
        < aot_len(base_prove.and_then(|p| p.get("model")))
    {
        reasons.push("removed [[prove.model]] target".to_string());
    }

    fn capability_profiles(
        caps: Option<&Item>,
    ) -> BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> {
        let mut out = BTreeMap::new();
        let Some(profiles_item) = caps.and_then(|c| c.get("profiles")) else {
            return out;
        };
        let mut record = |table: &dyn TableLike| {
            let Some(name) = table.get("name").and_then(Item::as_str) else {
                return;
            };
            let allow = str_set(table.get("allow"));
            let paths = str_set(table.get("paths"));
            out.insert(name.to_string(), (allow, paths));
        };
        match profiles_item {
            Item::ArrayOfTables(tables) => {
                for table in tables.iter() {
                    record(table);
                }
            }
            Item::Value(Value::Array(arr)) => {
                for value in arr.iter() {
                    if let Some(table) = value.as_inline_table() {
                        record(table);
                    }
                }
            }
            _ => {}
        }
        out
    }

    fn gate_capability_profiles(doc: &DocumentMut) -> (BTreeSet<String>, BTreeMap<String, String>) {
        let mut names = BTreeSet::new();
        let mut profiles = BTreeMap::new();
        let Some(checks) = doc.get("gates").and_then(|g| g.get("checks")) else {
            return (names, profiles);
        };
        let mut record = |table: &dyn TableLike| {
            let Some(name) = table.get("name").and_then(Item::as_str) else {
                return;
            };
            names.insert(name.to_string());
            if let Some(profile) = table.get("capability_profile").and_then(Item::as_str) {
                profiles.insert(name.to_string(), profile.to_string());
            }
        };
        match checks {
            Item::ArrayOfTables(tables) => {
                for table in tables.iter() {
                    record(table);
                }
            }
            Item::Value(Value::Array(arr)) => {
                for value in arr.iter() {
                    if let Some(table) = value.as_inline_table() {
                        record(table);
                    }
                }
            }
            _ => {}
        }
        (names, profiles)
    }

    let base_caps = base_doc.get("capabilities");
    let head_caps = head_doc.get("capabilities");
    if enforcement_rank(head_caps.and_then(|c| c.get("enforce")))
        < enforcement_rank(base_caps.and_then(|c| c.get("enforce")))
    {
        reasons.push("weakened [capabilities].enforce enforcement".to_string());
    }
    let base_default_profile = base_caps
        .and_then(|c| c.get("default_profile"))
        .and_then(Item::as_str);
    let head_default_profile = head_caps
        .and_then(|c| c.get("default_profile"))
        .and_then(Item::as_str);
    if base_default_profile.is_some() && head_default_profile.is_none() {
        reasons.push("cleared [capabilities].default_profile".to_string());
    }
    let base_profiles = capability_profiles(base_caps);
    let head_profiles = capability_profiles(head_caps);
    for (name, (base_allow, base_paths)) in &base_profiles {
        if let Some((head_allow, head_paths)) = head_profiles.get(name) {
            for added in head_allow.difference(base_allow) {
                reasons.push(format!(
                    "expanded [[capabilities.profiles]] `{name}` allow with `{added}`"
                ));
            }
            for removed in base_paths.difference(head_paths) {
                reasons.push(format!(
                    "removed [[capabilities.profiles]] `{name}` path `{removed}`"
                ));
            }
        } else {
            reasons.push(format!("removed [[capabilities.profiles]] `{name}`"));
        }
    }
    let (_, base_gate_profiles) = gate_capability_profiles(&base_doc);
    let (head_gate_names, head_gate_profiles) = gate_capability_profiles(&head_doc);
    for gate_name in base_gate_profiles.keys() {
        if head_gate_names.contains(gate_name) && !head_gate_profiles.contains_key(gate_name) {
            reasons.push(format!(
                "cleared capability_profile on [[gates.checks]] `{gate_name}`"
            ));
        }
    }
    reasons
}

#[cfg(test)]
mod host_triple_tests {
    use super::HOST_TRIPLE;

    #[test]
    fn host_triple_is_non_empty_and_matches_env_consts() {
        assert!(!HOST_TRIPLE.is_empty());
        assert!(HOST_TRIPLE.split('-').count() >= 3);
        let arch = match std::env::consts::ARCH {
            "x86" => "i686",
            "riscv64" => "riscv64gc",
            other => other,
        };
        let os = match std::env::consts::OS {
            "macos" => "apple-darwin",
            other => other,
        };
        assert!(HOST_TRIPLE.starts_with(arch), "{HOST_TRIPLE} vs {arch}");
        assert!(HOST_TRIPLE.contains(os), "{HOST_TRIPLE} vs {os}");
    }
}

#[cfg(test)]
mod capabilities_weakening_tests {
    use super::xqua_toml_weakening_reasons;

    #[test]
    fn detects_capabilities_weakening_cases() {
        let base = br#"
[workspace]
schema = 1
name = "w"
members = []

[capabilities]
enforce = "deny"
default_profile = "pure"

[[capabilities.profiles]]
name = "pure"
allow = ["clock"]
paths = ["crates/core/**", "crates/pure/**"]

[[capabilities.profiles]]
name = "worker"
allow = ["fs"]
paths = ["crates/worker/**"]

[[gates.checks]]
name = "unit"
argv = ["xqua", "test"]
capability_profile = "pure"
"#;

        assert!(xqua_toml_weakening_reasons(base, base).is_empty());

        let weakened = br#"
[workspace]
schema = 1
name = "w"
members = []

[capabilities]
enforce = "warn"

[[capabilities.profiles]]
name = "pure"
allow = ["clock", "net"]
paths = ["crates/core/**"]

[[gates.checks]]
name = "unit"
argv = ["xqua", "test"]
"#;

        let reasons = xqua_toml_weakening_reasons(base, weakened);
        assert!(
            reasons.iter().any(|r| r.contains("[capabilities].enforce")),
            "{reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("[capabilities].default_profile")),
            "{reasons:?}"
        );
        assert!(reasons.iter().any(|r| r.contains("worker")), "{reasons:?}");
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("`pure` allow with `net`")),
            "{reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("`pure` path `crates/pure/**`")),
            "{reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .any(|r| r.contains("capability_profile on [[gates.checks]] `unit`")),
            "{reasons:?}"
        );
    }

    #[test]
    fn detects_removed_prove_model_target() {
        let base = br#"
[workspace]
schema = 1
name = "w"
members = []

[[prove.model]]
name = "lock_spec"
kind = "spec"
spec = "specs/lock.json"
"#;
        assert!(xqua_toml_weakening_reasons(base, base).is_empty());

        let weakened = br#"
[workspace]
schema = 1
name = "w"
members = []
"#;
        let reasons = xqua_toml_weakening_reasons(base, weakened);
        assert!(
            reasons.iter().any(|r| r.contains("[[prove.model]]")),
            "{reasons:?}"
        );
    }
}

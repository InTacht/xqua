//! Pure npm packument JSON parser for lockfile resolution.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use xqua_os::{Error, Result};

use crate::lock::parse_lock_bin;

/// Parsed subset of an npm registry packument document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packument {
    pub name: String,
    pub dist_tags: BTreeMap<String, String>,
    pub versions: BTreeMap<String, PackumentVersion>,
}

/// One version entry inside a [`Packument`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackumentVersion {
    pub version: String,
    pub tarball: String,
    pub integrity: Option<String>,
    pub dependencies: BTreeMap<String, String>,
    pub optional_dependencies: BTreeMap<String, String>,
    pub peer_dependencies: BTreeMap<String, String>,
    pub optional_peer_dependencies: BTreeSet<String>,
    pub bin: BTreeMap<String, String>,
    pub has_install_script: bool,
    pub deprecated: bool,
}

impl Packument {
    /// Parse raw packument JSON bytes for `expected_name`.
    pub fn parse(expected_name: &str, bytes: &[u8]) -> Result<Self> {
        let val: Value = serde_json::from_slice(bytes).map_err(|e| {
            Error::operational(
                "registry.malformed",
                format!("{expected_name} packument is invalid JSON: {e}"),
            )
        })?;
        let obj = val.as_object().ok_or_else(|| {
            Error::operational(
                "registry.malformed",
                format!("{expected_name} packument root must be a JSON object"),
            )
        })?;
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(expected_name)
            .to_string();
        let mut dist_tags = BTreeMap::new();
        if let Some(tags) = obj.get("dist-tags").and_then(Value::as_object) {
            for (k, v) in tags {
                if let Some(s) = v.as_str() {
                    dist_tags.insert(k.clone(), s.to_string());
                }
            }
        }
        let versions_obj = obj
            .get("versions")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                Error::operational(
                    "registry.malformed",
                    format!("{expected_name} packument missing \"versions\" object"),
                )
            })?;
        let mut versions = BTreeMap::new();
        for (ver_key, ver_val) in versions_obj {
            let Some(ver_obj) = ver_val.as_object() else {
                continue;
            };
            let dist = ver_obj.get("dist").and_then(Value::as_object);
            let tarball = dist
                .and_then(|d| d.get("tarball"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let integrity = dist
                .and_then(|d| d.get("integrity"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let dependencies = string_map(ver_obj.get("dependencies"));
            let optional_dependencies = string_map(ver_obj.get("optionalDependencies"));
            let peer_dependencies = string_map(ver_obj.get("peerDependencies"));
            let optional_peer_dependencies =
                parse_optional_peer_deps(ver_obj.get("peerDependenciesMeta"));
            let bin = parse_lock_bin(ver_obj.get("bin"), &name).unwrap_or_default();
            let has_install_script = ver_obj
                .get("hasInstallScript")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || ver_obj
                    .get("scripts")
                    .and_then(Value::as_object)
                    .is_some_and(|scripts| {
                        scripts.contains_key("preinstall")
                            || scripts.contains_key("install")
                            || scripts.contains_key("postinstall")
                    });
            let deprecated = match ver_obj.get("deprecated") {
                Some(Value::String(s)) => !s.is_empty(),
                Some(Value::Bool(b)) => *b,
                _ => false,
            };
            versions.insert(
                ver_key.clone(),
                PackumentVersion {
                    version: ver_key.clone(),
                    tarball,
                    integrity,
                    dependencies,
                    optional_dependencies,
                    peer_dependencies,
                    optional_peer_dependencies,
                    bin,
                    has_install_script,
                    deprecated,
                },
            );
        }
        Ok(Self {
            name,
            dist_tags,
            versions,
        })
    }
}

fn string_map(val: Option<&Value>) -> BTreeMap<String, String> {
    let Some(obj) = val.and_then(Value::as_object) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        if let Some(s) = v.as_str() {
            out.insert(k.clone(), s.to_string());
        }
    }
    out
}

fn parse_optional_peer_deps(val: Option<&Value>) -> BTreeSet<String> {
    let Some(obj) = val.and_then(Value::as_object) else {
        return BTreeSet::new();
    };
    let mut out = BTreeSet::new();
    for (name, meta) in obj {
        if let Some(meta_obj) = meta.as_object()
            && meta_obj.get("optional").and_then(Value::as_bool) == Some(true)
        {
            out.insert(name.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_packument_and_normalizes_bin_and_scripts() {
        let body = serde_json::json!({
            "name": "@scope/tool",
            "dist-tags": { "latest": "1.2.0" },
            "versions": {
                "1.2.0": {
                    "dist": {
                        "tarball": "https://registry.npmjs.org/@scope/tool/-/tool-1.2.0.tgz",
                        "integrity": "sha512-abc"
                    },
                    "bin": "./bin/cli.js",
                    "scripts": { "postinstall": "node build.js" },
                    "dependencies": { "a": "^1.0.0" },
                    "peerDependencies": { "react": "^18.0.0", "fsevents": "^2.0.0" },
                    "peerDependenciesMeta": { "fsevents": { "optional": true } },
                    "deprecated": "use 2.0"
                }
            }
        });
        let p = Packument::parse("@scope/tool", &serde_json::to_vec(&body).expect("json"))
            .expect("parse");
        assert_eq!(p.dist_tags.get("latest").map(String::as_str), Some("1.2.0"));
        let v = p.versions.get("1.2.0").expect("v1.2.0");
        assert_eq!(
            v.bin.get("tool").map(String::as_str),
            Some("./bin/cli.js"),
            "scoped string bin uses basename"
        );
        assert!(v.has_install_script);
        assert!(v.deprecated);
        assert!(v.optional_peer_dependencies.contains("fsevents"));
        assert!(!v.optional_peer_dependencies.contains("react"));
    }

    #[test]
    fn rejects_malformed_packument() {
        let err = Packument::parse("foo", b"{not json").expect_err("must fail");
        assert_eq!(err.code, "registry.malformed");
        let err = Packument::parse("foo", br#"{"name":"foo"}"#).expect_err("missing versions");
        assert_eq!(err.code, "registry.malformed");
    }
}

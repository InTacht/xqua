//! A prepared bridge run and its receipt.
//!
//! [`Prepared`] owns the rank 21 vendor hold and the rank 27 build-dir hold,
//! so the cargo [`ActionSpec`] exists only while both directories are
//! verified and locked. [`Prepared::finish`] measures, rewrites the owner
//! file, writes the receipt, and releases 27 then 21.

use std::{collections::BTreeMap, path::PathBuf};

use serde_json::{Value, json};
use xqua_build::{ActionSpec, Mount, ResultRecord, ToolId, tool_at};
use xqua_cas::{
    BlobKey, Cas, TreeHash, canonical_json,
    hash::{hash, hex_encode},
};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, Result, atomic_write};

use crate::{
    Note, Plan, VENDOR_WRITE,
    build_dir::{self, BuildHold},
    vendor::{self, VendorHold},
};

/// A planned run whose vendor dir is verified and held shared and whose build
/// dir is held. Dropping it releases both locks.
pub struct Prepared {
    // Field order is drop order: the build dir (27) before the vendor (21).
    build: BuildHold,
    vendor: VendorHold,
    plan: Plan,
    tool: ToolId,
    /// Events the CLI appends.
    pub notes: Vec<Note>,
}

/// The receipt one run wrote.
#[derive(Clone, Debug)]
pub struct Receipt {
    /// `<home>/build/receipts/<action_key>.json`.
    pub path: PathBuf,
    /// The canonical receipt value.
    pub value: Value,
    /// `conformance.vendor_write` when a vendored build script wrote into
    /// its read-only source directory.
    pub diagnosis: Option<String>,
    /// Events the CLI appends.
    pub notes: Vec<Note>,
}

/// Materialize or verify the vendor dir and lock it (rank 21), then lock the
/// build dir (rank 27).
pub fn prepare(host: &Host<'_>, home: &Home, cas: &Cas<'_>, plan: Plan) -> Result<Prepared> {
    let cargo_bin = plan.toolchain.cargo.as_ref().ok_or_else(|| {
        Error::operational("toolchain.component_missing", "toolchain has no bin/cargo")
    })?;
    let cvh = plan
        .toolchain
        .identity
        .cargo_version_hash
        .as_deref()
        .ok_or_else(|| {
            Error::operational("toolchain.component_missing", "toolchain has no bin/cargo")
        })?;
    let mut notes = Vec::new();
    // A clippy run executes the toolchain's `cargo-clippy` too, so its file
    // hash joins the cargo version hash in the tool identity.
    let version_hash = match &plan.clippy {
        Some(clippy) => hex_encode(&hash(
            "xqua/tool-version/v1",
            &[cvh.as_bytes(), b"cargo-clippy", clippy.file_hash.as_bytes()],
        )),
        None => cvh.to_string(),
    };
    let tool = tool_at("cargo", cargo_bin, version_hash)?;
    let vendor = vendor::ensure(
        host,
        home,
        cas,
        &plan.vendor_id,
        &plan.trees,
        plan.ctx.purpose,
        &mut notes,
    )?;
    host.fs
        .create_dir_all(&plan.cargo_home)
        .map_err(|e| Error::from_io("build.cargo_home", e))?;
    let build = build_dir::prepare(host, home, &plan, &mut notes)?;
    Ok(Prepared {
        build,
        vendor,
        plan,
        tool,
        notes,
    })
}

impl Prepared {
    /// The plan this run executes.
    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// The vendor dir's verified `files_digest`.
    pub fn files_digest(&self) -> &str {
        &self.vendor.files_digest
    }

    /// Wall milliseconds the last full vendor rehash took.
    pub fn vendor_verify_ms(&self) -> u64 {
        self.vendor.verify_ms
    }

    /// Path-package fingerprint entries a gate run removed.
    pub fn fingerprints_removed(&self) -> usize {
        self.build.fingerprints_removed
    }

    /// The one cargo action: the resolved cargo, the real argv, the caller's
    /// relative directory, the bridge environment, and no declared outputs.
    pub fn action_spec(&self, inputs: BTreeMap<Mount, TreeHash>) -> ActionSpec {
        let host_label = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
        ActionSpec {
            tool: self.tool.clone(),
            argv: self.plan.cargo_argv.clone(),
            cwd: self.plan.ctx.cwd_rel.clone(),
            inputs,
            env: self.plan.env.clone(),
            host: host_label,
            target: self.plan.target.clone(),
            outputs: Vec::new(),
        }
    }

    /// Measure the build dir, rewrite the owner file, write the receipt, and
    /// release the build-dir lock then the vendor lock.
    pub fn finish(
        self,
        host: &Host<'_>,
        home: &Home,
        cas: &Cas<'_>,
        record: &ResultRecord,
    ) -> Result<Receipt> {
        let Prepared {
            build,
            vendor,
            plan,
            tool: _,
            mut notes,
        } = self;
        let stderr = BlobKey::parse(record.stderr_blob.clone())
            .and_then(|key| cas.get_blob(&key))
            .unwrap_or_default();
        let diagnosis = diagnose(record.outcome.exit_code(), &record.sandbox, &stderr, &plan);
        let config = home.config(host)?;
        let build_bytes = build_dir::tree_bytes(&plan.build_dir);
        build_dir::write_owner(
            host,
            home,
            &plan.buildkey,
            &build_dir::Owner {
                v: 1,
                checkout_id: plan.ctx.checkout_id.clone(),
                root: plan.ctx.root.to_string_lossy().into_owned(),
                session: plan.ctx.session.clone(),
                toolchain_id: plan.toolchain.identity.id.clone(),
                target: plan.target.clone(),
                last_used_ms: host.clock.wall_ms(),
                bytes: build_bytes,
                packages: plan.packages.clone(),
            },
        )?;
        vendor::touch_used(host, home, &plan.vendor_id, vendor.bytes)?;
        let target_bytes = build_dir::tree_bytes(&plan.target_dir);
        if target_bytes > config.build_target_budget_bytes {
            notes.push(Note {
                kind: "build.target_over_budget",
                data: json!({
                    "target_dir": plan.target_dir.to_string_lossy(),
                    "bytes": target_bytes,
                    "budget": config.build_target_budget_bytes,
                }),
            });
        }
        let value = json!({
            "v": 1,
            "action_key": record.key,
            "sub": plan.sub.as_str(),
            "argv": plan.cargo_argv,
            "purpose": plan.ctx.purpose.as_str(),
            "session": plan.ctx.session,
            "checkout_id": plan.ctx.checkout_id,
            "root": plan.ctx.root.to_string_lossy(),
            "rustc_vv": plan.toolchain.version.full,
            "cargo_v": plan.toolchain.cargo_version,
            "toolchain_id": plan.toolchain.identity.id,
            "target": plan.target,
            "installed_targets": plan.toolchain.targets.iter().collect::<Vec<_>>(),
            "rustflags": plan.rustflags,
            "flags_digest": plan.flags_digest,
            "configs": plan.configs,
            "clippy": plan.clippy.as_ref().map(|clippy| json!({
                "path": clippy.path.to_string_lossy(),
                "file_hash": clippy.file_hash,
            })),
            "wrapper": "none",
            "cargo_net_offline": true,
            "cargo_home": plan.cargo_home.to_string_lossy(),
            "build_dir": plan.build_dir.to_string_lossy(),
            "buildkey": plan.buildkey,
            "vendor_dir": plan.vendor_dir.to_string_lossy(),
            "vendor_id": plan.vendor_id,
            "target_dir": plan.target_dir.to_string_lossy(),
            "target_dir_source": plan.target_dir_source,
            "files_digest": vendor.files_digest,
            "vendor_bytes": vendor.bytes,
            "vendor_verify_ms": vendor.verify_ms,
            "fingerprints_removed": build.fingerprints_removed,
            "jobs": plan.jobs,
            "started_at": record.started_at,
            "ended_at": record.ended_at,
            "outcome": {"state": record.outcome.as_str(), "exit": record.outcome.exit_code()},
            "diagnosis": diagnosis,
        });
        let path = home
            .path("build/receipts")
            .join(format!("{}.json", record.key));
        atomic_write(
            host.fs,
            &home.cas_tmp(),
            &path,
            &canonical_json(&value)?,
            FileMode::Private,
        )
        .map_err(|e| Error::from_io("build.receipt_write", e))?;
        drop(build);
        drop(vendor);
        Ok(Receipt {
            path,
            value,
            diagnosis,
            notes,
        })
    }
}

/// `conformance.vendor_write` when cargo failed under an enforced OS sandbox
/// because a vendored package's build script could not write into its
/// read-only source directory.
///
/// `ceiling: bare std::fs::write(out_dir.join(...)).unwrap() omits the path
/// from io::Error stderr, so rule (e) suppresses OUT_DIR PermissionDenied only
/// when the failing path or OUT_DIR appears in stderr, revisit: structured
/// build-script error capture`.
pub(crate) fn diagnose(exit: i32, sandbox: &str, stderr: &[u8], plan: &Plan) -> Option<String> {
    if exit == 0 || !xqua_os::is_enforced_sandbox_label(sandbox) {
        return None;
    }
    let text = String::from_utf8_lossy(stderr);
    let build_dir = plan.build_dir.to_string_lossy();
    let target_dir = plan.target_dir.to_string_lossy();
    let vendor_dir = plan.vendor_dir.to_string_lossy();
    let panic_vendor = (!vendor_dir.is_empty()).then(|| format!("panicked at {vendor_dir}"));
    for tree in &plan.trees {
        let header = format!(
            "failed to run custom build command for `{} v{}",
            tree.name, tree.version
        );
        let mut from = 0;
        while let Some(rel) = text[from..].find(&header) {
            let after = from + rel + header.len();
            from = after;
            if !matches!(text.as_bytes().get(after), Some(b'`' | b' ')) {
                continue;
            }
            let rest = &text[after..];
            let block = match rest.find("\nerror:") {
                Some(end) => &rest[..end],
                None => rest,
            };
            let Some(stderr_at) = block.find("--- stderr") else {
                continue;
            };
            let tail = &block[stderr_at + "--- stderr".len()..];
            let is_perm_denied = tail.contains("PermissionDenied")
                || tail.contains("Permission denied")
                || tail.contains("Operation not permitted")
                || contains_os_error_code(tail, "13")
                || contains_os_error_code(tail, "1");
            if !is_perm_denied {
                continue;
            }
            let names_out = tail.contains("OUT_DIR")
                || (!build_dir.is_empty() && tail.contains(build_dir.as_ref()))
                || (!target_dir.is_empty() && tail.contains(target_dir.as_ref()));
            let names_vendor_target = !vendor_dir.is_empty()
                && tail.lines().any(|line| {
                    line.contains(vendor_dir.as_ref())
                        && panic_vendor
                            .as_deref()
                            .is_none_or(|prefix| !line.contains(prefix))
                });
            if !names_out || names_vendor_target {
                return Some(VENDOR_WRITE.to_string());
            }
        }
    }
    None
}

fn contains_os_error_code(text: &str, code: &str) -> bool {
    let prefix = "os error ";
    let mut rest = text;
    while let Some(pos) = rest.find(prefix) {
        let after = &rest[pos + prefix.len()..];
        if let Some(tail) = after.strip_prefix(code)
            && !tail.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            return true;
        }
        rest = after;
    }
    false
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use xqua_build::RelPath;
    use xqua_cas::TreeHash;
    use xqua_eco_rust::toolchain::{
        CargoVersion, ResolvedToolchain, RustcVersion, ToolchainIdentity, ToolchainSource,
    };
    use xqua_fetch::LockedTree;

    use super::*;
    use crate::{BridgeContext, Purpose, Sub};

    fn test_plan() -> Plan {
        let cargo = CargoVersion {
            stdout: "cargo 1.97.1".to_string(),
            stderr: String::new(),
        };
        let identity = ToolchainIdentity::new(
            "aarch64-apple-darwin",
            "1.97.1",
            &"0".repeat(40),
            Some(&cargo),
        );
        Plan {
            sub: Sub::Build,
            ctx: BridgeContext {
                root: PathBuf::from("/ws"),
                cwd_rel: RelPath::parse(".").expect("rel"),
                checkout_id: "checkout-test".to_string(),
                session: None,
                purpose: Purpose::Dev,
            },
            workspace_root: PathBuf::from("/ws"),
            toolchain: ResolvedToolchain {
                channel: "path".to_string(),
                source: ToolchainSource::Path,
                rustc: PathBuf::from("/bin/false"),
                cargo: Some(PathBuf::from("/bin/false")),
                version: RustcVersion {
                    release: "1.97.1".to_string(),
                    commit_hash: "0".repeat(40),
                    host: "aarch64-apple-darwin".to_string(),
                    full: "rustc 1.97.1".to_string(),
                },
                cargo_version: Some("cargo 1.97.1".to_string()),
                identity,
                targets: BTreeSet::new(),
            },
            target: "aarch64-apple-darwin".to_string(),
            configs: Vec::new(),
            rustflags: None,
            flags_digest: "f".repeat(64),
            buildkey: "b".repeat(32),
            vendor_id: "v".repeat(32),
            trees: vec![LockedTree {
                name: "alpha".to_string(),
                version: "1.0.0".to_string(),
                source: "registry+https://github.com/rust-lang/crates.io-index".to_string(),
                checksum: "a".repeat(64),
                tree: TreeHash::parse("0".repeat(64)).expect("tree"),
            }],
            path_packages: Vec::new(),
            packages: BTreeMap::new(),
            cargo_argv: Vec::new(),
            env: BTreeMap::new(),
            cargo_home: PathBuf::from("/home/cargo"),
            build_dir: PathBuf::from("/home/build"),
            vendor_dir: PathBuf::from("/home/vendor"),
            target_dir: PathBuf::from("/ws/target"),
            target_dir_source: crate::TargetDirSource::WorkspaceDefault,
            withheld_target_dir: None,
            jobs: 1,
            unpinned: false,
            clippy: None,
        }
    }

    #[test]
    fn test_contains_os_error_code_avoids_prefix_collisions() {
        assert!(contains_os_error_code("os error 1", "1"));
        assert!(contains_os_error_code("failed (os error 1)", "1"));
        assert!(contains_os_error_code("failed: os error 1\nnext", "1"));
        assert!(contains_os_error_code(
            "first os error 13, then os error 1)",
            "1"
        ));
        for code in 10..=19 {
            let msg = format!("failed: os error {code})");
            assert!(
                !contains_os_error_code(&msg, "1"),
                "must not match {msg} as os error 1"
            );
        }
        assert!(!contains_os_error_code("failed: os error 130)", "13"));
        assert!(contains_os_error_code("failed: os error 13)", "13"));
    }

    #[test]
    fn test_diagnose_seatbelt_eperm_and_enforced_labels() {
        let plan = test_plan();
        let eperm_msg = "\
error: failed to run custom build command for `alpha v1.0.0`\n\
Caused by:\n\
  --- stderr\n\
  Operation not permitted\n";
        assert_eq!(
            diagnose(101, "seatbelt-v1", eperm_msg.as_bytes(), &plan).as_deref(),
            Some(VENDOR_WRITE)
        );
        assert_eq!(
            diagnose(101, "windows-restricted-v1", eperm_msg.as_bytes(), &plan),
            None
        );
        assert_eq!(
            diagnose(101, "windows-restricted-v2", eperm_msg.as_bytes(), &plan),
            None
        );
        assert_eq!(diagnose(101, "off", eperm_msg.as_bytes(), &plan), None);
        assert_eq!(
            diagnose(101, "unsupported", eperm_msg.as_bytes(), &plan),
            None
        );

        let os_err_1 = "\
error: failed to run custom build command for `alpha v1.0.0`\n\
Caused by:\n\
  --- stderr\n\
  write failed (os error 1)\n";
        assert_eq!(
            diagnose(101, "seatbelt-v1", os_err_1.as_bytes(), &plan).as_deref(),
            Some(VENDOR_WRITE)
        );

        for code in 10..=19 {
            let other = format!(
                "error: failed to run custom build command for `alpha v1.0.0`\n\
                 Caused by:\n\
                   --- stderr\n\
                   failed (os error {code})\n"
            );
            let expected = (code == 13).then_some(VENDOR_WRITE);
            assert_eq!(
                diagnose(101, "seatbelt-v1", other.as_bytes(), &plan).as_deref(),
                expected
            );
        }

        let out_dir_eperm = "\
error: failed to run custom build command for `alpha v1.0.0`\n\
Caused by:\n\
  --- stderr\n\
  failed to write /home/build/out/gen.rs: Operation not permitted\n";
        assert_eq!(
            diagnose(101, "seatbelt-v1", out_dir_eperm.as_bytes(), &plan),
            None
        );
    }
}

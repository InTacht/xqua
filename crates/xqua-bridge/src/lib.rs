#![forbid(unsafe_code)]
//! The temporary `--via cargo` bridge.
//!
//! `xqua build|check|test|lint|clippy|rustc --via cargo` runs the pinned stock cargo as
//! one top-level scheduler action over sources `xqua fetch` already put into
//! the CAS. The bridge never resolves, downloads, or vendors git, patch, or
//! external path packages, and it shares no artifact between checkouts. Any
//! input outside that contract exits 2 with a `conformance.*` code.
//!
//! Ownership: [`plan`] reads and refuses, [`prepare`] materializes and locks
//! the vendor dir (rank 21) and the per-checkout build dir (rank 27), and the
//! returned [`Prepared`] is the only way to obtain the cargo [`ActionSpec`], so
//! cargo cannot run against an unverified or unlocked directory. Session,
//! workspace, evidence, and event duties stay in `xqua-cli`, which receives
//! plain values and [`Note`]s to append.
//!
//! `ceiling: cargo and rustc 1.97.1 only, revisit: when the toolchain pin moves`;
//! `ceiling: no network sandbox for build scripts and proc macros, revisit:
//! build scripts slice`; `ceiling: vendor verified once per run, revisit:
//! sandboxed inputs`.
//!
//! [`ActionSpec`]: xqua_build::ActionSpec

use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};
use xqua_build::RelPath;

/// Compute the raw 32-byte SHA-256 digest of `bytes`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
use xqua_cas::hash::{hash, hex_encode, hex_trunc};
use xqua_home::Home;

mod argv;
mod build_dir;
mod config;
mod crate_dir;
mod crate_fetch;
mod crate_gc;
mod crate_stat;
mod gc;
mod plan;
pub mod plan_cache;
mod receipt;
pub mod target_dir;
mod trash;
mod vendor;
mod vendor_stat;

#[cfg(test)]
mod crate_boot_tests;
#[cfg(test)]
mod crate_fetch_tests;
#[cfg(all(test, target_os = "linux"))]
mod crate_quiet_tests;
#[cfg(test)]
mod crate_tests;
#[cfg(test)]
mod tests;

pub use argv::{BridgeArgs, parse_bridge_argv};
pub use config::{
    ConfigFile, EnvEntry, LinksOverride, TargetDirConfig, TargetLinker, TargetRustflags,
    scan_bounded, scan_cargo_home, scan_for_dir,
};
pub use crate_dir::{
    CRATE_ROUNDS, CRATES_HELD_ENV, CrateDir, CrateHold, CrateId, CrateSet, CrateTimes, CratesGuard,
    HoldOutcome, VendorPhase, VendorProgress, crates_contended, crates_held_value, crates_root,
    enter_crates, hold_crates, hold_crates_repairing, repair_crates,
};
pub use crate_fetch::write_crates;
pub use gc::{
    BridgeCleanArea, BridgeCleanReport, Keep, build_dir_bytes, clean_bridge,
    preflight as gc_preflight, preflight_gc, trash_dir,
};
pub use plan::{
    ClippyTool, PathPolicy, Plan, PlanInputs, PlanOptions, plan, plan_inputs, plan_inputs_with,
    plan_inputs_with_options, plan_with_cwd,
};
pub use receipt::{Prepared, Receipt, prepare};
pub use target_dir::{
    CargoHome, ResolvedTargetDir, TargetDirEnv, TargetDirRequest, TargetDirSource,
    WithheldTargetDir, resolve_target_dir, validate_target_dir_chain, validate_target_dir_raw,
};
pub use trash::{purge_trash, remove_tree, trash_now, tree_bytes};
pub use vendor::Verify as VendorVerify;

/// The cargo subcommand a bridge run drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sub {
    /// `cargo build`.
    Build,
    /// `cargo check`.
    Check,
    /// `cargo test`.
    Test,
    /// `cargo clippy`.
    Clippy,
    /// `cargo rustc`.
    Rustc,
}

impl Sub {
    /// Parse an xqua subcommand name (`lint` maps to `Sub::Clippy`).
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "build" => Some(Sub::Build),
            "check" => Some(Sub::Check),
            "test" => Some(Sub::Test),
            "lint" | "clippy" => Some(Sub::Clippy),
            "rustc" => Some(Sub::Rustc),
            _ => None,
        }
    }

    /// The cargo subcommand spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Sub::Build => "build",
            Sub::Check => "check",
            Sub::Test => "test",
            Sub::Clippy => "clippy",
            Sub::Rustc => "rustc",
        }
    }
}

/// Why the bridge runs: a developer run, or a declared gate's own action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// `xqua build ...`: shared build-dir lock and cargo's mtime freshness.
    Dev,
    /// `xqua run --gate`: exclusive build-dir lock and path-package
    /// fingerprints removed before cargo starts.
    Gate,
}

impl Purpose {
    /// The receipt spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Purpose::Dev => "dev",
            Purpose::Gate => "gate",
        }
    }
}

/// What the CLI resolved before planning.
#[derive(Clone, Debug)]
pub struct BridgeContext {
    /// The session worktree, registered checkout, or Cargo workspace root.
    pub root: PathBuf,
    /// The caller's working directory relative to `root`.
    pub cwd_rel: RelPath,
    /// The checkout id that owns the build dir.
    pub checkout_id: String,
    /// The session id, when the run is inside one.
    pub session: Option<String>,
    /// Dev or gate.
    pub purpose: Purpose,
}

/// An event the CLI appends on the bridge's behalf.
#[derive(Clone, Debug, PartialEq)]
pub struct Note {
    /// Event kind, for example `vendor.materialized`.
    pub kind: &'static str,
    /// Event data.
    pub data: Value,
}

/// The diagnosis printed when a vendored build script wrote into its
/// read-only source directory.
pub const VENDOR_WRITE: &str = "conformance.vendor_write";

/// The rank 21 vendor lock path for one vendor id.
pub fn vendor_lock_path(home: &Home, vendor_id: &str) -> PathBuf {
    home.path("build/vendor/locks")
        .join(format!("{vendor_id}.lock"))
}

/// The rank 27 build-dir lock path for one buildkey.
pub fn build_lock_path(home: &Home, buildkey: &str) -> PathBuf {
    home.path("build/cargo/locks")
        .join(format!("{buildkey}.lock"))
}

/// The checkout id for a root that is neither a session worktree nor a
/// registered checkout: 32 hex over the canonical root path.
pub fn fallback_checkout_id(canonical_root: &Path) -> String {
    hex_trunc(
        &hash(
            "xqua/buildcheckout/v1",
            &[canonical_root.to_string_lossy().as_bytes()],
        ),
        16,
    )
}

/// The 64 hex flags digest: the caller's `RUSTFLAGS` (or empty), the config
/// count, then each config file's canonical path and SHA-256, sorted by path.
/// Hashing whole files is a deliberate superset of the effective flags.
pub fn flags_digest(rustflags: Option<&str>, configs: &[(String, String)]) -> String {
    let mut sorted: Vec<&(String, String)> = configs.iter().collect();
    sorted.sort();
    let count = (sorted.len() as u32).to_le_bytes();
    let mut fields: Vec<&[u8]> = vec![rustflags.unwrap_or("").as_bytes(), &count];
    for (path, sha) in &sorted {
        fields.push(path.as_bytes());
        fields.push(sha.as_bytes());
    }
    hex_encode(&hash("xqua/buildflags/v1", &fields))
}

/// The 32 hex buildkey naming one checkout's build dir.
pub fn buildkey(checkout_id: &str, toolchain_id: &str, target: &str, flags_digest: &str) -> String {
    hex_trunc(
        &hash(
            "xqua/buildkey/v1",
            &[
                checkout_id.as_bytes(),
                toolchain_id.as_bytes(),
                target.as_bytes(),
                flags_digest.as_bytes(),
            ],
        ),
        16,
    )
}

/// The 32 hex buildkey naming one isolated gate `--via cargo` build dir.
pub fn gate_buildkey(
    checkout_id: &str,
    toolchain_id: &str,
    target: &str,
    flags_digest: &str,
    sub: &str,
    cargo_args: &[String],
) -> String {
    let count = (cargo_args.len() as u32).to_le_bytes();
    let mut fields: Vec<&[u8]> = vec![
        checkout_id.as_bytes(),
        toolchain_id.as_bytes(),
        target.as_bytes(),
        flags_digest.as_bytes(),
        sub.as_bytes(),
        &count,
    ];
    for arg in cargo_args {
        fields.push(arg.as_bytes());
    }
    hex_trunc(&hash("xqua/gatebuildkey/v1", &fields), 16)
}

/// The 32 hex vendor id: the digest of the exact `Cargo.lock` bytes.
pub fn vendor_id(lock_bytes: &[u8]) -> String {
    hex_trunc(&hash("xqua/vendor/v1", &[lock_bytes]), 16)
}

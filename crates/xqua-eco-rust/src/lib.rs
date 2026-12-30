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

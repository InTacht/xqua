//! Uplift: each selected bin is copied to `<root>/target/<profile>/<bin>`
//! (temp name in the destination dir, fsync, rename) when its bytes differ.
//! Never hardlinked: a later compile must never mutate a delivered binary.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use xqua_cas::hash::{hash, hex_trunc};
use xqua_os::{Error, Host, Result};

use crate::{
    graph::Target,
    plan::{EnginePlan, UpliftedArtifact},
    rustc_args::{self, Layout},
    statcache::StatCache,
};

fn same_bytes(a: &Path, b: &Path) -> io::Result<bool> {
    let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) else {
        return Ok(false);
    };
    if ma.len() != mb.len() {
        return Ok(false);
    }
    let (mut fa, mut fb) = (File::open(a)?, File::open(b)?);
    let (mut ba, mut bb) = (vec![0u8; 1 << 16], vec![0u8; 1 << 16]);
    loop {
        let na = fa.read(&mut ba)?;
        if na == 0 {
            return Ok(true);
        }
        fb.read_exact(&mut bb[..na])?;
        if ba[..na] != bb[..na] {
            return Ok(false);
        }
    }
}

fn unique_temp_path(host: &Host<'_>, dir: &Path, dst: &Path) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let mono = host.clock.mono_ns();
    let digest = hash(
        "xqua/uplift-tmp/v1",
        &[&pid.to_le_bytes(), &seq.to_le_bytes(), &mono.to_le_bytes()],
    );
    let rand16 = hex_trunc(&digest, 8);
    let filename = dst
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    dir.join(format!(".{filename}.{rand16}.xqua-uplift"))
}

fn open_unique_temp(host: &Host<'_>, dir: &Path, dst: &Path) -> io::Result<(PathBuf, File)> {
    for _ in 0..8 {
        let tmp = unique_temp_path(host, dir, dst);
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique uplift temp file",
    ))
}

fn cleanup_temp(tmp: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(tmp) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(tmp, perms);
        }
    }
    let _ = std::fs::remove_file(tmp);
}

fn copy_bytes(
    host: &Host<'_>,
    containment_root: Option<&Path>,
    target_dir: &Path,
    src: &Path,
    dst: &Path,
) -> Result<()> {
    let dir = dst
        .parent()
        .ok_or_else(|| Error::from_io("engine.uplift", io::Error::other("no parent")))?;
    std::fs::create_dir_all(dir).map_err(|e| Error::from_io("engine.uplift", e))?;
    xqua_bridge::validate_target_dir_chain(containment_root, target_dir, dst, false)?;
    let (tmp, mut output) =
        open_unique_temp(host, dir, dst).map_err(|e| Error::from_io("engine.uplift", e))?;
    let write_res = (|| -> io::Result<()> {
        {
            let mut input = File::open(src)?;
            let mut buffer = vec![0u8; 1 << 16];
            loop {
                let n = input.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                output.write_all(&buffer[..n])?;
            }
            xqua_os::sync_handle(&output)?;
        }
        // Copy the source mode, but never leave `tmp` read-only before
        // `replace_file`. On Windows a read-only temp fails the rename with
        // os error 5 (Access is denied). Tighten the destination afterward
        // only when the built artifact itself was read-only.
        let src_meta = std::fs::metadata(src)?;
        #[cfg(windows)]
        let perms = {
            let mut perms = src_meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            perms
        };
        #[cfg(not(windows))]
        let perms = src_meta.permissions();
        std::fs::set_permissions(&tmp, perms)?;
        xqua_os::replace_file(&tmp, dst)?;
        #[cfg(windows)]
        if src_meta.permissions().readonly() {
            let _ = std::fs::set_permissions(dst, src_meta.permissions());
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        cleanup_temp(&tmp);
        return Err(Error::from_io("engine.uplift", err));
    }
    xqua_os::sync_dir_path(dir).map_err(|e| Error::from_io("engine.uplift", e))?;
    Ok(())
}

/// Copy `src` to `dst` through a temp file in `dst`'s directory.
#[cfg(test)]
pub(crate) fn copy_into(src: &Path, dst: &Path) -> Result<bool> {
    let target_dir = dst.parent().unwrap_or(dst);
    xqua_bridge::validate_target_dir_chain(None, target_dir, dst, false)?;
    if same_bytes(src, dst).map_err(|e| Error::from_io("engine.uplift", e))? {
        return Ok(false);
    }
    copy_bytes(&Host::real(), None, target_dir, src, dst)?;
    Ok(true)
}

/// Uplift one artifact and return the blob id of its built bytes.
fn uplift_one(
    host: &Host<'_>,
    containment_root: Option<&Path>,
    target_dir: &Path,
    stat: &mut StatCache,
    built: &Path,
    target: &Path,
) -> Result<Option<String>> {
    xqua_bridge::validate_target_dir_chain(containment_root, target_dir, target, false)?;
    let digest = |stat: &mut StatCache, path: &Path| {
        stat.file(path)
            .map(|hashed| hashed.map(|h| h.blob))
            .map_err(|e| Error::from_io("engine.uplift", e))
    };
    let built_digest = digest(stat, built)?;
    if built_digest.is_some() && built_digest == digest(stat, target)? {
        return Ok(built_digest);
    }
    if !same_bytes(built, target).map_err(|e| Error::from_io("engine.uplift", e))? {
        host.barrier()?;
        copy_bytes(host, containment_root, target_dir, built, target)?;
    }
    Ok(built_digest)
}

/// Uplift every selected bin and root `cdylib`/`staticlib` of a successful
/// build, returning the root artifacts in graph order. A destination whose digest
/// equals the built artifact's, both read through the stat cache (which a gate
/// bypasses), is left alone without a byte compare.
pub(crate) fn uplift_roots(
    host: &Host<'_>,
    plan: &EnginePlan,
    layout: &Layout,
    stat: &mut StatCache,
) -> Result<Vec<UpliftedArtifact>> {
    let graph = &plan.graph;
    let dest = plan.target_profile_dir();
    let profile = plan.profile.dir().to_string();
    let mut artifacts = Vec::new();
    for unit in 0..graph.units.len() {
        let u = &graph.units[unit];
        if u.key.mode != crate::graph::UnitMode::Build {
            continue;
        }
        let naming = layout.naming_for(u.key.kind);
        match u.key.target {
            Target::Bin(index) => {
                if !u.root && !graph.test_bin_deps.contains(&unit) {
                    continue;
                }
                let Some(built) = rustc_args::artifacts(graph, layout, unit).link else {
                    continue;
                };
                let manifest = &graph.pkg(unit).manifest;
                let name = &manifest.bins[index].name;
                let filename =
                    rustc_args::target_artifact_name(naming, rustc_args::ArtifactKind::Bin, name);
                let dst = dest.join(filename);
                let blob = uplift_one(
                    host,
                    plan.containment_root(),
                    plan.target_dir(),
                    stat,
                    &built,
                    &dst,
                )?;
                if u.root {
                    artifacts.push(UpliftedArtifact {
                        kind: "bin",
                        name: name.clone(),
                        package: manifest.name.clone(),
                        path: dst,
                        target: plan.target.clone(),
                        profile: profile.clone(),
                        blob,
                    });
                }
            }
            Target::Lib if u.root => {
                let art = rustc_args::artifacts(graph, layout, unit);
                let package = graph.pkg(unit).manifest.name.clone();
                let crate_name = graph.crate_name(unit);
                if let Some(built) = art.cdylib {
                    let filename = rustc_args::target_artifact_name(
                        naming,
                        rustc_args::ArtifactKind::Cdylib,
                        &crate_name,
                    );
                    let dst = dest.join(filename);
                    let blob = uplift_one(
                        host,
                        plan.containment_root(),
                        plan.target_dir(),
                        stat,
                        &built,
                        &dst,
                    )?;
                    artifacts.push(UpliftedArtifact {
                        kind: "cdylib",
                        name: crate_name.clone(),
                        package: package.clone(),
                        path: dst,
                        target: plan.target.clone(),
                        profile: profile.clone(),
                        blob,
                    });
                }
                if let Some(built) = art.staticlib {
                    let filename = rustc_args::target_artifact_name(
                        naming,
                        rustc_args::ArtifactKind::Staticlib,
                        &crate_name,
                    );
                    let dst = dest.join(filename);
                    let blob = uplift_one(
                        host,
                        plan.containment_root(),
                        plan.target_dir(),
                        stat,
                        &built,
                        &dst,
                    )?;
                    artifacts.push(UpliftedArtifact {
                        kind: "staticlib",
                        name: crate_name.clone(),
                        package: package.clone(),
                        path: dst,
                        target: plan.target.clone(),
                        profile: profile.clone(),
                        blob,
                    });
                }
            }
            _ => {}
        }
    }
    Ok(artifacts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uplift() {
        let dir = xqua_test_support::scratch("uplift");
        let src = dir.join("deps-bin");
        std::fs::write(&src, b"binary one").unwrap();
        let dst = dir.join("out/bin");
        assert!(copy_into(&src, &dst).unwrap());
        assert!(
            !copy_into(&src, &dst).unwrap(),
            "equal bytes are not copied again"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let (a, b) = (
                std::fs::metadata(&src).unwrap(),
                std::fs::metadata(&dst).unwrap(),
            );
            assert_ne!(a.ino(), b.ino(), "a copy, never a hardlink");
            assert_eq!(b.nlink(), 1);
        }
        // Mutating the source after uplift never reaches the delivered bin.
        std::fs::write(&src, b"binary two").unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"binary one");
        assert!(copy_into(&src, &dst).unwrap());
        assert_eq!(std::fs::read(&dst).unwrap(), b"binary two");

        // A read-only built artifact must still replace an existing delivery.
        // Windows rejects renaming a read-only temp (os error 5) if the source
        // mode is applied before `replace_file`.
        let ro_src = dir.join("built-ro.exe");
        std::fs::write(&ro_src, b"readonly-payload").unwrap();
        let mut ro_perms = std::fs::metadata(&ro_src).unwrap().permissions();
        ro_perms.set_readonly(true);
        std::fs::set_permissions(&ro_src, ro_perms).unwrap();
        let ro_dst = dir.join("out/ro-bin");
        std::fs::write(&ro_dst, b"previous").unwrap();
        assert!(copy_into(&ro_src, &ro_dst).unwrap());
        assert_eq!(std::fs::read(&ro_dst).unwrap(), b"readonly-payload");
        assert!(
            ro_src.exists(),
            "uplift copies; it does not move the source"
        );

        #[cfg(unix)]
        {
            let outside = dir.join("outside-target");
            std::fs::write(&outside, b"binary two").unwrap();
            let link_dst = dir.join("out/link-bin");
            std::os::unix::fs::symlink(&outside, &link_dst).unwrap();
            let err = copy_into(&src, &link_dst).unwrap_err();
            assert_eq!(err.code, "target_dir.symlink_refused");
            assert_eq!(std::fs::read(&outside).unwrap(), b"binary two");
        }
    }
}

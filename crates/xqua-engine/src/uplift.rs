//! Uplift: each selected bin is copied to `<root>/target/<profile>/<bin>`
//! (temp name in the destination dir, fsync, rename) when its bytes differ.
//! Never hardlinked: a later compile must never mutate a delivered binary.

use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
};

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

fn copy_bytes(src: &Path, dst: &Path) -> io::Result<()> {
    let dir = dst.parent().ok_or_else(|| io::Error::other("no parent"))?;
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.xqua-uplift",
        dst.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    ));
    let write_res = (|| -> io::Result<()> {
        {
            let mut input = File::open(src)?;
            let mut output = File::create(&tmp)?;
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
        std::fs::set_permissions(&tmp, std::fs::metadata(src)?.permissions())?;
        xqua_os::replace_file(&tmp, dst)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        #[cfg(windows)]
        if let Ok(meta) = std::fs::metadata(&tmp) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(&tmp, perms);
            }
        }
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    let _ = xqua_os::sync_dir_path(dir);
    Ok(())
}

/// Copy `src` to `dst` through a temp file in `dst`'s directory.
#[cfg(test)]
pub(crate) fn copy_into(src: &Path, dst: &Path) -> io::Result<bool> {
    if same_bytes(src, dst)? {
        return Ok(false);
    }
    copy_bytes(src, dst)?;
    Ok(true)
}

fn uplift_one(host: &Host<'_>, stat: &mut StatCache, built: &Path, target: &Path) -> Result<()> {
    let digest = |stat: &mut StatCache, path: &Path| {
        stat.file(path)
            .map(|hashed| hashed.map(|h| h.blob))
            .map_err(|e| Error::from_io("engine.uplift", e))
    };
    let built_digest = digest(stat, built)?;
    if built_digest.is_some() && built_digest == digest(stat, target)? {
        return Ok(());
    }
    if !same_bytes(built, target).map_err(|e| Error::from_io("engine.uplift", e))? {
        host.barrier()?;
        copy_bytes(built, target).map_err(|e| Error::from_io("engine.uplift", e))?;
    }
    Ok(())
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
                uplift_one(host, stat, &built, &dst)?;
                if u.root {
                    artifacts.push(UpliftedArtifact {
                        kind: "bin",
                        name: name.clone(),
                        package: manifest.name.clone(),
                        path: dst,
                        target: plan.target.clone(),
                        profile: profile.clone(),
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
                    uplift_one(host, stat, &built, &dst)?;
                    artifacts.push(UpliftedArtifact {
                        kind: "cdylib",
                        name: crate_name.clone(),
                        package: package.clone(),
                        path: dst,
                        target: plan.target.clone(),
                        profile: profile.clone(),
                    });
                }
                if let Some(built) = art.staticlib {
                    let filename = rustc_args::target_artifact_name(
                        naming,
                        rustc_args::ArtifactKind::Staticlib,
                        &crate_name,
                    );
                    let dst = dest.join(filename);
                    uplift_one(host, stat, &built, &dst)?;
                    artifacts.push(UpliftedArtifact {
                        kind: "staticlib",
                        name: crate_name.clone(),
                        package: package.clone(),
                        path: dst,
                        target: plan.target.clone(),
                        profile: profile.clone(),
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
    }
}

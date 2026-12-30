//! Local undo cache (`<engine_dir>/kept/<pre>/<key>/`) for unshared compile units.
//!
//! Keeps up to `MAX_KEPT_PER_UNIT` (3) recent verified results per `pre` inside
//! the checkout's own engine directory so reverting an edit hits without recompiling
//! and without publishing checkout-bound results to the shared store.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

use xqua_cas::hash::{DOMAIN_BLOB, hash_stream, hex_encode};
use xqua_os::{Error, Result};

/// Maximum number of kept results retained per `pre`.
pub(crate) const MAX_KEPT_PER_UNIT: usize = 3;

pub(crate) struct KeptCandidate {
    pub(crate) key: String,
    pub(crate) used: u64,
    pub(crate) slot_bytes: Vec<u8>,
}

fn kept_pre_dir(engine_dir: &Path, pre: &str) -> PathBuf {
    engine_dir.join("kept").join(pre)
}

fn io_err(op: &'static str) -> impl FnOnce(io::Error) -> Error {
    move |e| Error::from_io(op, e)
}

fn nonce() -> String {
    xqua_os::random_16_hex().unwrap_or_else(|_| format!("{}", std::process::id()))
}

fn copy_and_hash(src: &Path, dst: &Path) -> io::Result<String> {
    fs::copy(src, dst)?;
    let mut to = File::open(dst)?;
    hash_stream(DOMAIN_BLOB, &mut to).map(|d| hex_encode(&d))
}

fn is_exec(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn set_restored_mode(path: &Path, exec: bool) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (path, exec);
        Ok(())
    }
}

fn read_used(dir: &Path) -> u64 {
    fs::read_to_string(dir.join("used"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn max_used_in(pre_dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(pre_dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            e.file_type().is_ok_and(|t| t.is_dir())
                && !e.file_name().to_string_lossy().starts_with('.')
        })
        .map(|e| read_used(&e.path()))
        .max()
        .unwrap_or(0)
}

fn write_used(dir: &Path, val: u64) -> io::Result<()> {
    let tmp = dir.join(format!(".used-{}", nonce()));
    fs::write(&tmp, format!("{val}\n"))?;
    xqua_os::replace_file(&tmp, &dir.join("used"))
}

/// Save a verified unshared compile result to `<engine_dir>/kept/<pre>/<key>/`
/// and prune entries for `<pre>` beyond [`MAX_KEPT_PER_UNIT`].
pub(crate) fn save(
    engine_dir: &Path,
    pre: &str,
    key: &str,
    slot_bytes: &[u8],
    outputs: &BTreeMap<String, PathBuf>,
) -> Result<()> {
    let pre_dir = kept_pre_dir(engine_dir, pre);
    fs::create_dir_all(&pre_dir).map_err(io_err("engine.kept"))?;
    let next_used = max_used_in(&pre_dir).saturating_add(1);
    let final_dir = pre_dir.join(key);
    if final_dir.is_dir() {
        let _ = write_used(&final_dir, next_used);
        prune(&pre_dir);
        return Ok(());
    }

    let tmp_dir = pre_dir.join(format!(".tmp-{key}-{}", nonce()));
    let outputs_dir = tmp_dir.join("outputs");
    fs::create_dir_all(&outputs_dir).map_err(io_err("engine.kept"))?;

    let stage = || -> io::Result<()> {
        for (name, src) in outputs {
            let dst = outputs_dir.join(name);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(src, &dst)?;
            set_restored_mode(&dst, is_exec(src))?;
        }
        fs::write(tmp_dir.join("slot.json"), slot_bytes)?;
        fs::write(tmp_dir.join("used"), format!("{next_used}\n"))?;
        Ok(())
    };

    if let Err(e) = stage() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(Error::from_io("engine.kept", e));
    }

    if fs::rename(&tmp_dir, &final_dir).is_err() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    prune(&pre_dir);
    Ok(())
}

fn prune(pre_dir: &Path) {
    let Ok(entries) = fs::read_dir(pre_dir) else {
        return;
    };
    let mut kept: Vec<(u64, String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || !e.file_type().is_ok_and(|t| t.is_dir()) {
                return None;
            }
            let path = e.path();
            Some((read_used(&path), name, path))
        })
        .collect();
    if kept.len() <= MAX_KEPT_PER_UNIT {
        return;
    }
    // Highest `used` first; drop oldest entries past `MAX_KEPT_PER_UNIT`.
    kept.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    for (_, _, path) in kept.into_iter().skip(MAX_KEPT_PER_UNIT) {
        let _ = fs::remove_dir_all(path);
    }
}

/// List kept candidates for `pre`, ordered most-recently-used first.
pub(crate) fn list(engine_dir: &Path, pre: &str) -> Vec<KeptCandidate> {
    let pre_dir = kept_pre_dir(engine_dir, pre);
    let Ok(entries) = fs::read_dir(&pre_dir) else {
        return Vec::new();
    };
    let mut out: Vec<KeptCandidate> = entries
        .flatten()
        .filter_map(|e| {
            let key = e.file_name().to_string_lossy().into_owned();
            if key.starts_with('.') || !e.file_type().is_ok_and(|t| t.is_dir()) {
                return None;
            }
            let dir = e.path();
            let slot_bytes = fs::read(dir.join("slot.json")).ok()?;
            Some(KeptCandidate {
                key,
                used: read_used(&dir),
                slot_bytes,
            })
        })
        .collect();
    out.sort_by(|a, b| b.used.cmp(&a.used).then_with(|| b.key.cmp(&a.key)));
    out
}

/// Restore outputs from `<engine_dir>/kept/<pre>/<key>/outputs/` to `dest`,
/// verifying every file against `expected_blobs` before placing it.
/// Returns `Ok(false)` (and removes the corrupt kept entry) on missing or mismatched bytes.
pub(crate) fn restore(
    engine_dir: &Path,
    pre: &str,
    key: &str,
    dest: &BTreeMap<String, PathBuf>,
    expected_blobs: &BTreeMap<String, String>,
) -> Result<bool> {
    let pre_dir = kept_pre_dir(engine_dir, pre);
    let dir = pre_dir.join(key);
    let outputs_dir = dir.join("outputs");

    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(dest.len());
    for (name, target) in dest {
        let Some(want) = expected_blobs.get(name) else {
            cleanup_staged(&staged);
            let _ = fs::remove_dir_all(&dir);
            return Ok(false);
        };
        let src = outputs_dir.join(name);
        let parent = target.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(parent).map_err(io_err("engine.kept_restore"))?;
        let tmp = parent.join(format!(".xqua-kept-{}", nonce()));
        let got = match copy_and_hash(&src, &tmp) {
            Ok(got) => got,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let _ = fs::remove_file(&tmp);
                cleanup_staged(&staged);
                let _ = fs::remove_dir_all(&dir);
                return Ok(false);
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                cleanup_staged(&staged);
                return Err(Error::from_io("engine.kept_restore", e));
            }
        };
        if &got != want {
            let _ = fs::remove_file(&tmp);
            cleanup_staged(&staged);
            let _ = fs::remove_dir_all(&dir);
            return Ok(false);
        }
        staged.push((tmp, target.clone()));
    }

    for (tmp, target) in &staged {
        if let Err(e) = xqua_os::replace_file(tmp, target) {
            cleanup_staged(&staged);
            return Err(Error::from_io("engine.kept_restore", e));
        }
    }
    let next_used = max_used_in(&pre_dir).saturating_add(1);
    let _ = write_used(&dir, next_used);
    Ok(true)
}

fn cleanup_staged(staged: &[(PathBuf, PathBuf)]) {
    for (tmp, _) in staged {
        let _ = fs::remove_file(tmp);
    }
}

/// Hash a kept file using the canonical `DOMAIN_BLOB` helper.
#[cfg(test)]
pub(crate) fn blob_of_path(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    hash_stream(DOMAIN_BLOB, &mut f).map(|d| hex_encode(&d))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kept_result_is_checked_in_full() {
        let dir = std::env::temp_dir().join(format!("xqua-kept-test-{}", nonce()));
        let _ = fs::remove_dir_all(&dir);
        let engine_dir = dir.join("engine");
        let src_dir = dir.join("src");
        let dst_dir = dir.join("dst");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();

        let pre = "pre01";
        let out_src = src_dir.join("libfoo.rlib");
        let out_dst = dst_dir.join("libfoo.rlib");

        // Save 4 entries for one `pre`; at most MAX_KEPT_PER_UNIT (3) remain, oldest evicted.
        let mut blobs = Vec::new();
        for i in 1..=4u8 {
            let content = format!("artifact-v{i}");
            fs::write(&out_src, content.as_bytes()).unwrap();
            let blob = blob_of_path(&out_src).unwrap();
            blobs.push((format!("key{i}"), blob));
            let mut outputs = BTreeMap::new();
            outputs.insert("link".to_string(), out_src.clone());
            save(
                &engine_dir,
                pre,
                &format!("key{i}"),
                format!(r#"{{"key":"key{i}"}}"#).as_bytes(),
                &outputs,
            )
            .unwrap();
        }
        let listed = list(&engine_dir, pre);
        assert_eq!(listed.len(), MAX_KEPT_PER_UNIT);
        assert_eq!(listed[0].key, "key4");
        assert!(!listed.iter().any(|c| c.key == "key1"));

        // Corrupt kept output file -> restore rejects and purges corrupt entry.
        let kept_file = engine_dir.join("kept").join(pre).join("key2/outputs/link");
        fs::write(&kept_file, b"tampered").unwrap();
        let mut dest = BTreeMap::new();
        dest.insert("link".to_string(), out_dst.clone());
        let mut want = BTreeMap::new();
        want.insert("link".to_string(), blobs[1].1.clone());
        assert!(!restore(&engine_dir, pre, "key2", &dest, &want).unwrap());
        assert!(!engine_dir.join("kept").join(pre).join("key2").exists());

        // Valid entry restores and matches blob.
        let mut want3 = BTreeMap::new();
        want3.insert("link".to_string(), blobs[2].1.clone());
        assert!(restore(&engine_dir, pre, "key3", &dest, &want3).unwrap());
        assert_eq!(fs::read(&out_dst).unwrap(), b"artifact-v3");

        let _ = fs::remove_dir_all(&dir);
    }
}

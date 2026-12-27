//! Read-only probe spawns, which bypass the write-ahead barrier, plus the
//! `cargo` shim pass-through exec and binary identity check.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{self, Read},
    path::{Component, Path, PathBuf},
    process::{Command, Output},
};

/// Prefix of the 31-byte static binary marker embedded in `xqua` binaries.
/// Kept split from [`XQUA_SHIM_MARKER_SUFFIX`] so libraries linking `xqua-os`
/// (including unit test binaries) do not embed the full sentinel in `.rodata`.
pub const XQUA_SHIM_MARKER_PREFIX: &[u8] = b"XQUA_MULTICALL_";

/// Suffix of the 31-byte static binary marker embedded in `xqua` binaries.
pub const XQUA_SHIM_MARKER_SUFFIX: &[u8] = b"SHIM_V1_SENTINEL";

/// Run a read-only probe (`rustc --print`, `cc --version`, `rustup which`)
/// and collect its output. A probe changes nothing a crash could lose, so it
/// is exempt from the write-ahead barrier; anything that builds, writes, or
/// links goes through the scheduler instead.
pub fn spawn_probe(command: &mut Command) -> io::Result<Output> {
    #[cfg(windows)]
    {
        use std::process::Stdio;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = crate::sys::spawn_serialized(command)?;
        child.wait_with_output()
    }
    #[cfg(not(windows))]
    {
        command.output()
    }
}

/// The user's list of extra toolchain directories xqua may probe, separated
/// like `PATH`.
pub const TRUSTED_TOOLCHAINS_ENV: &str = "XQUA_TRUSTED_TOOLCHAINS";

/// The directory to run a toolchain at `dir` from, or `None` when only a
/// repository vouches for it.
///
/// Probes run outside the sandbox, so a toolchain is trusted only when it is
/// installed in the xqua or rustup home, or when the user listed it (or a
/// parent) in [`TRUSTED_TOOLCHAINS_ENV`]. Outside those homes the symlink-free
/// path is returned, so a link swapped after the check has no effect.
pub fn trusted_toolchain_dir(dir: &Path) -> Option<PathBuf> {
    let user_home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    let install_dir = |var: &str, default: &str| {
        std::env::var_os(var)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| user_home.as_ref().map(|home| Path::new(home).join(default)))
            .map(|home| home.join("toolchains"))
    };
    let installed = [
        install_dir("XQUA_HOME", ".xqua"),
        install_dir("RUSTUP_HOME", ".rustup"),
    ];
    let listed = std::env::var_os(TRUSTED_TOOLCHAINS_ENV).unwrap_or_default();
    trusted_under(
        dir,
        &installed.into_iter().flatten().collect::<Vec<_>>(),
        &std::env::split_paths(&listed).collect::<Vec<_>>(),
    )
}

fn trusted_under(dir: &Path, installed: &[PathBuf], listed: &[PathBuf]) -> Option<PathBuf> {
    // `rustup toolchain link` puts a symlink in the rustup home. The user made
    // that link, so being named below the home is enough.
    let plain = !dir.components().any(|c| c == Component::ParentDir);
    if plain
        && installed
            .iter()
            .any(|root| root.is_absolute() && dir != root && dir.starts_with(root))
    {
        return Some(dir.to_path_buf());
    }
    let canonical = |path: &Path| {
        std::fs::canonicalize(path)
            .ok()
            .map(crate::simplify_windows_verbatim)
    };
    let real = canonical(dir)?;
    let below =
        |root: &PathBuf| root.is_absolute() && canonical(root).is_some_and(|r| real.starts_with(r));
    installed.iter().chain(listed).any(below).then_some(real)
}

/// Replace the current process on Unix (`exec`) or run inheriting all stdio
/// handles on Windows, forwarding `XQUA_SHIM_BYPASS=1` and incremented
/// `XQUA_SHIM_DEPTH`, and `extra_env`. Used strictly by the `cargo` shim fallback path.
pub fn exec_passthrough(
    program: &Path,
    argv: &[OsString],
    next_depth: u32,
    extra_env: &BTreeMap<String, String>,
) -> io::Error {
    let Some((_, rest)) = argv.split_first() else {
        return io::Error::new(io::ErrorKind::InvalidInput, "empty argv");
    };
    let mut cmd = Command::new(program);
    cmd.args(rest)
        .envs(extra_env)
        .env("XQUA_SHIM_BYPASS", "1")
        .env("XQUA_SHIM_DEPTH", next_depth.to_string());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.arg0(program);
        cmd.exec()
    }
    #[cfg(not(unix))]
    {
        use std::process::Stdio;
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        #[cfg(windows)]
        let child = crate::sys::spawn_serialized(&mut cmd);
        #[cfg(not(windows))]
        let child = cmd.spawn();
        match child {
            Ok(mut child) => match child.wait() {
                Ok(status) => std::process::exit(status.code().unwrap_or(1)),
                Err(err) => err,
            },
            Err(err) => err,
        }
    }
}

/// True when `candidate` is this `xqua` binary (via canonicalized path or
/// `(dev, ino)` match against `current_exe()`) or another `xqua` binary copy
/// containing the static 31-byte `XQUA_MULTICALL_SHIM_V1_SENTINEL` marker.
pub fn is_xqua_shim_binary(candidate: &Path) -> bool {
    if let Ok(exe) = std::env::current_exe() {
        let exe_canon =
            crate::simplify_windows_verbatim(std::fs::canonicalize(&exe).unwrap_or(exe));
        let cand_canon = std::fs::canonicalize(candidate)
            .ok()
            .map(crate::simplify_windows_verbatim);
        if cand_canon.as_ref() == Some(&exe_canon) {
            return true;
        }
        if let Ok(Some(exe_stat)) = crate::file_stat(&exe_canon)
            && (exe_stat.dev != 0 || exe_stat.ino != 0)
        {
            let cand_target = cand_canon.as_deref().unwrap_or(candidate);
            if let Ok(Some(cand_stat)) = crate::file_stat(cand_target)
                && !cand_stat.is_dir
                && cand_stat.dev == exe_stat.dev
                && cand_stat.ino == exe_stat.ino
            {
                return true;
            }
        }
    }
    binary_contains_shim_marker(candidate)
}

fn binary_contains_shim_marker(candidate: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(candidate) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(mut file) = std::fs::File::open(candidate) else {
        return false;
    };
    let marker_len = XQUA_SHIM_MARKER_PREFIX.len() + XQUA_SHIM_MARKER_SUFFIX.len();
    let mut marker = Vec::with_capacity(marker_len);
    marker.extend_from_slice(std::hint::black_box(XQUA_SHIM_MARKER_PREFIX));
    marker.extend_from_slice(std::hint::black_box(XQUA_SHIM_MARKER_SUFFIX));

    const CHUNK_BYTES: usize = 64 * 1024;
    let overlap = marker_len - 1;
    let mut buf = vec![0u8; overlap + CHUNK_BYTES];
    let mut carry = 0usize;
    loop {
        let read_bytes = match file.read(&mut buf[carry..]) {
            Ok(0) => return false,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        };
        let valid = carry + read_bytes;
        if buf[..valid]
            .windows(marker_len)
            .any(|window| window == marker.as_slice())
        {
            return true;
        }
        carry = valid.min(overlap);
        buf.copy_within(valid - carry..valid, 0);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::OsString,
        io,
        path::{Path, PathBuf},
    };

    use super::{
        XQUA_SHIM_MARKER_PREFIX, XQUA_SHIM_MARKER_SUFFIX, exec_passthrough, is_xqua_shim_binary,
        trusted_under,
    };

    #[test]
    fn test_is_xqua_shim_binary_identity_and_marker() {
        let exe = std::env::current_exe().expect("current_exe");
        assert!(is_xqua_shim_binary(&exe));

        let dir = xqua_test_support::scratch("shim-identity");
        assert!(!is_xqua_shim_binary(&dir));
        assert!(!is_xqua_shim_binary(&dir.join("missing")));

        let hardlink = dir.join("cargo-hardlink");
        if std::fs::hard_link(&exe, &hardlink).is_ok() {
            assert!(is_xqua_shim_binary(&hardlink));
        }

        #[cfg(unix)]
        {
            let symlink = dir.join("cargo-symlink");
            std::os::unix::fs::symlink(&exe, &symlink).expect("symlink");
            assert!(is_xqua_shim_binary(&symlink));
        }

        // Marker spanning the 64 KiB chunk boundary must still be detected.
        let copy_shim = dir.join("cargo-copy-boundary");
        let mut payload = vec![0x7fu8; 64 * 1024 + 512];
        let offset = 64 * 1024 - 10;
        let prefix_len = XQUA_SHIM_MARKER_PREFIX.len();
        payload[offset..offset + prefix_len].copy_from_slice(XQUA_SHIM_MARKER_PREFIX);
        payload[offset + prefix_len..offset + prefix_len + XQUA_SHIM_MARKER_SUFFIX.len()]
            .copy_from_slice(XQUA_SHIM_MARKER_SUFFIX);
        std::fs::write(&copy_shim, &payload).expect("write marker copy");
        assert!(is_xqua_shim_binary(&copy_shim));

        let non_shim = dir.join("real-cargo");
        let mut partial = vec![0x20u8; 256];
        partial[10..10 + prefix_len].copy_from_slice(XQUA_SHIM_MARKER_PREFIX);
        partial[80..80 + XQUA_SHIM_MARKER_SUFFIX.len()].copy_from_slice(XQUA_SHIM_MARKER_SUFFIX);
        std::fs::write(&non_shim, &partial).expect("write non-shim");
        assert!(!is_xqua_shim_binary(&non_shim));
    }

    #[test]
    fn test_trusted_toolchain_dir_rules() {
        let dir = xqua_test_support::scratch("trusted-toolchain");
        let dir = crate::simplify_windows_verbatim(std::fs::canonicalize(dir).expect("canonical"));
        let installed = dir.join("rustup/toolchains");
        let repo = dir.join("repo/tc");
        for path in [&installed.join("stable"), &repo, &dir.join("repo/tc-evil")] {
            std::fs::create_dir_all(path).expect("dir");
        }
        let roots = [installed.clone()];
        let ok = |path: &Path, listed: &[PathBuf]| trusted_under(path, &roots, listed);
        let stable = installed.join("stable");
        assert_eq!(ok(&stable, &[]), Some(stable.clone()));
        assert_eq!(ok(&repo, &[]), None);
        assert_eq!(ok(&installed.join("../../repo/tc"), &[]), None);
        assert_eq!(ok(&installed.join("missing/../../../repo/tc"), &[]), None);
        // An empty or relative entry must not trust the current directory.
        assert_eq!(ok(&repo, &[PathBuf::new(), PathBuf::from(".")]), None);
        assert_eq!(ok(&repo, std::slice::from_ref(&repo)), Some(repo.clone()));
        assert_eq!(ok(&repo, &[dir.join("repo")]), Some(repo.clone()));
        assert_eq!(
            ok(&dir.join("repo/tc-evil"), std::slice::from_ref(&repo)),
            None
        );
        #[cfg(unix)]
        {
            let linked = installed.join("linked");
            std::os::unix::fs::symlink(&repo, &linked).expect("link");
            assert_eq!(ok(&linked, &[]), Some(linked.clone()));
            // A repository link into the rustup home runs the real target.
            let inward = dir.join("repo/inward");
            std::os::unix::fs::symlink(&stable, &inward).expect("link");
            assert_eq!(ok(&inward, &[]), Some(stable));
        }
    }

    #[test]
    fn test_exec_passthrough_error_paths() {
        let err = exec_passthrough(Path::new("/bin/true"), &[], 1, &Default::default());
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let missing = xqua_test_support::scratch("exec-missing").join("no-such-cargo");
        let err = exec_passthrough(&missing, &[OsString::from("cargo")], 2, &Default::default());
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}

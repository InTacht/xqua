//! Keeps the access secrets of an xqua home away from sandboxed processes.
//!
//! The daemons of a home serve whoever can read a secret file in it, and no
//! sandbox policy grants those files on purpose. A policy can still cover them,
//! for example when the xqua home lies inside the workspace, and Landlock cannot
//! exclude a file below a granted directory. A secret file with a second hard link
//! also counts as readable, because no policy says where the other name is. Such
//! a home is closed before the process starts: the secret files are emptied and
//! deleted, and a marker stops daemons from creating new ones.
//!
//! `ceiling: a link or copy that a process outside the sandbox makes after this
//! check is not seen before the next sandboxed process starts, revisit: when
//! secrets no longer lie in files`.
//!
//! `ceiling: a policy that lets a process write the home itself also lets it
//! delete the marker or edit config.toml, revisit: when a home inside a writable
//! path is refused`.

use std::{
    collections::BTreeSet,
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
};

/// Name of the scheduler daemon's secret below `run/`.
pub const DAEMON_SECRET: &str = "xquad.secret";
/// Name of the bridge daemon's state, which holds its nonce, below `run/`.
pub const BRIDGE_STATE: &str = "bridge.state.json";

/// Every secret file of a home: its directory and its name, where `*` stands for
/// any text. The last kind is a bridge client's cache of a bridge's nonce.
pub(crate) const SECRET_FILES: [(&str, &str); 3] = [
    ("run", DAEMON_SECRET),
    ("run", BRIDGE_STATE),
    ("state", "bridge-*.json"),
];

/// Fields of the bridge daemon's state and of a client's cache, sorted.
const BRIDGE_STATE_FIELDS: [&str; 5] = ["daemon_version", "nonce", "pid", "port", "v"];
const BRIDGE_CACHE_FIELDS: [&str; 8] = [
    "daemon_version",
    "distro",
    "nonce",
    "pid",
    "port",
    "target",
    "v",
    "vm_id",
];
/// More than any secret file holds.
const MAX_SECRET_LEN: u64 = 4096;

const MARKER: &str = "sandbox-readable";
const MARKER_TEXT: &[u8] =
    b"A sandboxed process was allowed to read this xqua home, so daemons stay off.\n\
Move the xqua home out of the workspace, delete other hard links to its secret\n\
files in run/ and state/, then delete this file.\n";

static HOMES: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// Path below a home of the bridge client's cache for the bridge `target`.
pub fn bridge_cache_path(target: &str) -> PathBuf {
    let [.., (dir, name)] = SECRET_FILES;
    Path::new(dir).join(name.replace('*', target))
}

/// Protect the home at `root` in every sandbox this process prepares. A home
/// with linked secrets is closed now, before a workspace file that is such a link
/// is stored as an input. An error is ignored here: the same check runs again
/// before a sandboxed process starts and then stops it.
pub fn protect_home(root: &Path) {
    HOMES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(root.to_path_buf());
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let _ = close_if_covered(root, &|_| false);
}

/// Whether a sandboxed process was allowed to read the home at `root`. Daemons
/// must check this after they create a secret and before they serve.
pub fn home_exposed(root: &Path) -> bool {
    !matches!(
        std::fs::symlink_metadata(root.join("run").join(MARKER)),
        Err(error) if error.kind() == io::ErrorKind::NotFound
    )
}

/// Create `path` for this user only. It must not exist, and a link at `path` is
/// not followed.
pub fn create_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)?.write_all(bytes)
}

/// Delete the secret file at `path`. If it holds a secret, empty it first, so that
/// no other hard link keeps the secret. Any other file can be a user's own, so
/// only this name of it goes away and its content stays. A symbolic link is
/// deleted and its target stays as it is.
pub fn erase_private_file(path: &Path) -> io::Result<()> {
    let erase = || {
        let found = std::fs::symlink_metadata(path)?;
        if found.is_file() {
            let mut options = std::fs::OpenOptions::new();
            options.read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            match options.open(path) {
                Ok(mut file) => {
                    if holds_secret(&mut file, path)? {
                        file.set_len(0)?;
                    }
                }
                Err(error) if is_private(&found) => return Err(error),
                Err(_) => {}
            }
        }
        std::fs::remove_file(path)
    };
    match erase() {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Whether the open `file` is what xqua writes at `path`. A file that is empty or
/// not written to its end holds no usable secret.
fn holds_secret(file: &mut std::fs::File, path: &Path) -> io::Result<bool> {
    let meta = file.metadata()?;
    if !is_private(&meta) || meta.len() > MAX_SECRET_LEN {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    file.take(MAX_SECRET_LEN).read_to_end(&mut bytes)?;
    Ok(std::str::from_utf8(&bytes).is_ok_and(|text| {
        if path.ends_with(DAEMON_SECRET) {
            is_secret_hex(text)
        } else {
            is_bridge_record(text)
        }
    }))
}

/// Whether this is a regular file that, on Unix, only this user may use.
fn is_private(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `geteuid` has no preconditions and cannot fail.
        #[allow(unsafe_code)]
        let user = unsafe { libc::geteuid() };
        if meta.uid() != user || meta.mode() & 0o7777 != 0o600 {
            return false;
        }
    }
    meta.is_file()
}

/// The daemon secret and the bridge nonces are 32 bytes in lowercase hex.
fn is_secret_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether `text` is one line of compact JSON with exactly the fields of the
/// bridge daemon's state or of a client's cache, in any order.
fn is_bridge_record(text: &str) -> bool {
    let Some(mut fields) = json_fields(text) else {
        return false;
    };
    fields.sort_unstable();
    let names: Vec<_> = fields.iter().map(|(name, _)| *name).collect();
    (names == BRIDGE_STATE_FIELDS || names == BRIDGE_CACHE_FIELDS)
        && fields.iter().all(|(name, value)| match *name {
            "v" => *value == "1",
            "port" | "pid" => value.parse::<u32>().is_ok(),
            "nonce" => unquote(value).is_some_and(is_secret_hex),
            "distro" if *value == "null" => true,
            _ => unquote(value).is_some(),
        })
}

/// The names and raw values of a flat JSON object without spaces, which ends
/// with a newline. This crate has no JSON dependency.
fn json_fields(text: &str) -> Option<Vec<(&str, &str)>> {
    let mut rest = text.strip_prefix('{')?.strip_suffix("}\n")?;
    let mut fields = Vec::new();
    loop {
        let (name, after) = json_scalar(rest)?;
        let (value, after) = json_scalar(after.strip_prefix(':')?)?;
        fields.push((unquote(name)?, value));
        if after.is_empty() {
            return Some(fields);
        }
        rest = after.strip_prefix(',')?;
    }
}

/// Split `text` after the string, number, or word at its start.
fn json_scalar(text: &str) -> Option<(&str, &str)> {
    let end = if let Some(string) = text.strip_prefix('"') {
        let mut escaped = false;
        let close = string.find(|c| {
            let close = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            close
        })?;
        close + 2
    } else {
        text.find([':', ',']).unwrap_or(text.len())
    };
    Some(text.split_at(end))
}

fn unquote(text: &str) -> Option<&str> {
    text.strip_prefix('"')?.strip_suffix('"')
}

/// Close every protected home for which `covered` returns true for one of its
/// secret directories or files, or whose secret files have another hard link.
/// Call it before the sandboxed process starts.
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub(crate) fn close_covered_homes(covered: impl Fn(&Path) -> bool) -> io::Result<()> {
    let homes = HOMES.lock().unwrap_or_else(PoisonError::into_inner).clone();
    homes
        .iter()
        .try_for_each(|home| close_if_covered(home, &covered))
}

#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
fn close_if_covered(home: &Path, covered: &dyn Fn(&Path) -> bool) -> io::Result<()> {
    // What this user cannot list, the process cannot read either.
    // ceiling: a home that is created while the process runs is not closed,
    // revisit: when daemons can see the policies of running processes.
    if let Err(error) = std::fs::read_dir(home)
        && matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
        )
    {
        return Ok(());
    }
    let secrets = secret_files(home)?;
    let dirs = [home.join("run"), home.join("state")];
    let linked = |path: &PathBuf| !matches!(crate::file_nlink(path), Ok(None | Some(1)));
    if dirs.iter().chain(&secrets).any(|path| covered(path)) || secrets.iter().any(linked) {
        close(home, &secrets)?;
    }
    Ok(())
}

fn close(home: &Path, secrets: &[PathBuf]) -> io::Result<()> {
    let run = home.join("run");
    std::fs::create_dir_all(&run)?;
    // The marker comes first: a daemon that starts now sees it after writing its
    // secret, and an older secret is deleted below.
    match create_private_file(&run.join(MARKER), MARKER_TEXT) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    for secret in secrets {
        erase_private_file(secret)?;
    }
    Ok(())
}

/// The paths of [`SECRET_FILES`] in `home`. A name with a `*` gives the files
/// that exist.
fn secret_files(home: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for (dir, name) in SECRET_FILES {
        let dir = home.join(dir);
        let Some((start, end)) = name.split_once('*') else {
            files.push(dir.join(name));
            continue;
        };
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(start) && name.ends_with(end) {
                files.push(entry.path());
            }
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn state(nonce: &str) -> String {
        format!(
            "{{\"daemon_version\":\"0.1.0\",\"nonce\":\"{nonce}\",\"pid\":7,\"port\":9,\"v\":1}}\n"
        )
    }

    fn cache(distro: &str) -> String {
        format!(
            "{{\"v\":1,\"target\":\"wsl\",\"distro\":{distro},\"vm_id\":\"a-b\",\"port\":9,\"pid\":7,\"daemon_version\":\"0.1.0\",\"nonce\":\"{NONCE}\"}}\n"
        )
    }

    #[cfg_attr(not(unix), allow(unused_variables))]
    fn set_mode(path: &Path, mode: u32) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("mode");
        }
    }

    /// Erase a file `name` with a second link and return what the link holds.
    fn erase_linked(name: &str, bytes: &[u8], mode: u32) -> Vec<u8> {
        let dir = xqua_test_support::scratch("erase-private");
        std::fs::create_dir_all(&dir).expect("dir");
        let (secret, other) = (dir.join(name), dir.join("other"));
        create_private_file(&secret, bytes).expect("secret");
        std::fs::hard_link(&secret, &other).expect("link");
        set_mode(&other, mode);
        erase_private_file(&secret).expect("erase");
        erase_private_file(&secret).expect("a missing file is fine");
        assert!(std::fs::symlink_metadata(&secret).is_err(), "{name}");
        set_mode(&other, 0o600);
        std::fs::read(&other).expect("other")
    }

    #[test]
    fn test_erased_secret_is_gone_from_every_link() {
        for (name, text) in [
            (DAEMON_SECRET, NONCE.to_string()),
            (BRIDGE_STATE, state(NONCE)),
            ("bridge-windows.json", cache("null")),
            ("bridge-wsl-0a.json", cache(r#""a \"b\",:\\""#)),
        ] {
            assert_eq!(erase_linked(name, text.as_bytes(), 0o600), b"", "{text}");
        }
    }

    #[test]
    fn test_erase_keeps_the_content_of_other_files() {
        let long = "0".repeat(MAX_SECRET_LEN as usize + 1);
        let extra = state(NONCE).replace("\"v\"", "\"mine\":1,\"v\"");
        for (name, text) in [
            (DAEMON_SECRET, "my notes\n".to_string()),
            (DAEMON_SECRET, format!("{NONCE}\n")),
            (DAEMON_SECRET, NONCE.to_uppercase()),
            (DAEMON_SECRET, NONCE[1..].to_string()),
            (DAEMON_SECRET, state(NONCE)),
            (DAEMON_SECRET, long),
            (BRIDGE_STATE, NONCE.to_string()),
            (BRIDGE_STATE, "{}\n".to_string()),
            (BRIDGE_STATE, state("mine")),
            (BRIDGE_STATE, format!("{}more", state(NONCE))),
            (BRIDGE_STATE, extra),
            ("bridge-windows.json", cache("[1]")),
        ] {
            assert_eq!(
                erase_linked(name, text.as_bytes(), 0o600),
                text.as_bytes(),
                "{name}: {text}"
            );
        }
        let bytes = [0xff; 64];
        assert_eq!(erase_linked(DAEMON_SECRET, &bytes, 0o600), bytes);
        #[cfg(unix)]
        for mode in [0o400, 0o444, 0o644, 0o700] {
            let kept = erase_linked(DAEMON_SECRET, NONCE.as_bytes(), mode);
            assert_eq!(kept, NONCE.as_bytes(), "{mode:o}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_erase_does_not_follow_a_symbolic_link() {
        let dir = xqua_test_support::scratch("erase-symlink");
        std::fs::create_dir_all(&dir).expect("dir");
        let (secret, other) = (dir.join(DAEMON_SECRET), dir.join("other"));
        create_private_file(&other, NONCE.as_bytes()).expect("target");
        std::os::unix::fs::symlink(&other, &secret).expect("symlink");
        erase_private_file(&secret).expect("erase link");
        assert!(std::fs::symlink_metadata(&secret).is_err());
        assert_eq!(std::fs::read(&other).expect("other"), NONCE.as_bytes());
    }
}

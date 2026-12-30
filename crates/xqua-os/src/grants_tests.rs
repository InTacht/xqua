use std::collections::BTreeMap;

use GrantAccess::{ReadOnly, ReadWrite};

use super::*;
use crate::RealFs;

/// A user home, a workspace, an xqua home, and a directory `data` outside them.
struct Fixture {
    dir: PathBuf,
    home: PathBuf,
    env: BTreeMap<String, String>,
    path_dirs: Vec<PathBuf>,
    git_dirs: Vec<PathBuf>,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let dir = xqua_test_support::scratch(tag);
        let dir = RealFs.canonicalize(&dir).unwrap();
        for name in ["user", "ws", "xq", "data/sub"] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
        }
        Self {
            home: dir.join("user"),
            dir,
            env: BTreeMap::new(),
            path_dirs: Vec::new(),
            git_dirs: Vec::new(),
        }
    }

    fn mkdir(&self, rel: &str) -> PathBuf {
        let dir = self.dir.join(rel);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(&self, rel: &str) -> PathBuf {
        let file = self.dir.join(rel);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"x").unwrap();
        file
    }

    fn with_context<T>(&self, run: impl FnOnce(&GrantContext<'_>) -> T) -> T {
        let env = |name: &str| self.env.get(name).map(OsString::from);
        run(&GrantContext {
            tilde_home: Some(&self.home),
            user_homes: std::slice::from_ref(&self.home),
            xqua_homes: &[self.dir.join("xq"), self.home.join(".xqua")],
            workspace_roots: &[self.dir.join("ws")],
            git_common_dirs: &self.git_dirs,
            path_dirs: &self.path_dirs,
            env: &env,
        })
    }

    fn resolve(&self, specs: &[(GrantAccess, &str)]) -> Result<PathGrants> {
        let specs = specs
            .iter()
            .map(|(access, text)| GrantSpec::parse(*access, text))
            .collect::<Result<Vec<_>>>()?;
        self.with_context(|ctx| PathGrants::resolve_with(&RealFs, &specs, ctx, false))
            .map(|grants| grants.expect("specs are not empty"))
    }

    /// The code of the refusal, or `ok`.
    fn code(&self, access: GrantAccess, path: impl AsRef<Path>) -> String {
        let text = path.as_ref().to_str().unwrap();
        self.resolve(&[(access, text)])
            .map_or_else(|error| error.code, |_| "ok".to_string())
    }

    fn assert_both(&self, path: impl AsRef<Path>, code: &str) {
        for access in [ReadOnly, ReadWrite] {
            let path = path.as_ref();
            assert_eq!(self.code(access, path), code, "{access:?} {path:?}");
        }
    }
}

#[test]
fn grant_spec_rejects_bad_syntax() {
    for text in [
        "",
        ".",
        "a",
        "a/b",
        "./a",
        "/a/../b",
        "/a/./b",
        "/a/..",
        "/a\nb",
        "/a\0b",
        "/a/*",
        "/a?",
        "/a[b]",
        "/{{dir}}/a",
        "~",
        "~user/a",
        "$",
        "$a/b",
        "${A/b",
        "${A}x/b",
        "$A$B/c",
        "$1A/b",
        "C:x",
        "%HOME%/a",
        "\\\\host\\share",
    ] {
        let error = GrantSpec::parse(ReadOnly, text).unwrap_err();
        assert_eq!(error.code, "grant.bad_syntax", "{text:?}");
    }
    for text in [
        "/a/b", "~/a", "$A_1/b", "${A}/b", "$A", "C:\\a", "c:/a", "/a/$b", "/a b/..c",
    ] {
        assert_eq!(GrantSpec::parse(ReadOnly, text).unwrap().declared(), text);
    }

    let fx = Fixture::new("grant-syntax");
    fx.assert_both(fx.dir.join("data"), "ok");
    let foreign: &[&str] = if cfg!(windows) {
        &[
            "/a/b",
            "//host/share",
            "C:\\x:ads",
            "C:\\a\\x:ads",
            "\\\\?\\C:\\a",
            "\\\\.\\C:\\a",
            "~/a:ads",
        ]
    } else {
        &["C:\\a", "C:/a", "/a\\b", "~/a\\b"]
    };
    for text in foreign {
        fx.assert_both(text, "grant.bad_syntax");
    }
    let many: Vec<(GrantAccess, &str)> = vec![(ReadOnly, "/a/b"); MAX_GRANTS + 1];
    assert_eq!(fx.resolve(&many).unwrap_err().code, "grant.bad_syntax");
}

#[test]
fn grant_expands_home_and_var_only_at_start() {
    let mut fx = Fixture::new("grant-expand");
    // The report uses the separators of the host.
    let inside: PathBuf = fx.mkdir("user/.cache/tool").components().collect();
    let grants = fx.resolve(&[(ReadOnly, "~/.cache/tool")]).unwrap();
    assert_eq!(
        grants.report(),
        [(
            ReadOnly,
            "~/.cache/tool".to_string(),
            inside.to_str().unwrap().to_string()
        )]
    );

    fx.env.insert(
        "DATA".into(),
        fx.dir.join("data").to_str().unwrap().to_string(),
    );
    fx.env.insert("EMPTY".into(), String::new());
    fx.env.insert("NESTED".into(), "$DATA".into());
    fx.env.insert("TILDE".into(), "~/.cache/tool".into());
    let up = format!("{}/data/../data", fx.dir.display());
    fx.env.insert("UP".into(), up);
    for (text, code) in [
        ("$DATA", "ok"),
        ("$DATA/sub", "ok"),
        ("${DATA}/sub", "ok"),
        ("$NOT_SET/sub", "grant.unset_var"),
        ("$EMPTY/sub", "grant.unset_var"),
        ("$NESTED/sub", "grant.bad_syntax"),
        ("$TILDE", "grant.bad_syntax"),
        ("$UP/sub", "grant.bad_syntax"),
    ] {
        fx.assert_both(text, code);
    }
    let literal = fx.mkdir("data/$DATA");
    fx.assert_both(literal, "ok");

    let spec = [GrantSpec::parse(ReadOnly, "~/.cache/tool").unwrap()];
    let error = fx
        .with_context(|ctx| {
            let ctx = GrantContext {
                tilde_home: None,
                ..*ctx
            };
            PathGrants::resolve_with(&RealFs, &spec, &ctx, false)
        })
        .unwrap_err();
    assert_eq!(error.code, "grant.home_unset");
}

#[test]
fn grant_rejects_missing_socket_fifo_and_hardlinked_file() {
    let fx = Fixture::new("grant-kind");
    let file = fx.write("data/file");
    fx.assert_both(&file, "ok");
    fx.assert_both(fx.dir.join("data/none"), "grant.missing");
    fx.assert_both(file.join("below"), "grant.missing");
    std::fs::hard_link(&file, fx.dir.join("data/second")).unwrap();
    fx.assert_both(&file, "grant.hard_link");
    #[cfg(unix)]
    {
        let fifo = fx.dir.join("data/fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        fx.assert_both(&fifo, "grant.bad_kind");
        // A socket path has a length limit, so bind it from its own directory name.
        let socket = fx.dir.join("data/s");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        fx.assert_both(&socket, "grant.bad_kind");
    }
}

#[cfg(unix)]
#[test]
fn grant_rejects_final_and_intermediate_symlink() {
    let fx = Fixture::new("grant-link");
    let link = fx.dir.join("link");
    std::os::unix::fs::symlink(fx.dir.join("data"), &link).unwrap();
    fx.assert_both(&link, "grant.symlink");
    fx.assert_both(link.join("sub"), "grant.symlink");
    let text = link.join("sub");
    let error = fx
        .resolve(&[(ReadOnly, text.to_str().unwrap())])
        .unwrap_err();
    let real = fx.dir.join("data/sub");
    assert!(error.message.contains(real.to_str().unwrap()), "{error}");
    // No hint at a path that would be refused as well.
    std::os::unix::fs::symlink(fx.mkdir("user/.ssh"), fx.dir.join("keys")).unwrap();
    let keys = fx.dir.join("keys");
    let error = fx
        .resolve(&[(ReadOnly, keys.to_str().unwrap())])
        .unwrap_err();
    assert_eq!(error.code, "grant.symlink");
    assert!(!error.message.contains("real path"), "{error}");
    fx.assert_both(real, "ok");
}

#[test]
fn grant_rejects_junction() {
    let fx = Fixture::new("grant-junction");
    let link = fx.dir.join("link");
    // Windows without the right to make links cannot run this case.
    let made = RealFs.create_dir_link(&fx.dir.join("data"), &link);
    if cfg!(windows) && made.is_err() {
        return;
    }
    made.unwrap();
    fx.assert_both(&link, "grant.symlink");
    fx.assert_both(link.join("sub"), "grant.symlink");
}

#[test]
fn grant_rejects_xqua_home_self_ancestor_descendant() {
    let fx = Fixture::new("grant-xqua-home");
    fx.mkdir("outer/xq/cas");
    fx.mkdir("user/.xqua/cas");
    let homes = [fx.dir.join("outer/xq"), fx.home.join(".xqua")];
    let code = |path: PathBuf| {
        let spec = [GrantSpec::parse(ReadOnly, path.to_str().unwrap()).unwrap()];
        fx.with_context(|ctx| {
            let ctx = GrantContext {
                xqua_homes: &homes,
                ..*ctx
            };
            PathGrants::resolve_with(&RealFs, &spec, &ctx, false)
        })
        .map_or_else(|error| error.code, |_| "ok".to_string())
    };
    for rel in [
        "outer",
        "outer/xq",
        "outer/xq/cas",
        "user/.xqua",
        "user/.xqua/cas",
    ] {
        assert_eq!(code(fx.dir.join(rel)), "grant.xqua_home", "{rel}");
    }
    assert_eq!(code(fx.dir.join("data")), "ok");
}

#[test]
fn grant_rejects_foreign_xqua_home() {
    let fx = Fixture::new("grant-foreign-home");
    let version = fx.write("other/xq/version");
    std::fs::write(&version, "2\n").unwrap();
    fx.assert_both(fx.dir.join("other/xq"), "ok");
    fx.write("other/xq/config.toml");
    // A project can have the same files.
    for text in ["1.4.0\n", "", "x"] {
        std::fs::write(&version, text).unwrap();
        fx.assert_both(fx.dir.join("other"), "ok");
        fx.assert_both(fx.dir.join("other/xq"), "ok");
    }
    std::fs::write(&version, "2\n").unwrap();
    fx.mkdir("other/xq/cas/blobs");
    for rel in ["other", "other/xq", "other/xq/cas/blobs"] {
        fx.assert_both(fx.dir.join(rel), "grant.xqua_home");
    }
}

/// Needs a user other than root, for whom the permissions count.
#[cfg(unix)]
#[test]
fn unreadable_directories_block_only_when_they_are_the_users() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::new("grant-unreadable");
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
    };
    let closed = fx.mkdir("data/closed");
    mode(&closed, 0o000);
    if std::fs::read_dir(&closed).is_ok() {
        return;
    }
    fx.assert_both(fx.dir.join("data"), "grant.unverifiable");
    mode(&closed, 0o700);
    std::fs::write(closed.join("config.toml"), "").unwrap();
    std::fs::write(closed.join("version"), "2").unwrap();
    mode(&closed.join("version"), 0o000);
    fx.assert_both(fx.dir.join("data"), "grant.unverifiable");
    fx.assert_both(&closed, "grant.unverifiable");

    // Directories of root that hold one which only root can open. Other rules can
    // refuse them, for example because of a mount.
    let closed = |dir: &&str| {
        std::fs::read_dir(dir).is_ok_and(|entries| {
            entries.flatten().any(|entry| {
                entry.path().is_dir()
                    && std::fs::symlink_metadata(entry.path().join("version"))
                        .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
            })
        })
    };
    let mut granted = 0;
    for dir in ["/etc/ssl", "/etc/cups", "/var/lib", "/var/log"]
        .iter()
        .filter(|dir| closed(dir))
    {
        let code = fx.code(ReadOnly, dir);
        assert_ne!(code, "grant.unverifiable", "{dir}");
        granted += usize::from(code == "ok");
    }
    if granted == 0 {
        eprintln!("not checked: this system has no closed directory of another user");
    }
}

#[test]
fn root_directory_of_a_root_user_is_a_home() {
    let user = PathBuf::from("/home/u");
    let root = PathBuf::from("/root");
    let plain = system_paths(std::slice::from_ref(&user));
    let as_root = system_paths(&[user, root.clone()]);
    let dropped: Vec<_> = plain.iter().filter(|dir| !as_root.contains(dir)).collect();
    if cfg!(windows) {
        assert!(dropped.is_empty());
    } else {
        assert_eq!(dropped, [&root]);
    }
    // Another home never opens a system location.
    assert_eq!(system_paths(&[PathBuf::from("/dev")]), plain);
}

#[test]
fn private_counts_as_the_root_on_macos() {
    let top = |path: &str, macos| {
        let names: Vec<String> = path.split_terminator('/').map(str::to_string).collect();
        is_top_level(&names, macos)
    };
    for path in ["", "private", "private/tmp", "Private/var", "opt"] {
        assert!(top(path, true), "{path}");
    }
    for path in ["private/tmp/x", "opt/sdk"] {
        assert!(!top(path, true), "{path}");
    }
    assert!(!top("private/tmp", false));
    let fx = Fixture::new("grant-private");
    if cfg!(target_os = "macos") {
        fx.assert_both("/private/tmp", "grant.too_broad");
        fx.assert_both("/tmp", "grant.symlink");
    }
    drop(fx);
}

#[test]
fn grant_rejects_root_home_and_single_component() {
    let fx = Fixture::new("grant-broad");
    let broad: &[&str] = if cfg!(windows) {
        &["C:\\", "C:\\Users", "C:/Windows"]
    } else {
        &["/", "/tmp", "/usr", "/home"]
    };
    for text in broad {
        for access in [ReadOnly, ReadWrite] {
            // Some systems have links or nothing there.
            let code = fx.code(access, text);
            assert!(
                ["grant.too_broad", "grant.symlink", "grant.missing"].contains(&code.as_str()),
                "{text}: {code}"
            );
        }
    }
    assert_eq!(fx.code(ReadOnly, broad[0]), "grant.too_broad");
    fx.assert_both(&fx.home, "grant.too_broad");
    fx.assert_both(&fx.dir, "grant.too_broad");
    fx.assert_both(fx.mkdir("user/sdk"), "ok");
}

#[test]
fn grant_home_default_deny() {
    let fx = Fixture::new("grant-home");
    for rel in [
        ".newtool",
        ".streamlit",
        ".local/share/keyring",
        ".local/share/Keyrings",
        ".local/share",
        ".local/lib/python3",
        ".cache",
        ".cache/google-chrome",
        ".cache/BRAVEsoftware",
        ".cargo",
        ".cargo/bin",
        ".rustup",
        ".nvm",
        "Library/Keychains",
        "AppData/Roaming/x",
        "snap/firefox",
    ] {
        fx.assert_both(fx.mkdir(&format!("user/{rel}")), "grant.credentials");
    }
    for rel in [
        ".newtool.json",
        ".nvm/nvm.sh",
        ".bash_aliases",
        ".vimrc",
        ".cargo/credentials.toml",
    ] {
        fx.assert_both(fx.write(&format!("user/{rel}")), "grant.credentials");
    }
    fx.assert_both(fx.home.join(".ssh"), "grant.missing");
    fx.assert_both(fx.mkdir("user/.ssh"), "grant.credentials");

    for rel in [".cache/flow", ".cache/flow/a/b", "go", "sdk/x"] {
        fx.assert_both(fx.mkdir(&format!("user/{rel}")), "ok");
    }
    for rel in [
        ".cargo/registry",
        ".cargo/git/db",
        ".rustup/toolchains",
        ".nvm/versions/node",
        ".local/share/tool",
    ] {
        let dir = fx.mkdir(&format!("user/{rel}"));
        assert_eq!(fx.code(ReadOnly, &dir), "ok", "{rel}");
        assert_eq!(fx.code(ReadWrite, &dir), "grant.rw_executable", "{rel}");
    }
    #[cfg(target_os = "macos")]
    {
        fx.assert_both(fx.mkdir("user/Library/Caches/tool"), "ok");
        fx.assert_both(
            fx.mkdir("user/Library/Caches/com.apple.x"),
            "grant.credentials",
        );
        let sdk = fx.mkdir("user/Library/Android/sdk");
        assert_eq!(fx.code(ReadOnly, &sdk), "ok");
        assert_eq!(fx.code(ReadWrite, &sdk), "grant.rw_executable");
    }
    #[cfg(windows)]
    {
        fx.assert_both(fx.mkdir("user/AppData/Local/tool/Cache"), "ok");
        fx.assert_both(fx.mkdir("user/AppData/Local/tool"), "grant.credentials");
        fx.assert_both(
            fx.mkdir("user/AppData/Local/Google/cache"),
            "grant.credentials",
        );
        let sdk = fx.mkdir("user/AppData/Local/Android/Sdk");
        assert_eq!(fx.code(ReadOnly, &sdk), "ok");
        assert_eq!(fx.code(ReadWrite, &sdk), "grant.rw_executable");
    }
}

#[test]
fn grant_rejects_relocated_stores() {
    let mut fx = Fixture::new("grant-stores");
    let sub = fx.mkdir("data/store/sub");
    let store = fx.dir.join("data/store");
    let free = fx.mkdir("free/x");
    for name in STORE_VARIABLES {
        fx.env = BTreeMap::from([(name.to_string(), store.to_str().unwrap().to_string())]);
        for path in [&fx.dir.join("data"), &store, &sub] {
            fx.assert_both(path, "grant.credentials");
        }
        fx.assert_both(&free, "ok");
        fx.env.insert(name.to_string(), "relative".to_string());
        fx.assert_both(&free, "grant.credentials");
    }
    let list = std::env::join_paths([&fx.dir.join("none"), &store]).unwrap();
    fx.env = BTreeMap::from([("KUBECONFIG".to_string(), list.into_string().unwrap())]);
    fx.assert_both(&store, "grant.credentials");
    fx.assert_both(&free, "ok");

    let cargo = fx.mkdir("data/cargo");
    fx.env = BTreeMap::from([(
        "CARGO_HOME".to_string(),
        cargo.to_str().unwrap().to_string(),
    )]);
    for rel in ["data", "data/cargo", "data/cargo/bin", "data/cargo/other"] {
        fx.assert_both(fx.mkdir(rel), "grant.credentials");
    }
    for rel in ["data/cargo/registry", "data/cargo/git"] {
        assert_eq!(fx.code(ReadOnly, fx.mkdir(rel)), "ok", "{rel}");
        assert_eq!(fx.code(ReadWrite, fx.mkdir(rel)), "grant.rw_executable");
    }
}

#[cfg(any(target_os = "macos", windows))]
#[test]
fn grant_case_variant_is_same_path() {
    let fx = Fixture::new("grant-case");
    fx.mkdir("user/.ssh");
    fx.mkdir("user/.xqua");
    fx.assert_both(fx.home.join(".SSH"), "grant.credentials");
    fx.assert_both(fx.home.join(".XQUA"), "grant.xqua_home");
    fx.assert_both(fx.dir.join("WS"), "grant.workspace_overlap");
    fx.assert_both(fx.dir.join("DATA"), "ok");
}

#[test]
fn grant_rejects_workspace_and_git_overlap() {
    let mut fx = Fixture::new("grant-workspace");
    fx.mkdir("ws/sub");
    for rel in ["ws", "ws/sub"] {
        fx.assert_both(fx.dir.join(rel), "grant.workspace_overlap");
    }
    fx.mkdir("ws2");
    fx.assert_both(fx.dir.join("ws2"), "ok");

    // A linked worktree keeps its git directory in another checkout.
    let common = fx.mkdir("main/store/objects");
    fx.assert_both(&common, "ok");
    fx.git_dirs = vec![fx.dir.join("main/store")];
    for rel in ["main", "main/store", "main/store/objects"] {
        fx.assert_both(fx.dir.join(rel), "grant.git_internals");
    }
    fx.assert_both(fx.mkdir("data/repo/.git/hooks"), "grant.git_internals");
    fx.assert_both(fx.dir.join("data/repo/.git"), "grant.git_internals");
    for name in ["HEAD", "objects", "refs"] {
        fx.mkdir(&format!("data/bare/{name}"));
    }
    for rel in ["data/repo", "data/bare"] {
        assert_eq!(fx.code(ReadOnly, fx.dir.join(rel)), "ok", "{rel}");
        let code = fx.code(ReadWrite, fx.dir.join(rel));
        assert_eq!(code, "grant.git_internals", "{rel}");
    }
}

#[test]
fn grant_rw_rejects_system_path_dirs_home_files_and_ro_only() {
    let mut fx = Fixture::new("grant-rw");
    let bin = fx.mkdir("data/tool/bin");
    fx.assert_both(&bin, "ok");
    fx.path_dirs = vec![
        bin.clone(),
        PathBuf::from("relative"),
        fx.dir.join("free/bin"),
    ];
    let free = fx.mkdir("free");
    for path in [&bin, &fx.dir.join("data"), &free] {
        assert_eq!(fx.code(ReadOnly, path), "ok");
        assert_eq!(fx.code(ReadWrite, path), "grant.rw_executable");
    }
    let file = fx.write("user/notes.txt");
    assert_eq!(fx.code(ReadOnly, &file), "ok");
    assert_eq!(fx.code(ReadWrite, &file), "grant.rw_executable");
    #[cfg(unix)]
    {
        assert_eq!(fx.code(ReadOnly, "/usr/share"), "ok");
        assert_eq!(fx.code(ReadWrite, "/usr/share"), "grant.system_path");
    }
    #[cfg(target_os = "linux")]
    for path in ["/proc/sys", "/dev/pts"] {
        fx.assert_both(path, "grant.system_path");
    }
}

#[test]
fn grant_rejects_duplicate_and_shadowed_ro() {
    let fx = Fixture::new("grant-conflict");
    let data = fx.dir.join("data");
    let sub = data.join("sub");
    let (data, sub) = (data.to_str().unwrap(), sub.to_str().unwrap());
    for pair in [
        [(ReadOnly, data), (ReadOnly, data)],
        [(ReadOnly, data), (ReadWrite, data)],
        [(ReadWrite, data), (ReadOnly, sub)],
    ] {
        assert_eq!(fx.resolve(&pair).unwrap_err().code, "grant.conflict");
    }
    assert!(fx.resolve(&[(ReadOnly, data), (ReadWrite, sub)]).is_ok());
}

#[test]
fn grant_needs_protected_paths_and_no_action() {
    let fx = Fixture::new("grant-invariants");
    let data = fx.dir.join("data");
    let specs = [GrantSpec::parse(ReadOnly, data.to_str().unwrap()).unwrap()];
    fx.with_context(|ctx| {
        let code = |ctx: &GrantContext<'_>, marked| {
            PathGrants::resolve_with(&RealFs, &specs, ctx, marked)
                .unwrap_err()
                .code
        };
        let no_homes = GrantContext {
            xqua_homes: &[],
            ..*ctx
        };
        assert_eq!(code(&no_homes, false), "grant.no_xqua_home");
        let no_roots = GrantContext {
            workspace_roots: &[],
            ..*ctx
        };
        assert_eq!(code(&no_roots, false), "grant.no_workspace");
        assert_eq!(code(ctx, true), "grant.nested_action");
        let none = PathGrants::resolve_with(&RealFs, &[], ctx, true).unwrap();
        assert!(none.is_none());
    });
}

#[test]
fn consent_covers_paths_inside_a_listed_path() {
    let fx = Fixture::new("grant-consent");
    fx.mkdir("data2");
    let text = |rel: &str| fx.dir.join(rel).to_str().unwrap().to_string();
    let allowed = |listed: (GrantAccess, &str), asked: (GrantAccess, &str)| {
        let listed = [GrantSpec::parse(listed.0, &text(listed.1)).unwrap()];
        let consent = fx
            .with_context(|ctx| ConsentedPaths::resolve(&RealFs, &listed, ctx))
            .unwrap();
        let grants = fx.resolve(&[(asked.0, &text(asked.1))]).unwrap();
        grants.outside(&consent).is_empty()
    };
    assert!(allowed((ReadOnly, "data"), (ReadOnly, "data")));
    assert!(allowed((ReadOnly, "data"), (ReadOnly, "data/sub")));
    assert!(allowed((ReadWrite, "data"), (ReadOnly, "data/sub")));
    assert!(allowed((ReadWrite, "data"), (ReadWrite, "data/sub")));
    assert!(!allowed((ReadOnly, "data"), (ReadWrite, "data")));
    assert!(!allowed((ReadOnly, "data/sub"), (ReadOnly, "data")));
    assert!(!allowed((ReadOnly, "data"), (ReadOnly, "data2")));
    let empty = fx
        .with_context(|ctx| ConsentedPaths::resolve(&RealFs, &[], ctx))
        .unwrap();
    let grants = fx.resolve(&[(ReadOnly, &text("data"))]).unwrap();
    assert_eq!(grants.outside(&empty)[0].2, text("data"));
}

#[test]
fn path_lies_inside_uses_identity() {
    let fx = Fixture::new("grant-inside");
    let inside = |path: &str, root: &str| {
        path_lies_inside(&RealFs, &fx.dir.join(path), &[fx.dir.join(root)]).unwrap()
    };
    assert!(inside("data/sub", "data"));
    assert!(inside("data", "data"));
    assert!(!inside("data", "data/sub"));
    assert!(!inside("data", "missing"));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(fx.dir.join("data"), fx.dir.join("link")).unwrap();
        assert!(inside("data/sub", "link"));
    }
}

/// Swap a checked directory for a link before the process starts.
#[cfg(unix)]
fn swap_for_link(fx: &Fixture) -> PathBuf {
    let secret = fx.write("secret/key");
    std::fs::rename(fx.dir.join("data"), fx.dir.join("moved")).unwrap();
    std::os::unix::fs::symlink(secret.parent().unwrap(), fx.dir.join("data")).unwrap();
    secret
}

#[cfg(target_os = "linux")]
#[test]
fn landlock_grant_pins_inode_across_symlink_swap() {
    let fx = Fixture::new("grant-swap");
    fx.write("data/key");
    let data = fx.dir.join("data");
    let grants = fx.resolve(&[(ReadOnly, data.to_str().unwrap())]).unwrap();
    let policy = crate::SandboxPolicy {
        mode: crate::SandboxMode::Require,
        optional_ro_paths: crate::system_optional_ro(false),
        rw_files: vec![crate::dev_null()],
        ..Default::default()
    };
    let read = |path: &Path| {
        let argv = ["cat".to_string(), path.to_str().unwrap().to_string()];
        let mut tree = crate::ProcessTree::spawn_direct(&crate::DirectCommand {
            argv: &argv,
            tool_path: Path::new("/bin/cat"),
            invoked: "cat",
            cwd: Path::new("/usr"),
            env: &BTreeMap::new(),
            inherit: &[],
            sandbox: Some(&policy),
            grants: Some(&grants),
            stdio: crate::SupervisedStdio::PipedNullStdin,
        })
        .unwrap();
        tree.wait().unwrap().success()
    };
    assert!(read(&data.join("key")), "the granted file is readable");
    let secret = swap_for_link(&fx);
    assert!(!read(&secret));
    assert!(!read(&data.join("key")), "the link leads to the secret");
    assert!(
        read(&fx.dir.join("moved/key")),
        "the grant follows the checked directory"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_grant_renders_stored_path_after_swap() {
    let fx = Fixture::new("grant-render");
    let data = fx.dir.join("data");
    let grants = fx.resolve(&[(ReadOnly, data.to_str().unwrap())]).unwrap();
    let secret = swap_for_link(&fx);
    let spec = crate::sys::seatbelt::collect_sbpl_spec(
        &crate::SandboxPolicy::default(),
        Some(&grants),
        Path::new("/bin/cat"),
        None,
    )
    .unwrap();
    let profile = crate::sys::seatbelt::render_sbpl(&spec).unwrap();
    assert!(profile.contains(data.to_str().unwrap()));
    assert!(!profile.contains(secret.parent().unwrap().to_str().unwrap()));
}

/// The profile and the check that closes covered homes see the same grants.
#[cfg(unix)]
#[test]
fn seatbelt_profile_and_coverage_include_grants() {
    use crate::sys::seatbelt::{collect_sbpl_spec, render_sbpl, spec_covers};
    let fx = Fixture::new("grant-profile");
    let rw = fx.mkdir("writable");
    let data = fx.dir.join("data");
    let grants = fx
        .resolve(&[
            (ReadOnly, data.to_str().unwrap()),
            (ReadWrite, rw.to_str().unwrap()),
        ])
        .unwrap();
    let spec = |grants| {
        let policy = crate::SandboxPolicy::default();
        collect_sbpl_spec(&policy, grants, Path::new("/bin/cat"), None).unwrap()
    };
    let granted = spec(Some(&grants));
    for path in [data.join("sub"), rw.join("new")] {
        assert!(spec_covers(&granted, &path));
        assert!(!spec_covers(&spec(None), &path));
    }
    let profile = render_sbpl(&granted).unwrap();
    let (data, rw) = (data.display(), rw.display());
    assert!(profile.contains(&format!("(allow file-read* (subpath \"{data}\"))")));
    assert!(profile.contains(&format!(
        "(allow file-read* file-write* (subpath \"{rw}\"))"
    )));
    assert!(!profile.contains(&format!("file-write* (subpath \"{data}\")")));
}

#[cfg(not(target_os = "linux"))]
#[test]
fn grant_swap_before_spawn_is_changed() {
    let fx = Fixture::new("grant-changed");
    let data = fx.dir.join("data");
    let grants = fx.resolve(&[(ReadOnly, data.to_str().unwrap())]).unwrap();
    grants.recheck().unwrap();
    std::fs::rename(&data, fx.dir.join("moved")).unwrap();
    std::fs::create_dir(&data).unwrap();
    let policy = crate::SandboxPolicy::default();
    let argv = ["true".to_string()];
    let spawned = crate::ProcessTree::spawn_supervised(&crate::SupervisedCommand {
        argv: &argv,
        tool_path: &std::env::current_exe().unwrap(),
        cwd: &fx.dir,
        env: &BTreeMap::new(),
        supervisor: &std::env::current_exe().unwrap(),
        inherit: &[],
        sandbox: Some(&policy),
        grants: Some(&grants),
        stdio: crate::SupervisedStdio::PipedNullStdin,
        trace: None,
        trace_skip_dir: None,
        trace_skip_dir_extra: None,
        trace_prefer_notify: false,
    });
    let error = spawned.err().expect("the swap is noticed").to_string();
    assert!(error.starts_with("grant.changed: "), "{error}");
}

#[test]
fn grants_without_a_sandbox_do_not_start() {
    let fx = Fixture::new("grant-no-sandbox");
    let data = fx.dir.join("data");
    let grants = fx.resolve(&[(ReadOnly, data.to_str().unwrap())]).unwrap();
    let off = crate::SandboxPolicy {
        mode: crate::SandboxMode::Off,
        ..Default::default()
    };
    for sandbox in [None, Some(&off)] {
        let argv = ["true".to_string()];
        let error = crate::ProcessTree::spawn_direct(&crate::DirectCommand {
            argv: &argv,
            tool_path: &std::env::current_exe().unwrap(),
            invoked: "true",
            cwd: &fx.dir,
            env: &BTreeMap::new(),
            inherit: &[],
            sandbox,
            grants: Some(&grants),
            stdio: crate::SupervisedStdio::PipedNullStdin,
        })
        .err()
        .expect("nothing starts");
        assert!(error.to_string().starts_with("grant.no_sandbox: "));
    }
}

/// A place in a file system, as the mount table gives it.
fn placed(table: &crate::fskind::MountTable, mount: u64, path: &str) -> Coord {
    table.coord(mount, Path::new(path)).unwrap()
}

#[test]
fn mountinfo_alias_and_nested_mounts_rejected() {
    use crate::fskind::MountTable;
    let lies_in = |inner: &Coord, outer: &Coord| {
        inner.dev == outer.dev && inner.path.starts_with(&outer.path)
    };
    let root = "20 1 8:1 / / rw - ext4 /dev/sda rw\n";

    // WSL shows the root file system a second time.
    let wsl = MountTable::parse(&format!(
        "{root}21 20 0:40 / /mnt/wslg rw shared:2 - tmpfs none rw\n\
         22 21 8:1 / /mnt/wslg/distro ro shared:3 - ext4 /dev/sda rw\n"
    ))
    .unwrap();
    let alias = placed(&wsl, 22, "/mnt/wslg/distro/home/u/.ssh");
    assert!(lies_in(&alias, &placed(&wsl, 20, "/home/u")));
    assert!(lies_in(
        &placed(&wsl, 20, "/home/u"),
        &placed(&wsl, 22, "/mnt/wslg/distro")
    ));
    let cache = placed(&wsl, 22, "/mnt/wslg/distro/home/u/.cache/flow");
    assert_eq!(wsl.mounted_inside(&cache), Some(false));
    assert_eq!(wsl.mounted_inside(&placed(&wsl, 20, "/mnt")), Some(true));

    // A btrfs subvolume, and a bind of a directory of the xqua home.
    let binds = MountTable::parse(
        "30 1 0:30 /@ / rw - btrfs /dev/sdb rw\n\
         31 30 0:30 /@home /home rw - btrfs /dev/sdb rw\n\
         32 30 0:30 /@home/u/.xqua/cas /srv/a\\040b rw - btrfs /dev/sdb rw\n",
    )
    .unwrap();
    let cas = placed(&binds, 32, "/srv/a b/blobs");
    assert!(lies_in(&cas, &placed(&binds, 31, "/home/u/.xqua")));
    assert!(!lies_in(&cas, &placed(&binds, 31, "/home/u/data")));

    // `data` is bound at `alias`, and `secret` at `data/x`.
    let nested = MountTable::parse(&format!(
        "{root}41 20 8:1 /d/data /d/alias rw - ext4 /dev/sda rw\n\
         42 20 8:1 /d/secret /d/data/x rw - ext4 /dev/sda rw\n\
         43 20 8:9 / /opt/sdk rw - ext4 /dev/sdc rw\n"
    ))
    .unwrap();
    for (mount, path) in [(41, "/d/alias"), (20, "/d/data")] {
        let place = placed(&nested, mount, path);
        assert_eq!(nested.mounted_inside(&place), Some(true), "{path}");
    }
    let sdk = placed(&nested, 43, "/opt/sdk/33");
    assert_eq!(nested.mounted_inside(&sdk), Some(false));
    assert_eq!(
        nested.mounted_inside(&placed(&nested, 43, "/opt/sdk")),
        Some(false)
    );

    // Two mounts on one point: the id decides, not the path.
    let stacked = MountTable::parse(&format!(
        "{root}51 20 8:5 / /data rw - ext4 /dev/a rw\n52 51 8:6 / /data rw - ext4 /dev/b rw\n"
    ))
    .unwrap();
    assert_eq!(placed(&stacked, 51, "/data/x").dev, "8:5");
    assert_eq!(placed(&stacked, 52, "/data/x").dev, "8:6");
    assert!(stacked.coord(99, Path::new("/data/x")).is_none());
    assert!(stacked.coord(51, Path::new("/other")).is_none());

    let orphan =
        MountTable::parse("20 1 8:1 / / rw - e a rw\n61 60 8:2 / /m rw - e b rw\n").unwrap();
    let place = placed(&orphan, 20, "/data/x");
    assert_eq!(orphan.mounted_inside(&place), None);

    for bad in [
        "",
        "20 1 8:1 / /",
        "x 1 8:1 / / rw - ext4 a rw",
        "20 1 8:1 / /a\\04 rw - ext4 a rw",
        "20 1 8:1 / / rw - e a rw\n20 1 8:1 / /b rw - e a rw",
    ] {
        assert!(MountTable::parse(bad).is_none(), "{bad:?}");
    }
}

//! What sandboxed test binaries get from a developer's machine beyond the system paths
//! that every sandbox opens. Reads of these paths still count as reads from outside, so
//! a suite that uses them is not cached.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use xqua_os::Host;

const GIT_CONFIG_GLOBAL: &str = "GIT_CONFIG_GLOBAL";

/// Installed software and facts about the machine. A sandboxed test may read there what
/// the user may.
const SYSTEM: &[&str] = if cfg!(target_os = "macos") {
    &["/nix/store", "/opt"]
} else {
    &[
        "/sys",
        "/nix/store",
        "/opt",
        "/snap",
        "/home/linuxbrew/.linuxbrew/bin",
        "/home/linuxbrew/.linuxbrew/lib",
        "/home/linuxbrew/.linuxbrew/Cellar",
    ]
};

/// Whose machine it is. The environment is the user's, never one that a repository can
/// set, because it names paths to open.
pub(crate) struct Machine<'a> {
    pub(crate) env: &'a BTreeMap<String, String>,
    pub(crate) workspace_root: &'a Path,
    pub(crate) xqua_home: &'a Path,
}

impl Machine<'_> {
    /// Paths that tests may read, besides `system_optional_ro`. Missing ones are fine.
    pub(crate) fn readable(&self, host: &Host<'_>, network: bool) -> Vec<PathBuf> {
        let mut paths = self.etc_link_targets(host, Path::new("/etc"), network);
        paths.extend(SYSTEM.iter().map(PathBuf::from));
        if let Some(cargo) = self.tool_home("CARGO_HOME", ".cargo") {
            // Never the directory itself: it has `credentials.toml` and `config.toml`,
            // and `git` can have URLs with tokens.
            paths.extend(["bin", "registry"].map(|name| cargo.join(name)));
        }
        // Where `CARGO_HOME` moved only the registry, the programs are still here.
        paths.extend(self.var("HOME").map(|home| home.join(".cargo/bin")));
        if let Some(rustup) = self.tool_home("RUSTUP_HOME", ".rustup") {
            paths.extend(["settings.toml", "toolchains"].map(|name| rustup.join(name)));
        }
        let closed = self.closed(host);
        paths.retain(|path| {
            let real = real(host, path);
            !closed.iter().any(|dir| dir.starts_with(&real))
        });
        paths
    }

    /// Where the links in `/etc` point that name resolution and local time need. Root
    /// owns `/etc`, so the links can be trusted, but not into the user's own files.
    fn etc_link_targets(&self, host: &Host<'_>, etc: &Path, network: bool) -> Vec<PathBuf> {
        let etc = real(host, etc);
        let closed = self.closed(host);
        ["resolv.conf", "hosts", "nsswitch.conf", "localtime"]
            .iter()
            .filter(|name| network || **name != "resolv.conf")
            .filter_map(|name| host.fs.canonicalize(&etc.join(name)).ok())
            .filter(|path| path.is_file() && !path.starts_with(&etc))
            .filter(|path| !closed.iter().any(|dir| path.starts_with(dir)))
            .collect()
    }

    /// Directories with files of the user, links resolved.
    fn closed(&self, host: &Host<'_>) -> Vec<PathBuf> {
        let mut dirs = vec![real(host, self.workspace_root), real(host, self.xqua_home)];
        dirs.extend(self.var("HOME").map(|dir| real(host, &dir)));
        dirs.extend(
            self.tool_home("CARGO_HOME", ".cargo")
                .map(|dir| real(host, &dir)),
        );
        dirs
    }

    fn tool_home(&self, name: &str, usual: &str) -> Option<PathBuf> {
        self.var(name)
            .or_else(|| self.var("HOME").map(|home| home.join(usual)))
    }

    fn var(&self, name: &str) -> Option<PathBuf> {
        absolute(self.env, name)
    }
}

/// Point `git` at an empty global config where the user has one, because `git` stops at
/// one that exists and cannot be read. Where there is none, a test that makes its own
/// `HOME` with a `.gitconfig` keeps working. `env` is part of the suite key.
pub(crate) fn hide_git_config(
    host: &Host<'_>,
    env: &mut BTreeMap<String, String>,
    workspace_root: &Path,
) {
    // Windows does not limit reading.
    if cfg!(windows) || xqua_os::env_get(env, GIT_CONFIG_GLOBAL).is_some() {
        return;
    }
    let home = absolute(env, "HOME");
    let xdg =
        absolute(env, "XDG_CONFIG_HOME").or_else(|| home.as_ref().map(|home| home.join(".config")));
    let workspace_root = real(host, workspace_root);
    let unreadable = [
        home.map(|dir| dir.join(".gitconfig")),
        xdg.map(|dir| dir.join("git/config")),
    ]
    .into_iter()
    .flatten()
    .filter_map(|path| host.fs.canonicalize(&path).ok())
    .any(|path| !path.starts_with(&workspace_root));
    if unreadable {
        xqua_os::env_upsert(env, GIT_CONFIG_GLOBAL, "/dev/null".to_string());
    }
}

fn absolute(env: &BTreeMap<String, String>, name: &str) -> Option<PathBuf> {
    xqua_os::env_get(env, name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

fn real(host: &Host<'_>, path: &Path) -> PathBuf {
    host.fs
        .canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(all(test, unix))]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use xqua_os::{NoFailpoints, RealClock, RealFs};

    use super::*;

    struct Fixture {
        root: PathBuf,
        env: BTreeMap<String, String>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let root = xqua_test_support::scratch(tag);
            for name in ["etc", "user", "ws", "xq", "sys"] {
                fs::create_dir_all(root.join(name)).expect("dir");
            }
            let root = fs::canonicalize(root).expect("canonical");
            let user = root.join("user").display().to_string();
            let env = BTreeMap::from([("HOME".to_string(), user)]);
            Self { root, env }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.root.join(name)
        }

        fn file(&self, name: &str) -> PathBuf {
            let path = self.path(name);
            fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            fs::write(&path, "x").expect("file");
            path
        }

        fn set(&mut self, name: &str, value: &str) {
            let value = self.path(value).display().to_string();
            self.env.insert(name.to_string(), value);
        }

        fn with<T>(&self, run: impl FnOnce(&Host<'_>, &Machine<'_>) -> T) -> T {
            let (fs, clock) = (RealFs, RealClock);
            let host = Host {
                fs: &fs,
                clock: &clock,
                fp: &NoFailpoints,
            };
            let (ws, xq) = (self.path("ws"), self.path("xq"));
            let machine = Machine {
                env: &self.env,
                workspace_root: &ws,
                xqua_home: &xq,
            };
            run(&host, &machine)
        }

        fn etc(&self, network: bool) -> Vec<PathBuf> {
            self.with(|host, machine| machine.etc_link_targets(host, &self.path("etc"), network))
        }

        fn readable(&self) -> Vec<PathBuf> {
            self.with(|host, machine| machine.readable(host, true))
        }

        fn git_config(&self) -> Option<String> {
            let mut env = self.env.clone();
            self.with(|host, machine| hide_git_config(host, &mut env, machine.workspace_root));
            env.remove(GIT_CONFIG_GLOBAL)
        }
    }

    #[test]
    fn etc_links_open_only_the_file_they_name() {
        let fx = Fixture::new("access-etc");
        let resolv = fx.file("sys/resolv.conf");
        // Through a second link, as resolvconf and NetworkManager do.
        symlink(&resolv, fx.path("sys/next")).expect("link");
        symlink(fx.path("sys/next"), fx.path("etc/resolv.conf")).expect("link");
        let zone = fx.file("sys/zone");
        symlink(&zone, fx.path("etc/localtime")).expect("link");
        fx.file("etc/hosts");
        assert_eq!(fx.etc(true), [resolv, zone.clone()]);
        // Name resolution needs the network.
        assert_eq!(fx.etc(false), [zone]);
    }

    #[test]
    fn etc_links_into_files_of_the_user_stay_closed() {
        let mut fx = Fixture::new("access-etc-user");
        fx.set("CARGO_HOME", "cargo");
        for (name, target) in [
            ("resolv.conf", "user/.ssh/id"),
            ("hosts", "ws/secret"),
            ("nsswitch.conf", "xq/secret"),
            ("localtime", "cargo/credentials.toml"),
        ] {
            let target = fx.file(target);
            symlink(target, fx.path("etc").join(name)).expect("link");
        }
        assert!(fx.etc(true).is_empty(), "{:?}", fx.etc(true));
        // Nor a whole directory.
        fs::remove_file(fx.path("etc/hosts")).expect("remove");
        symlink(fx.path("sys"), fx.path("etc/hosts")).expect("link");
        assert!(fx.etc(true).is_empty(), "{:?}", fx.etc(true));
    }

    #[test]
    fn tool_homes_open_only_parts_without_secrets() {
        let mut fx = Fixture::new("access-tools");
        let open = |paths: &[PathBuf], path: PathBuf| paths.iter().any(|p| path.starts_with(p));
        for (cargo, rustup) in [("user/.cargo", "user/.rustup"), ("c", "r")] {
            let paths = fx.readable();
            for name in ["bin/rustfmt", "registry/index/x", "registry/src/x"] {
                assert!(open(&paths, fx.path(cargo).join(name)), "{name}: {paths:?}");
            }
            for name in ["credentials", "credentials.toml", "config.toml", "git/db/x"] {
                assert!(
                    !open(&paths, fx.path(cargo).join(name)),
                    "{name}: {paths:?}"
                );
            }
            for name in ["settings.toml", "toolchains/stable/bin/rustfmt"] {
                assert!(
                    open(&paths, fx.path(rustup).join(name)),
                    "{name}: {paths:?}"
                );
            }
            assert!(!open(&paths, fx.path(rustup).join("tmp/x")), "{paths:?}");
            assert!(open(&paths, fx.path("user/.cargo/bin/cargo")), "{paths:?}");
            fx.set("CARGO_HOME", "c");
            fx.set("RUSTUP_HOME", "r");
        }
    }

    #[test]
    fn nothing_above_files_of_the_user_opens() {
        let mut fx = Fixture::new("access-above");
        // An xqua home, or a cargo home with its credentials, below an open path.
        fs::create_dir_all(fx.path("c")).expect("dir");
        symlink(fx.path("xq"), fx.path("c/registry")).expect("link");
        fx.set("CARGO_HOME", "c");
        let paths = fx.readable();
        assert!(paths.contains(&fx.path("c/bin")), "{paths:?}");
        assert!(!paths.contains(&fx.path("c/registry")), "{paths:?}");

        assert!(paths.contains(&PathBuf::from("/opt")), "{paths:?}");
        fx.env.insert("CARGO_HOME".into(), "/opt/cargo".into());
        let paths = fx.readable();
        assert!(!paths.contains(&PathBuf::from("/opt")), "{paths:?}");
        assert!(
            paths.contains(&PathBuf::from("/opt/cargo/bin")),
            "{paths:?}"
        );
    }

    #[test]
    fn git_config_is_hidden_only_where_git_would_stop() {
        let mut fx = Fixture::new("access-git");
        assert_eq!(fx.git_config(), None);
        let null = Some("/dev/null".to_string());
        // `git` only warns about these.
        fx.file("user/.config/git/ignore");
        fx.file("user/.config/git/attributes");
        assert_eq!(fx.git_config(), None);
        let xdg = fx.file("user/.config/git/config");
        assert_eq!(fx.git_config(), null);
        fs::remove_file(xdg).expect("remove");
        fx.file("user/.gitconfig");
        assert_eq!(fx.git_config(), null);

        let mut set = Fixture::new("access-git-set");
        set.file("user/.gitconfig");
        set.set(GIT_CONFIG_GLOBAL, "mine");
        assert_eq!(
            set.git_config(),
            Some(set.path("mine").display().to_string())
        );

        fx.set("HOME", "ws");
        fx.file("ws/.gitconfig");
        assert_eq!(fx.git_config(), None, "tests can read the workspace");
        fx.set("XDG_CONFIG_HOME", "xdg");
        fx.file("xdg/git/config");
        assert_eq!(fx.git_config(), null);
    }
}

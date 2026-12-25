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

/// Whose machine it is. The environment is the one that xqua itself was started with, in
/// gates too: it names paths to open and to keep closed, so a repository must not set it,
/// and a variable that the tests do not get still counts.
pub(crate) struct Machine<'a> {
    pub(crate) env: &'a BTreeMap<String, String>,
    pub(crate) workspace_root: &'a Path,
    pub(crate) xqua_home: &'a Path,
}

impl Machine<'_> {
    /// Paths that tests may read, besides `system_optional_ro`. Missing ones are fine.
    pub(crate) fn readable(&self, host: &Host<'_>, network: bool) -> Vec<PathBuf> {
        self.readable_with(host, network, SYSTEM.iter().map(PathBuf::from))
    }

    fn readable_with(
        &self,
        host: &Host<'_>,
        network: bool,
        system: impl Iterator<Item = PathBuf>,
    ) -> Vec<PathBuf> {
        let mut paths = self.etc_link_targets(host, Path::new("/etc"), network);
        paths.extend(system);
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
            !closed.iter().any(|dir| dir.starts_with(&real)) && !unreachable(path)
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
        // cargo reads the usual cargo home too for projects below `HOME`.
        let usual = self.var("HOME").map(|home| home.join(".cargo"));
        let cargo = [self.var("CARGO_HOME"), usual];
        dirs.extend(cargo.into_iter().flatten().map(|dir| real(host, &dir)));
        dirs
    }

    fn tool_home(&self, name: &str, usual: &str) -> Option<PathBuf> {
        tool_home(self.env, name, usual)
    }

    fn var(&self, name: &str) -> Option<PathBuf> {
        absolute(self.env, name)
    }
}

/// The home of the user, when tests get an empty one in its place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OwnHome {
    pub(crate) real: PathBuf,
    /// `CARGO_HOME` and `RUSTUP_HOME` where the environment of the tests lacks them.
    tools: Vec<(&'static str, PathBuf)>,
}

impl OwnHome {
    /// Give the tests that run with `env` a home of their own, unless `chosen` says that
    /// somebody set `HOME` for them. `placeholder` stands in `env`, and so in the suite
    /// key, for the directory that every run makes anew. `user` is as in [`Machine`]:
    /// gates and `strict` drop a `CARGO_HOME` from the environment of the tests.
    pub(crate) fn replace(
        host: &Host<'_>,
        env: &mut BTreeMap<String, String>,
        user: &BTreeMap<String, String>,
        chosen: &dyn Fn(&str) -> bool,
        placeholder: &Path,
    ) -> Option<Self> {
        // Windows does not limit reading.
        if cfg!(windows) || chosen("HOME") {
            return None;
        }
        let home = absolute(env, "HOME")?;
        let homes = [home.clone(), real(host, &home)];
        let in_home = |path: &str| homes.iter().any(|home| Path::new(path).starts_with(home));
        env.retain(|name, value| {
            if !name.starts_with("XDG_") || name == "XDG_RUNTIME_DIR" || chosen(name) {
                return true;
            }
            // Their defaults follow `HOME`.
            if name.ends_with("_HOME") {
                return false;
            }
            if name.ends_with("_DIRS") {
                let rest: Vec<&str> = value.split(':').filter(|path| !in_home(path)).collect();
                *value = rest.join(":");
                return !value.is_empty();
            }
            !in_home(value)
        });
        let tools: Vec<(&'static str, PathBuf)> =
            [("CARGO_HOME", ".cargo"), ("RUSTUP_HOME", ".rustup")]
                .into_iter()
                .filter(|(name, _)| xqua_os::env_get(env, name).is_none())
                .filter_map(|(name, usual)| Some((name, tool_home(user, name, usual)?)))
                .filter(|(_, dir)| dir.is_dir())
                .collect();
        let own = Self { real: home, tools };
        own.enter(env, placeholder);
        // The key says that they are set, not where the user's home is.
        for (name, _) in &own.tools {
            let stand_in = placeholder.join(name).to_string_lossy().into_owned();
            xqua_os::env_upsert(env, name, stand_in);
        }
        Some(own)
    }

    /// Make `dir` the home of a program that runs with `env`.
    pub(crate) fn enter(&self, env: &mut BTreeMap<String, String>, dir: &Path) {
        xqua_os::env_upsert(env, "HOME", dir.to_string_lossy().into_owned());
        for (name, dir) in &self.tools {
            xqua_os::env_upsert(env, name, dir.to_string_lossy().into_owned());
        }
    }
}

/// For tests that keep the user's `HOME`: point `git` at an empty global config where the user has one, because `git` stops at
/// one that exists and cannot be read. Where there is none, a test that makes its own
/// `HOME` with a `.gitconfig` keeps working. `env` is part of the suite key.
pub(crate) fn hide_git_config(
    host: &Host<'_>,
    env: &mut BTreeMap<String, String>,
    workspace_root: &Path,
) {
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

fn tool_home(env: &BTreeMap<String, String>, name: &str, usual: &str) -> Option<PathBuf> {
    absolute(env, name).or_else(|| absolute(env, "HOME").map(|home| home.join(usual)))
}

/// Whether the user may not even look `path` up, for example below the home of `root`
/// after `sudo -E`. A rule for it would stop every suite, and no test could read it.
fn unreachable(path: &Path) -> bool {
    let missing = [
        std::io::ErrorKind::NotFound,
        std::io::ErrorKind::NotADirectory,
    ];
    std::fs::metadata(path).is_err_and(|error| !missing.contains(&error.kind()))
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

    /// `opt` stands for `/opt`.
    #[test]
    fn every_cargo_home_closes_the_directories_above_it() {
        let mut fx = Fixture::new("access-cargo-homes");
        fx.file("opt/cargo/credentials.toml");
        let opt = fx.path("opt");
        let readable = |fx: &Fixture| {
            let system = std::iter::once(fx.path("opt"));
            fx.with(|host, machine| machine.readable_with(host, true, system))
        };
        assert!(readable(&fx).contains(&opt));
        fx.set("CARGO_HOME", "opt/cargo");
        assert!(!readable(&fx).contains(&opt));
        // cargo uses `~/.cargo` also while `CARGO_HOME` names another directory.
        fx.set("CARGO_HOME", "elsewhere");
        assert!(readable(&fx).contains(&opt));
        symlink(fx.path("opt/cargo"), fx.path("user/.cargo")).expect("link");
        assert!(!readable(&fx).contains(&opt));
        fx.env.remove("CARGO_HOME");
        assert!(!readable(&fx).contains(&opt));
    }

    #[test]
    fn paths_that_the_user_cannot_reach_are_left_out() {
        use std::os::unix::fs::PermissionsExt;
        let mut fx = Fixture::new("access-unreachable");
        fx.file("locked/user/.cargo/bin/tool");
        fx.set("HOME", "locked/user");
        let bin = fx.path("locked/user/.cargo/bin");
        assert!(fx.readable().contains(&bin));
        let mode = |mode| {
            fs::set_permissions(fx.path("locked"), fs::Permissions::from_mode(mode)).expect("mode");
        };
        mode(0o000);
        let as_root = fs::metadata(&bin).is_ok();
        let paths = fx.readable();
        mode(0o755);
        assert!(as_root || !paths.contains(&bin), "{paths:?}");
        assert!(paths.contains(&PathBuf::from("/opt")), "{paths:?}");
    }

    /// Gates and `strict` drop these from the environment of the tests.
    #[test]
    fn own_home_names_tools_that_the_tests_were_not_told() {
        let mut fx = Fixture::new("access-own-home-tools");
        for dir in ["c", "user/.cargo", "user/.rustup"] {
            fs::create_dir_all(fx.path(dir)).expect("dir");
        }
        fx.set("CARGO_HOME", "c");
        let mut env = BTreeMap::from([("HOME".to_string(), fx.env["HOME"].clone())]);
        let own = fx.with(|host, machine| {
            OwnHome::replace(
                host,
                &mut env,
                machine.env,
                &|_| false,
                Path::new("/s/home"),
            )
        });
        // The key is the one of a machine with the usual directories.
        assert_eq!(env["CARGO_HOME"], "/s/home/CARGO_HOME");
        own.expect("own home")
            .enter(&mut env, Path::new("/run/home"));
        assert_eq!(env["CARGO_HOME"], fx.path("c").display().to_string());
        assert_eq!(
            env["RUSTUP_HOME"],
            fx.path("user/.rustup").display().to_string()
        );
    }

    fn own_home(fx: &Fixture, chosen: &[&str]) -> (Option<OwnHome>, BTreeMap<String, String>) {
        let mut env = fx.env.clone();
        let chosen = |name: &str| chosen.contains(&name);
        let own = fx.with(|host, machine| {
            OwnHome::replace(host, &mut env, machine.env, &chosen, Path::new("/s/home"))
        });
        (own, env)
    }

    #[test]
    fn own_home_keeps_the_tools_and_drops_ways_back() {
        let mut fx = Fixture::new("access-own-home");
        let none = own_home(&fx, &[]);
        assert_eq!(none.1.get("CARGO_HOME"), None, "it does not exist");
        fs::create_dir_all(fx.path("user/.cargo")).expect("dir");
        fx.set("RUSTUP_HOME", "r");
        fx.set("XDG_CONFIG_HOME", "user/.config");
        fx.set("XDG_CACHE_HOME", "elsewhere");
        fx.set("XDG_RUNTIME_DIR", "user/run");
        fx.set("XDG_DOWNLOAD_DIR", "user/Downloads");
        let dirs = format!("{}:/usr/share", fx.path("user/.local/share").display());
        fx.env.insert("XDG_DATA_DIRS".into(), dirs);
        fx.env.insert("XDG_SESSION_ID".into(), "1".into());
        let (own, mut env) = own_home(&fx, &["XDG_CACHE_HOME"]);
        let own = own.expect("own home");
        assert_eq!(own.real, fx.path("user"));
        // Nothing in the suite key names the user's home, except what was set.
        assert_eq!(env["HOME"], "/s/home");
        assert_eq!(env["CARGO_HOME"], "/s/home/CARGO_HOME");
        own.enter(&mut env, Path::new("/run/home"));
        let path = |name: &str| fx.path(name).display().to_string();
        let want = [
            ("CARGO_HOME", path("user/.cargo")),
            ("HOME", "/run/home".to_string()),
            ("RUSTUP_HOME", path("r")),
            ("XDG_CACHE_HOME", path("elsewhere")),
            ("XDG_DATA_DIRS", "/usr/share".to_string()),
            ("XDG_RUNTIME_DIR", path("user/run")),
            ("XDG_SESSION_ID", "1".to_string()),
        ];
        assert_eq!(env, want.map(|(k, v)| (k.to_string(), v)).into());
    }

    #[test]
    fn chosen_home_stays() {
        let mut fx = Fixture::new("access-chosen-home");
        fx.set("XDG_CONFIG_HOME", "user/.config");
        let (own, env) = own_home(&fx, &["HOME"]);
        assert_eq!((own, &env), (None, &fx.env));
        fx.env.remove("HOME");
        let (own, env) = own_home(&fx, &[]);
        assert_eq!((own, &env), (None, &fx.env));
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

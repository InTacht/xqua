//! Workspace lifecycle: init, load, add, remove, status.

use std::{
    path::{Path, PathBuf},
    str::FromStr,
};

use toml_edit::DocumentMut;
use xqua_cas::{Cas, RootId, hash::checkout_id};
use xqua_git::{Git, GitStore, RepoId, RepoMeta};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, Result, atomic_write};

use crate::{
    config::{init_text, insert_member, parse_document},
    model::{CheckoutKind, CheckoutRecord, Member, MemberStatus, Workspace, WorkspaceStatus},
    registry::{CheckoutStore, Registry, validate_name},
};

/// Workspace operations bound to one home.
pub struct Workspaces<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
}

impl<'a> Workspaces<'a> {
    /// Bind the service to a home and its seams.
    pub fn new(home: &'a Home, host: &'a Host<'a>) -> Self {
        Self { home, host }
    }

    /// The registration table.
    pub fn registry(&self) -> Registry<'a> {
        Registry::new(self.home, self.host)
    }

    /// The checkout records.
    pub fn checkouts(&self) -> CheckoutStore<'a> {
        CheckoutStore::new(self.home, self.host)
    }

    /// The git driver.
    pub fn git(&self) -> Git<'a> {
        Git::new(self.home, self.host)
    }

    /// Create and register a workspace. Refuses to overwrite `xqua.toml`.
    pub fn init(&self, dir: Option<&Path>, name: Option<&str>) -> Result<Workspace> {
        let dir = absolute(dir.unwrap_or_else(|| Path::new(".")))?;
        let name = match name {
            Some(name) => name.to_string(),
            None => dir
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .ok_or_else(|| {
                    Error::usage(
                        "workspace.bad_name",
                        "give the workspace a name with --name",
                    )
                })?,
        };
        validate_name(&name)?;
        let toml_path = dir.join("xqua.toml");
        if self.host.fs.metadata(&toml_path).is_ok() {
            return Err(Error::usage(
                "workspace.already_initialized",
                format!("{} already exists", toml_path.display()),
            ));
        }
        self.host
            .fs
            .create_dir_all(&dir)
            .map_err(|error| Error::from_io("workspace.dir", error))?;
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &toml_path,
            init_text(&name).as_bytes(),
            FileMode::Private,
        )
        .map_err(|error| Error::from_io("workspace.init", error))?;
        self.register(&name, &dir)
    }

    /// Register the workspace whose `xqua.toml` is already in `dir`, under the
    /// name in that file, which stays as it is. `None` when there is no file.
    pub fn register_existing(
        &self,
        dir: Option<&Path>,
        name: Option<&str>,
    ) -> Result<Option<Workspace>> {
        let dir = absolute(dir.unwrap_or_else(|| Path::new(".")))?;
        let toml_path = dir.join("xqua.toml");
        let Some(bytes) = self.read_config(&toml_path)? else {
            return Ok(None);
        };
        let declared = parse_workspace_bytes(&bytes, &dir)?.name;
        if let Some(name) = name.filter(|name| *name != declared) {
            return Err(Error::usage(
                "workspace.already_initialized",
                format!(
                    "{} already exists and names the workspace {declared:?}, not {name:?}; \
                     leave out --name to register it",
                    toml_path.display()
                ),
            ));
        }
        self.register(&declared, &dir).map(Some)
    }

    fn register(&self, name: &str, dir: &Path) -> Result<Workspace> {
        self.registry().register(name, dir)?;
        let root = RootId::parse(format!("workspace-{name}"))?;
        Cas::new(self.home, self.host).retain(&root, &[])?;
        self.load(name)
    }

    /// Read an `xqua.toml`, which must not be a symlink. `None` when it is absent.
    fn read_config(&self, path: &Path) -> Result<Option<Vec<u8>>> {
        if self
            .host
            .fs
            .is_symlink(path)
            .map_err(|error| Error::from_io("workspace.read", error))?
        {
            return Err(Error::operational(
                "workspace.invalid_schema",
                format!("{} must not be a symlink", path.display()),
            ));
        }
        match self.host.fs.read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(Error::from_io("workspace.read", error)),
        }
    }

    /// Load a registered workspace.
    pub fn load(&self, name: &str) -> Result<Workspace> {
        let registration = self.registry().get(name)?;
        let toml_path = registration.root.join("xqua.toml");
        let bytes = self
            .host
            .fs
            .read(&toml_path)
            .map_err(|error| Error::from_io("workspace.read", error))?;
        let workspace = parse_workspace_bytes(&bytes, &registration.root)?;
        if workspace.name != registration.name {
            return Err(Error::invariant(
                "workspace.name_mismatch",
                format!(
                    "{} declares workspace {} but is registered as {}",
                    toml_path.display(),
                    workspace.name,
                    registration.name
                ),
            ));
        }
        Ok(workspace)
    }

    /// Discover the nearest enclosing `xqua.toml` at or above `start` without
    /// requiring the workspace to be registered in the home.
    pub fn find_nearest(&self, start: &Path) -> Result<Option<Workspace>> {
        let abs = absolute(start)?;
        let mut dir = self.host.fs.canonicalize(&abs).unwrap_or(abs);
        loop {
            if let Some(bytes) = self.read_config(&dir.join("xqua.toml"))? {
                let root = self.host.fs.canonicalize(&dir).unwrap_or(dir);
                return Ok(Some(parse_workspace_bytes(&bytes, &root)?));
            }
            if !dir.pop() {
                return Ok(None);
            }
        }
    }

    /// Every registered workspace.
    pub fn list(&self) -> Result<Vec<Workspace>> {
        let mut out = Vec::new();
        for registration in self.registry().list()? {
            out.push(self.load(&registration.name)?);
        }
        Ok(out)
    }

    /// Add a repository to a workspace. Mirrors it and registers a checkout.
    pub fn add_member(&self, name: &str, input: &str, pin: Option<&str>) -> Result<Member> {
        let workspace = self.load(name)?;
        let git = self.git();
        let resolved = git.resolve_input(input)?;
        let resolved_id = RepoId::parse(resolved.repo_id.clone())?;
        let mut meta = git.load_meta(&resolved_id)?.unwrap_or_else(RepoMeta::draft);
        let report = git.add_source_report(&mut meta, input, false)?;
        for branch in &report.diverged {
            eprintln!(
                "warning: repo.diverged: landing branch {branch} already exists at a different tip"
            );
        }
        if let Some(path) = &resolved.local_path {
            let canonical = path.to_string_lossy().into_owned();
            let record = CheckoutRecord {
                checkout_id: checkout_id(&meta.repo_id, &canonical),
                repo_id: meta.repo_id.clone(),
                path: path.clone(),
                kind: CheckoutKind::Adopted,
                added_at: self.host.clock.wall_ms().to_string(),
            };
            self.checkouts().register(&record)?;
        }
        let pin = pin.unwrap_or("main").to_string();
        if let Some(hex) = pin.strip_prefix("commit:") {
            if git.resolve_commit(&meta, hex)?.is_none() {
                return Err(Error::operational(
                    "repo.pin_unresolved",
                    format!("commit {hex} is not in repository {}", meta.repo_id),
                ));
            }
        } else {
            git.resolve(&meta, &pin)?;
        }
        let toml_path = workspace.root.join("xqua.toml");
        let bytes = self
            .host
            .fs
            .read(&toml_path)
            .map_err(|error| Error::from_io("workspace.read", error))?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| Error::operational("workspace.utf8", "xqua.toml is not valid UTF-8"))?;
        let mut doc = DocumentMut::from_str(text)
            .map_err(|error| Error::operational("workspace.parse", error.to_string()))?;
        insert_member(&mut doc, &meta.repo_id, &pin)?;
        atomic_write(
            self.host.fs,
            &self.home.cas_tmp(),
            &toml_path,
            doc.to_string().as_bytes(),
            FileMode::Private,
        )
        .map_err(|error| Error::from_io("workspace.write", error))?;
        Ok(Member {
            repo: meta.repo_id,
            pin,
        })
    }

    /// Unregister a workspace and release its CAS root.
    pub fn remove(&self, name: &str) -> Result<()> {
        self.registry().unregister(name)?;
        let root = RootId::parse(format!("workspace-{name}"))?;
        match Cas::new(self.home, self.host).release(&root) {
            Ok(()) => Ok(()),
            Err(error) if error.code == "cas.no_root" => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Status for one workspace or all of them.
    pub fn status(&self, name: Option<&str>) -> Result<Vec<WorkspaceStatus>> {
        let registrations = match name {
            Some(name) => vec![self.registry().get(name)?],
            None => self.registry().list()?,
        };
        let git = self.git();
        let checkouts = self.checkouts();
        let mut out = Vec::new();
        for registration in registrations {
            let workspace = self.load(&registration.name)?;
            let mut members = Vec::new();
            for member in &workspace.members {
                let member_id = RepoId::parse(member.repo.clone())?;
                let meta = git.load_meta(&member_id)?;
                let tip = meta
                    .as_ref()
                    .and_then(|meta| git.resolve(meta, &member.pin).ok());
                let records = checkouts.for_repo(&member_id)?;
                let clean = if records.is_empty() {
                    None
                } else {
                    Some(
                        records
                            .iter()
                            .all(|record| git.is_clean(&record.path).unwrap_or(false)),
                    )
                };
                members.push(MemberStatus {
                    repo: member.repo.clone(),
                    pin: member.pin.clone(),
                    tip,
                    checkouts: records,
                    clean,
                });
            }
            out.push(WorkspaceStatus {
                name: registration.name.clone(),
                root: registration.root.to_string_lossy().into_owned(),
                members,
                sessions: self.sessions_for(&registration.name)?,
            });
        }
        Ok(out)
    }

    fn sessions_for(&self, workspace: &str) -> Result<Vec<String>> {
        let fs = self.host.fs;
        let dir = self.home.path("sessions");
        let entries = match fs.read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(Error::from_io("workspace.sessions", error)),
        };
        let mut sessions = Vec::new();
        for entry in entries {
            if !entry.is_dir {
                continue;
            }
            let path = dir.join(&entry.name).join("session.toml");
            let Ok(bytes) = fs.read(&path) else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            let Ok(doc) = DocumentMut::from_str(text) else {
                continue;
            };
            if doc.get("workspace").and_then(toml_edit::Item::as_str) == Some(workspace) {
                sessions.push(entry.name.clone());
            }
        }
        sessions.sort();
        Ok(sessions)
    }

    /// Load a workspace configuration directly from `root/xqua.toml` without requiring registration.
    pub fn load_at(&self, root: &Path) -> Result<Workspace> {
        let path = root.join("xqua.toml");
        if self
            .host
            .fs
            .is_symlink(&path)
            .map_err(|error| Error::from_io("workspace.read", error))?
        {
            return Err(Error::operational(
                "workspace.invalid_schema",
                format!("{} must not be a symlink", path.display()),
            ));
        }
        let bytes = self
            .host
            .fs
            .read(&path)
            .map_err(|error| Error::from_io("workspace.read", error))?;
        parse_workspace_bytes(&bytes, root)
    }
}

pub(crate) fn parse_workspace_bytes(bytes: &[u8], root: &Path) -> Result<Workspace> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::operational("workspace.utf8", "xqua.toml is not valid UTF-8"))?;
    let doc = DocumentMut::from_str(text)
        .map_err(|error| Error::operational("workspace.parse", error.to_string()))?;
    let config = parse_document(&doc)?;
    Ok(Workspace {
        name: config.name,
        root: root.to_path_buf(),
        members: config.members,
        gates: config.gates,
        required: config.required,
        scope: config.scope,
        signing: config.signing,
        tasks: config.tasks,
        build: config.build,
        remote: config.remote,
        test: config.test,
        gates_test_cache: config.gates_test_cache,
        prove: config.prove,
        js: config.js,
        python: config.python,
        go: config.go,
        queue_approvals: config.queue_approvals,
        laws: config.laws,
        capabilities: config.capabilities,
    })
}

fn absolute(path: &Path) -> Result<PathBuf> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| Error::from_io("workspace.cwd", error))?
            .join(path)
    };
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            std::path::Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            std::path::Component::RootDir => out.push(std::path::MAIN_SEPARATOR.to_string()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(name) => out.push(name),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use xqua_home::{Home, MapEnv};
    use xqua_os::{Host, ReadPatchMode};

    use super::Workspaces;

    fn test_workspaces(root: &std::path::Path, host: &Host<'_>) -> Home {
        let home_dir = root.join("home");
        fs::create_dir_all(&home_dir).expect("home dir");
        let env = MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let home = Home::resolve(&env, host).expect("resolve home");
        home.ensure(host).expect("ensure home");
        home
    }

    #[test]
    fn find_nearest_discovers_enclosing_unregistered_workspace_and_rejects_broken() {
        let dir = xqua_test_support::scratch("ws-find-nearest");
        let host = Host::real();
        let home = test_workspaces(&dir, &host);
        let workspaces = Workspaces::new(&home, &host);

        let outer = dir.join("outer");
        let nested = outer.join("sub/deep");
        fs::create_dir_all(&nested).expect("nested");
        assert_eq!(workspaces.find_nearest(&nested).expect("none"), None);

        fs::write(
            outer.join("xqua.toml"),
            "[workspace]\nschema = 1\nname = \"outer\"\nmembers = []\n\
             [build]\nread_patch = \"require\"\n",
        )
        .expect("write outer xqua.toml");

        let found = workspaces
            .find_nearest(&nested)
            .expect("find outer")
            .expect("workspace");
        assert_eq!(found.name, "outer");
        assert_eq!(
            found.root,
            xqua_os::simplify_windows_verbatim(fs::canonicalize(&outer).expect("canon outer"))
        );
        assert_eq!(found.build.read_patch, Some(ReadPatchMode::Require));

        // Inner xqua.toml shadows outer.
        let inner = outer.join("sub");
        fs::write(
            inner.join("xqua.toml"),
            "[workspace]\nschema = 1\nname = \"inner\"\nmembers = []\n\
             [build]\nread_patch = \"off\"\n",
        )
        .expect("write inner xqua.toml");
        let found_inner = workspaces
            .find_nearest(&nested)
            .expect("find inner")
            .expect("inner workspace");
        assert_eq!(found_inner.name, "inner");
        assert_eq!(found_inner.build.read_patch, Some(ReadPatchMode::Off));

        // Broken nearest xqua.toml fails closed rather than falling back to outer.
        fs::write(
            inner.join("xqua.toml"),
            "[workspace]\nschema = 1\nname = \"inner\"\nmembers = []\n\
             [build]\nread_patch = \"bogus\"\n",
        )
        .expect("write broken inner");
        let err = workspaces
            .find_nearest(&nested)
            .expect_err("broken nearest must fail closed");
        assert_eq!(err.code, "workspace.invalid_schema");
    }

    #[cfg(unix)]
    #[test]
    fn find_nearest_rejects_symlink_xqua_toml() {
        use std::os::unix::fs::symlink;

        let dir = xqua_test_support::scratch("ws-find-symlink");
        let host = Host::real();
        let home = test_workspaces(&dir, &host);
        let workspaces = Workspaces::new(&home, &host);

        let target = dir.join("real.toml");
        fs::write(
            &target,
            "[workspace]\nschema = 1\nname = \"sym\"\nmembers = []\n",
        )
        .expect("write target");
        let ws_dir = dir.join("ws");
        fs::create_dir_all(&ws_dir).expect("ws dir");
        symlink(&target, ws_dir.join("xqua.toml")).expect("symlink xqua.toml");

        let err = workspaces
            .find_nearest(&ws_dir)
            .expect_err("symlink xqua.toml rejected");
        assert_eq!(err.code, "workspace.invalid_schema");
    }
}

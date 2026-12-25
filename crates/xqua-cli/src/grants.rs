//! Path grants for sandboxed commands: what they are checked against, and whether
//! the user allowed what a repository asks for.
//!
//! A path in the `xqua.toml` of a repository is a request, and so are
//! `sandbox = "off"` and `network = true` of a task or gate, and the remote cache that
//! `[remote]` names. They count only when the user listed them for that workspace under
//! `[[grants]]` in the `config.toml` of the active xqua home. What the user typed on the command line needs no entry.

use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

use serde_json::{Value, json};
use xqua_git::Git;
use xqua_home::{Consent, Home, RemoteMode, home_locations};
use xqua_os::{
    ConsentedPaths, EXIT_OPERATIONAL, EXIT_USAGE, Error, GrantAccess, GrantContext, GrantSpec,
    Host, PathGrants, Result, SandboxMode, UserHomes, path_lies_inside, user_homes,
};
use xqua_record::VerificationSummary;
use xqua_remote::{RemoteUrl, parse_url};
use xqua_workspace::{CheckoutStore, GateSpec, Registry, TaskSpec, Workspace, Workspaces};

use crate::{
    build::canon_simplified,
    run::{Context, inside_git},
};

/// The directories that a command may already write to, which no grant may touch.
pub(crate) struct Roots {
    workspace: Vec<PathBuf>,
    git: Vec<PathBuf>,
}

/// `dirs` and the workspaces around them. In a session these are also every worktree
/// of it, the registered workspace, and every checkout of its repositories.
fn workspace_dirs(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    dirs: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    let mut found = dirs.to_vec();
    if let Some(session) = &context.session {
        let mut repos = Vec::new();
        for repo in &session.repos {
            found.push(PathBuf::from(&repo.worktree));
            repos.push(repo.repo_id.clone());
        }
        if !session.workspace.is_empty() {
            let registered = Workspaces::new(home, host).load(&session.workspace)?;
            found.push(registered.root);
            repos.extend(registered.members.into_iter().map(|member| member.repo));
        }
        for checkout in CheckoutStore::new(home, host).list()? {
            if repos.contains(&checkout.repo_id) {
                found.push(checkout.path);
            }
        }
    } else {
        for dir in dirs {
            found.extend(config_dirs(host, dir)?.into_iter().next());
        }
    }
    Ok(found)
}

/// The nearest directory at or above `dir` with a `.git`. This does not ask git, which
/// may be missing or refuse the repository of another user.
fn enclosing_repository(host: &Host<'_>, dir: &Path) -> Result<Option<PathBuf>> {
    for dir in canon_simplified(host, dir).ancestors() {
        let mark = dir.join(".git");
        match host.fs.metadata(&mark) {
            Ok(_) => return Ok(Some(dir.to_path_buf())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(cannot_check(&mark, &error)),
        }
    }
    Ok(None)
}

impl Roots {
    /// The roots around `dirs`, with their repositories.
    pub(crate) fn find(
        home: &Home,
        host: &Host<'_>,
        context: &Context,
        dirs: &[PathBuf],
    ) -> Result<Self> {
        let mut workspace = workspace_dirs(home, host, context, dirs)?;
        let git_client = Git::new(home, host);
        let mut git = Vec::new();
        for dir in workspace.clone() {
            let exists = host.fs.metadata(&dir).is_ok();
            if !exists || !inside_git(host, &dir) {
                continue;
            }
            workspace.extend(git_client.toplevel(&dir)?);
            git.push(git_client.git_common_dir(&dir)?);
        }
        for list in [&mut workspace, &mut git] {
            list.sort();
            list.dedup();
        }
        Ok(Self { workspace, git })
    }

    /// Add the target directory of a build.
    pub(crate) fn with_target_dir(mut self, dir: &Path) -> Self {
        self.workspace.push(dir.to_path_buf());
        self
    }
}

/// The directories at or above `dir` that hold an `xqua.toml`, nearest first.
fn config_dirs(host: &Host<'_>, dir: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for dir in dir.ancestors() {
        let file = dir.join("xqua.toml");
        match host.fs.file_stat(&file) {
            Ok(None) => {}
            Ok(Some(_)) => found.push(dir.to_path_buf()),
            Err(error) => return Err(cannot_check(&file, &error)),
        }
    }
    Ok(found)
}

fn cannot_check(file: &Path, error: &std::io::Error) -> Error {
    Error::operational(
        "grant.unverifiable",
        format!("cannot check whether {} exists: {error}", file.display()),
    )
}

fn read_env(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

/// The rest of what grants are checked against.
struct Surroundings<'a> {
    users: UserHomes,
    xqua_homes: Vec<PathBuf>,
    path_dirs: Vec<PathBuf>,
    roots: &'a Roots,
}

impl<'a> Surroundings<'a> {
    fn find(home: &Home, host: &Host<'_>, roots: &'a Roots) -> Result<Self> {
        let users = user_homes(host.fs, &read_env)?;
        let mut homes = vec![home.root().to_path_buf()];
        homes.extend(home.default_root().map(Path::to_path_buf));
        homes.extend(users.all.iter().map(|dir| dir.join(".xqua")));
        homes.sort();
        homes.dedup();
        let mut xqua_homes = Vec::new();
        for dir in &homes {
            xqua_homes.extend(home_locations(host.fs, dir)?);
        }
        let path_dirs = read_env("PATH")
            .map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
            .unwrap_or_default()
            .into_iter()
            .filter(|dir| dir.is_absolute())
            .collect();
        Ok(Self {
            users,
            xqua_homes,
            path_dirs,
            roots,
        })
    }

    fn context(&self) -> GrantContext<'_> {
        GrantContext {
            tilde_home: self.users.tilde.as_deref(),
            user_homes: &self.users.all,
            xqua_homes: &self.xqua_homes,
            workspace_roots: &self.roots.workspace,
            git_common_dirs: &self.roots.git,
            path_dirs: &self.path_dirs,
            env: &read_env,
        }
    }
}

/// The grants typed on the command line. Typing them is the user's consent.
pub(crate) fn specs_from_flags(ro: &[OsString], rw: &[OsString]) -> Result<Vec<GrantSpec>> {
    let mut specs = Vec::with_capacity(ro.len() + rw.len());
    for (access, paths) in [(GrantAccess::ReadOnly, ro), (GrantAccess::ReadWrite, rw)] {
        for path in paths {
            let text = path.to_str().ok_or_else(|| {
                Error::usage(
                    "grant.non_utf8",
                    format!("--{}-path {path:?} is not UTF-8", access.as_str()),
                )
            })?;
            specs.push(GrantSpec::parse(access, text).map_err(as_usage)?);
        }
    }
    Ok(specs)
}

/// A mistake in a flag is a usage error.
fn as_usage(mut error: Error) -> Error {
    if error.exit == EXIT_OPERATIONAL && error.code.starts_with("grant.") {
        error.exit = EXIT_USAGE;
    }
    error
}

/// Check grants that the user typed.
pub(crate) fn resolve_typed(
    home: &Home,
    host: &Host<'_>,
    roots: &Roots,
    specs: &[GrantSpec],
) -> Result<Option<PathGrants>> {
    let around = Surroundings::find(home, host, roots)?;
    PathGrants::resolve(host.fs, specs, &around.context()).map_err(as_usage)
}

/// Check grants that the `xqua.toml` in `asked_by` requests, and that the user
/// allowed each of them for exactly that directory.
pub(crate) fn resolve_requested(
    home: &Home,
    host: &Host<'_>,
    roots: &Roots,
    asked_by: &Path,
    specs: &[GrantSpec],
) -> Result<Option<PathGrants>> {
    let around = Surroundings::find(home, host, roots)?;
    let context = around.context();
    let Some(grants) = PathGrants::resolve(host.fs, specs, &context)? else {
        return Ok(None);
    };
    let (asked_by, listed) = read_consent(home, host, &roots.workspace, asked_by)?;
    let consent = ConsentedPaths::resolve(host.fs, &listed.paths, &context).map_err(|error| {
        Error::operational(
            "grant.consent_invalid",
            format!(
                "[[grants]] for {:?} in {}: {} ({})",
                asked_by,
                home.path("config.toml").display(),
                error.message,
                error.code
            ),
        )
    })?;
    let missing = grants.outside(&consent);
    if missing.is_empty() {
        return Ok(Some(grants));
    }
    let mut asks = Vec::new();
    let mut lists = Vec::new();
    for access in [GrantAccess::ReadOnly, GrantAccess::ReadWrite] {
        let name = access.as_str();
        let (declared, paths): (Vec<_>, Vec<_>) = missing
            .iter()
            .filter(|(wanted, ..)| *wanted == access)
            .map(|(_, declared, path)| (format!("{declared:?}"), path.as_str()))
            .unzip();
        if !paths.is_empty() {
            asks.push(format!("{name} access to {}", declared.join(", ")));
            lists.push((format!("{name}_paths"), paths));
        }
    }
    Err(Error::operational(
        "grant.not_allowed",
        format!(
            "the xqua.toml in {:?} asks for {}, which you have not allowed. To allow it, add this to {}:\n\n{}",
            asked_by,
            asks.join(" and "),
            home.path("config.toml").display(),
            entry(&asked_by, &lists),
        ),
    ))
}

/// What the user allowed the `xqua.toml` in `asked_by`, and that directory as an
/// entry has to name it.
fn read_consent(
    home: &Home,
    host: &Host<'_>,
    workspaces: &[PathBuf],
    asked_by: &Path,
) -> Result<(PathBuf, Consent)> {
    check_consent_file(home, host, workspaces)?;
    let resolved = host
        .fs
        .canonicalize(asked_by)
        .map(xqua_os::simplify_windows_verbatim)
        .map_err(|error| Error::from_io("grant.unverifiable", error))?;
    // The `xqua.toml` was read from `asked_by`, which was canonical then. If a link
    // took its place, the entry for its target must not count.
    if resolved != xqua_os::simplify_windows_verbatim(asked_by.to_path_buf()) {
        return Err(Error::operational(
            "grant.unverifiable",
            format!(
                "the workspace {asked_by:?} now leads to {resolved:?}, so xqua cannot tell which entry applies. Run the command again, or register the workspace at its new path"
            ),
        ));
    }
    if resolved.to_str().is_none() {
        return Err(Error::operational(
            "grant.not_allowed",
            format!(
                "the xqua.toml in {resolved:?} asks for something that you have to allow, but no entry can name this directory, because its path is not UTF-8. Rename the directory"
            ),
        ));
    }
    let consent = home.consent(host, &resolved)?;
    Ok((resolved, consent))
}

/// Like [`read_consent`], for a command that works in `dirs`.
fn consent_around(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    dirs: &[PathBuf],
    asked_by: &Path,
) -> Result<(PathBuf, Consent)> {
    let mut workspaces = workspace_dirs(home, host, context, dirs)?;
    for dir in workspaces.clone() {
        if host.fs.metadata(&dir).is_ok() {
            workspaces.extend(enclosing_repository(host, &dir)?);
        }
    }
    read_consent(home, host, &workspaces, asked_by)
}

/// The text of a `[[grants]]` entry for `workspace`.
fn entry(workspace: &Path, lists: &[(String, Vec<&str>)]) -> String {
    let mut text = format!(
        "[[grants]]\nworkspace = {}",
        toml_string(&workspace.to_string_lossy())
    );
    for (key, items) in lists {
        let items: Vec<String> = items.iter().map(|item| toml_string(item)).collect();
        text.push_str(&format!("\n{key} = [{}]", items.join(", ")));
    }
    text
}

/// A TOML string that also shows characters a terminal would hide or act on.
fn toml_string(text: &str) -> String {
    let mut quoted = String::from("\"");
    for c in text.chars() {
        match c {
            '\'' => quoted.push(c),
            '"' | '\\' => quoted.extend(['\\', c]),
            // Rust escapes exactly the characters that are not printable.
            _ if c.escape_debug().len() == 1 => quoted.push(c),
            _ => quoted.push_str(&format!("\\U{:08X}", u32::from(c))),
        }
    }
    quoted.push('"');
    quoted
}

/// What a task or gate can ask for besides paths.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Need {
    SandboxOff,
    Network,
}

/// A task or gate that needs the user's consent. The item is its name as an entry
/// lists it.
pub(crate) struct Ask {
    item: String,
    need: Need,
}

impl Ask {
    pub(crate) fn of_task(task: &TaskSpec) -> Option<Self> {
        Self::of(task.name.clone(), task.sandbox, task.network)
    }

    /// The name of a task cannot contain the colon.
    pub(crate) fn of_gate(gate: &GateSpec) -> Option<Self> {
        Self::of(format!("gate:{}", gate.name), gate.sandbox, gate.network)
    }

    /// Nothing limits the network without a sandbox, so that needs only one item.
    fn of(item: String, sandbox: SandboxMode, network: bool) -> Option<Self> {
        let need = match sandbox {
            SandboxMode::Off => Need::SandboxOff,
            SandboxMode::Auto | SandboxMode::Require if network => Need::Network,
            SandboxMode::Auto | SandboxMode::Require => return None,
        };
        Some(Self { item, need })
    }

    fn allowed_by(&self, consent: &Consent) -> bool {
        consent.sandbox_off.contains(&self.item)
            || (self.need == Need::Network && consent.network.contains(&self.item))
    }

    /// The name for a sentence.
    fn describe(&self) -> String {
        match self.item.strip_prefix("gate:") {
            Some(gate) => format!("gate {gate:?}"),
            None => format!("task {:?}", self.item),
        }
    }
}

/// The items of `asks` with `need`, in order.
fn with_need<'a>(asks: &[&'a Ask], need: Need) -> Vec<&'a Ask> {
    asks.iter()
        .copied()
        .filter(|ask| ask.need == need)
        .collect()
}

/// The entry that allows all of `asks`.
fn entry_for(workspace: &Path, asks: &[&Ask]) -> String {
    let mut lists = Vec::new();
    for (key, need) in [
        ("sandbox_off", Need::SandboxOff),
        ("network", Need::Network),
    ] {
        let found = with_need(asks, need);
        if !found.is_empty() {
            let items = found.iter().map(|ask| ask.item.as_str()).collect();
            lists.push((key.to_string(), items));
        }
    }
    entry(workspace, &lists)
}

/// What everyone has to know who allows `sandbox = "off"`.
const NO_SANDBOX_WARNING: &str = "Without a sandbox a command can read and change all your files.";

/// What everyone has to know who allows a task or gate by name.
const LATER_VERSIONS_WARNING: &str =
    "This also allows whatever these names run in later versions of this repository.";

/// Check that the user allowed the `xqua.toml` in `asked_by` each of `asks`. `dirs`
/// are the directories that the command works in.
pub(crate) fn require_consent(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    dirs: &[PathBuf],
    asked_by: &Path,
    asks: &[Ask],
) -> Result<()> {
    if asks.is_empty() {
        return Ok(());
    }
    let (asked_by, consent) = consent_around(home, host, context, dirs, asked_by)?;
    let missing: Vec<&Ask> = asks
        .iter()
        .filter(|ask| !ask.allowed_by(&consent))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut wants = Vec::new();
    let mut danger = String::new();
    for (need, how) in [
        (Need::SandboxOff, "without a sandbox"),
        (Need::Network, "with network access"),
    ] {
        let found = with_need(&missing, need);
        if found.is_empty() {
            continue;
        }
        if need == Need::SandboxOff {
            danger = format!(" {NO_SANDBOX_WARNING}");
        }
        let names: Vec<String> = found.iter().map(|ask| ask.describe()).collect();
        wants.push(format!("{} {how}", names.join(" and ")));
    }
    Err(Error::operational(
        "grant.not_allowed",
        format!(
            "the xqua.toml in {:?} asks to run {}, which you have not allowed.{danger} If you trust this repository, add the entry below to {}. {LATER_VERSIONS_WARNING}\n\n{}",
            asked_by,
            wants.join(", and "),
            home.path("config.toml").display(),
            entry_for(&asked_by, &missing),
        ),
    ))
}

/// Whether the user allowed the remote cache that a workspace asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RemoteDecision {
    /// `write`: also to upload results.
    Allowed { write: bool },
    /// The reason, and the entry that would allow it. Without one, the reason also
    /// says what helps.
    NotAllowed { why: String, entry: Option<String> },
}

/// Look up `url`, which `[remote]` of the workspace `asked` names, for a command in
/// `cwd`. Only a wrong entry is an error: what cannot be checked is not allowed.
pub(crate) fn remote_consent(
    home: &Home,
    host: &Host<'_>,
    context: &Context,
    cwd: &Path,
    asked: &Workspace,
    url: &RemoteUrl,
) -> Result<RemoteDecision> {
    let dirs = [cwd.to_path_buf(), asked.root.clone()];
    let token_env = asked.remote.token_env.as_deref();
    let error = match consent_around(home, host, context, &dirs, &asked.root) {
        Ok((_, consent)) => {
            if let Some(write) = allowed_mode(&asked.root, &consent, url, token_env)? {
                return Ok(RemoteDecision::Allowed { write });
            }
            let mode = asked.remote.mode.unwrap_or(RemoteMode::ReadOnly);
            return Ok(RemoteDecision::NotAllowed {
                why: "no entry for this workspace has this url and token_env".to_string(),
                entry: Some(remote_entry(&asked.root, url, token_env, mode)),
            });
        }
        Err(error) if error.code == "grant.consent_invalid" => return Err(error),
        Err(error) => error,
    };
    let help = match error.code.as_str() {
        "grant.consent_untrusted" => {
            ". Use an xqua home outside every workspace whose config.toml is a regular file with a single link"
        }
        "grant.unverifiable" => {
            ". Make sure that you can read the workspace, the directories above it, and the config.toml of the xqua home, and run the command again"
        }
        // The message for a path that is not UTF-8 says it already.
        _ => "",
    };
    Ok(RemoteDecision::NotAllowed {
        why: format!("{} ({}){help}", error.message, error.code),
        entry: None,
    })
}

/// Whether `consent` allows uploads to `url` too, or `None` if it does not name it.
fn allowed_mode(
    workspace: &Path,
    consent: &Consent,
    url: &RemoteUrl,
    token_env: Option<&str>,
) -> Result<Option<bool>> {
    let mut found = None;
    for remote in &consent.remotes {
        // Only compared. The settings of the user decide whether http is allowed.
        let listed = parse_url(&remote.url, true).map_err(|_| {
            // The text can hold a password, so the message does not repeat it.
            Error::operational(
                "grant.consent_invalid",
                format!(
                    "[[grants]] entry {} in the config.toml of the xqua home, for {workspace:?}: remote.url must be a file, http, https, s3, or ssh URL without a password, query, or fragment",
                    remote.entry
                ),
            )
        })?;
        if listed == *url && remote.token_env.as_deref() == token_env {
            found = Some(remote.write || found == Some(true));
        }
    }
    Ok(found)
}

/// The entry that allows `url` with `mode`.
fn remote_entry(
    workspace: &Path,
    url: &RemoteUrl,
    token_env: Option<&str>,
    mode: RemoteMode,
) -> String {
    let token = token_env
        .map(|name| format!("token_env = {}, ", toml_string(name)))
        .unwrap_or_default();
    format!(
        "{}\nremote = {{ url = {}, {token}mode = \"{}\" }}",
        entry(workspace, &[]),
        toml_string(&url.sanitized()),
        mode.as_str()
    )
}

/// Refuse to read consent from a file that a repository could have written.
fn check_consent_file(home: &Home, host: &Host<'_>, workspaces: &[PathBuf]) -> Result<()> {
    let refuse = |why: String| {
        Err(Error::operational(
            "grant.consent_untrusted",
            format!(
                "{} cannot allow what an xqua.toml asks for: {why}",
                home.path("config.toml").display()
            ),
        ))
    };
    let mut workspaces = workspaces.to_vec();
    for registered in Registry::new(home, host).list()? {
        workspaces.push(registered.root);
    }
    if path_lies_inside(host.fs, home.root(), &workspaces)? {
        return refuse("the xqua home lies inside a workspace".to_string());
    }
    for dir in [
        home.root().to_path_buf(),
        canon_simplified(host, home.root()),
    ] {
        if let Some(dir) = config_dirs(host, &dir)?.first() {
            return refuse(format!(
                "the xqua home lies below {}, which holds an xqua.toml",
                dir.display()
            ));
        }
    }
    let file = home.path("config.toml");
    let unreadable = |error| Error::from_io("grant.unverifiable", error);
    if host.fs.file_stat(&file).map_err(unreadable)?.is_none() {
        return Ok(());
    }
    if !host.fs.is_regular_file(&file).map_err(unreadable)?
        || xqua_os::file_nlink(&file).map_err(unreadable)? != Some(1)
    {
        return refuse("it must be a regular file with a single link".to_string());
    }
    Ok(())
}

/// What a task requests for the command it starts.
pub(crate) struct TaskGrants {
    /// `ro_paths` and `rw_paths` of the task.
    pub(crate) own: Vec<GrantSpec>,
    /// The flags in its argv, when that is an `xqua exec` command. The text comes
    /// from the repository, so the inner command must not take it for the user's.
    pub(crate) typed: Vec<GrantSpec>,
}

impl TaskGrants {
    /// Read the requests of `task`, whose argv and environment are rendered.
    pub(crate) fn of(
        task: &TaskSpec,
        argv: &[String],
        env: &std::collections::BTreeMap<String, String>,
    ) -> Result<Self> {
        let own = task
            .ro_paths
            .iter()
            .chain(&task.rw_paths)
            .cloned()
            .collect();
        let typed = specs_in_argv(argv)?;
        for spec in &typed {
            let variable = spec.variable();
            // The inner command would expand the path from this environment, and the
            // check here from the user's.
            let names: &[&str] = if spec.declared().starts_with("~/") {
                &["HOME", "USERPROFILE"]
            } else {
                variable.as_slice()
            };
            if let Some(name) = names
                .iter()
                .find(|name| xqua_os::env_get(env, name).is_some())
            {
                return Err(Error::operational(
                    "grant.task_env",
                    format!(
                        "task {} sets {name} in its env, so its argv must not use {:?} as a path grant",
                        task.name,
                        spec.declared()
                    ),
                ));
            }
        }
        if !typed.is_empty() && task.is_cacheable() {
            return Err(Error::operational(
                "grant.nested_action",
                format!(
                    "task {} runs xqua exec with path grants and must set cache = false",
                    task.name
                ),
            ));
        }
        Ok(Self { own, typed })
    }

    /// Whether nothing is requested.
    pub(crate) fn is_empty(&self) -> bool {
        self.own.is_empty() && self.typed.is_empty()
    }
}

/// The grant flags of an `xqua exec` command. Other commands that start xqua are not
/// recognized; an enforced sandbox around them still limits them.
fn specs_in_argv(argv: &[String]) -> Result<Vec<GrantSpec>> {
    let program = argv.first().map(|program| Path::new(program).file_stem());
    if !program
        .flatten()
        .is_some_and(|stem| stem.eq_ignore_ascii_case(OsStr::new("xqua")))
    {
        return Ok(Vec::new());
    }
    match crate::exec_args(argv) {
        Ok(Some(args)) => specs_from_flags(&args.ro_path, &args.rw_path).map_err(|mut error| {
            error.exit = EXIT_OPERATIONAL;
            error
        }),
        Ok(None) => Ok(Vec::new()),
        // Another version might accept what this one does not understand.
        Err(error) if names_a_grant_flag(argv) => Err(Error::operational(
            "grant.bad_syntax",
            format!("cannot read the path grants of {argv:?}: {error}"),
        )),
        Err(_) => Ok(Vec::new()),
    }
}

fn names_a_grant_flag(argv: &[String]) -> bool {
    argv.iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg.starts_with("--ro-path") || arg.starts_with("--rw-path"))
}

/// The `path_grants` entries of a finished command, whose sandbox was `label`.
pub(crate) fn to_json(grants: &PathGrants, label: &str) -> Value {
    finished(grants.report(), label)
}

fn finished(report: Vec<(GrantAccess, String, String)>, label: &str) -> Value {
    entries(
        report,
        "enforced",
        xqua_os::is_enforced_sandbox_label(label),
    )
}

/// The `path_grants` entries of a command that a dry run did not start.
pub(crate) fn predicted_json(grants: &PathGrants, enforced: bool) -> Value {
    entries(grants.report(), "enforced_predicted", enforced)
}

fn entries(report: Vec<(GrantAccess, String, String)>, key: &str, enforced: bool) -> Value {
    report
        .into_iter()
        .map(|(access, declared, path)| {
            json!({
                "access": access.as_str(),
                "declared": declared,
                "path": path,
                key: enforced,
            })
        })
        .collect()
}

/// The requests of one task as entries of the `task.requested` event.
pub(crate) fn event_entries(task: &str, grants: &TaskGrants) -> Vec<Value> {
    grants
        .own
        .iter()
        .chain(&grants.typed)
        .map(|spec| {
            let mut entry = requested_json(spec);
            entry["task"] = json!(task);
            entry
        })
        .collect()
}

/// One request as events list it.
pub(crate) fn requested_json(spec: &GrantSpec) -> Value {
    json!({
        "access": spec.access().as_str(),
        "declared": spec.declared(),
    })
}

/// Say in the proof of a gate run which paths it could use, as written, and that
/// their content is not recorded.
pub(crate) fn add_to_proof(grants: &PathGrants, proof: &mut VerificationSummary) -> Result<()> {
    let declared: Vec<(&str, String)> = grants
        .report()
        .into_iter()
        .map(|(access, declared, _)| (access.as_str(), declared))
        .collect();
    let digest = xqua_cas::hash::blob_key(&xqua_cas::canonical_json(&declared)?);
    proof.witnesses.insert("grants_digest".to_string(), digest);
    proof.assumptions.extend(
        declared
            .iter()
            .map(|(access, path)| format!("path_grant:{access}:{path}")),
    );
    proof
        .unverified
        .push("inputs:path_grants_unrecorded".to_string());
    Ok(())
}

/// The paths of one key as written.
pub(crate) fn declared_json(specs: &[GrantSpec]) -> Value {
    specs.iter().map(|spec| json!(spec.declared())).collect()
}

/// The tags in `xqua task ls` for what a task asks for, empty without any.
pub(crate) fn ls_tag(task: &TaskSpec) -> String {
    let mut tags = String::new();
    if task.sandbox == SandboxMode::Off {
        tags.push_str("\tsandbox=off");
    }
    if task.network {
        tags.push_str("\tnetwork=true");
    }
    let paths = [("ro", &task.ro_paths), ("rw", &task.rw_paths)]
        .into_iter()
        .filter(|(_, specs)| !specs.is_empty())
        .map(|(access, specs)| {
            let paths: Vec<&str> = specs.iter().map(GrantSpec::declared).collect();
            format!("\t{access}=[{}]", paths.join(","))
        });
    tags.extend(paths);
    tags
}

/// Say on stderr what `command` may use, before it starts.
pub(crate) fn announce(command: &str, grants: &PathGrants) {
    let paths: Vec<String> = grants
        .report()
        .into_iter()
        .map(|(access, _, path)| format!("{} {path}", access.as_str()))
        .collect();
    eprintln!("note: {command}: path grants: {}", paths.join(", "));
}

/// Warn when the sandbox that ran limited no paths.
pub(crate) fn warn_unenforced(command: &str, label: &str) {
    if !xqua_os::is_enforced_sandbox_label(label) {
        eprintln!(
            "warning: {command}: the sandbox ({label}) does not limit paths on this system, so the path grants changed nothing"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(ToString::to_string).collect()
    }

    fn found(words: &[&str]) -> std::result::Result<Vec<String>, String> {
        specs_in_argv(&argv(words))
            .map(|specs| {
                specs
                    .iter()
                    .map(|spec| format!("{} {}", spec.access().as_str(), spec.declared()))
                    .collect()
            })
            .map_err(|error| error.code)
    }

    /// The printed entry shows hidden characters. An entry allows one URL with one token
    /// variable.
    #[test]
    fn remote_entry_shows_hidden_characters_and_allows_the_url() {
        let url = parse_url("file:///srv/ca\u{202e}che \"x\"", false).expect("url");
        let root = Path::new("/w/a\u{200b}b");
        let text = remote_entry(root, &url, Some("T"), RemoteMode::ReadWrite);
        assert_eq!(
            text,
            "[[grants]]\nworkspace = \"/w/a\\U0000200Bb\"\nremote = { \
             url = \"file:///srv/ca\\U0000202Eche \\\"x\\\"\", token_env = \"T\", mode = \"read-write\" }"
        );
        let listed = |url: &str, token: Option<&str>, write| Consent {
            remotes: vec![xqua_home::RemoteConsent {
                entry: 7,
                url: url.to_string(),
                token_env: token.map(str::to_string),
                write,
            }],
            ..Consent::default()
        };
        let same = "file:///srv/ca\u{202e}che \"x\"";
        let mut consent = listed(same, Some("T"), true);
        assert_eq!(
            allowed_mode(root, &consent, &url, Some("T")).unwrap(),
            Some(true)
        );
        assert_eq!(allowed_mode(root, &consent, &url, None).unwrap(), None);
        // A later entry with less does not take the upload away.
        consent
            .remotes
            .extend(listed(same, Some("T"), false).remotes);
        assert_eq!(
            allowed_mode(root, &consent, &url, Some("T")).unwrap(),
            Some(true)
        );
        // http compares here also where only the user may turn it on.
        let http = parse_url("http://cache.example.test/a", true).expect("url");
        let consent = listed("HTTP://Cache.Example.Test/a/", None, false);
        assert_eq!(
            allowed_mode(root, &consent, &http, None).unwrap(),
            Some(false)
        );
        // The error says which entry it is, but not what stands there.
        let bad = listed("https://user:made-up@cache.example.test", None, false);
        let error = allowed_mode(root, &bad, &http, None).unwrap_err();
        assert_eq!(error.code, "grant.consent_invalid");
        assert!(error.message.contains("entry 7"), "{}", error.message);
        assert!(error.message.contains("/w/a"), "{}", error.message);
        assert!(!error.message.contains("made-up"), "{}", error.message);
    }

    #[test]
    fn task_argv_grants_are_found() {
        let both = ["ro ~/a", "rw /b/c"];
        for words in [
            &["xqua", "exec", "--ro-path", "~/a", "--rw-path=/b/c"][..],
            &[
                "/opt/bin/xqua",
                "exec",
                "--rw-path=/b/c",
                "--ro-path=~/a",
                "--",
                "x",
            ],
            &[
                "xqua.exe",
                "--lock-timeout",
                "5",
                "exec",
                "--ro-path=~/a",
                "--rw-path=/b/c",
            ],
        ] {
            assert_eq!(found(words).unwrap(), both, "{words:?}");
        }
        for words in [
            &["xqua", "exec", "-p", "tool", "--", "--ro-path", "/a/b"][..],
            &["xqua", "build", "--release"],
            &["xqua", "exec", "--unknown"],
            &["tool", "exec", "--ro-path", "/a/b"],
        ] {
            assert!(found(words).unwrap().is_empty(), "{words:?}");
        }
        for words in [
            &["xqua", "exec", "--unknown", "--ro-path", "/a/b"][..],
            &["xqua", "exec", "--ro-path", "/a/../b"],
        ] {
            assert_eq!(found(words).unwrap_err(), "grant.bad_syntax", "{words:?}");
        }
    }

    #[test]
    fn grants_json_reports_injected_status() {
        let report = || vec![(GrantAccess::ReadWrite, "~/a".into(), "/h/a".into())];
        let entry = |key: &str, value: bool| json!([{"access": "rw", "declared": "~/a", "path": "/h/a", key: value}]);
        for (label, enforced) in [
            ("unsupported", false),
            ("windows-restricted-v2", false),
            ("off", false),
            ("landlock-v7", true),
            ("seatbelt-v1", true),
        ] {
            assert_eq!(finished(report(), label), entry("enforced", enforced));
        }
        for predicted in [false, true] {
            assert_eq!(
                entries(report(), "enforced_predicted", predicted),
                entry("enforced_predicted", predicted)
            );
        }
    }

    #[test]
    fn typed_mistakes_are_usage_errors() {
        let error = specs_from_flags(&["a/../b".into()], &[]).unwrap_err();
        assert_eq!((error.code.as_str(), error.exit), ("grant.bad_syntax", 1));
    }
}

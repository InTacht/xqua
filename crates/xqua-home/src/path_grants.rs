//! `[[grants]]` in `config.toml`: what the user lets the `xqua.toml` of a workspace
//! ask for.

use std::path::{Path, PathBuf};

use toml_edit::{DocumentMut, Item, TableLike, Value};
use xqua_os::{Error, Fs, GrantAccess, GrantSpec, Host, Result};

use crate::{HOME_DIRS, Home};

fn invalid(message: impl std::fmt::Display) -> Error {
    Error::operational(
        "grant.consent_invalid",
        format!("[[grants]] in the config.toml of the xqua home: {message}"),
    )
}

/// What the user allowed one workspace. A plain item is the name of a task, and
/// `gate:<name>` is a gate.
#[derive(Debug, Default)]
pub struct Consent {
    /// Paths outside the workspace.
    pub paths: Vec<GrantSpec>,
    /// Items that may run without a sandbox, and so also with network access.
    pub sandbox_off: Vec<String>,
    /// Items that may use the network inside their sandbox.
    pub network: Vec<String>,
    /// Remote caches that `[remote]` may name.
    pub remotes: Vec<RemoteConsent>,
}

/// One remote cache that the user allowed. This crate has no network code, so the
/// URL stays text.
#[derive(Debug, PartialEq, Eq)]
pub struct RemoteConsent {
    /// The number of the entry in the file, from 1.
    pub entry: usize,
    pub url: String,
    /// The variable whose value the cache may receive as a token.
    pub token_env: Option<String>,
    /// Whether results may also be uploaded.
    pub write: bool,
}

impl Home {
    /// What is listed for the workspace whose `xqua.toml` lies in `workspace`, a
    /// canonical directory. An entry must name exactly that directory. Paths of
    /// other workspaces are not checked.
    pub fn consent(&self, host: &Host<'_>, workspace: &Path) -> Result<Consent> {
        let bytes = match host.fs.read(&self.path("config.toml")) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Consent::default());
            }
            Err(error) => return Err(Error::from_io("home.config_read", error)),
        };
        parse(&bytes, workspace)
    }
}

/// The home at `root` and what it consists of. A part can be a link or a mount that
/// leads out of the home, and must be protected where it really is.
pub fn home_locations(fs: &dyn Fs, root: &Path) -> Result<Vec<PathBuf>> {
    let mut found = vec![root.to_path_buf()];
    match fs.read_dir(root) {
        Ok(entries) => found.extend(entries.iter().map(|entry| root.join(&entry.name))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(found),
        Err(error) => {
            return Err(Error::operational(
                "grant.unverifiable",
                format!(
                    "cannot check path grants against {}: {error}",
                    root.display()
                ),
            ));
        }
    }
    found.extend(HOME_DIRS.iter().map(|dir| root.join(dir)));
    found.sort();
    found.dedup();
    Ok(found)
}

fn parse(bytes: &[u8], workspace: &Path) -> Result<Consent> {
    let text = std::str::from_utf8(bytes).map_err(invalid)?;
    let doc: DocumentMut = text.parse().map_err(invalid)?;
    let mut consent = Consent::default();
    for (index, entry) in entries(doc.get("grants"))?.into_iter().enumerate() {
        for (key, _) in entry.iter() {
            if !matches!(
                key,
                "workspace" | "ro_paths" | "rw_paths" | "sandbox_off" | "network" | "remote"
            ) {
                return Err(invalid(format!("unknown key {key}")));
            }
        }
        let root = entry
            .get("workspace")
            .and_then(Item::as_str)
            .map(Path::new)
            .filter(|root| root.is_absolute())
            .ok_or_else(|| invalid("workspace must be an absolute path"))?;
        let ro = strings(entry, "ro_paths")?;
        let rw = strings(entry, "rw_paths")?;
        let sandbox_off = names(entry, "sandbox_off")?;
        let network = names(entry, "network")?;
        let remote = entry
            .get("remote")
            .map(|item| remote(index + 1, item))
            .transpose()?;
        // Links are not resolved. Whoever controls one could make this entry count
        // for another workspace.
        if root != workspace {
            continue;
        }
        for (access, paths) in [(GrantAccess::ReadOnly, ro), (GrantAccess::ReadWrite, rw)] {
            for path in paths {
                if path.starts_with('$') {
                    return Err(invalid(format!("{path:?} must not use a variable")));
                }
                consent
                    .paths
                    .push(GrantSpec::parse(access, path).map_err(|e| invalid(e.message))?);
            }
        }
        consent.sandbox_off.extend(sandbox_off);
        consent.network.extend(network);
        consent.remotes.extend(remote);
    }
    Ok(consent)
}

fn entries(item: Option<&Item>) -> Result<Vec<&dyn TableLike>> {
    match item {
        None => Ok(Vec::new()),
        Some(Item::ArrayOfTables(tables)) => {
            Ok(tables.iter().map(|table| table as &dyn TableLike).collect())
        }
        Some(Item::Value(Value::Array(values))) => values
            .iter()
            .map(|value| {
                value
                    .as_inline_table()
                    .map(|table| table as &dyn TableLike)
                    .ok_or_else(|| invalid("every entry must be a table"))
            })
            .collect(),
        Some(_) => Err(invalid("it must be an array of tables")),
    }
}

fn strings<'a>(entry: &'a dyn TableLike, key: &str) -> Result<Vec<&'a str>> {
    let Some(item) = entry.get(key) else {
        return Ok(Vec::new());
    };
    item.as_array()
        .and_then(|values| values.iter().map(Value::as_str).collect())
        .ok_or_else(|| invalid(format!("{key} must be an array of strings")))
}

/// Names of tasks and gates. There is no wildcard: a repository could add a task
/// later.
fn names(entry: &dyn TableLike, key: &str) -> Result<Vec<String>> {
    let names = strings(entry, key)?;
    if let Some(bad) = names.iter().find(|name| matches!(**name, "" | "*")) {
        return Err(invalid(format!(
            "{key} must name every task or gate:<name>, not {bad:?}"
        )));
    }
    Ok(names.into_iter().map(str::to_string).collect())
}

fn remote(entry: usize, item: &Item) -> Result<RemoteConsent> {
    let table = item
        .as_table_like()
        .ok_or_else(|| invalid("remote must be a table"))?;
    for (key, _) in table.iter() {
        if !matches!(key, "url" | "token_env" | "mode") {
            return Err(invalid(format!("unknown key remote.{key}")));
        }
    }
    let text = |key: &str| {
        table
            .get(key)
            .map(|item| {
                item.as_str()
                    .ok_or_else(|| invalid(format!("remote.{key} must be a string")))
            })
            .transpose()
    };
    Ok(RemoteConsent {
        entry,
        url: text("url")?
            .ok_or_else(|| invalid("remote needs a url"))?
            .to_string(),
        token_env: text("token_env")?.map(str::to_string),
        write: match text("mode")? {
            None | Some("read") => false,
            Some("read-write") => true,
            Some(_) => return Err(invalid("remote.mode must be read or read-write")),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = if cfg!(windows) { "C:/w/a" } else { "/w/a" };

    fn listed(text: &str) -> std::result::Result<Vec<String>, String> {
        parse(text.replace("ROOT", ROOT).as_bytes(), Path::new(ROOT))
            .map(|consent| {
                consent
                    .paths
                    .iter()
                    .map(|spec| format!("{} {}", spec.access().as_str(), spec.declared()))
                    .collect()
            })
            .map_err(|error| error.code)
    }

    #[test]
    fn consent_is_read_for_exactly_one_workspace() {
        let text = "[[grants]]\nworkspace = \"ROOT\"\nro_paths = [\"~/a\"]\nrw_paths = [\"/b/c\"]\n\
                    [[grants]]\nworkspace = \"ROOT/sub\"\nro_paths = [\"/sub/x\"]\n\
                    [[grants]]\nworkspace = \"ROOT\"\nro_paths = [\"/d/e\"]\n";
        assert_eq!(listed(text).unwrap(), ["ro ~/a", "rw /b/c", "ro /d/e"]);
        let inline = "grants = [{ workspace = \"ROOT\", ro_paths = [\"/d/e\"] }]";
        assert_eq!(listed(inline).unwrap(), ["ro /d/e"]);
        assert!(listed("").unwrap().is_empty());
        let parent = "[[grants]]\nworkspace = \"ROOT/..\"\nro_paths = [\"/d/e\"]\n";
        assert!(listed(parent).unwrap().is_empty());
        let nested = parse(
            text.replace("ROOT", ROOT).as_bytes(),
            &Path::new(ROOT).join("other"),
        );
        assert!(nested.unwrap().paths.is_empty());
        // The table had this name only in unreleased versions.
        let old = "[[path_grants]]\nworkspace = \"ROOT\"\nro_paths = [\"/d/e\"]\n";
        assert!(listed(old).unwrap().is_empty());
    }

    #[test]
    fn names_of_all_entries_for_the_workspace_add_up() {
        let text = "[[grants]]\nworkspace = \"ROOT\"\nsandbox_off = [\"a\", \"gate:b c\"]\n\
                    [[grants]]\nworkspace = \"ROOT/sub\"\nsandbox_off = [\"x\"]\nnetwork = [\"x\"]\n\
                    [[grants]]\nworkspace = \"ROOT\"\nsandbox_off = [\"d\"]\nnetwork = [\"e\"]\n";
        let consent = parse(text.replace("ROOT", ROOT).as_bytes(), Path::new(ROOT)).unwrap();
        assert_eq!(consent.sandbox_off, ["a", "gate:b c", "d"]);
        assert_eq!(consent.network, ["e"]);
        assert!(consent.paths.is_empty());
    }

    #[test]
    fn remotes_of_all_entries_for_the_workspace_add_up() {
        let text = "[[grants]]\nworkspace = \"ROOT\"\nremote = { url = \"u\" }\n\
                    [[grants]]\nworkspace = \"ROOT/sub\"\nremote = { url = \"x\" }\n\
                    [[grants]]\nworkspace = \"ROOT\"\n[grants.remote]\nurl = \"v\"\n\
                    token_env = \"T\"\nmode = \"read-write\"\n";
        let consent = parse(text.replace("ROOT", ROOT).as_bytes(), Path::new(ROOT)).unwrap();
        let expected = [(1, "u", None, false), (3, "v", Some("T"), true)];
        assert_eq!(
            consent.remotes,
            expected.map(|(entry, url, token_env, write)| RemoteConsent {
                entry,
                url: url.to_string(),
                token_env: token_env.map(str::to_string),
                write,
            })
        );
    }

    #[test]
    fn bad_consent_is_refused() {
        for text in [
            "grants = 1",
            "grants = [1]",
            "[grants]\nworkspace = \"ROOT\"",
            "[[grants]]\nro_paths = [\"/a/b\"]",
            "[[grants]]\nworkspace = \"relative\"",
            "[[grants]]\nworkspace = \"~/ws\"",
            "[[grants]]\nworkspace = \"ROOT\"\nread = [\"/a/b\"]",
            "[[grants]]\nworkspace = \"ROOT/other\"\nread = []",
            "[[grants]]\nworkspace = \"ROOT\"\nro_paths = \"/a/b\"",
            "[[grants]]\nworkspace = \"ROOT\"\nro_paths = [1]",
            "[[grants]]\nworkspace = \"ROOT\"\nro_paths = [\"$DATA/b\"]",
            "[[grants]]\nworkspace = \"ROOT\"\nrw_paths = [\"a/../b\"]",
            "[[grants]]\nworkspace = \"ROOT\"\nsandbox_off = [\"*\"]",
            "[[grants]]\nworkspace = \"ROOT\"\nnetwork = [\"a\", \"*\"]",
            "[[grants]]\nworkspace = \"ROOT\"\nsandbox_off = [\"\"]",
            "[[grants]]\nworkspace = \"ROOT\"\nsandbox_off = [true]",
            "[[grants]]\nworkspace = \"ROOT\"\nsandbox_off = true",
            "[[grants]]\nworkspace = \"ROOT\"\nnetwork = true",
            "[[grants]]\nworkspace = \"ROOT\"\nremote = \"https://a.example\"",
            "[[grants]]\nworkspace = \"ROOT\"\nremote = {}",
            "[[grants]]\nworkspace = \"ROOT\"\nremote = { url = 1 }",
            "[[grants]]\nworkspace = \"ROOT\"\nremote = { url = \"u\", token = \"t\" }",
            "[[grants]]\nworkspace = \"ROOT\"\nremote = { url = \"u\", token_env = 1 }",
            "[[grants]]\nworkspace = \"ROOT\"\nremote = { url = \"u\", mode = \"off\" }",
        ] {
            assert_eq!(listed(text).unwrap_err(), "grant.consent_invalid", "{text}");
        }
        // The paths of another workspace do not matter here.
        let other = "[[grants]]\nworkspace = \"ROOT/other\"\nro_paths = [\"$DATA\"]";
        assert!(listed(other).unwrap().is_empty());
    }

    #[test]
    fn config_accepts_the_table_without_reading_it() {
        let text = "[[grants]]\nworkspace = 1\n";
        let (_, warnings) = crate::Config::parse(text.as_bytes()).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}

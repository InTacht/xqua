//! `[[path_grants]]` in `config.toml`: the paths that the user lets the
//! `xqua.toml` of a workspace ask for.

use std::path::{Path, PathBuf};

use toml_edit::{DocumentMut, Item, TableLike, Value};
use xqua_os::{Error, Fs, GrantAccess, GrantSpec, Host, Result};

use crate::{HOME_DIRS, Home};

fn invalid(message: impl std::fmt::Display) -> Error {
    Error::operational(
        "grant.consent_invalid",
        format!("[[path_grants]] in the config.toml of the xqua home: {message}"),
    )
}

impl Home {
    /// The paths listed for the workspace whose `xqua.toml` lies in `workspace`, a
    /// canonical directory. An entry must name exactly that directory. Paths of
    /// other workspaces are not checked.
    pub fn path_grant_consent(&self, host: &Host<'_>, workspace: &Path) -> Result<Vec<GrantSpec>> {
        let bytes = match host.fs.read(&self.path("config.toml")) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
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

fn parse(bytes: &[u8], workspace: &Path) -> Result<Vec<GrantSpec>> {
    let text = std::str::from_utf8(bytes).map_err(invalid)?;
    let doc: DocumentMut = text.parse().map_err(invalid)?;
    let mut specs = Vec::new();
    for entry in entries(doc.get("path_grants"))? {
        for (key, _) in entry.iter() {
            if !matches!(key, "workspace" | "ro_paths" | "rw_paths") {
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
                specs.push(GrantSpec::parse(access, path).map_err(|e| invalid(e.message))?);
            }
        }
    }
    Ok(specs)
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

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = if cfg!(windows) { "C:/w/a" } else { "/w/a" };

    fn listed(text: &str) -> std::result::Result<Vec<String>, String> {
        parse(text.replace("ROOT", ROOT).as_bytes(), Path::new(ROOT))
            .map(|specs| {
                specs
                    .iter()
                    .map(|spec| format!("{} {}", spec.access().as_str(), spec.declared()))
                    .collect()
            })
            .map_err(|error| error.code)
    }

    #[test]
    fn consent_is_read_for_exactly_one_workspace() {
        let text = "[[path_grants]]\nworkspace = \"ROOT\"\nro_paths = [\"~/a\"]\nrw_paths = [\"/b/c\"]\n\
                    [[path_grants]]\nworkspace = \"ROOT/sub\"\nro_paths = [\"/sub/x\"]\n\
                    [[path_grants]]\nworkspace = \"ROOT\"\nro_paths = [\"/d/e\"]\n";
        assert_eq!(listed(text).unwrap(), ["ro ~/a", "rw /b/c", "ro /d/e"]);
        let inline = "path_grants = [{ workspace = \"ROOT\", ro_paths = [\"/d/e\"] }]";
        assert_eq!(listed(inline).unwrap(), ["ro /d/e"]);
        assert!(listed("").unwrap().is_empty());
        let parent = "[[path_grants]]\nworkspace = \"ROOT/..\"\nro_paths = [\"/d/e\"]\n";
        assert!(listed(parent).unwrap().is_empty());
        let nested = parse(
            text.replace("ROOT", ROOT).as_bytes(),
            &Path::new(ROOT).join("other"),
        );
        assert!(nested.unwrap().is_empty());
    }

    #[test]
    fn bad_consent_is_refused() {
        for text in [
            "path_grants = 1",
            "path_grants = [1]",
            "[path_grants]\nworkspace = \"ROOT\"",
            "[[path_grants]]\nro_paths = [\"/a/b\"]",
            "[[path_grants]]\nworkspace = \"relative\"",
            "[[path_grants]]\nworkspace = \"~/ws\"",
            "[[path_grants]]\nworkspace = \"ROOT\"\nread = [\"/a/b\"]",
            "[[path_grants]]\nworkspace = \"ROOT/other\"\nread = []",
            "[[path_grants]]\nworkspace = \"ROOT\"\nro_paths = \"/a/b\"",
            "[[path_grants]]\nworkspace = \"ROOT\"\nro_paths = [1]",
            "[[path_grants]]\nworkspace = \"ROOT\"\nro_paths = [\"$DATA/b\"]",
            "[[path_grants]]\nworkspace = \"ROOT\"\nrw_paths = [\"a/../b\"]",
        ] {
            assert_eq!(listed(text).unwrap_err(), "grant.consent_invalid", "{text}");
        }
        // The paths of another workspace do not matter here.
        let other = "[[path_grants]]\nworkspace = \"ROOT/other\"\nro_paths = [\"$DATA\"]";
        assert!(listed(other).unwrap().is_empty());
    }

    #[test]
    fn config_accepts_the_table_without_reading_it() {
        let text = "[[path_grants]]\nworkspace = 1\n";
        let (_, warnings) = crate::Config::parse(text.as_bytes()).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
    }
}

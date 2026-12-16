//! `pnpm-lock.yaml` lockfileVersion `'6.0'`, `'6.1'`, and `'9.0'`.
//!
//! Strict indentation-driven YAML subset. The result is a [`PackageLock`] with
//! the same [`NpmLockPackage`] records `package-lock.json` produces, so fetch
//! and the JS engine do not grow a second install model.
//!
//! Discovery prefers `package-lock.json` when both lockfiles exist. This parser
//! runs for `pnpm-lock.yaml` only.
//!
//! External tarballs require `sha512-` or `sha256-` integrity. `sha1-` and a missing
//! digest are refused. Package names and `link:` / `file:` targets reject path
//! traversal, symlink segments, and unsafe names. Registry tarballs default to
//! `https://registry.npmjs.org/<name>/-/<tarball>.tgz` when `resolution.tarball`
//! is absent.
//!
//! Canonical order is lexicographic keys inside `importers`, `packages`,
//! `snapshots`, `dependencies`, `devDependencies`, `optionalDependencies`, and
//! `peerDependencies`. Top-level key order is the order pnpm writes.
//!
//! ceiling: `hasBin: true` is accepted, but pnpm does not record bin relative
//! paths, so [`NpmLockPackage::bin`] stays empty, revisit: pnpm bin path fields.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use xqua_os::{Error, Result};

use crate::lock::{
    MAX_PACKAGE_LOCK_BYTES, NpmIntegrity, NpmLockPackage, PackageLock, parse_sri_integrity,
    validate_resolved_url,
};

const ORDERED_MAPS: &[&str] = &[
    "importers",
    "packages",
    "snapshots",
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
];

/// Parse `pnpm-lock.yaml` bytes into the shared JS lock model.
pub fn parse_pnpm_lock(bytes: &[u8], path: &Path) -> Result<PackageLock> {
    Ok(parse_with_order(preamble(bytes, path)?, path)?.0)
}

pub(crate) fn parse_pnpm_text(text: &str, path: &Path) -> Result<PackageLock> {
    Ok(parse_with_order(text, path)?.0)
}

pub(crate) fn check_pnpm_canonical(bytes: &[u8]) -> Result<bool> {
    let path = Path::new("pnpm-lock.yaml");
    Ok(parse_with_order(preamble(bytes, path)?, path)?.1)
}

pub(crate) fn looks_like_pnpm_lock(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes)
        .ok()
        .is_some_and(looks_like_pnpm_text)
}

pub(crate) fn is_pnpm_lock_input(path: &Path, text: &str) -> bool {
    match path.file_name().and_then(|name| name.to_str()) {
        Some("pnpm-lock.yaml") => true,
        Some("package-lock.json") => false,
        _ => looks_like_pnpm_text(text),
    }
}

fn looks_like_pnpm_text(text: &str) -> bool {
    for line in text.lines() {
        let trimmed = line.trim().trim_start_matches('\u{feff}');
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        return trimmed.starts_with("lockfileVersion:");
    }
    false
}

fn preamble<'a>(bytes: &'a [u8], path: &Path) -> Result<&'a str> {
    if bytes.len() > MAX_PACKAGE_LOCK_BYTES {
        return Err(Error::operational(
            "js.lock_invalid",
            format!(
                "{} is {} bytes, exceeding MAX_PACKAGE_LOCK_BYTES ({})",
                path.display(),
                bytes.len(),
                MAX_PACKAGE_LOCK_BYTES
            ),
        ));
    }
    if bytes.starts_with(b"\xef\xbb\xbf") {
        return Err(Error::operational(
            "js.lock_invalid",
            format!("{} starts with a byte order mark", path.display()),
        ));
    }
    std::str::from_utf8(bytes).map_err(|_| {
        Error::operational(
            "js.lock_invalid",
            format!("{} is not valid UTF-8", path.display()),
        )
    })
}

fn parse_with_order(text: &str, path: &Path) -> Result<(PackageLock, bool)> {
    let lines = preprocess(text, path)?;
    if lines.is_empty() {
        return Err(lock_err(path, 1, "pnpm lockfile is empty"));
    }
    if lines[0].indent != 0 {
        return Err(lock_err(
            path,
            lines[0].no,
            "pnpm lockfile root keys must be unindented",
        ));
    }
    let mut index = 0;
    let doc = parse_map(&lines, &mut index, 0, path)?;
    if index != lines.len() {
        return Err(lock_err(
            path,
            lines[index].no,
            "unexpected trailing YAML content",
        ));
    }
    let mut canonical = true;
    note_tree(&doc, "", &mut canonical);
    let lock = convert(&doc, path)?;
    Ok((lock, canonical))
}

fn lock_err(path: &Path, line: usize, message: impl AsRef<str>) -> Error {
    Error::operational(
        "js.lock_invalid",
        format!("{}:{line}: {}", path.display(), message.as_ref()),
    )
}

fn lock_msg(path: &Path, message: impl AsRef<str>) -> Error {
    Error::operational(
        "js.lock_invalid",
        format!("{}: {}", path.display(), message.as_ref()),
    )
}

struct SrcLine {
    no: usize,
    indent: usize,
    text: String,
}

enum Yaml {
    Scalar(String),
    Map(Vec<(String, Yaml)>),
    Seq(Vec<Yaml>),
}

impl Yaml {
    fn as_map(&self) -> Option<&[(String, Yaml)]> {
        match self {
            Yaml::Map(entries) => Some(entries),
            _ => None,
        }
    }

    fn as_scalar(&self) -> Option<&str> {
        match self {
            Yaml::Scalar(text) => Some(text),
            _ => None,
        }
    }
}

fn preprocess(text: &str, path: &Path) -> Result<Vec<SrcLine>> {
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let no = idx + 1;
        if raw.as_bytes().contains(&b'\t') {
            return Err(lock_err(path, no, "tabs are not allowed in pnpm-lock.yaml"));
        }
        let content = strip_comment(raw.trim_end_matches('\r'));
        if content.trim().is_empty() {
            continue;
        }
        let indent = content.chars().take_while(|ch| *ch == ' ').count();
        let body = content[indent..].to_string();
        if body.is_empty() {
            continue;
        }
        out.push(SrcLine {
            no,
            indent,
            text: body,
        });
    }
    Ok(out)
}

fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if escaped {
            escaped = false;
            index += 1;
            continue;
        }
        match byte {
            b'\\' if in_double => escaped = true,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single
                && !in_double
                && (index == 0 || bytes[index - 1].is_ascii_whitespace()) =>
            {
                return line[..index].trim_end();
            }
            _ => {}
        }
        index += 1;
    }
    line.trim_end()
}

fn parse_map(lines: &[SrcLine], index: &mut usize, indent: usize, path: &Path) -> Result<Yaml> {
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    while *index < lines.len() {
        if lines[*index].indent < indent {
            break;
        }
        if lines[*index].indent > indent {
            return Err(lock_err(
                path,
                lines[*index].no,
                "unexpected indentation in mapping",
            ));
        }
        let no = lines[*index].no;
        let text = lines[*index].text.clone();
        let (key, rest) = split_key(&text, no, path)?;
        if !seen.insert(key.clone()) {
            return Err(lock_err(path, no, format!("duplicate key {key:?}")));
        }
        *index += 1;
        let value = if is_block_scalar(rest) {
            parse_block_scalar(lines, index, indent)?
        } else if !rest.is_empty() {
            parse_inline(rest, no, path)?
        } else if *index >= lines.len() || lines[*index].indent <= indent {
            Yaml::Scalar(String::new())
        } else {
            let child_indent = lines[*index].indent;
            if is_list_item(&lines[*index].text) {
                parse_seq(lines, index, child_indent, path)?
            } else {
                parse_map(lines, index, child_indent, path)?
            }
        };
        entries.push((key, value));
    }
    Ok(Yaml::Map(entries))
}

fn parse_seq(lines: &[SrcLine], index: &mut usize, indent: usize, path: &Path) -> Result<Yaml> {
    let mut items = Vec::new();
    while *index < lines.len() {
        let line = &lines[*index];
        if line.indent != indent || !is_list_item(&line.text) {
            break;
        }
        let no = line.no;
        let rest = list_rest(&line.text).ok_or_else(|| {
            lock_err(
                path,
                no,
                "list items must be '-' or '- ' followed by a value",
            )
        })?;
        *index += 1;
        let item = if rest.is_empty() {
            if *index >= lines.len() || lines[*index].indent <= indent {
                Yaml::Scalar(String::new())
            } else {
                let child_indent = lines[*index].indent;
                if is_list_item(&lines[*index].text) {
                    parse_seq(lines, index, child_indent, path)?
                } else {
                    parse_map(lines, index, child_indent, path)?
                }
            }
        } else if rest.starts_with('{') || rest.starts_with('[') {
            parse_flow(rest, no, path)?
        } else {
            Yaml::Scalar(unquote_scalar(rest, no, path)?)
        };
        items.push(item);
    }
    if items.is_empty() {
        return Err(lock_err(path, 1, "empty YAML list"));
    }
    Ok(Yaml::Seq(items))
}

fn parse_block_scalar(lines: &[SrcLine], index: &mut usize, parent_indent: usize) -> Result<Yaml> {
    let mut parts = Vec::new();
    while *index < lines.len() && lines[*index].indent > parent_indent {
        parts.push(lines[*index].text.clone());
        *index += 1;
    }
    Ok(Yaml::Scalar(parts.join("\n")))
}

fn is_block_scalar(rest: &str) -> bool {
    matches!(rest, "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

fn is_list_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn list_rest(text: &str) -> Option<&str> {
    if text == "-" {
        Some("")
    } else {
        text.strip_prefix("- ")
    }
}

fn split_key<'a>(text: &'a str, line: usize, path: &Path) -> Result<(String, &'a str)> {
    let text = text.trim();
    if text.starts_with('\'') || text.starts_with('"') {
        let (key, consumed) = take_quoted(text, line, path)?;
        let rest = text[consumed..].trim_start();
        if !rest.starts_with(':') {
            return Err(lock_err(path, line, "expected ':' after a quoted key"));
        }
        if key.is_empty() {
            return Err(lock_err(path, line, "empty mapping key"));
        }
        return Ok((key, rest[1..].trim_start()));
    }
    reject_yaml_syntax(text, line, path)?;
    let Some((key, rest)) = text.split_once(':') else {
        return Err(lock_err(
            path,
            line,
            format!("expected 'key:' mapping, found {text:?}"),
        ));
    };
    let key = key.trim();
    if key.is_empty() || key.contains(' ') {
        return Err(lock_err(path, line, format!("invalid mapping key {key:?}")));
    }
    Ok((key.to_string(), rest.trim_start()))
}

fn parse_inline(rest: &str, line: usize, path: &Path) -> Result<Yaml> {
    let rest = rest.trim();
    if rest.is_empty() {
        return Ok(Yaml::Scalar(String::new()));
    }
    if rest.starts_with('{') || rest.starts_with('[') {
        return parse_flow(rest, line, path);
    }
    if rest.starts_with('|') || rest.starts_with('>') {
        return Err(lock_err(
            path,
            line,
            "multiline YAML scalars must occupy the following indented lines",
        ));
    }
    Ok(Yaml::Scalar(unquote_scalar(rest, line, path)?))
}

fn unquote_scalar(raw: &str, line: usize, path: &Path) -> Result<String> {
    let raw = raw.trim();
    if raw.starts_with('\'') || raw.starts_with('"') {
        let (text, consumed) = take_quoted(raw, line, path)?;
        let rest = raw[consumed..].trim();
        if !rest.is_empty() {
            return Err(lock_err(
                path,
                line,
                format!("trailing {rest:?} after a quoted scalar"),
            ));
        }
        return Ok(text);
    }
    reject_yaml_syntax(raw, line, path)?;
    Ok(raw.to_string())
}

fn reject_yaml_syntax(raw: &str, line: usize, path: &Path) -> Result<()> {
    if raw.starts_with('&')
        || raw.starts_with('*')
        || raw.starts_with("!!")
        || raw.starts_with("<<")
    {
        return Err(lock_err(
            path,
            line,
            "YAML anchors, aliases, tags, and merge keys are not supported",
        ));
    }
    Ok(())
}

fn take_quoted(text: &str, line: usize, path: &Path) -> Result<(String, usize)> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Err(lock_err(path, line, "empty quoted scalar"));
    }
    let quote = bytes[0];
    let mut index = 1;
    let mut out = String::new();
    if quote == b'\'' {
        while index < bytes.len() {
            if bytes[index] == b'\'' {
                if index + 1 < bytes.len() && bytes[index + 1] == b'\'' {
                    out.push('\'');
                    index += 2;
                    continue;
                }
                return Ok((out, index + 1));
            }
            let ch = text[index..]
                .chars()
                .next()
                .ok_or_else(|| lock_err(path, line, "invalid UTF-8 in a single-quoted scalar"))?;
            out.push(ch);
            index += ch.len_utf8();
        }
        return Err(lock_err(path, line, "unclosed single-quoted scalar"));
    }
    if quote == b'"' {
        while index < bytes.len() {
            if bytes[index] == b'\\' {
                if index + 1 >= bytes.len() {
                    return Err(lock_err(path, line, "truncated escape in a quoted scalar"));
                }
                match bytes[index + 1] {
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'/' => out.push('/'),
                    other => {
                        return Err(lock_err(
                            path,
                            line,
                            format!("unsupported YAML escape '\\{}'", other as char),
                        ));
                    }
                }
                index += 2;
                continue;
            }
            if bytes[index] == b'"' {
                return Ok((out, index + 1));
            }
            let ch = text[index..]
                .chars()
                .next()
                .ok_or_else(|| lock_err(path, line, "invalid UTF-8 in a double-quoted scalar"))?;
            out.push(ch);
            index += ch.len_utf8();
        }
        return Err(lock_err(path, line, "unclosed double-quoted scalar"));
    }
    Err(lock_err(path, line, "expected a quoted scalar"))
}

struct Cur<'a> {
    s: &'a str,
    i: usize,
    line: usize,
    path: &'a Path,
}

impl Cur<'_> {
    fn skip_ws(&mut self) {
        while self.i < self.s.len() && self.s.as_bytes()[self.i] == b' ' {
            self.i += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.i < self.s.len() && self.s.as_bytes()[self.i] == byte {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, byte: u8) -> Result<()> {
        if self.eat(byte) {
            Ok(())
        } else {
            Err(lock_err(
                self.path,
                self.line,
                format!("expected '{}' in a flow value", byte as char),
            ))
        }
    }

    fn parse_value(&mut self) -> Result<Yaml> {
        self.skip_ws();
        if self.i >= self.s.len() {
            return Ok(Yaml::Scalar(String::new()));
        }
        match self.s.as_bytes()[self.i] {
            b'{' => self.parse_flow_map(),
            b'[' => self.parse_flow_seq(),
            b'\'' | b'"' => {
                let (text, consumed) = take_quoted(&self.s[self.i..], self.line, self.path)?;
                self.i += consumed;
                Ok(Yaml::Scalar(text))
            }
            _ => {
                let start = self.i;
                while self.i < self.s.len() {
                    let byte = self.s.as_bytes()[self.i];
                    if byte == b',' || byte == b'}' || byte == b']' {
                        break;
                    }
                    self.i += 1;
                }
                let text = self.s[start..self.i].trim();
                reject_yaml_syntax(text, self.line, self.path)?;
                Ok(Yaml::Scalar(text.to_string()))
            }
        }
    }

    fn parse_flow_key(&mut self) -> Result<String> {
        self.skip_ws();
        if self.i >= self.s.len() {
            return Err(lock_err(
                self.path,
                self.line,
                "expected a flow mapping key",
            ));
        }
        if self.s.as_bytes()[self.i] == b'\'' || self.s.as_bytes()[self.i] == b'"' {
            let (text, consumed) = take_quoted(&self.s[self.i..], self.line, self.path)?;
            self.i += consumed;
            if text.is_empty() {
                return Err(lock_err(self.path, self.line, "empty flow mapping key"));
            }
            return Ok(text);
        }
        let start = self.i;
        while self.i < self.s.len() {
            let byte = self.s.as_bytes()[self.i];
            if byte == b':' || byte == b',' || byte == b'}' || byte == b']' {
                break;
            }
            self.i += 1;
        }
        let key = self.s[start..self.i].trim();
        if key.is_empty() {
            return Err(lock_err(self.path, self.line, "empty flow mapping key"));
        }
        reject_yaml_syntax(key, self.line, self.path)?;
        Ok(key.to_string())
    }

    fn parse_flow_map(&mut self) -> Result<Yaml> {
        self.expect(b'{')?;
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        loop {
            self.skip_ws();
            if self.eat(b'}') {
                break;
            }
            let key = self.parse_flow_key()?;
            if !seen.insert(key.clone()) {
                return Err(lock_err(
                    self.path,
                    self.line,
                    format!("duplicate key {key:?}"),
                ));
            }
            self.skip_ws();
            self.expect(b':')?;
            let value = self.parse_value()?;
            entries.push((key, value));
            self.skip_ws();
            if self.eat(b',') {
                continue;
            }
            self.expect(b'}')?;
            break;
        }
        Ok(Yaml::Map(entries))
    }

    fn parse_flow_seq(&mut self) -> Result<Yaml> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.eat(b']') {
                break;
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            if self.eat(b',') {
                continue;
            }
            self.expect(b']')?;
            break;
        }
        Ok(Yaml::Seq(items))
    }
}

fn parse_flow(text: &str, line: usize, path: &Path) -> Result<Yaml> {
    let mut cur = Cur {
        s: text,
        i: 0,
        line,
        path,
    };
    let value = cur.parse_value()?;
    cur.skip_ws();
    if cur.i != cur.s.len() {
        return Err(lock_err(
            path,
            line,
            format!("trailing {:?} in a flow value", &cur.s[cur.i..]),
        ));
    }
    Ok(value)
}

fn note_tree(value: &Yaml, name: &str, canonical: &mut bool) {
    let Yaml::Map(entries) = value else {
        if let Yaml::Seq(items) = value {
            for child in items.as_slice() {
                note_tree(child, "", canonical);
            }
        }
        return;
    };
    if ORDERED_MAPS.contains(&name) {
        let mut previous: Option<&str> = None;
        for (key, _) in entries.as_slice() {
            if let Some(seen) = previous
                && key.as_str() <= seen
            {
                *canonical = false;
            }
            previous = Some(key.as_str());
        }
    }
    for (key, child) in entries.as_slice() {
        note_tree(child, key, canonical);
    }
}

enum DepKind {
    Registry { name: String, version: String },
    Local { name: String, path: String },
}

#[derive(Clone, Copy)]
enum ReqClass {
    Prod,
    Dev,
    Optional,
}

struct RegPkg {
    name: String,
    version: String,
    integrity: NpmIntegrity,
    tarball: Option<String>,
    os: Vec<String>,
    cpu: Vec<String>,
    dev: bool,
    optional: bool,
    saw_non_dev: bool,
}

#[derive(Clone)]
struct LocalPkg {
    path: String,
    name: String,
    version: String,
}

struct LockBuild<'a> {
    path: &'a Path,
    version: u32,
    regs: BTreeMap<(String, String), RegPkg>,
    locals: BTreeMap<String, LocalPkg>,
    prod: BTreeSet<(String, String)>,
    dev: BTreeSet<(String, String)>,
    optional: BTreeSet<(String, String)>,
    refs: BTreeSet<(String, String)>,
}

fn convert(doc: &Yaml, path: &Path) -> Result<PackageLock> {
    let root = doc
        .as_map()
        .ok_or_else(|| lock_msg(path, "pnpm lockfile root must be a mapping"))?;
    let version_raw = required_scalar(root, "lockfileVersion", path)?;
    let version = match version_raw {
        "6.0" | "6.1" => 6u32,
        "9.0" => 9,
        other => {
            return Err(Error::operational(
                "js.lockfile_unsupported",
                format!(
                    "{}: unsupported pnpm lockfileVersion {other:?} (expected '6.0', '6.1', or '9.0')",
                    path.display()
                ),
            ));
        }
    };
    if version == 6 && map_get(root, "snapshots").is_some() {
        return Err(lock_msg(
            path,
            "pnpm snapshots require lockfileVersion '9.0'",
        ));
    }
    let mut build = LockBuild {
        path,
        version,
        regs: BTreeMap::new(),
        locals: BTreeMap::new(),
        prod: BTreeSet::new(),
        dev: BTreeSet::new(),
        optional: BTreeSet::new(),
        refs: BTreeSet::new(),
    };
    if let Some(packages) = map_get(root, "packages") {
        for (key, value) in map_entries(packages, path)?.as_ref() {
            build.absorb_package(key, value)?;
        }
    }
    if version == 9
        && let Some(snapshots) = map_get(root, "snapshots")
    {
        for (key, value) in map_entries(snapshots, path)?.as_ref() {
            build.absorb_snapshot(key, value)?;
        }
    }
    let has_importers = map_get(root, "importers").is_some();
    let has_root_deps = map_get(root, "dependencies").is_some()
        || map_get(root, "devDependencies").is_some()
        || map_get(root, "optionalDependencies").is_some();
    if has_importers && has_root_deps {
        return Err(lock_msg(
            path,
            "pnpm lockfile cannot set both importers and top-level dependencies",
        ));
    }
    if let Some(importers) = map_get(root, "importers") {
        for (importer, value) in map_entries(importers, path)?.as_ref() {
            build.absorb_importer(importer, value)?;
        }
    } else if has_root_deps {
        build.absorb_importer(".", doc)?;
    }
    build.finish()
}

impl LockBuild<'_> {
    fn absorb_package(&mut self, key: &str, value: &Yaml) -> Result<()> {
        let entries = map_entries(value, self.path)?;
        if let Some(local_path) = self.local_package_path(key, &entries)? {
            self.insert_local(&local_path, &entries)?;
            return Ok(());
        }
        let (name, version) = parse_pkg_id(key, self.path)?;
        self.insert_registry(&name, &version, &entries, true)?;
        if self.version == 6 {
            self.read_package_deps(&entries)?;
        }
        Ok(())
    }

    fn absorb_snapshot(&mut self, key: &str, value: &Yaml) -> Result<()> {
        let (name, version) = parse_pkg_id(key, self.path)?;
        let entries = map_entries(value, self.path)?;
        if !self.regs.contains_key(&(name.clone(), version.clone())) {
            return Err(lock_msg(
                self.path,
                format!("snapshot {key:?} has no packages resolution"),
            ));
        }
        self.merge_flags(&name, &version, &entries)?;
        self.read_package_deps(&entries)?;
        Ok(())
    }

    fn absorb_importer(&mut self, importer: &str, value: &Yaml) -> Result<()> {
        if importer != "." {
            validate_rel_path(importer, self.path)?;
            self.locals.entry(importer.to_string()).or_insert(LocalPkg {
                path: importer.to_string(),
                name: String::new(),
                version: String::new(),
            });
        }
        let entries = map_entries(value, self.path)?;
        for (field, class) in [
            ("dependencies", ReqClass::Prod),
            ("devDependencies", ReqClass::Dev),
            ("optionalDependencies", ReqClass::Optional),
            ("peerDependencies", ReqClass::Prod),
        ] {
            let Some(deps) = map_get(&entries, field) else {
                continue;
            };
            for (dep_name, dep_value) in map_entries(deps, self.path)?.as_ref() {
                let dep_entries = map_entries(dep_value, self.path)?;
                let version = required_scalar(&dep_entries, "version", self.path)?;
                self.record_dep(importer, dep_name, version, class)?;
            }
        }
        Ok(())
    }

    fn record_dep(
        &mut self,
        importer: &str,
        dep_name: &str,
        version_field: &str,
        class: ReqClass,
    ) -> Result<()> {
        match parse_dep_version(dep_name, version_field, importer, self.path)? {
            DepKind::Local { name, path: target } => {
                let local = self.locals.entry(target.clone()).or_insert(LocalPkg {
                    path: target,
                    name: String::new(),
                    version: String::new(),
                });
                if local.name.is_empty() {
                    local.name = name;
                } else if local.name != name {
                    return Err(lock_msg(
                        self.path,
                        format!(
                            "workspace link {} is both {:?} and {name:?}",
                            local.path, local.name
                        ),
                    ));
                }
            }
            DepKind::Registry { name, version } => {
                let key = (name, version);
                self.refs.insert(key.clone());
                match class {
                    ReqClass::Prod => {
                        self.prod.insert(key);
                    }
                    ReqClass::Dev => {
                        self.dev.insert(key);
                    }
                    ReqClass::Optional => {
                        self.optional.insert(key);
                    }
                }
            }
        }
        Ok(())
    }

    fn local_package_path(&self, key: &str, entries: &[(String, Yaml)]) -> Result<Option<String>> {
        if key.starts_with("link:") || key.starts_with("file:") {
            return Ok(Some(resolve_link(".", key, self.path)?));
        }
        let Some(resolution) = map_get(entries, "resolution") else {
            return Ok(None);
        };
        let resolution = map_entries(resolution, self.path)?;
        if let Some(directory) = scalar_field(&resolution, "directory") {
            validate_rel_path(directory, self.path)?;
            return Ok(Some(directory.to_string()));
        }
        if scalar_field(&resolution, "type") == Some("directory") {
            return Err(lock_msg(
                self.path,
                format!("directory package {key:?} is missing resolution.directory"),
            ));
        }
        Ok(None)
    }

    fn insert_local(&mut self, local_path: &str, entries: &[(String, Yaml)]) -> Result<()> {
        validate_rel_path(local_path, self.path)?;
        let name = scalar_field(entries, "name").unwrap_or("").to_string();
        let version = scalar_field(entries, "version").unwrap_or("").to_string();
        if !name.is_empty() {
            validate_pkg_name(&name, self.path)?;
        }
        if !version.is_empty() {
            validate_version(&version, self.path)?;
        }
        let local = self
            .locals
            .entry(local_path.to_string())
            .or_insert(LocalPkg {
                path: local_path.to_string(),
                name: String::new(),
                version: String::new(),
            });
        if !name.is_empty() {
            if !local.name.is_empty() && local.name != name {
                return Err(lock_msg(
                    self.path,
                    format!(
                        "workspace {} name conflict: {:?} vs {name:?}",
                        local.path, local.name
                    ),
                ));
            }
            local.name = name;
        }
        if !version.is_empty() {
            if !local.version.is_empty() && local.version != version {
                return Err(lock_msg(
                    self.path,
                    format!(
                        "workspace {} version conflict: {:?} vs {version:?}",
                        local.path, local.version
                    ),
                ));
            }
            local.version = version;
        }
        Ok(())
    }

    fn insert_registry(
        &mut self,
        name: &str,
        version: &str,
        entries: &[(String, Yaml)],
        require_resolution: bool,
    ) -> Result<()> {
        if let Some(declared) = scalar_field(entries, "name")
            && declared != name
        {
            return Err(lock_msg(
                self.path,
                format!("package {name}@{version} name field is {declared:?}"),
            ));
        }
        if let Some(declared) = scalar_field(entries, "version")
            && declared != version
        {
            return Err(lock_msg(
                self.path,
                format!("package {name}@{version} version field is {declared:?}"),
            ));
        }
        let resolution = match map_get(entries, "resolution") {
            Some(value) => Some(map_entries(value, self.path)?),
            None if require_resolution => {
                return Err(Error::operational(
                    "npm.integrity_missing",
                    format!(
                        "{}: external package {name}@{version} is missing integrity",
                        self.path.display()
                    ),
                ));
            }
            None => None,
        };
        let integrity_raw = resolution
            .as_ref()
            .and_then(|map| scalar_field(map, "integrity"));
        let Some(integrity_raw) = integrity_raw.filter(|raw| !is_missing_scalar(raw)) else {
            return Err(Error::operational(
                "npm.integrity_missing",
                format!(
                    "{}: external package {name}@{version} is missing integrity",
                    self.path.display()
                ),
            ));
        };
        let integrity = parse_sri_integrity(integrity_raw)?;
        let tarball = resolution
            .as_ref()
            .and_then(|map| scalar_field(map, "tarball"))
            .filter(|raw| !is_missing_scalar(raw))
            .map(str::to_string);
        if let Some(url) = tarball.as_deref() {
            validate_resolved_url(url)?;
        }
        let os = match map_get(entries, "os") {
            Some(value) => yaml_strings(value, self.path)?,
            None => Vec::new(),
        };
        let cpu = match map_get(entries, "cpu") {
            Some(value) => yaml_strings(value, self.path)?,
            None => Vec::new(),
        };
        if map_get(entries, "deprecated").is_some_and(|value| value.as_scalar().is_none()) {
            return Err(lock_msg(
                self.path,
                format!("package {name}@{version} deprecated must be a string"),
            ));
        }
        if let Some(flag) = map_get(entries, "hasBin") {
            let _ = yaml_bool(flag, self.path)?;
        }
        let key = (name.to_string(), version.to_string());
        if let Some(existing) = self.regs.get(&key) {
            if existing.integrity.raw != integrity.raw {
                return Err(lock_msg(
                    self.path,
                    format!("package {name}@{version} integrity conflict"),
                ));
            }
            if existing.tarball.is_some() && tarball.is_some() && existing.tarball != tarball {
                return Err(lock_msg(
                    self.path,
                    format!("package {name}@{version} tarball conflict"),
                ));
            }
            if !os.is_empty() && !existing.os.is_empty() && existing.os != os {
                return Err(lock_msg(
                    self.path,
                    format!("package {name}@{version} os conflict"),
                ));
            }
            if !cpu.is_empty() && !existing.cpu.is_empty() && existing.cpu != cpu {
                return Err(lock_msg(
                    self.path,
                    format!("package {name}@{version} cpu conflict"),
                ));
            }
        }
        let slot = self.regs.entry(key).or_insert(RegPkg {
            name: name.to_string(),
            version: version.to_string(),
            integrity,
            tarball: None,
            os: Vec::new(),
            cpu: Vec::new(),
            dev: false,
            optional: false,
            saw_non_dev: false,
        });
        if slot.tarball.is_none() {
            slot.tarball = tarball;
        }
        if slot.os.is_empty() {
            slot.os = os;
        }
        if slot.cpu.is_empty() {
            slot.cpu = cpu;
        }
        self.merge_flags(name, version, entries)?;
        Ok(())
    }

    fn merge_flags(&mut self, name: &str, version: &str, entries: &[(String, Yaml)]) -> Result<()> {
        let dev_flag = match map_get(entries, "dev") {
            Some(value) => Some(yaml_bool(value, self.path)?),
            None => None,
        };
        let optional_flag = match map_get(entries, "optional") {
            Some(value) => Some(yaml_bool(value, self.path)?),
            None => None,
        };
        let Some(reg) = self.regs.get_mut(&(name.to_string(), version.to_string())) else {
            return Ok(());
        };
        if optional_flag == Some(true) {
            reg.optional = true;
        }
        match dev_flag {
            Some(true) if !reg.saw_non_dev => reg.dev = true,
            Some(false) => {
                reg.dev = false;
                reg.saw_non_dev = true;
            }
            _ => {}
        }
        Ok(())
    }

    fn read_package_deps(&mut self, entries: &[(String, Yaml)]) -> Result<()> {
        for field in ["dependencies", "optionalDependencies", "devDependencies"] {
            let Some(deps) = map_get(entries, field) else {
                continue;
            };
            let class = if field == "optionalDependencies" {
                ReqClass::Optional
            } else if field == "devDependencies" {
                ReqClass::Dev
            } else {
                ReqClass::Prod
            };
            for (dep_name, dep_value) in map_entries(deps, self.path)?.as_ref() {
                let Some(version) = dep_value.as_scalar() else {
                    return Err(lock_msg(
                        self.path,
                        format!("package dependency {dep_name:?} must be a version scalar"),
                    ));
                };
                self.record_dep(".", dep_name, version, class)?;
            }
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<PackageLock> {
        for key in &self.refs {
            if !self.regs.contains_key(key) {
                return Err(lock_msg(
                    self.path,
                    format!("missing resolution for {}@{}", key.0, key.1),
                ));
            }
        }
        for (key, reg) in &mut self.regs {
            if self.prod.contains(key) {
                reg.dev = false;
            } else if self.dev.contains(key) {
                reg.dev = true;
            }
            if self.optional.contains(key) {
                reg.optional = true;
            }
        }

        let mut packages = BTreeMap::new();
        packages.insert(
            String::new(),
            blank_package(String::new(), String::new(), String::new()),
        );

        let mut reserved = BTreeSet::new();
        for local in self.locals.values() {
            if local.name.is_empty() {
                continue;
            }
            let link_path = format!("node_modules/{}", local.name);
            if !reserved.insert(link_path.clone()) {
                return Err(lock_msg(
                    self.path,
                    format!("duplicate workspace link {link_path}"),
                ));
            }
        }

        let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for reg in self.regs.values() {
            by_name
                .entry(reg.name.clone())
                .or_default()
                .push(reg.version.clone());
        }
        for versions in by_name.values_mut() {
            versions.sort();
        }

        for reg in self.regs.values() {
            let versions = &by_name[&reg.name];
            let primary = choose_primary(&reg.name, versions, &self.prod, &self.dev);
            let plain = format!("node_modules/{}", reg.name);
            let install_path = if reg.version == primary && !reserved.contains(&plain) {
                plain
            } else {
                virtual_path(&reg.name, &reg.version)
            };
            if packages.contains_key(&install_path) {
                return Err(lock_msg(
                    self.path,
                    format!("duplicate install path {install_path}"),
                ));
            }
            let url = match reg.tarball.clone() {
                Some(url) => url,
                None => default_tarball(&reg.name, &reg.version),
            };
            validate_resolved_url(&url)?;
            packages.insert(
                install_path.clone(),
                NpmLockPackage {
                    install_path,
                    name: reg.name.clone(),
                    version: reg.version.clone(),
                    resolved: Some(url),
                    integrity: Some(reg.integrity.clone()),
                    dev: reg.dev,
                    optional: reg.optional,
                    link: false,
                    in_bundle: false,
                    has_install_script: false,
                    bin: BTreeMap::new(),
                    os: reg.os.clone(),
                    cpu: reg.cpu.clone(),
                },
            );
        }

        let locals: Vec<LocalPkg> = self.locals.values().cloned().collect();
        for local in locals {
            if packages.contains_key(&local.path) {
                return Err(lock_msg(
                    self.path,
                    format!("workspace path {} collides with a package", local.path),
                ));
            }
            packages.insert(
                local.path.clone(),
                blank_package(
                    local.path.clone(),
                    local.name.clone(),
                    local.version.clone(),
                ),
            );
            if local.name.is_empty() {
                continue;
            }
            let link_path = format!("node_modules/{}", local.name);
            if packages.contains_key(&link_path) {
                return Err(lock_msg(
                    self.path,
                    format!("workspace link {link_path} collides with a package"),
                ));
            }
            packages.insert(
                link_path.clone(),
                NpmLockPackage {
                    install_path: link_path,
                    name: local.name,
                    version: local.version,
                    resolved: Some(local.path),
                    integrity: None,
                    dev: false,
                    optional: false,
                    link: true,
                    in_bundle: false,
                    has_install_script: false,
                    bin: BTreeMap::new(),
                    os: Vec::new(),
                    cpu: Vec::new(),
                },
            );
        }

        Ok(PackageLock {
            name: String::new(),
            version: None,
            lockfile_version: self.version,
            packages,
        })
    }
}

fn choose_primary(
    name: &str,
    versions: &[String],
    prod: &BTreeSet<(String, String)>,
    dev: &BTreeSet<(String, String)>,
) -> String {
    let mut prod_hits: Vec<&String> = versions
        .iter()
        .filter(|version| prod.contains(&(name.to_string(), (*version).clone())))
        .collect();
    if !prod_hits.is_empty() {
        prod_hits.sort();
        return prod_hits[0].clone();
    }
    let mut dev_hits: Vec<&String> = versions
        .iter()
        .filter(|version| dev.contains(&(name.to_string(), (*version).clone())))
        .collect();
    if !dev_hits.is_empty() {
        dev_hits.sort();
        return dev_hits[0].clone();
    }
    versions.iter().min().cloned().unwrap_or_default()
}

fn virtual_path(name: &str, version: &str) -> String {
    let id = name.replace('/', "+");
    format!("node_modules/.pnpm/{id}@{version}/node_modules/{name}")
}

pub(crate) fn default_tarball(name: &str, version: &str) -> String {
    let bare = name.rsplit('/').next().unwrap_or(name);
    format!("https://registry.npmjs.org/{name}/-/{bare}-{version}.tgz")
}

fn blank_package(install_path: String, name: String, version: String) -> NpmLockPackage {
    NpmLockPackage {
        install_path,
        name,
        version,
        resolved: None,
        integrity: None,
        dev: false,
        optional: false,
        link: false,
        in_bundle: false,
        has_install_script: false,
        bin: BTreeMap::new(),
        os: Vec::new(),
        cpu: Vec::new(),
    }
}

/// Borrowed mapping, or the empty map pnpm writes as a blank scalar (`{}` flow
/// and `key:` with no children). `Yaml` is not `Clone`, so this is not a `Cow`.
struct YamlMap<'a> {
    entries: &'a [(String, Yaml)],
}

impl AsRef<[(String, Yaml)]> for YamlMap<'_> {
    fn as_ref(&self) -> &[(String, Yaml)] {
        self.entries
    }
}

impl std::ops::Deref for YamlMap<'_> {
    type Target = [(String, Yaml)];

    fn deref(&self) -> &Self::Target {
        self.entries
    }
}

fn map_entries<'a>(value: &'a Yaml, path: &Path) -> Result<YamlMap<'a>> {
    match value {
        Yaml::Map(entries) => Ok(YamlMap {
            entries: entries.as_slice(),
        }),
        Yaml::Scalar(text) if text.is_empty() => Ok(YamlMap { entries: &[] }),
        _ => Err(lock_msg(path, "expected a YAML mapping")),
    }
}

fn map_get<'a>(entries: &'a [(String, Yaml)], key: &str) -> Option<&'a Yaml> {
    entries
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn required_scalar<'a>(entries: &'a [(String, Yaml)], key: &str, path: &Path) -> Result<&'a str> {
    scalar_field(entries, key).ok_or_else(|| lock_msg(path, format!("missing {key}")))
}

fn scalar_field<'a>(entries: &'a [(String, Yaml)], key: &str) -> Option<&'a str> {
    map_get(entries, key).and_then(Yaml::as_scalar)
}

fn yaml_bool(value: &Yaml, path: &Path) -> Result<bool> {
    match value.as_scalar() {
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        _ => Err(lock_msg(path, "expected a YAML boolean")),
    }
}

fn yaml_strings(value: &Yaml, path: &Path) -> Result<Vec<String>> {
    let Yaml::Seq(items) = value else {
        return Err(lock_msg(path, "expected a YAML string list"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items.as_slice() {
        let Some(text) = item.as_scalar() else {
            return Err(lock_msg(path, "expected a string list element"));
        };
        if text.is_empty()
            || text.contains("..")
            || text.contains('/')
            || text.contains('\\')
            || text.contains(':')
        {
            return Err(lock_msg(path, format!("unsafe os/cpu selector {text:?}")));
        }
        out.push(text.to_string());
    }
    Ok(out)
}

fn is_missing_scalar(raw: &str) -> bool {
    raw.is_empty() || raw == "null" || raw == "~" || raw == "Null" || raw == "NULL"
}

fn parse_dep_version(
    dep_name: &str,
    version_field: &str,
    importer: &str,
    path: &Path,
) -> Result<DepKind> {
    let trimmed = version_field.trim();
    if trimmed.starts_with("link:") || trimmed.starts_with("file:") {
        validate_pkg_name(dep_name, path)?;
        let target = resolve_link(importer, trimmed, path)?;
        return Ok(DepKind::Local {
            name: dep_name.to_string(),
            path: target,
        });
    }
    let bare = strip_peers(trimmed);
    if bare.starts_with('/') || bare.contains('@') {
        let (name, version) = parse_pkg_id(bare, path)?;
        return Ok(DepKind::Registry { name, version });
    }
    validate_pkg_name(dep_name, path)?;
    validate_version(bare, path)?;
    Ok(DepKind::Registry {
        name: dep_name.to_string(),
        version: bare.to_string(),
    })
}

fn parse_pkg_id(raw: &str, path: &Path) -> Result<(String, String)> {
    let spec = strip_peers(raw.trim());
    let spec = spec.strip_prefix('/').unwrap_or(spec);
    if spec.is_empty() {
        return Err(lock_msg(path, format!("empty package id {raw:?}")));
    }
    let (name, version) = if let Some(rest) = spec.strip_prefix('@') {
        let Some((scoped, version)) = rest.split_once('@') else {
            return Err(lock_msg(
                path,
                format!("package id {raw:?} is missing a version"),
            ));
        };
        (format!("@{scoped}"), version.trim().to_string())
    } else {
        let Some((name, version)) = spec.split_once('@') else {
            return Err(lock_msg(
                path,
                format!("package id {raw:?} is missing a version"),
            ));
        };
        (name.trim().to_string(), version.trim().to_string())
    };
    validate_pkg_name(&name, path)?;
    validate_version(&version, path)?;
    Ok((name, version))
}

fn strip_peers(spec: &str) -> &str {
    match spec.find('(') {
        Some(index) => spec[..index].trim_end(),
        None => spec,
    }
}

fn validate_pkg_name(name: &str, path: &Path) -> Result<()> {
    if name.is_empty() || name.len() > 214 || name.contains('\0') {
        return Err(lock_msg(path, format!("unsafe package name {name:?}")));
    }
    if name.contains('\\') || name.contains("..") || name == "." || name == ".." {
        return Err(lock_msg(
            path,
            format!("path traversal or symlink in package name {name:?}"),
        ));
    }
    let (scope, bare) = if let Some(rest) = name.strip_prefix('@') {
        let Some((scope, bare)) = rest.split_once('/') else {
            return Err(lock_msg(path, format!("unsafe package name {name:?}")));
        };
        if scope.contains('/') || bare.contains('/') {
            return Err(lock_msg(path, format!("unsafe package name {name:?}")));
        }
        (Some(scope), bare)
    } else if name.contains('/') {
        return Err(lock_msg(path, format!("unsafe package name {name:?}")));
    } else {
        (None, name)
    };
    for part in scope.into_iter().chain(std::iter::once(bare)) {
        if !valid_name_part(part) {
            return Err(lock_msg(path, format!("unsafe package name {name:?}")));
        }
    }
    Ok(())
}

fn valid_name_part(part: &str) -> bool {
    !part.is_empty()
        && part != "node_modules"
        && !part.starts_with('.')
        && !part.ends_with('.')
        && !part.contains("..")
        && part
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.')
}

fn validate_version(version: &str, path: &Path) -> Result<()> {
    if version.is_empty()
        || version.contains('/')
        || version.contains('\\')
        || version.contains("..")
        || version.contains(' ')
        || version.contains(':')
        || !version.chars().all(|ch| ch.is_ascii_graphic())
    {
        return Err(lock_msg(
            path,
            format!("unsafe package version {version:?}"),
        ));
    }
    Ok(())
}

fn validate_rel_path(rel: &str, path: &Path) -> Result<()> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains(':')
        || rel.contains('\0')
    {
        return Err(lock_msg(
            path,
            format!("path traversal or symlink target {rel:?}"),
        ));
    }
    for segment in rel.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment == "node_modules" {
            return Err(lock_msg(
                path,
                format!("path traversal or symlink segment in {rel:?}"),
            ));
        }
    }
    Ok(())
}

fn resolve_link(importer: &str, raw: &str, path: &Path) -> Result<String> {
    let rel = raw
        .strip_prefix("link:")
        .or_else(|| raw.strip_prefix("file:"))
        .ok_or_else(|| lock_msg(path, format!("unsupported link {raw:?}")))?;
    if rel.starts_with('/') || rel.contains('\\') || rel.contains(':') || rel.contains('\0') {
        return Err(lock_msg(
            path,
            format!("path traversal or symlink target {raw:?}"),
        ));
    }
    let mut stack: Vec<&str> = if importer.is_empty() || importer == "." {
        Vec::new()
    } else {
        importer.split('/').collect()
    };
    if rel.is_empty() {
        return Err(lock_msg(path, format!("empty lockfile link {raw:?}")));
    }
    for segment in rel.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if stack.pop().is_none() {
                return Err(lock_msg(
                    path,
                    format!("path traversal in lockfile link {raw:?}"),
                ));
            }
            continue;
        }
        if segment == "node_modules" {
            return Err(lock_msg(
                path,
                format!("symlink segment in lockfile link {raw:?}"),
            ));
        }
        stack.push(segment);
    }
    if stack.is_empty() {
        return Err(lock_msg(
            path,
            format!("lockfile link {raw:?} escapes the workspace"),
        ));
    }
    let joined = stack.join("/");
    validate_rel_path(&joined, path)?;
    Ok(joined)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha512};

    use super::*;

    fn b64_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn sri() -> String {
        format!("sha512-{}", b64_encode(&Sha512::digest(b"pnpm-pkg")))
    }

    fn parse(text: &str) -> Result<PackageLock> {
        parse_pnpm_lock(text.as_bytes(), Path::new("pnpm-lock.yaml"))
    }

    #[test]
    fn v6_scoped_peer_suffix_default_tarball_and_host_selectors() {
        let integrity = sri();
        let text = format!(
            r#"lockfileVersion: '6.1'

importers:
  .:
    dependencies:
      '@scope/pkg':
        specifier: 1.2.3
        version: 1.2.3(react@18.2.0)
      left-pad:
        specifier: 1.0.0
        version: 1.0.0
    devDependencies:
      typescript:
        specifier: 5.4.5
        version: 5.4.5

packages:
  /@scope/pkg@1.2.3(react@18.2.0):
    resolution: {{integrity: {integrity}}}
    engines: {{node: '>=18'}}
    peerDependencies:
      react: ^18.2.0
    dependencies:
      react: 18.2.0

  /left-pad@1.0.0:
    resolution: {{integrity: {integrity}, tarball: https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz}}
    hasBin: true
    deprecated: legacy

  /react@18.2.0:
    resolution: {{integrity: {integrity}}}
    os:
      - linux
      - darwin
    cpu: [x64, arm64]

  /typescript@5.4.5:
    resolution: {{integrity: {integrity}}}
    dev: true
"#
        );
        let lock = parse(&text).expect("v6");
        assert_eq!(lock.lockfile_version, 6);
        assert!(PackageLock::check_canonical(text.as_bytes()).expect("canonical"));
        let scoped = &lock.packages["node_modules/@scope/pkg"];
        assert_eq!(scoped.name, "@scope/pkg");
        assert_eq!(scoped.version, "1.2.3");
        assert_eq!(
            scoped.resolved.as_deref(),
            Some("https://registry.npmjs.org/@scope/pkg/-/pkg-1.2.3.tgz")
        );
        assert!(scoped.integrity.is_some());
        assert!(!scoped.link);
        assert!(lock.packages["node_modules/left-pad"].bin.is_empty());
        assert_eq!(
            lock.packages["node_modules/left-pad"].resolved.as_deref(),
            Some("https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz")
        );
        let react = &lock.packages["node_modules/react"];
        assert_eq!(react.os, vec!["linux".to_string(), "darwin".to_string()]);
        assert_eq!(react.cpu, vec!["x64".to_string(), "arm64".to_string()]);
        assert!(lock.packages["node_modules/typescript"].dev);
        assert!(!lock.packages.keys().any(|key| key.contains("(react@")));
    }

    #[test]
    fn v9_snapshots_workspace_link_and_unsorted_keys() {
        let integrity = sri();
        let text = format!(
            r#"lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      '@demo/ui':
        specifier: workspace:*
        version: link:packages/ui
      '@scope/pkg':
        specifier: 1.2.3
        version: 1.2.3(react@18.2.0)

  packages/ui: {{}}

packages:
  '@scope/pkg@1.2.3':
    resolution: {{integrity: {integrity}}}
    peerDependencies:
      react: ^18.2.0

  react@18.2.0:
    resolution: {{integrity: {integrity}}}

snapshots:
  '@scope/pkg@1.2.3(react@18.2.0)':
    dependencies:
      react: 18.2.0
    optional: false

  react@18.2.0: {{}}
"#
        );
        let lock = PackageLock::parse(text.as_bytes(), Path::new("pnpm-lock.yaml")).expect("v9");
        assert_eq!(lock.lockfile_version, 9);
        assert!(PackageLock::check_canonical(text.as_bytes()).expect("canonical"));
        let member = &lock.packages["packages/ui"];
        assert_eq!(member.name, "@demo/ui");
        assert!(!member.link);
        let link = &lock.packages["node_modules/@demo/ui"];
        assert!(link.link);
        assert_eq!(link.resolved.as_deref(), Some("packages/ui"));
        assert_eq!(lock.packages["node_modules/@scope/pkg"].version, "1.2.3");
        assert_eq!(
            lock.packages["node_modules/@scope/pkg"].resolved.as_deref(),
            Some("https://registry.npmjs.org/@scope/pkg/-/pkg-1.2.3.tgz")
        );

        let unsorted = format!(
            r#"lockfileVersion: '9.0'
packages:
  react@1.0.0:
    resolution: {{integrity: {integrity}}}
  left-pad@1.0.0:
    resolution: {{integrity: {integrity}}}
"#
        );
        let parsed = parse(&unsorted).expect("unsorted still parses");
        assert_eq!(parsed.packages.len(), 3);
        assert!(!PackageLock::check_canonical(unsorted.as_bytes()).expect("not canonical"));
    }

    #[test]
    fn refuses_sha1_missing_integrity_traversal_and_bad_version() {
        let integrity = sri();
        let sha1 = format!("sha1-{}", b64_encode(&[0u8; 20]));
        let weak = format!(
            r#"lockfileVersion: '9.0'
packages:
  left-pad@1.0.0:
    resolution: {{integrity: {sha1}}}
"#
        );
        assert_eq!(parse(&weak).expect_err("sha1").code, "npm.integrity_weak");

        let missing = r#"lockfileVersion: '6.0'
packages:
  /left-pad@1.0.0:
    resolution: {}
"#;
        assert_eq!(
            parse(missing).expect_err("missing").code,
            "npm.integrity_missing"
        );

        let traversal = format!(
            r#"lockfileVersion: '9.0'
packages:
  /../evil@1.0.0:
    resolution: {{integrity: {integrity}}}
"#
        );
        let err = parse(&traversal).expect_err("traversal");
        assert_eq!(err.code, "js.lock_invalid");
        assert!(
            err.message.contains("unsafe") || err.message.contains("traversal"),
            "{}",
            err.message
        );

        let symlink = r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      evil:
        specifier: file:../outside
        version: link:../outside
"#;
        let err = parse(symlink).expect_err("symlink");
        assert_eq!(err.code, "js.lock_invalid");
        assert!(
            err.message.contains("traversal") || err.message.contains("symlink"),
            "{}",
            err.message
        );

        let scoped = format!(
            r#"lockfileVersion: '9.0'
packages:
  '@scope/../x@1.0.0':
    resolution: {{integrity: {integrity}}}
"#
        );
        assert_eq!(
            parse(&scoped).expect_err("scoped ..").code,
            "js.lock_invalid"
        );

        let old = "lockfileVersion: '5.4'\npackages: {}\n";
        assert_eq!(parse(old).expect_err("v5").code, "js.lockfile_unsupported");
    }
}

//! Pure-Rust YAML-subset frontmatter parser for skills, agents, and rules.
//!
//! Supports scalar strings (unquoted, single-quoted, double-quoted), booleans,
//! and YAML block scalars (`>`, `>-`, `|`, `|-`) with explicit folding and
//! chomping rules. Rejects unclosed frontmatter, duplicate keys, and unknown
//! non-comment lines.

use std::collections::BTreeMap;

use xqua_os::{Error, Result};

use crate::model::{PackName, RuleTrigger, ToolsProfile};

/// One parsed frontmatter scalar value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrontmatterValue {
    Str(String),
    Bool(bool),
}

impl FrontmatterValue {
    /// Borrow as string when this value is `Str`.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            Self::Bool(_) => None,
        }
    }

    /// Return boolean value when this value is `Bool`.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::Str(_) => None,
        }
    }
}

/// Parsed document split into optional YAML frontmatter and Markdown body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDocument {
    pub has_frontmatter: bool,
    pub meta: BTreeMap<String, FrontmatterValue>,
    pub body: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockStyle {
    FoldedClip,
    FoldedStrip,
    LiteralClip,
    LiteralStrip,
}

fn bad_fm(path: &str, reason: impl AsRef<str>) -> Error {
    Error::operational(
        "loops.invalid_frontmatter",
        format!("{path}: invalid frontmatter: {}", reason.as_ref()),
    )
}

/// Parse LF-normalized Markdown text into frontmatter metadata and body.
pub fn parse_frontmatter(path: &str, text: &str) -> Result<ParsedDocument> {
    let Some(rest) = text.strip_prefix("---\n") else {
        if text == "---" {
            return Err(bad_fm(path, "unclosed frontmatter delimiter '---'"));
        }
        return Ok(ParsedDocument {
            has_frontmatter: false,
            meta: BTreeMap::new(),
            body: text.to_string(),
        });
    };

    let (raw_yaml, body) = split_closing_delimiter(rest)
        .ok_or_else(|| bad_fm(path, "unclosed frontmatter block (missing closing '---')"))?;

    let mut meta: BTreeMap<String, FrontmatterValue> = BTreeMap::new();
    let mut block_key: Option<String> = None;
    let mut block_style: Option<BlockStyle> = None;
    let mut block_lines: Vec<&str> = Vec::new();

    for (idx, line) in raw_yaml.split('\n').enumerate() {
        let line_no = idx + 2;
        if let Some(style) = block_style {
            if line.is_empty() || line.starts_with(' ') || line.starts_with('\t') {
                block_lines.push(line);
                continue;
            }
            let key = block_key.take().expect("block key");
            let rendered = finish_block_scalar(style, &block_lines);
            insert_unique(&mut meta, key, FrontmatterValue::Str(rendered), path)?;
            block_style = None;
            block_lines.clear();
        }

        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let (key, raw_val) = parse_kv_line(line).ok_or_else(|| {
            bad_fm(
                path,
                format!("line {line_no}: unrecognized frontmatter line {line:?}"),
            )
        })?;

        let val = raw_val.trim();
        match val {
            ">" => {
                block_key = Some(key.to_string());
                block_style = Some(BlockStyle::FoldedClip);
                block_lines.clear();
            }
            ">-" => {
                block_key = Some(key.to_string());
                block_style = Some(BlockStyle::FoldedStrip);
                block_lines.clear();
            }
            "|" => {
                block_key = Some(key.to_string());
                block_style = Some(BlockStyle::LiteralClip);
                block_lines.clear();
            }
            "|-" => {
                block_key = Some(key.to_string());
                block_style = Some(BlockStyle::LiteralStrip);
                block_lines.clear();
            }
            _ => {
                let parsed_val = parse_scalar(val, path, line_no)?;
                insert_unique(&mut meta, key.to_string(), parsed_val, path)?;
            }
        }
    }

    if let Some(style) = block_style {
        let key = block_key.take().expect("block key");
        let rendered = finish_block_scalar(style, &block_lines);
        insert_unique(&mut meta, key, FrontmatterValue::Str(rendered), path)?;
    }

    Ok(ParsedDocument {
        has_frontmatter: true,
        meta,
        body: body.to_string(),
    })
}

fn split_closing_delimiter(rest: &str) -> Option<(&str, &str)> {
    let mut offset = 0usize;
    for line in rest.split('\n') {
        if line == "---" {
            let yaml = if offset == 0 { "" } else { &rest[..offset - 1] };
            let after_delim = offset + 3;
            let body = if after_delim < rest.len() {
                // Skip the '\n' immediately after closing "---".
                &rest[after_delim + 1..]
            } else {
                ""
            };
            return Some((yaml, body));
        }
        offset += line.len() + 1;
    }
    None
}

fn parse_kv_line(line: &str) -> Option<(&str, &str)> {
    let (key, rest) = line.split_once(':')?;
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    if !rest.is_empty() && !rest.starts_with(' ') && !rest.starts_with('\t') {
        return None;
    }
    Some((key, rest))
}

fn insert_unique(
    meta: &mut BTreeMap<String, FrontmatterValue>,
    key: String,
    val: FrontmatterValue,
    path: &str,
) -> Result<()> {
    if meta.contains_key(&key) {
        return Err(bad_fm(path, format!("duplicate frontmatter key {key:?}")));
    }
    meta.insert(key, val);
    Ok(())
}

fn parse_scalar(val: &str, path: &str, line_no: usize) -> Result<FrontmatterValue> {
    if val.starts_with('"') {
        let inner = unescape_double_quoted(val, path, line_no)?;
        return Ok(FrontmatterValue::Str(inner));
    }
    if val.starts_with('\'') {
        let inner = unescape_single_quoted(val, path, line_no)?;
        return Ok(FrontmatterValue::Str(inner));
    }
    match val {
        "true" => Ok(FrontmatterValue::Bool(true)),
        "false" => Ok(FrontmatterValue::Bool(false)),
        _ => Ok(FrontmatterValue::Str(val.to_string())),
    }
}

fn unescape_double_quoted(val: &str, path: &str, line_no: usize) -> Result<String> {
    let bytes = val.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return Err(bad_fm(
            path,
            format!("line {line_no}: unclosed double-quoted string"),
        ));
    }
    let mut out = String::new();
    let mut chars = val[1..val.len() - 1].chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let esc = chars.next().ok_or_else(|| {
                bad_fm(
                    path,
                    format!("line {line_no}: trailing backslash in double-quoted string"),
                )
            })?;
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                other => {
                    return Err(bad_fm(
                        path,
                        format!("line {line_no}: unsupported escape \\{other}"),
                    ));
                }
            }
        } else if ch == '"' {
            return Err(bad_fm(
                path,
                format!("line {line_no}: unexpected unescaped quote inside string"),
            ));
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn unescape_single_quoted(val: &str, path: &str, line_no: usize) -> Result<String> {
    if val.len() < 2 || !val.starts_with('\'') || !val.ends_with('\'') {
        return Err(bad_fm(
            path,
            format!("line {line_no}: unclosed single-quoted string"),
        ));
    }
    let inner = &val[1..val.len() - 1];
    let mut out = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if chars.peek() == Some(&'\'') {
                chars.next();
                out.push('\'');
            } else {
                return Err(bad_fm(
                    path,
                    format!("line {line_no}: unexpected single quote inside string"),
                ));
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Apply explicit YAML block-scalar dedent, folding, and chomping rules:
/// - Common indentation = minimum leading spaces of non-empty lines.
/// - Trailing blank lines are stripped.
/// - Folded (`>`, `>-`): adjacent non-empty lines join with `' '`; empty lines
///   between paragraphs become `'\n'` breaks.
/// - Literal (`|`, `|-`): lines join verbatim with `'\n'`.
/// - Clip (`>`, `|`): appends one trailing `'\n'` when content is non-empty.
/// - Strip (`>-`, `|-`): emits no trailing `'\n'`.
fn finish_block_scalar(style: BlockStyle, raw_lines: &[&str]) -> String {
    let min_indent = raw_lines
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.bytes().take_while(|b| *b == b' ').count())
        .min()
        .unwrap_or(0);

    let mut dedented: Vec<&str> = raw_lines
        .iter()
        .map(|l| {
            if l.trim().is_empty() {
                ""
            } else {
                let cut = min_indent.min(l.len());
                &l[cut..]
            }
        })
        .collect();

    while dedented.last().is_some_and(|l| l.is_empty()) {
        dedented.pop();
    }
    if dedented.is_empty() {
        return String::new();
    }

    let mut out = match style {
        BlockStyle::LiteralClip | BlockStyle::LiteralStrip => dedented.join("\n"),
        BlockStyle::FoldedClip | BlockStyle::FoldedStrip => {
            let mut buf = String::new();
            let mut empty_run = 0usize;
            for line in dedented {
                if line.is_empty() {
                    empty_run += 1;
                    continue;
                }
                if !buf.is_empty() {
                    if empty_run > 0 {
                        for _ in 0..empty_run {
                            buf.push('\n');
                        }
                    } else {
                        buf.push(' ');
                    }
                }
                empty_run = 0;
                buf.push_str(line.trim_end());
            }
            buf
        }
    };

    if matches!(style, BlockStyle::FoldedClip | BlockStyle::LiteralClip) && !out.is_empty() {
        out.push('\n');
    }
    out
}

/// Validated agent metadata parsed from `agents/<file>.md`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAgent {
    pub file_name: String,
    pub name: PackName,
    pub description: String,
    pub readonly: bool,
    pub tools_profile: ToolsProfile,
    pub body: String,
}

/// Validate one `agents/<file>.md` document.
pub fn parse_agent_doc(path: &str, file_name: &str, text: &str) -> Result<ParsedAgent> {
    let doc = parse_frontmatter(path, text)?;
    if !doc.has_frontmatter {
        return Err(bad_fm(path, "agent file must start with YAML frontmatter"));
    }
    let stem = file_name
        .strip_suffix(".md")
        .ok_or_else(|| bad_fm(path, "agent file must end with .md"))?;
    let name_raw = match doc.meta.get("name") {
        Some(v) => v
            .as_str()
            .ok_or_else(|| bad_fm(path, "'name' must be a string"))?,
        None => stem,
    };
    let name = PackName::parse(name_raw)
        .map_err(|_| bad_fm(path, format!("invalid agent name {name_raw:?}")))?;
    let description = doc
        .meta
        .get("description")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad_fm(path, "agent requires non-empty string 'description'"))?
        .to_string();
    let readonly = match doc.meta.get("readonly") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| bad_fm(path, "'readonly' must be a boolean"))?,
    };
    let tools_profile = match doc.meta.get("tools_profile") {
        None => ToolsProfile::Readonly,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| bad_fm(path, "'tools_profile' must be a string"))?;
            ToolsProfile::parse(s).ok_or_else(|| {
                bad_fm(
                    path,
                    format!("invalid tools_profile {s:?}; expected readonly, verify, or full"),
                )
            })?
        }
    };
    Ok(ParsedAgent {
        file_name: file_name.to_string(),
        name,
        description,
        readonly,
        tools_profile,
        body: doc.body,
    })
}

/// Validated rule metadata parsed from `rules/<file>.md` or `.agents/rules/<file>.md`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRule {
    pub file_name: String,
    pub trigger: RuleTrigger,
    pub description: String,
    pub globs: Option<Vec<String>>,
    pub raw_globs: Option<String>,
    pub body: String,
}

/// Validate one rule document (`rules/<file>.md` or `.agents/rules/<file>.md`).
pub fn parse_rule_doc(path: &str, file_name: &str, text: &str) -> Result<ParsedRule> {
    let doc = parse_frontmatter(path, text)?;
    if !doc.has_frontmatter {
        return Err(bad_fm(path, "rule file must start with YAML frontmatter"));
    }
    let trigger_raw = doc
        .meta
        .get("trigger")
        .and_then(FrontmatterValue::as_str)
        .ok_or_else(|| bad_fm(path, "rule requires string 'trigger' (always_on or glob)"))?;
    let trigger = RuleTrigger::parse(trigger_raw).ok_or_else(|| {
        bad_fm(
            path,
            format!("invalid trigger {trigger_raw:?}; expected always_on or glob"),
        )
    })?;
    let description = doc
        .meta
        .get("description")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad_fm(path, "rule requires non-empty string 'description'"))?
        .to_string();

    let (globs, raw_globs) = match trigger {
        RuleTrigger::AlwaysOn => {
            if doc.meta.contains_key("globs") {
                return Err(bad_fm(
                    path,
                    "'globs' is forbidden when trigger is 'always_on'",
                ));
            }
            (None, None)
        }
        RuleTrigger::Glob => {
            let raw = doc
                .meta
                .get("globs")
                .and_then(FrontmatterValue::as_str)
                .ok_or_else(|| bad_fm(path, "trigger 'glob' requires non-empty string 'globs'"))?;
            let mut parts = Vec::new();
            for item in raw.split(',') {
                let g = item.trim();
                if g.is_empty() {
                    return Err(bad_fm(
                        path,
                        format!("'globs' contains an empty entry in {raw:?}"),
                    ));
                }
                parts.push(g.to_string());
            }
            if parts.is_empty() {
                return Err(bad_fm(path, "'globs' must contain at least one glob"));
            }
            (Some(parts), Some(raw.to_string()))
        }
    };

    Ok(ParsedRule {
        file_name: file_name.to_string(),
        trigger,
        description,
        globs,
        raw_globs,
        body: doc.body,
    })
}

/// Validate `skills/<dir>/SKILL.md` frontmatter (`name == dir` and non-empty `description`).
pub fn validate_skill_doc(path: &str, expected_dir_name: &str, text: &str) -> Result<()> {
    let doc = parse_frontmatter(path, text)?;
    if !doc.has_frontmatter {
        return Err(bad_fm(path, "SKILL.md must start with YAML frontmatter"));
    }
    let name = doc
        .meta
        .get("name")
        .and_then(FrontmatterValue::as_str)
        .ok_or_else(|| bad_fm(path, "SKILL.md requires string 'name'"))?;
    if name != expected_dir_name {
        return Err(bad_fm(
            path,
            format!("SKILL.md name {name:?} does not match directory {expected_dir_name:?}"),
        ));
    }
    let desc = doc
        .meta
        .get("description")
        .and_then(FrontmatterValue::as_str)
        .map(str::trim)
        .unwrap_or("");
    if desc.is_empty() {
        return Err(bad_fm(
            path,
            "SKILL.md requires non-empty string 'description'",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_block_scalars_folding_and_chomping() {
        let folded_strip =
            "---\nname: loop\ndescription: >-\n  Line one\n  line two.\n\n  Para two.\n---\nBody\n";
        let doc = parse_frontmatter("SKILL.md", folded_strip).expect("parse");
        assert_eq!(
            doc.meta.get("description"),
            Some(&FrontmatterValue::Str(
                "Line one line two.\nPara two.".to_string()
            ))
        );
        assert_eq!(doc.body, "Body\n");

        let folded_clip = "---\ndesc: >\n  Hello\n  world\n---\n";
        let doc = parse_frontmatter("f.md", folded_clip).expect("parse");
        assert_eq!(
            doc.meta.get("desc"),
            Some(&FrontmatterValue::Str("Hello world\n".to_string()))
        );

        let lit_strip = "---\ndesc: |-\n  a\n  b\n---\n";
        let doc = parse_frontmatter("f.md", lit_strip).expect("parse");
        assert_eq!(
            doc.meta.get("desc"),
            Some(&FrontmatterValue::Str("a\nb".to_string()))
        );

        let lit_clip = "---\ndesc: |\n  a\n  b\n---\n";
        let doc = parse_frontmatter("f.md", lit_clip).expect("parse");
        assert_eq!(
            doc.meta.get("desc"),
            Some(&FrontmatterValue::Str("a\nb\n".to_string()))
        );
    }

    #[test]
    fn test_rejects_bad_lines_duplicates_and_always_on_globs() {
        assert_eq!(
            parse_frontmatter("a.md", "---\nnot valid yaml line\n---\n")
                .unwrap_err()
                .code,
            "loops.invalid_frontmatter"
        );
        assert_eq!(
            parse_frontmatter("a.md", "---\nname: a\nname: b\n---\n")
                .unwrap_err()
                .code,
            "loops.invalid_frontmatter"
        );
        assert_eq!(
            parse_frontmatter("a.md", "---\nname: a\n")
                .unwrap_err()
                .code,
            "loops.invalid_frontmatter"
        );
        let always_with_globs =
            "---\ntrigger: always_on\ndescription: x\nglobs: \"*.rs\"\n---\nHi\n";
        assert_eq!(
            parse_rule_doc("rules/r.md", "r.md", always_with_globs)
                .unwrap_err()
                .code,
            "loops.invalid_frontmatter"
        );
    }

    #[test]
    fn test_comments_and_quotes_supported() {
        let text = "---\n# comment line\nname: \"my-agent\"\ndescription: 'Say ''hi'' \\n'\nreadonly: true\ntools_profile: verify\n---\n\n# Heading\n";
        let agent = parse_agent_doc("agents/my-agent.md", "my-agent.md", text).expect("agent");
        assert_eq!(agent.name.as_str(), "my-agent");
        assert_eq!(agent.description, "Say 'hi' \\n");
        assert!(agent.readonly);
        assert_eq!(agent.tools_profile, ToolsProfile::Verify);
    }
}

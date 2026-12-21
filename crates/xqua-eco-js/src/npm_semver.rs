//! Pure node-semver range parser and evaluator for npm lockfile resolution.
//!
//! Supports `""`, `*`, `x`/`X`, exact/`=`/`v`, `>`, `>=`, `<`, `<=`, `^`, `~`,
//! `~>`, x-ranges, hyphen ranges, space-separated AND sets, and `||` unions
//! with node-semver desugaring and the npm prerelease matching rule.
//!
//! Rejects non-registry dependency specs (`git+...`, `git://`, `github:`,
//! `gitlab:`, `bitbucket:`, `user/repo`, `file:`, `link:`, `http://`,
//! `https://`, `npm:`, `workspace:`, etc.) with `lock.js_spec_unsupported`.

use std::cmp::Ordering;

use semver::{BuildMetadata, Prerelease, Version};
use xqua_os::{Error, Result};

/// Parsed dependency spec from a `package.json` dependency map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepSpec {
    /// Semver range (including `""` and `*`).
    Range(NpmRange),
    /// Registry dist-tag (e.g. `latest`, `next`, `beta`).
    Tag(String),
}

/// Parsed npm semver range (union of AND comparator sets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmRange {
    clauses: Vec<ComparatorSet>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ComparatorSet {
    comparators: Vec<Comparator>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompOp {
    Eq,
    Lt,
    Lte,
    Gt,
    Gte,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Comparator {
    op: CompOp,
    version: Version,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    Wildcard,
    Num(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PartialVersion {
    major: Part,
    minor: Option<Part>,
    patch: Option<Part>,
    pre: Prerelease,
}

impl DepSpec {
    /// Parse a `package.json` dependency specifier into a range or dist-tag,
    /// rejecting unsupported specs with `lock.js_spec_unsupported`.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if has_unsupported_spec_syntax(trimmed) {
            return Err(spec_unsupported(raw));
        }
        if let Ok(range) = NpmRange::parse(trimmed) {
            return Ok(Self::Range(range));
        }
        if is_valid_dist_tag(trimmed) {
            return Ok(Self::Tag(trimmed.to_string()));
        }
        Err(spec_unsupported(raw))
    }
}

impl NpmRange {
    /// Parse an npm semver range string.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if has_unsupported_spec_syntax(trimmed) {
            return Err(spec_unsupported(raw));
        }
        if trimmed.is_empty() {
            return Ok(Self {
                clauses: vec![ComparatorSet {
                    comparators: vec![ge_zero()],
                }],
            });
        }
        let mut clauses = Vec::new();
        for clause_raw in trimmed.split("||") {
            let clause = parse_clause(clause_raw.trim(), raw)?;
            clauses.push(clause);
        }
        if clauses.is_empty() {
            return Err(spec_unsupported(raw));
        }
        Ok(Self { clauses })
    }

    /// True if `version` satisfies this range under npm's prerelease rule.
    pub fn satisfies(&self, version: &Version) -> bool {
        self.clauses.iter().any(|set| set.matches(version))
    }
}

/// Compare two semver versions by SemVer 2.0.0 precedence (ignoring build metadata).
pub fn cmp_precedence(a: &Version, b: &Version) -> Ordering {
    a.major
        .cmp(&b.major)
        .then_with(|| a.minor.cmp(&b.minor))
        .then_with(|| a.patch.cmp(&b.patch))
        .then_with(|| a.pre.cmp(&b.pre))
}

fn spec_unsupported(raw: &str) -> Error {
    Error::operational(
        "lock.js_spec_unsupported",
        format!("unsupported npm dependency specifier: {raw:?}"),
    )
}

fn has_unsupported_spec_syntax(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("git+")
        || lower.starts_with("git:")
        || lower.starts_with("github:")
        || lower.starts_with("gitlab:")
        || lower.starts_with("bitbucket:")
        || lower.starts_with("file:")
        || lower.starts_with("link:")
        || lower.starts_with("http:")
        || lower.starts_with("https:")
        || lower.starts_with("npm:")
        || lower.starts_with("workspace:")
        || s.contains([':', '/', '\\', '@', '#', '?'])
}

fn is_valid_dist_tag(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn zero_pre() -> Prerelease {
    Prerelease::new("0").expect("valid prerelease")
}

fn mk_ver(major: u64, minor: u64, patch: u64, pre: Prerelease) -> Version {
    Version {
        major,
        minor,
        patch,
        pre,
        build: BuildMetadata::EMPTY,
    }
}

fn ge_zero() -> Comparator {
    Comparator {
        op: CompOp::Gte,
        version: mk_ver(0, 0, 0, Prerelease::EMPTY),
    }
}

fn unsat() -> Comparator {
    Comparator {
        op: CompOp::Lt,
        version: mk_ver(0, 0, 0, zero_pre()),
    }
}

impl ComparatorSet {
    fn matches(&self, v: &Version) -> bool {
        if !self.comparators.iter().all(|c| c.matches(v)) {
            return false;
        }
        if v.pre.is_empty() {
            return true;
        }
        self.comparators.iter().any(|c| {
            !c.version.pre.is_empty()
                && c.version.major == v.major
                && c.version.minor == v.minor
                && c.version.patch == v.patch
        })
    }
}

impl Comparator {
    fn matches(&self, v: &Version) -> bool {
        let ord = cmp_precedence(v, &self.version);
        match self.op {
            CompOp::Eq => ord == Ordering::Equal,
            CompOp::Lt => ord == Ordering::Less,
            CompOp::Lte => ord != Ordering::Greater,
            CompOp::Gt => ord == Ordering::Greater,
            CompOp::Gte => ord != Ordering::Less,
        }
    }
}

fn parse_clause(clause: &str, full_raw: &str) -> Result<ComparatorSet> {
    if clause.is_empty() {
        return Ok(ComparatorSet {
            comparators: vec![ge_zero()],
        });
    }
    let tokens = tokenize_clause(clause);
    if tokens.is_empty() {
        return Ok(ComparatorSet {
            comparators: vec![ge_zero()],
        });
    }
    // Check hyphen range: `<low> - <high>` where `-` is a standalone token.
    if let Some(hyphen_pos) = tokens.iter().position(|t| *t == "-") {
        if tokens.len() != 3 || hyphen_pos != 1 {
            return Err(spec_unsupported(full_raw));
        }
        let low = parse_partial(tokens[0], full_raw)?;
        let high = parse_partial(tokens[2], full_raw)?;
        let mut comparators = Vec::with_capacity(3);
        expand_hyphen(&low, &high, &mut comparators);
        return Ok(ComparatorSet { comparators });
    }

    let mut comparators = Vec::new();
    for tok in tokens {
        expand_token(tok, full_raw, &mut comparators)?;
    }
    if comparators.is_empty() {
        return Err(spec_unsupported(full_raw));
    }
    Ok(ComparatorSet { comparators })
}

/// Split a comparator clause on whitespace, merging standalone operators
/// (like `>= 1.0.0`, `^ 2.0`, `~ 1.2`, `= 1.0.0`) with the following token.
fn tokenize_clause(clause: &str) -> Vec<&str> {
    let mut merged = Vec::new();
    let bytes = clause.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let start = pos;
        while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let tok = &clause[start..pos];
        if is_bare_operator(tok) {
            let mut next = pos;
            while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                next += 1;
            }
            if next < bytes.len() {
                let mut end = next;
                while end < bytes.len() && !bytes[end].is_ascii_whitespace() {
                    end += 1;
                }
                let next_tok = &clause[next..end];
                if next_tok != "-" && !is_bare_operator(next_tok) {
                    merged.push(&clause[start..end]);
                    pos = end;
                    continue;
                }
            }
        }
        merged.push(tok);
    }
    merged
}

fn is_bare_operator(s: &str) -> bool {
    matches!(s, ">=" | "<=" | ">" | "<" | "=" | "^" | "~" | "~>")
}

fn split_op(tok: &str) -> (&str, &str) {
    for op in [">=", "<=", "~>", ">", "<", "=", "^", "~"] {
        if let Some(rest) = tok.strip_prefix(op) {
            return (op, rest.trim_start());
        }
    }
    ("", tok)
}

fn expand_token(tok: &str, full_raw: &str, out: &mut Vec<Comparator>) -> Result<()> {
    let (op, rest) = split_op(tok);
    if rest.is_empty() {
        return Err(spec_unsupported(full_raw));
    }
    let partial = parse_partial(rest, full_raw)?;
    match op {
        "^" => expand_caret(&partial, out),
        "~" | "~>" => expand_tilde(&partial, out),
        ">" => expand_gt(&partial, out),
        ">=" => expand_gte(&partial, out),
        "<" => expand_lt(&partial, out),
        "<=" => expand_lte(&partial, out),
        "=" | "" => expand_exact_or_x(&partial, out),
        _ => return Err(spec_unsupported(full_raw)),
    }
    Ok(())
}

fn parse_partial(raw: &str, full_raw: &str) -> Result<PartialVersion> {
    let s = raw
        .strip_prefix('v')
        .or_else(|| raw.strip_prefix('V'))
        .unwrap_or(raw);
    if s.is_empty() {
        return Err(spec_unsupported(full_raw));
    }
    // Strip build metadata (+...) before splitting prerelease (-...).
    let without_build = s
        .split_once('+')
        .map_or(s, |(left, build)| if build.is_empty() { "" } else { left });
    if without_build.is_empty() {
        return Err(spec_unsupported(full_raw));
    }
    let (core, pre) = match without_build.split_once('-') {
        Some((left, pre_str)) => {
            if pre_str.is_empty() {
                return Err(spec_unsupported(full_raw));
            }
            let pre = Prerelease::new(pre_str).map_err(|_| spec_unsupported(full_raw))?;
            (left, pre)
        }
        None => (without_build, Prerelease::EMPTY),
    };
    let mut parts = core.split('.');
    let major = parse_part(parts.next().unwrap_or(""), full_raw)?;
    let minor = match parts.next() {
        Some(p) => Some(parse_part(p, full_raw)?),
        None => None,
    };
    let patch = match parts.next() {
        Some(p) => Some(parse_part(p, full_raw)?),
        None => None,
    };
    if parts.next().is_some() {
        return Err(spec_unsupported(full_raw));
    }
    // Prerelease is only allowed on fully specified numeric versions.
    if !pre.is_empty() {
        let valid = matches!(
            (&major, &minor, &patch),
            (Part::Num(_), Some(Part::Num(_)), Some(Part::Num(_)))
        );
        if !valid {
            return Err(spec_unsupported(full_raw));
        }
    }
    Ok(PartialVersion {
        major,
        minor,
        patch,
        pre,
    })
}

fn parse_part(s: &str, full_raw: &str) -> Result<Part> {
    if matches!(s, "*" | "x" | "X") {
        return Ok(Part::Wildcard);
    }
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(spec_unsupported(full_raw));
    }
    let n = s.parse::<u64>().map_err(|_| spec_unsupported(full_raw))?;
    Ok(Part::Num(n))
}

fn expand_exact_or_x(p: &PartialVersion, out: &mut Vec<Comparator>) {
    match (&p.major, &p.minor, &p.patch) {
        (Part::Wildcard, _, _) => out.push(ge_zero()),
        (Part::Num(maj), None | Some(Part::Wildcard), _) => {
            out.push(Comparator {
                op: CompOp::Gte,
                version: mk_ver(*maj, 0, 0, Prerelease::EMPTY),
            });
            out.push(Comparator {
                op: CompOp::Lt,
                version: mk_ver(maj.saturating_add(1), 0, 0, zero_pre()),
            });
        }
        (Part::Num(maj), Some(Part::Num(min)), None | Some(Part::Wildcard)) => {
            out.push(Comparator {
                op: CompOp::Gte,
                version: mk_ver(*maj, *min, 0, Prerelease::EMPTY),
            });
            out.push(Comparator {
                op: CompOp::Lt,
                version: mk_ver(*maj, min.saturating_add(1), 0, zero_pre()),
            });
        }
        (Part::Num(maj), Some(Part::Num(min)), Some(Part::Num(pat))) => {
            out.push(Comparator {
                op: CompOp::Eq,
                version: mk_ver(*maj, *min, *pat, p.pre.clone()),
            });
        }
    }
}

fn expand_caret(p: &PartialVersion, out: &mut Vec<Comparator>) {
    match (&p.major, &p.minor, &p.patch) {
        (Part::Wildcard, _, _) => out.push(ge_zero()),
        (Part::Num(maj), None | Some(Part::Wildcard), _) => {
            out.push(Comparator {
                op: CompOp::Gte,
                version: mk_ver(*maj, 0, 0, Prerelease::EMPTY),
            });
            out.push(Comparator {
                op: CompOp::Lt,
                version: mk_ver(maj.saturating_add(1), 0, 0, zero_pre()),
            });
        }
        (Part::Num(maj), Some(Part::Num(min)), None | Some(Part::Wildcard)) => {
            out.push(Comparator {
                op: CompOp::Gte,
                version: mk_ver(*maj, *min, 0, Prerelease::EMPTY),
            });
            let upper = if *maj == 0 {
                mk_ver(0, min.saturating_add(1), 0, zero_pre())
            } else {
                mk_ver(maj.saturating_add(1), 0, 0, zero_pre())
            };
            out.push(Comparator {
                op: CompOp::Lt,
                version: upper,
            });
        }
        (Part::Num(maj), Some(Part::Num(min)), Some(Part::Num(pat))) => {
            out.push(Comparator {
                op: CompOp::Gte,
                version: mk_ver(*maj, *min, *pat, p.pre.clone()),
            });
            let upper = if *maj == 0 && *min == 0 {
                mk_ver(0, 0, pat.saturating_add(1), zero_pre())
            } else if *maj == 0 {
                mk_ver(0, min.saturating_add(1), 0, zero_pre())
            } else {
                mk_ver(maj.saturating_add(1), 0, 0, zero_pre())
            };
            out.push(Comparator {
                op: CompOp::Lt,
                version: upper,
            });
        }
    }
}

fn expand_tilde(p: &PartialVersion, out: &mut Vec<Comparator>) {
    match (&p.major, &p.minor, &p.patch) {
        (Part::Wildcard, _, _) => out.push(ge_zero()),
        (Part::Num(maj), None | Some(Part::Wildcard), _) => {
            out.push(Comparator {
                op: CompOp::Gte,
                version: mk_ver(*maj, 0, 0, Prerelease::EMPTY),
            });
            out.push(Comparator {
                op: CompOp::Lt,
                version: mk_ver(maj.saturating_add(1), 0, 0, zero_pre()),
            });
        }
        (Part::Num(maj), Some(Part::Num(min)), None | Some(Part::Wildcard)) => {
            out.push(Comparator {
                op: CompOp::Gte,
                version: mk_ver(*maj, *min, 0, Prerelease::EMPTY),
            });
            out.push(Comparator {
                op: CompOp::Lt,
                version: mk_ver(*maj, min.saturating_add(1), 0, zero_pre()),
            });
        }
        (Part::Num(maj), Some(Part::Num(min)), Some(Part::Num(pat))) => {
            out.push(Comparator {
                op: CompOp::Gte,
                version: mk_ver(*maj, *min, *pat, p.pre.clone()),
            });
            out.push(Comparator {
                op: CompOp::Lt,
                version: mk_ver(*maj, min.saturating_add(1), 0, zero_pre()),
            });
        }
    }
}

fn expand_gt(p: &PartialVersion, out: &mut Vec<Comparator>) {
    match (&p.major, &p.minor, &p.patch) {
        (Part::Wildcard, _, _) => out.push(unsat()),
        (Part::Num(maj), None | Some(Part::Wildcard), _) => out.push(Comparator {
            op: CompOp::Gte,
            version: mk_ver(maj.saturating_add(1), 0, 0, zero_pre()),
        }),
        (Part::Num(maj), Some(Part::Num(min)), None | Some(Part::Wildcard)) => {
            out.push(Comparator {
                op: CompOp::Gte,
                version: mk_ver(*maj, min.saturating_add(1), 0, zero_pre()),
            });
        }
        (Part::Num(maj), Some(Part::Num(min)), Some(Part::Num(pat))) => {
            out.push(Comparator {
                op: CompOp::Gt,
                version: mk_ver(*maj, *min, *pat, p.pre.clone()),
            });
        }
    }
}

fn expand_gte(p: &PartialVersion, out: &mut Vec<Comparator>) {
    match (&p.major, &p.minor, &p.patch) {
        (Part::Wildcard, _, _) => out.push(ge_zero()),
        (Part::Num(maj), None | Some(Part::Wildcard), _) => out.push(Comparator {
            op: CompOp::Gte,
            version: mk_ver(*maj, 0, 0, Prerelease::EMPTY),
        }),
        (Part::Num(maj), Some(Part::Num(min)), None | Some(Part::Wildcard)) => {
            out.push(Comparator {
                op: CompOp::Gte,
                version: mk_ver(*maj, *min, 0, Prerelease::EMPTY),
            });
        }
        (Part::Num(maj), Some(Part::Num(min)), Some(Part::Num(pat))) => {
            out.push(Comparator {
                op: CompOp::Gte,
                version: mk_ver(*maj, *min, *pat, p.pre.clone()),
            });
        }
    }
}

fn expand_lt(p: &PartialVersion, out: &mut Vec<Comparator>) {
    match (&p.major, &p.minor, &p.patch) {
        (Part::Wildcard, _, _) => out.push(unsat()),
        (Part::Num(maj), None | Some(Part::Wildcard), _) => out.push(Comparator {
            op: CompOp::Lt,
            version: mk_ver(*maj, 0, 0, zero_pre()),
        }),
        (Part::Num(maj), Some(Part::Num(min)), None | Some(Part::Wildcard)) => {
            out.push(Comparator {
                op: CompOp::Lt,
                version: mk_ver(*maj, *min, 0, zero_pre()),
            });
        }
        (Part::Num(maj), Some(Part::Num(min)), Some(Part::Num(pat))) => {
            out.push(Comparator {
                op: CompOp::Lt,
                version: mk_ver(*maj, *min, *pat, p.pre.clone()),
            });
        }
    }
}

fn expand_lte(p: &PartialVersion, out: &mut Vec<Comparator>) {
    match (&p.major, &p.minor, &p.patch) {
        (Part::Wildcard, _, _) => out.push(ge_zero()),
        (Part::Num(maj), None | Some(Part::Wildcard), _) => out.push(Comparator {
            op: CompOp::Lt,
            version: mk_ver(maj.saturating_add(1), 0, 0, zero_pre()),
        }),
        (Part::Num(maj), Some(Part::Num(min)), None | Some(Part::Wildcard)) => {
            out.push(Comparator {
                op: CompOp::Lt,
                version: mk_ver(*maj, min.saturating_add(1), 0, zero_pre()),
            });
        }
        (Part::Num(maj), Some(Part::Num(min)), Some(Part::Num(pat))) => {
            out.push(Comparator {
                op: CompOp::Lte,
                version: mk_ver(*maj, *min, *pat, p.pre.clone()),
            });
        }
    }
}

fn expand_hyphen(low: &PartialVersion, high: &PartialVersion, out: &mut Vec<Comparator>) {
    expand_gte(low, out);
    expand_lte(high, out);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sat(range: &str, version: &str) -> bool {
        let r = NpmRange::parse(range).unwrap_or_else(|e| panic!("parse {range:?}: {e}"));
        let v = Version::parse(version).unwrap_or_else(|e| panic!("ver {version:?}: {e}"));
        r.satisfies(&v)
    }

    #[test]
    fn npm_range_table_cases() {
        let cases: &[(&str, &str, bool)] = &[
            // Wildcards and empty.
            ("", "0.0.0", true),
            ("", "1.2.3", true),
            ("", "1.2.3-alpha.1", false),
            ("*", "2.5.1", true),
            ("*", "2.5.1-beta.1", false),
            ("x", "0.1.0", true),
            ("X", "9.0.0", true),
            // Exact, =, v.
            ("1.2.3", "1.2.3", true),
            ("1.2.3", "1.2.4", false),
            ("=1.2.3", "1.2.3", true),
            ("v1.2.3", "1.2.3", true),
            ("=v1.2.3", "1.2.3", true),
            ("1.2.3", "1.2.3+build.1", true),
            ("= 1.2.3", "1.2.3", true),
            // Caret.
            ("^1.2.3", "1.2.3", true),
            ("^1.2.3", "1.9.9", true),
            ("^1.2.3", "2.0.0", false),
            ("^1.2.3", "2.0.0-alpha.1", false),
            ("^1.2.3", "1.2.2", false),
            ("^0.2.3", "0.2.3", true),
            ("^0.2.3", "0.2.9", true),
            ("^0.2.3", "0.3.0", false),
            ("^0.2.3", "0.3.0-alpha.1", false),
            ("^0.0.3", "0.0.3", true),
            ("^0.0.3", "0.0.4", false),
            ("^0.0.3", "0.0.4-alpha.1", false),
            ("^0.0.x", "0.0.9", true),
            ("^0.0.x", "0.1.0", false),
            ("^0.0", "0.0.5", true),
            ("^0.0", "0.1.0", false),
            ("^0.x", "0.9.9", true),
            ("^0.x", "1.0.0", false),
            ("^0", "0.5.0", true),
            ("^0", "1.0.0", false),
            ("^1.x", "1.5.0", true),
            ("^1.x", "2.0.0", false),
            ("^1.2.x", "1.9.0", true),
            ("^1.2.x", "2.0.0", false),
            ("^ 1.2.3", "1.5.0", true),
            // Tilde and ~>.
            ("~1.2.3", "1.2.3", true),
            ("~1.2.3", "1.2.9", true),
            ("~1.2.3", "1.3.0", false),
            ("~1.2.3", "1.3.0-alpha.1", false),
            ("~>1.2.3", "1.2.5", true),
            ("~>1.2.3", "1.3.0", false),
            ("~1.2", "1.2.9", true),
            ("~1.2", "1.3.0", false),
            ("~1", "1.9.9", true),
            ("~1", "2.0.0", false),
            ("~0.2.3", "0.2.9", true),
            ("~0.2.3", "0.3.0", false),
            ("~0", "0.9.0", true),
            ("~0", "1.0.0", false),
            // X-ranges.
            ("1", "1.0.0", true),
            ("1", "1.9.9", true),
            ("1", "2.0.0", false),
            ("1.x", "1.4.2", true),
            ("1.x", "2.0.0-alpha.0", false),
            ("1.2", "1.2.0", true),
            ("1.2", "1.2.9", true),
            ("1.2", "1.3.0", false),
            ("1.2.x", "1.2.3", true),
            ("1.2.*", "1.2.3", true),
            ("1.2.*", "1.3.0", false),
            // Inequalities.
            (">1.2.3", "1.2.3", false),
            (">1.2.3", "1.2.4", true),
            (">=1.2.3", "1.2.3", true),
            (">= 1.2.3", "1.2.3", true),
            ("<2.0.0", "1.9.9", true),
            ("<2.0.0", "2.0.0", false),
            ("<=2.0.0", "2.0.0", true),
            ("<=2.0.0", "2.0.1", false),
            (">1", "2.0.0", true),
            (">1", "1.9.9", false),
            ("<2", "1.9.9", true),
            ("<2", "2.0.0-rc.1", false),
            ("<=1.2", "1.2.9", true),
            ("<=1.2", "1.3.0", false),
            // AND sets and || unions.
            (">=1.2.0 <2.0.0", "1.5.0", true),
            (">=1.2.0 <2.0.0", "2.0.0", false),
            (">=1.2.0 <2.0.0", "1.1.9", false),
            ("^1.0.0 || ^2.0.0", "1.5.0", true),
            ("^1.0.0 || ^2.0.0", "2.3.0", true),
            ("^1.0.0 || ^2.0.0", "3.0.0", false),
            ("1.x || >=2.5.0 || 5.0.0 - 7.2.3", "1.2.0", true),
            ("1.x || >=2.5.0 || 5.0.0 - 7.2.3", "2.4.9", false),
            ("1.x || >=2.5.0 || 5.0.0 - 7.2.3", "6.0.0", true),
            // Hyphen ranges.
            ("1.2.3 - 2.3.4", "1.2.3", true),
            ("1.2.3 - 2.3.4", "2.3.4", true),
            ("1.2.3 - 2.3.4", "2.3.5", false),
            ("1.2 - 2.3", "1.2.0", true),
            ("1.2 - 2.3", "2.3.9", true),
            ("1.2 - 2.3", "2.4.0", false),
            ("1 - 2", "1.0.0", true),
            ("1 - 2", "2.9.9", true),
            ("1 - 2", "3.0.0", false),
            // npm prerelease rule.
            ("^1.2.3-beta.2", "1.2.3-beta.2", true),
            ("^1.2.3-beta.2", "1.2.3-beta.3", true),
            ("^1.2.3-beta.2", "1.2.3", true),
            ("^1.2.3-beta.2", "1.3.0", true),
            ("^1.2.3-beta.2", "1.2.4-alpha.1", false),
            ("^1.2.3-beta.2", "1.3.0-alpha.1", false),
            ("^0.0.3-beta", "0.0.3-beta.1", true),
            ("^0.0.3-beta", "0.0.3", true),
            ("^0.0.3-beta", "0.0.4-alpha.0", false),
            ("~1.2.3-beta.2", "1.2.3-beta.4", true),
            ("~1.2.3-beta.2", "1.2.4-alpha.0", false),
            (">=1.2.3-alpha.1 <1.2.3", "1.2.3-alpha.2", true),
            (">=1.2.3-alpha.1 <1.2.3", "1.2.3", false),
        ];
        for (range, ver, expected) in cases {
            assert_eq!(
                sat(range, ver),
                *expected,
                "range={range:?} version={ver:?} expected={expected}"
            );
        }
    }

    #[test]
    fn dep_spec_rejects_unsupported_specs() {
        let bad = [
            "git+https://github.com/org/repo.git",
            "git+ssh://git@github.com/org/repo.git",
            "git://github.com/org/repo.git",
            "github:org/repo",
            "gitlab:org/repo",
            "bitbucket:org/repo",
            "org/repo",
            "file:../local-pkg",
            "link:../local-pkg",
            "http://example.com/pkg.tgz",
            "https://example.com/pkg.tgz",
            "npm:other@^1.0.0",
            "workspace:*",
            "workspace:^",
            "1.2.3.4",
            "^",
            "1.2 -",
        ];
        for spec in bad {
            let err = DepSpec::parse(spec).expect_err(&format!("must refuse {spec:?}"));
            assert_eq!(err.code, "lock.js_spec_unsupported", "spec={spec:?}");
        }
    }

    #[test]
    fn dep_spec_accepts_dist_tags_and_ranges() {
        assert_eq!(
            DepSpec::parse("latest").expect("latest"),
            DepSpec::Tag("latest".to_string())
        );
        assert_eq!(
            DepSpec::parse("next-canary").expect("next-canary"),
            DepSpec::Tag("next-canary".to_string())
        );
        assert!(matches!(
            DepSpec::parse("^1.2.3").expect("range"),
            DepSpec::Range(_)
        ));
    }
}

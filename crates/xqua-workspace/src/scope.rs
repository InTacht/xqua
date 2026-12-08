//! Std-only path globs for `[scope]` protected and high_risk lists.
//!
//! Patterns are repo-relative. `*` and `?` stay inside one path segment.
//! `**` matches zero or more whole segments. A trailing slash (`dir/`) is
//! `dir` plus `**`, so it matches the directory path itself and everything
//! under it.

use xqua_os::{Error, Result};

/// Frozen or live path policy from `[scope]`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopePolicy {
    /// Unconditionally refused paths.
    pub protected: Vec<String>,
    /// Paths that require a second distinct review approval.
    pub high_risk: Vec<String>,
}

/// Paths classified against a [`ScopePolicy`]. Protected wins over high_risk.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScopeClassification {
    /// Paths that matched `protected`.
    pub protected_hits: Vec<String>,
    /// Paths that matched `high_risk` and not `protected`.
    pub high_risk_hits: Vec<String>,
}

/// Refuse a glob that could escape the repository or blow up matching.
pub fn validate_glob(pattern: &str) -> Result<()> {
    if pattern.is_empty() {
        return Err(invalid_glob("a scope glob must not be empty"));
    }
    if pattern
        .chars()
        .any(|ch| (ch as u32) < 0x20 || ch == '\u{7f}')
    {
        return Err(invalid_glob(
            "a scope glob must not contain NUL or ASCII control characters",
        ));
    }
    if pattern.starts_with('/') {
        return Err(invalid_glob(
            "a scope glob is repo-relative and must not start with /",
        ));
    }
    if pattern.contains('\\') {
        return Err(invalid_glob(
            "a scope glob uses / separators and must not contain \\",
        ));
    }
    if pattern.contains("//") {
        return Err(invalid_glob(
            "a scope glob must not contain an empty segment",
        ));
    }
    let body = pattern.strip_suffix('/').unwrap_or(pattern);
    if body.is_empty() {
        return Err(invalid_glob("a scope glob must name a path"));
    }
    for segment in body.split('/') {
        if segment == "." || segment == ".." {
            return Err(invalid_glob(
                "a scope glob must not contain a . or .. segment",
            ));
        }
        if segment.contains("**") && segment != "**" {
            return Err(invalid_glob("** is valid only as an entire path segment"));
        }
    }
    Ok(())
}

/// True when `pattern` matches `path`. `dir/` matches `dir` and `dir/...`.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let mut segments: Vec<&str> = pattern
        .strip_suffix('/')
        .unwrap_or(pattern)
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    if pattern.ends_with('/') {
        segments.push("**");
    }
    let path_segments: Vec<&str> = if path.is_empty() {
        Vec::new()
    } else {
        path.split('/').collect()
    };
    match_segments(&segments, &path_segments)
}

/// Classify `paths`. A path that matches both lists is protected only.
pub fn classify_paths(policy: &ScopePolicy, paths: &[String]) -> ScopeClassification {
    let mut protected_hits = Vec::new();
    let mut high_risk_hits = Vec::new();
    for path in paths {
        if policy
            .protected
            .iter()
            .any(|pattern| glob_match(pattern, path))
        {
            protected_hits.push(path.clone());
        } else if policy
            .high_risk
            .iter()
            .any(|pattern| glob_match(pattern, path))
        {
            high_risk_hits.push(path.clone());
        }
    }
    protected_hits.sort();
    protected_hits.dedup();
    high_risk_hits.sort();
    high_risk_hits.dedup();
    ScopeClassification {
        protected_hits,
        high_risk_hits,
    }
}

fn invalid_glob(message: &str) -> Error {
    Error::operational("workspace.invalid_glob", message)
}

fn match_segment(pattern: &str, segment: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let segment: Vec<char> = segment.chars().collect();
    let n = pattern.len();
    let m = segment.len();
    let mut prev = vec![false; m + 1];
    let mut curr = vec![false; m + 1];
    prev[0] = true;
    for i in 1..=n {
        let token = pattern[i - 1];
        curr[0] = token == '*' && prev[0];
        for j in 1..=m {
            curr[j] = match token {
                '*' => prev[j] || curr[j - 1],
                '?' => prev[j - 1],
                ch => prev[j - 1] && segment[j - 1] == ch,
            };
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[m]
}

fn match_segments(pattern: &[&str], path: &[&str]) -> bool {
    let n = pattern.len();
    let m = path.len();
    let mut prev = vec![false; m + 1];
    let mut curr = vec![false; m + 1];
    prev[0] = true;
    for i in 1..=n {
        let star = pattern[i - 1] == "**";
        curr[0] = star && prev[0];
        for j in 1..=m {
            if star {
                curr[j] = prev[j] || curr[j - 1];
            } else {
                curr[j] = prev[j - 1] && match_segment(pattern[i - 1], path[j - 1]);
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[m]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_exact_star_question_and_double_star() {
        assert!(glob_match("Cargo.lock", "Cargo.lock"));
        assert!(!glob_match("Cargo.lock", "Cargo.lock.bak"));
        assert!(glob_match("src/*.rs", "src/lib.rs"));
        assert!(!glob_match("src/*.rs", "src/nested/lib.rs"));
        assert!(glob_match("a/?/c", "a/b/c"));
        assert!(!glob_match("a/?/c", "a/bb/c"));
        assert!(glob_match("file.?", "file.é"));
        assert!(!glob_match("file.?", "file.ab"));
        assert!(glob_match("**/foo.rs", "foo.rs"));
        assert!(glob_match("**/foo.rs", "a/b/foo.rs"));
        assert!(glob_match("a/**/b", "a/b"));
        assert!(glob_match("a/**/b", "a/x/y/b"));
        assert!(!glob_match("a/**/b", "a/x/c"));
        assert!(glob_match("crates/xqua-os/**", "crates/xqua-os/src/lib.rs"));
        assert!(glob_match("crates/xqua-os/**", "crates/xqua-os"));
        assert!(glob_match("**", "a/b"));
        assert!(glob_match("**", "file"));
        assert!(glob_match("crates/xqua-os/", "crates/xqua-os"));
        assert!(glob_match("crates/xqua-os/", "crates/xqua-os/src/lib.rs"));
        assert!(!glob_match("crates/xqua-os/", "crates/xqua-os-sim/lib.rs"));
        assert!(glob_match("dir/", "dir"));
        assert!(glob_match("dir/", "dir/file"));
        assert!(!glob_match("dir/", "directory"));
    }

    #[test]
    fn validate_glob_refuses_traversal_and_bad_stars() {
        for pattern in [
            "",
            "/etc/passwd",
            "a\\b",
            "a//b",
            ".",
            "..",
            "a/../b",
            "./a",
            "foo/.",
            "foo**bar",
            "***",
            "a/***",
            "has\u{0}nul",
            "has\nline",
            "has\u{7f}del",
        ] {
            assert!(
                validate_glob(pattern).is_err(),
                "{pattern:?} must be refused"
            );
        }
        for pattern in ["Cargo.lock", "**", "a/**/b", "dir/", "crates/xqua-os/**"] {
            assert!(validate_glob(pattern).is_ok(), "{pattern} must be valid");
        }
    }

    #[test]
    fn protected_dominates_high_risk() {
        let policy = ScopePolicy {
            protected: vec!["secrets/**".to_string()],
            high_risk: vec!["**".to_string()],
        };
        let class = classify_paths(
            &policy,
            &[
                "secrets/key.txt".to_string(),
                "crates/core/lib.rs".to_string(),
            ],
        );
        assert_eq!(class.protected_hits, vec!["secrets/key.txt".to_string()]);
        assert_eq!(class.high_risk_hits, vec!["crates/core/lib.rs".to_string()]);
    }

    #[test]
    fn pathological_glob_stays_linear() {
        let pattern = "**/**/**/**/**/a*a*a*a*b";
        let path = format!("{}/aaaa", "x/".repeat(40));
        let started = std::time::Instant::now();
        assert!(!glob_match(pattern, &path));
        assert!(
            started.elapsed().as_millis() < 20,
            "segment DP must not backtrack: {:?}",
            started.elapsed()
        );
    }
}

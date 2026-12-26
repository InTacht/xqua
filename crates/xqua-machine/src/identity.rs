//! Who a job is. Every job runs as its own temporary operating system user, and
//! this gives that user its readable label and its short system name.

/// The service that a job comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// GitHub.
    Gh,
    /// GitLab. Reserved.
    Gl,
    /// Jenkins. Reserved.
    Jk,
}

/// How far the code of a job is trusted. Jobs of different classes share nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// From a private repository.
    Private,
    /// From a public repository.
    Public,
    /// From a fork. No runner takes such a job.
    Untrusted,
}

/// One run of a runner, for at most one job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobIdentity {
    pub source: Source,
    pub trust: Trust,
    pub org: String,
    /// Made by xqua, because the runner exists before its job is known.
    pub run: String,
}

impl JobIdentity {
    /// The full name of the user, for people. Two identities can share a label, but
    /// not a [`JobIdentity::system_name`].
    pub fn label(&self) -> String {
        let [source, trust, org, run] = self.parts();
        format!("{source}-ci-{trust}--{org}--{run}")
    }

    /// The name of the user: `xq` and 16 hex digits. Windows allows 20 characters.
    /// Other programs compute the same name, so this must never change.
    pub fn system_name(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        for part in self.parts() {
            hasher.update(&(part.len() as u64).to_le_bytes());
            hasher.update(part.as_bytes());
        }
        format!("xq{}", &hasher.finalize().to_hex()[..16])
    }

    fn parts(&self) -> [&str; 4] {
        let source = match self.source {
            Source::Gh => "gh",
            Source::Gl => "gl",
            Source::Jk => "jk",
        };
        let trust = match self.trust {
            Trust::Private => "private",
            Trust::Public => "public",
            Trust::Untrusted => "untrusted",
        };
        [source, trust, &self.org, &self.run]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(org: &str, run: &str) -> JobIdentity {
        JobIdentity {
            source: Source::Gh,
            trust: Trust::Private,
            org: org.to_string(),
            run: run.to_string(),
        }
    }

    #[test]
    fn system_name_is_18_lowercase_characters() {
        for (org, run) in [("Example-Org", "01k3"), ("", ""), (&"X".repeat(500), "ä")] {
            let name = identity(org, run).system_name();
            assert_eq!(name.len(), 18, "{name}");
            let digits = name.strip_prefix("xq").expect("prefix");
            assert!(
                digits
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "{name}"
            );
        }
    }

    #[test]
    fn system_name_is_pinned() {
        let one = identity("Example-Org", "01k3");
        assert_eq!(one.label(), "gh-ci-private--Example-Org--01k3");
        assert_eq!(one.system_name(), "xq6dd044b197e8055a");
        let other = JobIdentity {
            source: Source::Jk,
            trust: Trust::Untrusted,
            ..one
        };
        assert_eq!(other.label(), "jk-ci-untrusted--Example-Org--01k3");
        assert_eq!(other.system_name(), "xq20de7d8c74aee83d");
    }

    #[test]
    fn parts_cannot_be_confused() {
        let (one, other) = (identity("a--b", "c"), identity("a", "b--c"));
        assert_eq!(one.label(), other.label());
        assert_ne!(one.system_name(), other.system_name());
    }
}

//! Who a job is, and as which operating system user it runs. A user belongs to one
//! slot of one organization and class. It is made once, and every job gets a new home.

use serde::{Deserialize, Serialize};

/// The service that a job comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// GitHub.
    Gh,
    /// GitLab. Reserved.
    Gl,
    /// Jenkins. Reserved.
    Jk,
}

/// How far the code of a job is trusted. Jobs of different classes share nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    /// From a private repository.
    Private,
    /// From a public repository.
    Public,
    /// From a fork. No runner takes such a job.
    Untrusted,
}

/// The operating system user of one slot. It never serves another organization or
/// another class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserIdentity {
    pub source: Source,
    pub trust: Trust,
    pub org: String,
    /// Counted from 1, for each organization and class.
    pub slot: usize,
}

impl UserIdentity {
    /// The full name of the user, for people. Two identities can share a label, but
    /// not a [`UserIdentity::system_name`].
    pub fn label(&self) -> String {
        label(self.source, self.trust, &self.org, &self.last())
    }

    /// The name of the user: `xq` and 16 hex digits. Windows allows 20 characters.
    /// Other programs compute the same name, so this must never change.
    pub fn system_name(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        for part in [
            self.source.name(),
            self.trust.name(),
            &self.org,
            &self.last(),
        ] {
            hasher.update(&(part.len() as u64).to_le_bytes());
            hasher.update(part.as_bytes());
        }
        format!("xq{}", &hasher.finalize().to_hex()[..16])
    }

    fn last(&self) -> String {
        format!("slot{}", self.slot)
    }
}

/// One run of a runner, for at most one job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobIdentity {
    pub user: UserIdentity,
    /// Made by xqua, because the runner exists before its job is known.
    pub run: String,
}

impl JobIdentity {
    /// The name of the job in records and logs.
    pub fn label(&self) -> String {
        let user = &self.user;
        label(user.source, user.trust, &user.org, &self.run)
    }
}

fn label(source: Source, trust: Trust, org: &str, last: &str) -> String {
    format!("{}-ci-{}--{org}--{last}", source.name(), trust.name())
}

impl Source {
    fn name(self) -> &'static str {
        match self {
            Source::Gh => "gh",
            Source::Gl => "gl",
            Source::Jk => "jk",
        }
    }
}

impl Trust {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Trust::Private => "private",
            Trust::Public => "public",
            Trust::Untrusted => "untrusted",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(org: &str, slot: usize) -> UserIdentity {
        UserIdentity {
            source: Source::Gh,
            trust: Trust::Private,
            org: org.to_string(),
            slot,
        }
    }

    #[test]
    fn system_name_is_18_lowercase_characters() {
        for (org, slot) in [("Example-Org", 1), ("", 0), (&"X".repeat(500), usize::MAX)] {
            let name = user(org, slot).system_name();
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
        let one = user("Example-Org", 1);
        assert_eq!(one.label(), "gh-ci-private--Example-Org--slot1");
        assert_eq!(one.system_name(), "xq7bcf0a0978227a03");
        let job = JobIdentity {
            user: one.clone(),
            run: "01k3".to_string(),
        };
        assert_eq!(job.label(), "gh-ci-private--Example-Org--01k3");
        let other = UserIdentity {
            source: Source::Jk,
            trust: Trust::Untrusted,
            slot: 12,
            ..one
        };
        assert_eq!(other.label(), "jk-ci-untrusted--Example-Org--slot12");
        assert_eq!(other.system_name(), "xqcddf61aed5e6f4e9");
    }

    #[test]
    fn parts_cannot_be_confused() {
        let one = user("a", 1);
        let names = [
            one.clone(),
            user("a", 2),
            user("a--slot1", 1),
            UserIdentity {
                trust: Trust::Public,
                ..one.clone()
            },
            UserIdentity {
                source: Source::Gl,
                ..one
            },
        ]
        .map(|user| user.system_name());
        let unique: std::collections::BTreeSet<_> = names.iter().collect();
        assert_eq!(unique.len(), names.len());
    }
}

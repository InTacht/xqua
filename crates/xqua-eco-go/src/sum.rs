//! `go.sum` / `go.work.sum` parsing and exact `dirhash.Hash1` (`h1:`) digests.

use std::{cmp::Ordering, collections::BTreeMap, path::Path};

use sha2::{Digest, Sha256};
use xqua_os::{Error, Host, Result};

use crate::{
    ids::{MAX_GO_SUM_BYTES, base64_decode, base64_encode},
    manifest::{GoReplace, GoRequire, SumTarget, resolve_sum_targets},
};

/// One `h1:<44-char-base64>` SHA-256 digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoSumHash(String);

impl GoSumHash {
    /// Parse `h1:` plus canonical standard Base64 of 32 bytes.
    pub fn parse(raw: &str) -> Result<Self> {
        let Some(b64) = raw.strip_prefix("h1:") else {
            return Err(Error::operational(
                "go.sum_weak",
                format!("Go sum hash {raw:?} is not h1:"),
            ));
        };
        if b64.len() != 44 {
            return Err(Error::operational(
                "go.sum_invalid",
                "h1 digest is not 44 base64 characters",
            ));
        }
        let bytes = base64_decode(b64)?;
        if bytes.len() != 32 {
            return Err(Error::operational(
                "go.sum_invalid",
                "h1 digest is not 32 bytes",
            ));
        }
        let canonical = base64_encode(&bytes);
        if canonical != b64 {
            return Err(Error::operational(
                "go.sum_invalid",
                "h1 digest is not canonical base64",
            ));
        }
        Ok(Self(raw.to_string()))
    }

    /// `h1:...` text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Raw SHA-256 bytes.
    pub fn digest(&self) -> [u8; 32] {
        let b64 = self.0.strip_prefix("h1:").unwrap_or("");
        let bytes = base64_decode(b64).unwrap_or_default();
        let mut out = [0u8; 32];
        if bytes.len() == 32 {
            out.copy_from_slice(&bytes);
        }
        out
    }

    fn from_sha256(digest: &[u8]) -> Self {
        Self(format!("h1:{}", base64_encode(digest)))
    }
}

/// One `go.sum` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoSumEntry {
    /// Unescaped module path.
    pub module: String,
    /// Unescaped version, without a `/go.mod` suffix.
    pub version: String,
    /// True for the `<version>/go.mod` line.
    pub is_go_mod: bool,
    /// `h1:` digest.
    pub hash: GoSumHash,
}

/// Parsed `go.sum` or `go.work.sum` in file order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoSumFile {
    /// Lines in the order they appeared.
    pub entries: Vec<GoSumEntry>,
}

impl GoSumFile {
    /// Archive (`h1:` zip) line for `(module, version)`.
    pub fn archive_hash(&self, module: &str, version: &str) -> Option<&GoSumHash> {
        self.entries.iter().find_map(|entry| {
            (entry.module == module && entry.version == version && !entry.is_go_mod)
                .then_some(&entry.hash)
        })
    }

    /// True when entries are ordered by `(module, semver, is_go_mod)`.
    pub fn is_canonical(&self) -> bool {
        self.entries
            .windows(2)
            .all(|pair| !out_of_order(&pair[0], &pair[1]))
    }
}

/// Read `go.sum` through `host`. `require_canonical` rejects an unsorted file.
pub fn load_go_sum(host: &Host<'_>, path: &Path, require_canonical: bool) -> Result<GoSumFile> {
    let bytes = host
        .fs
        .read(path)
        .map_err(|e| Error::from_io("go.sum_invalid", e))?;
    parse_go_sum(&bytes, require_canonical)
}

/// Parse `go.sum` bytes. Blank lines are ignored. `require_canonical` enforces sort order.
pub fn parse_go_sum(bytes: &[u8], require_canonical: bool) -> Result<GoSumFile> {
    if bytes.len() > MAX_GO_SUM_BYTES {
        return Err(Error::operational(
            "go.sum_too_large",
            format!("go.sum exceeds {MAX_GO_SUM_BYTES} bytes"),
        ));
    }
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(sum_invalid("go.sum starts with a byte order mark"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| sum_invalid("go.sum is not UTF-8"))?;
    let mut entries = Vec::new();
    let mut seen: BTreeMap<(String, String, bool), GoSumHash> = BTreeMap::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(sum_invalid("go.sum line is not canonical"));
        }
        let mut parts = line.split(' ');
        let module = parts.next().unwrap_or("");
        let ver_field = parts.next().unwrap_or("");
        let hash = parts.next().unwrap_or("");
        if module.is_empty() || ver_field.is_empty() || hash.is_empty() || parts.next().is_some() {
            return Err(sum_invalid(format!("malformed go.sum line {line:?}")));
        }
        // `//` is an empty path segment in the module or version. Base64 `h1:`
        // digests legally contain `//`, so the hash field is not checked.
        if module.contains("//") || ver_field.contains("//") {
            return Err(sum_invalid("go.sum line is not canonical"));
        }
        if module.contains('!') || !module.is_ascii() {
            return Err(sum_invalid(format!("invalid go.sum module {module:?}")));
        }
        let (version, is_go_mod) = if let Some(ver) = ver_field.strip_suffix("/go.mod") {
            (ver.to_string(), true)
        } else {
            (ver_field.to_string(), false)
        };
        crate::manifest::check_module_version(&version)
            .map_err(|_| sum_invalid(format!("invalid go.sum version {version:?}")))?;
        let parsed = if hash.starts_with("h1:") {
            GoSumHash::parse(hash)?
        } else {
            return Err(Error::operational(
                "go.sum_weak",
                format!("go.sum hash {hash:?} is not h1:"),
            ));
        };
        let key = (module.to_string(), version.clone(), is_go_mod);
        if let Some(prev) = seen.get(&key) {
            if prev.as_str() != parsed.as_str() {
                return Err(sum_invalid(format!(
                    "conflicting go.sum digests for {module}@{version}"
                )));
            }
            return Err(sum_invalid(format!(
                "duplicate go.sum line for {module}@{version}"
            )));
        }
        seen.insert(key, parsed.clone());
        entries.push(GoSumEntry {
            module: module.to_string(),
            version,
            is_go_mod,
            hash: parsed,
        });
    }
    let file = GoSumFile { entries };
    if require_canonical && !file.is_canonical() {
        return Err(sum_invalid(
            "go.sum is not sorted by module, semver, and go.mod suffix",
        ));
    }
    Ok(file)
}

/// `dirhash.Hash1` over zip files named `<module>@<version>/<rel>`.
/// Directory entries (empty or trailing `/`) are skipped. Names sort by raw bytes.
pub fn compute_go_dirhash_h1(
    module: &str,
    version: &str,
    files: &[(&str, &[u8])],
) -> Result<GoSumHash> {
    if module.contains('\n')
        || version.contains('\n')
        || module.contains('!')
        || version.contains('!')
    {
        return Err(sum_invalid("module path or version is not hashable"));
    }
    let mut rows: Vec<(String, &[u8])> = Vec::new();
    for (rel, bytes) in files {
        if rel.is_empty() || rel.ends_with('/') {
            continue;
        }
        if !is_safe_rel(rel) {
            return Err(Error::operational(
                "go.zip_unsafe_entry",
                format!("module zip path {rel:?} is unsafe"),
            ));
        }
        rows.push((format!("{module}@{version}/{rel}"), *bytes));
    }
    rows.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut folded = std::collections::BTreeSet::new();
    for (name, _) in &rows {
        if !folded.insert(name.to_ascii_lowercase()) {
            return Err(Error::operational(
                "go.zip_unsafe_entry",
                format!("module zip path {name} collides ignoring case"),
            ));
        }
    }
    for pair in rows.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(Error::operational(
                "go.zip_unsafe_entry",
                format!("module zip path {} is duplicated", pair[0].0),
            ));
        }
    }
    Ok(hash1(&rows))
}

/// `Hash1(["go.mod"])`: `h1:` of `sha256("<sha256hex>  go.mod\n")`.
pub fn compute_go_mod_h1(mod_bytes: &[u8]) -> GoSumHash {
    hash1(&[("go.mod".to_string(), mod_bytes)])
}

/// Fail closed when a resolved external module has no archive `h1:` line.
pub fn verify_sum_targets(sum: &GoSumFile, targets: &[SumTarget]) -> Result<()> {
    for target in targets {
        if sum.archive_hash(&target.module, &target.version).is_none() {
            return Err(Error::operational(
                "go.sum_missing",
                format!(
                    "go.sum has no h1 archive entry for {}@{}",
                    target.module, target.version
                ),
            ));
        }
    }
    Ok(())
}

/// Resolve replaces and check that every remote module has an archive `h1:` line.
pub fn verify_remote_replaces(
    requires: &[GoRequire],
    mod_replaces: &[GoReplace],
    work_replaces: &[GoReplace],
    sum: &GoSumFile,
) -> Result<()> {
    let targets = resolve_sum_targets(requires, mod_replaces, work_replaces)?;
    verify_sum_targets(sum, &targets)
}

fn hash1(files: &[(String, &[u8])]) -> GoSumHash {
    let mut outer = Sha256::new();
    for (name, bytes) in files {
        let inner = hex::encode(Sha256::digest(bytes));
        let line = format!("{inner}  {name}\n");
        outer.update(line.as_bytes());
    }
    GoSumHash::from_sha256(&outer.finalize())
}

fn is_safe_rel(rel: &str) -> bool {
    if rel.contains('\n') || rel.contains('\\') || rel.starts_with('/') {
        return false;
    }
    !rel.split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
}

fn out_of_order(a: &GoSumEntry, b: &GoSumEntry) -> bool {
    match a.module.cmp(&b.module) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => match cmp_semver(&a.version, &b.version) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => a.is_go_mod.cmp(&b.is_go_mod) == Ordering::Greater,
        },
    }
}

fn cmp_semver(a: &str, b: &str) -> Ordering {
    let pa = a
        .strip_prefix('v')
        .and_then(|v| semver::Version::parse(v).ok());
    let pb = b
        .strip_prefix('v')
        .and_then(|v| semver::Version::parse(v).ok());
    match (pa, pb) {
        (Some(a), Some(b)) => a.cmp(&b),
        _ => a.cmp(b),
    }
}

fn sum_invalid(message: impl Into<String>) -> Error {
    Error::operational("go.sum_invalid", message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash1_matches_go_dirhash_and_sum_sorts_by_semver() {
        let mod_bytes = b"module example.com/foo\n";
        assert_eq!(
            compute_go_mod_h1(mod_bytes).as_str(),
            "h1:tJ2YS1a8pyA3nrypRdbsq6Ias2I/0YUVbjNBUoLstcw="
        );
        let zip = compute_go_dirhash_h1(
            "example.com/foo",
            "v1.2.3",
            &[
                ("go.mod", mod_bytes.as_slice()),
                ("foo.go", b"package foo\n"),
                ("dir/", b""),
            ],
        )
        .expect("zip");
        assert_eq!(
            zip.as_str(),
            "h1:TjoAHzMBTq3LSRC/uB7o3W0tGGhoUfIEUG8Dx1s1hkY="
        );

        let h_low = "h1:ERERERERERERERERERERERERERERERERERERERERERE=";
        let h_high = "h1:IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=";
        let sorted = format!(
            "example.com/foo v0.2.0 {h_low}\nexample.com/foo v0.2.0/go.mod {h_low}\nexample.com/foo v0.10.0 {h_high}\n"
        );
        let file = parse_go_sum(sorted.as_bytes(), true).expect("sorted");
        assert!(file.is_canonical());
        assert_eq!(file.entries[0].version, "v0.2.0");
        assert!(!file.entries[0].is_go_mod);
        assert!(file.entries[1].is_go_mod);
        assert_eq!(file.entries[2].version, "v0.10.0");

        let unsorted =
            format!("example.com/foo v0.10.0 {h_high}\nexample.com/foo v0.2.0 {h_low}\n");
        assert_eq!(
            parse_go_sum(unsorted.as_bytes(), true)
                .expect_err("unsorted")
                .code,
            "go.sum_invalid"
        );
        assert_eq!(
            parse_go_sum(
                format!("example.com/foo v1.2.3 sha256:{h_low}\n").as_bytes(),
                false
            )
            .expect_err("weak")
            .code,
            "go.sum_weak"
        );
    }

    #[test]
    fn go_sum_accepts_base64_slash_slash_in_h1() {
        let line = "github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.13/go.mod h1:ITg9em2KbJx1s0y4aqRX5OYWG6HBZ5TVR//OdpEZ2CQ=\n";
        let file = parse_go_sum(line.as_bytes(), true).expect("aws sdk v2 sum");
        assert!(file.is_canonical());
        assert_eq!(file.entries.len(), 1);
        assert!(file.entries[0].is_go_mod);
        assert_eq!(file.entries[0].version, "v1.13.13");
        assert_eq!(
            file.entries[0].module,
            "github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding"
        );
        assert_eq!(
            file.entries[0].hash.as_str(),
            "h1:ITg9em2KbJx1s0y4aqRX5OYWG6HBZ5TVR//OdpEZ2CQ="
        );
        let empty_segment = "github.com/aws//aws-sdk-go-v2 v1.13.13 h1:ERERERERERERERERERERERERERERERERERERERERERE=\n";
        assert_eq!(
            parse_go_sum(empty_segment.as_bytes(), true)
                .expect_err("empty segment")
                .code,
            "go.sum_invalid"
        );
    }
}

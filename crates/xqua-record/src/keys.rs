//! Local Ed25519 signing keys stored under `<home>/keys/<key_id>.key`.

use std::{
    fmt, io,
    path::{Path, PathBuf},
};

use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use serde::{Deserialize, Serialize};
use xqua_cas::hash::{hex_encode, is_hex16, pubkey_id};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Fs, Host, Result, random_16_hex};

use crate::evidence::{ApprovalSignature, Subject, approval_signing_payload};

/// A validated signing key id: 16 lowercase hex characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(String);

impl KeyId {
    /// Validate and wrap a key id string.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if !is_hex16(&value) {
            return Err(Error::usage(
                "key.bad_id",
                "a key id is 16 lowercase hex characters",
            ));
        }
        Ok(Self(value))
    }

    /// The id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Public metadata for one local signing key. Never carries private seed bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyMetadata {
    /// 16 lowercase hex key id (`pubkey_id(public)`).
    pub id: String,
    /// 64 lowercase hex Ed25519 public key.
    pub public: String,
    /// Path to `<home>/keys/<id>.key`.
    pub path: PathBuf,
}

struct ZeroizingSeed([u8; 32]);

impl Drop for ZeroizingSeed {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

struct ZeroizingVec(Vec<u8>);

impl Drop for ZeroizingVec {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(self.0.as_slice());
    }
}

struct TempCleanup<'a> {
    fs: &'a dyn Fs,
    path: &'a Path,
}

impl Drop for TempCleanup<'_> {
    fn drop(&mut self) {
        let _ = self.fs.remove_file(self.path);
    }
}

/// Local Ed25519 key store bound to one xqua home and OS seam.
pub struct KeyStore<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
}

impl<'a> KeyStore<'a> {
    /// Bind the keystore to a home and its OS seam.
    pub fn new(home: &'a Home, host: &'a Host<'a>) -> Self {
        Self { home, host }
    }

    fn keys_dir(&self) -> PathBuf {
        self.home.path("keys")
    }

    fn key_path(&self, key_id: &KeyId) -> PathBuf {
        self.keys_dir().join(format!("{}.key", key_id.as_str()))
    }

    /// Generate a new Ed25519 key pair and publish its 32-byte seed atomically
    /// under `<home>/keys/<key_id>.key`.
    pub fn keygen(&self) -> Result<KeyMetadata> {
        let fs = self.host.fs;
        let keys_dir = self.keys_dir();
        if fs
            .is_symlink(&keys_dir)
            .map_err(|e| Error::from_io("key.write", e))?
        {
            return Err(Error::invariant(
                "key.insecure_perms",
                format!(
                    "keys directory {} must not be a symlink",
                    keys_dir.display()
                ),
            ));
        }
        match fs.metadata(&keys_dir) {
            Ok(meta) => {
                if !meta.is_dir {
                    return Err(Error::invariant(
                        "key.insecure_perms",
                        format!("keys path {} is not a directory", keys_dir.display()),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs.create_dir_all(&keys_dir)
                    .map_err(|e| Error::from_io("key.write", e))?;
            }
            Err(e) => return Err(Error::from_io("key.write", e)),
        }
        check_keys_dir(fs, &keys_dir, "key.write")?;
        fs.create_dir_all(&self.home.cas_tmp())
            .map_err(|e| Error::from_io("key.write", e))?;

        let mut seed = ZeroizingSeed([0u8; 32]);
        SystemRandom::new()
            .fill(&mut seed.0)
            .map_err(|_| Error::operational("key.rng_failed", "system random fill failed"))?;
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed.0)
            .map_err(|_| Error::invariant("key.corrupt", "generated Ed25519 seed is invalid"))?;
        let pub32: [u8; 32] =
            pair.public_key().as_ref().try_into().map_err(|_| {
                Error::invariant("key.corrupt", "Ed25519 public key is not 32 bytes")
            })?;
        let id = pubkey_id(&pub32);
        let public = hex_encode(&pub32);
        let key_path = keys_dir.join(format!("{id}.key"));

        let rand = random_16_hex().map_err(|e| Error::from_io("key.write", e))?;
        let temp = self.home.cas_tmp().join(format!("{rand}.part"));
        let temp_guard = TempCleanup { fs, path: &temp };
        fs.write_new(&temp, &seed.0, FileMode::Private)
            .map_err(|e| Error::from_io("key.write", e))?;
        fs.sync_file(&temp)
            .map_err(|e| Error::from_io("key.write", e))?;
        if let Err(err) = fs.hard_link(&temp, &key_path) {
            if err.kind() == io::ErrorKind::AlreadyExists {
                return Err(Error::operational(
                    "key.already_exists",
                    format!("key {id} already exists"),
                ));
            }
            return Err(Error::from_io("key.write", err));
        }
        drop(temp_guard);
        fs.sync_dir(&keys_dir)
            .map_err(|e| Error::from_io("key.write", e))?;

        Ok(KeyMetadata {
            id,
            public,
            path: key_path,
        })
    }

    /// List and verify all keys in `<home>/keys`, sorted by key id.
    ///
    /// Returns an empty list if `<home>/keys` does not exist yet. Fails closed
    /// on symlinked `keys/` (even dangling) or invalid/corrupt key entries.
    pub fn list(&self) -> Result<Vec<KeyMetadata>> {
        let fs = self.host.fs;
        let keys_dir = self.keys_dir();
        if fs
            .is_symlink(&keys_dir)
            .map_err(|e| Error::from_io("key.list", e))?
        {
            return Err(Error::invariant(
                "key.insecure_perms",
                format!(
                    "keys directory {} must not be a symlink",
                    keys_dir.display()
                ),
            ));
        }
        match fs.metadata(&keys_dir) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::from_io("key.list", e)),
        }
        check_keys_dir(fs, &keys_dir, "key.list")?;

        let entries = fs
            .read_dir(&keys_dir)
            .map_err(|e| Error::from_io("key.list", e))?;
        let mut keys = Vec::new();
        for entry in entries {
            let Some(stem) = entry.name.strip_suffix(".key") else {
                continue;
            };
            let key_id = KeyId::parse(stem)?;
            let (_, pub32, path) = self.load_key_pair(&key_id)?;
            keys.push(KeyMetadata {
                id: key_id.0,
                public: hex_encode(&pub32),
                path,
            });
        }
        keys.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(keys)
    }

    /// Load and verify public metadata for one key id.
    pub fn show(&self, id: &str) -> Result<KeyMetadata> {
        let key_id = KeyId::parse(id)?;
        self.check_existing_keys_dir(key_id.as_str())?;
        let (_, pub32, path) = self.load_key_pair(&key_id)?;
        Ok(KeyMetadata {
            id: key_id.0,
            public: hex_encode(&pub32),
            path,
        })
    }

    /// Sign an arbitrary payload with the local Ed25519 key identified by
    /// `key_id`, returning the 128-lowercase-hex signature.
    pub fn sign_payload(&self, key_id: &str, payload: &[u8]) -> Result<String> {
        let key_id = KeyId::parse(key_id)?;
        self.check_existing_keys_dir(key_id.as_str())?;
        let (pair, _, _) = self.load_key_pair(&key_id)?;
        Ok(hex_encode(pair.sign(payload).as_ref()))
    }

    /// Sign a gate approval payload with the local key identified by `key_id`.
    pub fn sign_approval(
        &self,
        key_id: &str,
        gate_id: &str,
        approver_session: &str,
        subject: &Subject,
    ) -> Result<ApprovalSignature> {
        let key_id = KeyId::parse(key_id)?;
        self.check_existing_keys_dir(key_id.as_str())?;
        let (pair, pub32, _) = self.load_key_pair(&key_id)?;
        let payload =
            approval_signing_payload(gate_id, approver_session, subject, key_id.as_str())?;
        let sig = pair.sign(&payload);
        Ok(ApprovalSignature {
            alg: "ed25519".to_string(),
            key_id: key_id.0,
            public: hex_encode(&pub32),
            sig: hex_encode(sig.as_ref()),
        })
    }

    fn check_existing_keys_dir(&self, missing_key_id: &str) -> Result<()> {
        let fs = self.host.fs;
        let keys_dir = self.keys_dir();
        if fs
            .is_symlink(&keys_dir)
            .map_err(|e| Error::from_io("key.read", e))?
        {
            return Err(Error::invariant(
                "key.insecure_perms",
                format!(
                    "keys directory {} must not be a symlink",
                    keys_dir.display()
                ),
            ));
        }
        match fs.metadata(&keys_dir) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Error::operational(
                    "key.not_found",
                    format!("key {missing_key_id} not found"),
                ));
            }
            Err(e) => return Err(Error::from_io("key.read", e)),
        }
        check_keys_dir(fs, &keys_dir, "key.read")
    }

    fn load_key_pair(&self, key_id: &KeyId) -> Result<(Ed25519KeyPair, [u8; 32], PathBuf)> {
        let fs = self.host.fs;
        let key_path = self.key_path(key_id);
        if fs
            .is_symlink(&key_path)
            .map_err(|e| Error::from_io("key.read", e))?
        {
            return Err(Error::invariant(
                "key.insecure_perms",
                format!("key file {} must not be a symlink", key_path.display()),
            ));
        }
        let meta = match fs.metadata(&key_path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(Error::operational(
                    "key.not_found",
                    format!("key {} not found", key_id.as_str()),
                ));
            }
            Err(e) => return Err(Error::from_io("key.read", e)),
        };
        if meta.is_dir
            || !fs
                .is_regular_file(&key_path)
                .map_err(|e| Error::from_io("key.read", e))?
        {
            return Err(Error::invariant(
                "key.insecure_perms",
                format!("key path {} is not a regular file", key_path.display()),
            ));
        }
        if let Some(mode) = fs
            .file_mode(&key_path)
            .map_err(|e| Error::from_io("key.read", e))?
            && (mode & 0o077) != 0
        {
            return Err(Error::invariant(
                "key.insecure_perms",
                format!(
                    "key file {} has group/other permissions ({mode:#o})",
                    key_path.display()
                ),
            ));
        }
        let raw = ZeroizingVec(
            fs.read(&key_path)
                .map_err(|e| Error::from_io("key.read", e))?,
        );
        if raw.0.len() != 32 {
            return Err(Error::invariant(
                "key.corrupt",
                format!(
                    "key {} must be 32 bytes, found {}",
                    key_id.as_str(),
                    raw.0.len()
                ),
            ));
        }
        let mut seed = ZeroizingSeed([0u8; 32]);
        seed.0.copy_from_slice(&raw.0);
        drop(raw);
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed.0).map_err(|_| {
            Error::invariant(
                "key.corrupt",
                format!("key {} is not a valid Ed25519 seed", key_id.as_str()),
            )
        })?;
        let pub32: [u8; 32] = pair.public_key().as_ref().try_into().map_err(|_| {
            Error::invariant(
                "key.corrupt",
                format!("key {} public key is not 32 bytes", key_id.as_str()),
            )
        })?;
        if pubkey_id(&pub32) != key_id.as_str() {
            return Err(Error::invariant(
                "key.corrupt",
                format!("key {} content does not match key id", key_id.as_str()),
            ));
        }
        Ok((pair, pub32, key_path))
    }
}

fn check_keys_dir(fs: &dyn Fs, keys_dir: &Path, io_code: &str) -> Result<()> {
    if fs
        .is_symlink(keys_dir)
        .map_err(|e| Error::from_io(io_code, e))?
    {
        return Err(Error::invariant(
            "key.insecure_perms",
            format!(
                "keys directory {} must not be a symlink",
                keys_dir.display()
            ),
        ));
    }
    let meta = fs
        .metadata(keys_dir)
        .map_err(|e| Error::from_io(io_code, e))?;
    if !meta.is_dir {
        return Err(Error::invariant(
            "key.insecure_perms",
            format!("keys path {} is not a directory", keys_dir.display()),
        ));
    }
    if let Some(mode) = fs
        .file_mode(keys_dir)
        .map_err(|e| Error::from_io(io_code, e))?
        && (mode & 0o077) != 0
    {
        return Err(Error::invariant(
            "key.insecure_perms",
            format!(
                "keys directory {} has group/other permissions ({mode:#o})",
                keys_dir.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ring::signature::{ED25519, UnparsedPublicKey};
    use xqua_cas::hash::hex_decode_32;
    use xqua_home::MapEnv;

    use super::*;

    #[test]
    fn test_sign_payload_verifies_with_ed25519() {
        let fs = xqua_os_sim::SimFs::new();
        let clock = xqua_os_sim::SimClock::new();
        let faults = xqua_os_sim::SimFaults::new();
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &faults,
        };
        let env = MapEnv::new().with_var("XQUA_HOME", xqua_os_sim::SIM_HOME);
        let home = Home::resolve(&env, &host).expect("resolve home");
        home.ensure(&host).expect("ensure home");

        let store = KeyStore::new(&home, &host);
        let meta = store.keygen().expect("keygen");
        let payload = b"xqua/remote-record-attestation/v1\0test-payload";
        let sig_hex = store.sign_payload(&meta.id, payload).expect("sign_payload");
        assert_eq!(sig_hex.len(), 128);
        assert_eq!(sig_hex, sig_hex.to_ascii_lowercase());

        let sig_bytes: Vec<u8> = (0..sig_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&sig_hex[i..i + 2], 16).expect("hex byte"))
            .collect();
        let pub32 = hex_decode_32(&meta.public).expect("pub32");
        UnparsedPublicKey::new(&ED25519, &pub32)
            .verify(payload, &sig_bytes)
            .expect("ed25519 verify");
    }
}

//! Tenant secret storage.
//!
//! Operators provision tenant-scoped secrets (API tokens, OAuth
//! refresh tokens, webhook signing secrets, etc.) through the host-side
//! secret service. Workloads carry references; values remain host-held
//! for authorized egress substitution.
//!
//! ## Storage backend
//!
//! [`FileSecretStore`] is the only backend; it works on every supported
//! host. Each secret lives at `<base>/<tenant>/<name>` with mode 0600,
//! parent dirs mode 0700, and AES-256-GCM encrypted contents.
//! Enumeration is a directory scan. There is no OS keychain backend: the
//! `keyring` crate was built without a platform feature, so it only ever
//! resolved to its in-process mock store.
//!
//! ## What this module does NOT do
//!
//! - **Apply egress authorization or substitution.** Host-side keyholders
//!   enforce secret references and destination bindings. This module is
//!   the operator-facing storage CRUD surface.
//! - **Multi-host replication.** Single-host only; mvmd's secret
//!   service handles fleets.

use crate::private_fs::{mode_bits, set_mode};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use rand::Rng;
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::crypto::keystore::validate_shell_id;
use crate::crypto::{aead, snapshot_crypto};

/// Default base dir for [`FileSecretStore`]:
/// `~/.mvm/secrets/`. Per-tenant subdir mode 0700, per-secret file
/// mode 0600.
pub fn default_secrets_dir() -> Result<PathBuf> {
    Ok(crate::config::mvm_home_strict()?.join("secrets"))
}

/// Last-resort store dir when no home root resolves (neither `MVM_HOME`
/// nor `$HOME` set): a cwd-relative hidden dir. Deliberately NOT the
/// lenient `/tmp` fallback — this store holds secret material and must
/// not land somewhere world-readable.
fn fallback_secrets_dir() -> PathBuf {
    PathBuf::from(".mvm-secrets")
}

const FILE_SECRET_MAGIC: &[u8] = b"MVMS1\0";
const FILE_STORE_KEY_FILENAME: &str = ".secret-store.key";

/// Multi-key tenant-scoped secret store. Separate from
/// [`crate::crypto::keystore::KeyProvider`] (which is single-key, tenant-
/// scoped, used for the per-tenant *master DEK*).
pub trait SecretStore: Send + Sync {
    /// Store `value` under `(tenant, name)`. Overwrites any
    /// existing value silently — operators rotating a token want
    /// `put` to be a no-fuss replace.
    fn put(&self, tenant: &str, name: &str, value: &SecretBox<String>) -> Result<()>;

    /// Resolve the value stored at `(tenant, name)`. Fails if no
    /// entry exists.
    fn get(&self, tenant: &str, name: &str) -> Result<SecretBox<String>>;

    /// Remove `(tenant, name)`. Fails if the entry doesn't exist —
    /// callers that want "idempotent rm" should check `list` first.
    fn delete(&self, tenant: &str, name: &str) -> Result<()>;

    /// List every secret name stored for `tenant`. Returns an empty
    /// vec when the tenant has no secrets. Does **not** return
    /// values — values never leave the store except via `get`.
    fn list(&self, tenant: &str) -> Result<Vec<String>>;
}

/// File-backed secret store. The primary cross-platform impl —
/// works on every host because it depends only on the local
/// filesystem.
///
/// Layout: `<base>/<tenant>/<name>`. Per-secret file mode 0600;
/// per-tenant dir mode 0700. The base dir is created lazily on
/// first write.
pub struct FileSecretStore {
    base: PathBuf,
    key_path: PathBuf,
}

impl FileSecretStore {
    pub fn with_dir(base: impl Into<PathBuf>) -> Self {
        let base = base.into();
        let key_path = default_key_path_for_base(&base);
        Self { base, key_path }
    }

    fn tenant_dir(&self, tenant: &str) -> Result<PathBuf> {
        validate_shell_id(tenant)
            .with_context(|| format!("Invalid tenant_id for secret lookup: {tenant:?}"))?;
        Ok(self.base.join(tenant))
    }

    fn secret_path(&self, tenant: &str, name: &str) -> Result<PathBuf> {
        validate_shell_id(name).with_context(|| format!("Invalid secret name: {name:?}"))?;
        Ok(self.tenant_dir(tenant)?.join(name))
    }

    fn ensure_tenant_dir(&self, tenant: &str) -> Result<PathBuf> {
        let dir = self.tenant_dir(tenant)?;
        if !dir.exists() {
            fs::create_dir_all(&dir)
                .with_context(|| format!("creating tenant secret dir {}", dir.display()))?;
            set_mode(&dir, 0o700).with_context(|| format!("chmod 0700 {}", dir.display()))?;
        }
        Ok(dir)
    }

    fn load_or_init_key(&self) -> Result<SecretBox<Vec<u8>>> {
        load_or_init_file_key(&self.key_path)
    }
}

impl Default for FileSecretStore {
    fn default() -> Self {
        // Falls back to a cwd-relative dir if no home root resolves;
        // callers that care about absolute paths should construct via
        // `with_dir(default_secrets_dir()?)` and surface the env
        // error.
        let base = default_secrets_dir().unwrap_or_else(|_| fallback_secrets_dir());
        Self::with_dir(base)
    }
}

impl SecretStore for FileSecretStore {
    fn put(&self, tenant: &str, name: &str, value: &SecretBox<String>) -> Result<()> {
        self.ensure_tenant_dir(tenant)?;
        let path = self.secret_path(tenant, name)?;
        let key = self.load_or_init_key()?;
        let encoded = encrypt_file_secret(
            value.expose_secret().as_bytes(),
            key.expose_secret(),
            &record_aad(tenant, name),
        )
        .context("encrypting secret for file store")?;
        crate::atomic_io::write_private(&path, &encoded)
            .with_context(|| format!("writing secret {}", path.display()))?;
        Ok(())
    }

    fn get(&self, tenant: &str, name: &str) -> Result<SecretBox<String>> {
        let path = self.secret_path(tenant, name)?;
        let meta = fs::metadata(&path).with_context(|| {
            format!(
                "no secret '{name}' for tenant '{tenant}' (path {})",
                path.display()
            )
        })?;
        let mode = mode_bits(&path, &meta)?;
        if mode != 0o600 {
            anyhow::bail!("secret {} has mode 0{mode:o}; require 0600", path.display());
        }
        let bytes =
            fs::read(&path).with_context(|| format!("reading secret {}", path.display()))?;
        let key = self.load_or_init_key()?;
        let plaintext = decrypt_file_secret(&bytes, key.expose_secret(), &record_aad(tenant, name))
            .with_context(|| format!("decrypting secret {}", path.display()))?;
        let s = String::from_utf8(plaintext)
            .with_context(|| format!("secret {} is not valid UTF-8", path.display()))?;
        Ok(SecretBox::new(Box::new(s)))
    }

    fn delete(&self, tenant: &str, name: &str) -> Result<()> {
        let path = self.secret_path(tenant, name)?;
        fs::remove_file(&path).with_context(|| format!("removing secret {}", path.display()))?;
        Ok(())
    }

    fn list(&self, tenant: &str) -> Result<Vec<String>> {
        let dir = self.tenant_dir(tenant)?;
        let mut names = Vec::new();
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(names),
            Err(e) => return Err(e).with_context(|| format!("listing {}", dir.display())),
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy().to_string();
            // Skip the `.tmp` files our atomic-write helper may
            // leave behind on crash; they're not real secrets.
            if name.ends_with(".tmp") {
                continue;
            }
            if name == FILE_STORE_KEY_FILENAME {
                continue;
            }
            names.push(name);
        }
        names.sort();
        Ok(names)
    }
}

fn default_key_path_for_base(base: &Path) -> PathBuf {
    if base.file_name().is_some_and(|name| name == "secrets")
        && let Some(parent) = base.parent()
    {
        return parent.join(FILE_STORE_KEY_FILENAME);
    }
    base.join(FILE_STORE_KEY_FILENAME)
}

/// The file key path for a secret store rooted at `base`. The resolver
/// re-reads the key on every `get`, so a process confined before it resolves
/// (the network endpoint) needs this exact path inside its read grant — it
/// sits beside the store directory, not inside it.
pub fn file_store_key_path_for_base(base: &Path) -> PathBuf {
    default_key_path_for_base(base)
}

/// Load the file-backed store key, minting it on first use.
///
/// Concurrent first uses agree on one key: the key file is published whole
/// and without replacing an existing one, and every caller reads back what is
/// on disk. A process that loses that race never encrypts a secret under a
/// key nobody else can find.
fn load_or_init_file_key(path: &Path) -> Result<SecretBox<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
                set_mode(parent, 0o700)
                    .with_context(|| format!("chmod 0700 {}", parent.display()))?;
            }
        }
        Err(e) => {
            return Err(e).with_context(|| format!("stat secret-store key {}", path.display()));
        }
    }
    crate::atomic_io::load_or_create_private(
        path,
        || {
            let mut key = Zeroizing::new(vec![0u8; snapshot_crypto::KEY_SIZE]);
            rand::rng().fill_bytes(&mut key);
            key
        },
        load_file_key,
    )
}

/// Read an existing store key, refusing one anyone but the owner can read.
fn load_file_key(path: &Path) -> Result<SecretBox<Vec<u8>>> {
    let meta =
        fs::metadata(path).with_context(|| format!("stat secret-store key {}", path.display()))?;
    let mode = mode_bits(path, &meta)?;
    if mode != 0o600 {
        anyhow::bail!(
            "secret-store key {} has mode 0{mode:o}; require 0600",
            path.display()
        );
    }
    let key =
        fs::read(path).with_context(|| format!("reading secret-store key {}", path.display()))?;
    validate_file_store_key_len(&key)?;
    Ok(SecretBox::new(Box::new(key)))
}

fn validate_file_store_key_len(key: &[u8]) -> Result<()> {
    if key.len() != snapshot_crypto::KEY_SIZE {
        anyhow::bail!(
            "secret-store key must be {} bytes, got {}",
            snapshot_crypto::KEY_SIZE,
            key.len()
        );
    }
    Ok(())
}

/// Associated data binding a record to its tenant and name, so a file
/// copied to another path fails authentication. Ids are validated shell ids
/// and cannot contain NUL, so the join is unambiguous.
fn record_aad(tenant: &str, name: &str) -> Vec<u8> {
    format!("mvm-file-secret\0{tenant}\0{name}").into_bytes()
}

fn encrypt_file_secret(plaintext: &[u8], key: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let key = aead::Key::from_slice(key).map_err(|e| anyhow::anyhow!("{e}"))?;
    let ciphertext = aead::seal(&key, plaintext, aad);
    let mut out = Vec::with_capacity(FILE_SECRET_MAGIC.len() + ciphertext.len());
    out.extend_from_slice(FILE_SECRET_MAGIC);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn decrypt_file_secret(encoded: &[u8], key: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let ciphertext = encoded.strip_prefix(FILE_SECRET_MAGIC).ok_or_else(|| {
        anyhow::anyhow!(
            "legacy plaintext or unknown secret-store record; replace it with `mvmctl secret put`"
        )
    })?;
    let key = aead::Key::from_slice(key).map_err(|e| anyhow::anyhow!("{e}"))?;
    aead::open(&key, ciphertext, aad).map_err(|e| {
        anyhow::anyhow!(
            "authentication failed (wrong key, tampered record, or record moved from another tenant/name): {e}"
        )
    })
}

/// The host's [`SecretStore`]: the file store under `~/.mvm/secrets/`.
pub fn default_secret_store() -> Box<dyn SecretStore> {
    Box::new(FileSecretStore::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn mk_value(s: &str) -> SecretBox<String> {
        SecretBox::new(Box::new(s.to_string()))
    }

    // ──────────────────────────────────────────────────────────────
    // FileSecretStore — exercised on every host
    // ──────────────────────────────────────────────────────────────

    #[test]
    fn file_put_get_round_trips() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        store
            .put("acme", "api_token", &mk_value("supersecret-xyz"))
            .unwrap();
        let got = store.get("acme", "api_token").unwrap();
        assert_eq!(got.expose_secret(), "supersecret-xyz");
    }

    #[test]
    fn file_put_stores_ciphertext_not_plaintext() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        store
            .put("acme", "api_token", &mk_value("supersecret-xyz"))
            .unwrap();
        let path = tmp.path().join("acme").join("api_token");
        let raw = fs::read(path).unwrap();
        assert!(raw.starts_with(FILE_SECRET_MAGIC));
        assert!(
            !String::from_utf8_lossy(&raw).contains("supersecret-xyz"),
            "plaintext leaked into file-backed secret record"
        );
    }

    #[test]
    fn file_get_rejects_tampered_ciphertext() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        store.put("acme", "k", &mk_value("v")).unwrap();
        let path = tmp.path().join("acme").join("k");
        let mut raw = fs::read(&path).unwrap();
        let last = raw.last_mut().expect("encrypted record is non-empty");
        *last ^= 0xff;
        fs::write(&path, raw).unwrap();
        let err = store.get("acme", "k").unwrap_err();
        assert!(err.to_string().contains("decrypting secret"), "got: {err}");
    }

    #[test]
    fn file_get_rejects_record_copied_to_another_name() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        store.put("acme", "a", &mk_value("v")).unwrap();
        store.put("other", "x", &mk_value("w")).unwrap();
        fs::copy(tmp.path().join("acme/a"), tmp.path().join("acme/b")).unwrap();
        fs::copy(tmp.path().join("acme/a"), tmp.path().join("other/a")).unwrap();
        for (t, n) in [("acme", "b"), ("other", "a")] {
            let err = store.get(t, n).unwrap_err();
            assert!(
                format!("{err:#}").contains("moved from another tenant/name"),
                "got: {err:#}"
            );
        }
        assert_eq!(store.get("acme", "a").unwrap().expose_secret(), "v");
    }

    #[test]
    fn file_get_rejects_legacy_plaintext_record() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        let dir = tmp.path().join("acme");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("k");
        fs::write(&path, b"plaintext").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let err = store.get("acme", "k").unwrap_err();
        let err = format!("{err:#}");
        assert!(
            err.contains("legacy plaintext") || err.contains("unknown secret-store record"),
            "got: {err}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn file_store_key_is_created_at_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        store.put("acme", "k", &mk_value("v")).unwrap();
        let mode = fs::metadata(tmp.path().join(FILE_STORE_KEY_FILENAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    #[cfg(unix)]
    fn file_store_key_with_loose_permissions_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join(FILE_STORE_KEY_FILENAME);
        fs::write(&key_path, [0u8; snapshot_crypto::KEY_SIZE]).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        let err = store.put("acme", "k", &mk_value("v")).unwrap_err();
        assert!(err.to_string().contains("require 0600"), "got: {err}");
    }

    #[test]
    fn file_put_overwrites_silently() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        store.put("acme", "k", &mk_value("v1")).unwrap();
        store.put("acme", "k", &mk_value("v2")).unwrap();
        assert_eq!(store.get("acme", "k").unwrap().expose_secret(), "v2");
    }

    #[test]
    fn file_get_returns_clear_error_when_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        let err = store.get("acme", "nope").unwrap_err();
        let s = err.to_string();
        assert!(
            s.contains("nope") || s.contains("acme"),
            "want context with tenant or name; got: {s}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn file_get_refuses_world_readable() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        store.put("acme", "k", &mk_value("v")).unwrap();
        let path = tmp.path().join("acme").join("k");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = store.get("acme", "k").unwrap_err();
        assert!(err.to_string().contains("0644"), "got: {}", err);
    }

    #[test]
    fn file_delete_removes_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        store.put("acme", "k", &mk_value("v")).unwrap();
        store.delete("acme", "k").unwrap();
        assert!(store.get("acme", "k").is_err());
    }

    #[test]
    fn file_delete_errors_on_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        assert!(store.delete("acme", "missing").is_err());
    }

    #[test]
    fn file_list_returns_sorted_names() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        store.put("acme", "zeta", &mk_value("v")).unwrap();
        store.put("acme", "alpha", &mk_value("v")).unwrap();
        store.put("acme", "mike", &mk_value("v")).unwrap();
        let names = store.list("acme").unwrap();
        assert_eq!(names, vec!["alpha", "mike", "zeta"]);
    }

    #[test]
    fn file_list_returns_empty_for_unknown_tenant() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        assert!(store.list("nobody").unwrap().is_empty());
    }

    #[test]
    fn file_list_does_not_include_atomic_tmp_files() {
        // If a put crashes between create+rename, a stray .tmp may
        // be left behind. `ls` must not surface it as a real
        // secret — would confuse operators and break automation.
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        let dir = tmp.path().join("acme");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("real"), b"v").unwrap();
        fs::write(dir.join("stray.tmp"), b"v").unwrap();
        assert_eq!(store.list("acme").unwrap(), vec!["real"]);
    }

    #[test]
    fn file_rejects_unsafe_tenant_id() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        assert!(store.put("../../etc", "k", &mk_value("v")).is_err());
        assert!(store.put("acme;rm", "k", &mk_value("v")).is_err());
        assert!(store.list("../../etc").is_err());
    }

    #[test]
    fn file_rejects_unsafe_secret_name() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        // Name validation matches tenant validation —
        // shell-injection-style names must be refused.
        assert!(store.put("acme", "../../etc", &mk_value("v")).is_err());
        assert!(store.put("acme", "foo bar", &mk_value("v")).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn file_put_creates_tenant_dir_at_0700() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        store.put("acme", "k", &mk_value("v")).unwrap();
        let mode = fs::metadata(tmp.path().join("acme"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    #[cfg(unix)]
    fn file_put_creates_secret_at_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileSecretStore::with_dir(tmp.path());
        store.put("acme", "k", &mk_value("v")).unwrap();
        let mode = fs::metadata(tmp.path().join("acme").join("k"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // A secret already on disk (the only place any secret was ever stored)
    // stays readable through the default store.
    #[test]
    fn default_store_reads_a_secret_the_file_store_already_holds() {
        let _env = crate::util::test_env::TestEnv::new();
        FileSecretStore::with_dir(default_secrets_dir().unwrap())
            .put("acme", "api_token", &mk_value("already-on-disk"))
            .unwrap();
        let store = default_secret_store();
        assert_eq!(
            store.get("acme", "api_token").unwrap().expose_secret(),
            "already-on-disk"
        );
        assert_eq!(store.list("acme").unwrap(), vec!["api_token"]);
    }
}

//! Private installation credential for the Linux Firecracker control purpose.
//!
//! Not caller identity, audit signing, or launch authority. This slice enrolls
//! and loads the key; it deliberately exposes no signing operation.

use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path};

use anyhow::{Context as _, Result, bail, ensure};
use ed25519_dalek::{SigningKey, VerifyingKey};
use mvm_core::atomic_io::{NewFile, write_private_new};
use mvm_core::private_fs::{PRIVATE_DIR_MODE, PRIVATE_FILE_MODE, require_current_owner};
use rand::TryRng as _;
use rustix::fs::{Mode, OFlags, open, openat};
use zeroize::Zeroizing;

const FILE_NAME: &str = "firecracker-control-v1.ed25519";
const SEED_BYTES: usize = 32;
const MAX_ANCESTORS: usize = 128;

/// Loaded key material, zeroized on drop and not exposed through this API.
pub struct ControlCredential(SigningKey);

impl ControlCredential {
    /// Public identity only, not proof of possession or admission.
    pub fn public_key(&self) -> VerifyingKey {
        self.0.verifying_key()
    }
}

/// Explicitly enroll once in the existing private MVM installation directory.
///
/// Returns the public key only after the file and its directory are synced.
/// A second call refuses, even if the existing record is invalid. No rotation,
/// overwriting, or automatic repair is performed.
///
/// # Errors
/// Refuses an insecure installation path, existing credential, or failed
/// generation, persistence or durability check. If the directory sync fails,
/// the published name is retained and this call returns no public key.
pub fn enroll() -> Result<VerifyingKey> {
    enroll_at(&mvm_core::config::mvm_home_strict()?)
}

/// Load the existing credential against an independently pinned public key.
///
/// # Errors
/// Refuses missing, insecure, malformed, or mismatched credentials without
/// modifying any installation files.
pub fn load_matching(expected: &VerifyingKey) -> Result<ControlCredential> {
    load_at(&mvm_core::config::mvm_home_strict()?, expected)
}

fn private_installation(home: &Path) -> Result<File> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut parts = home.components();
    ensure!(
        parts.next() == Some(Component::RootDir),
        "installation path must be absolute"
    );
    let uid = rustix::process::geteuid().as_raw();
    let mut directory = File::from(open("/", flags, Mode::empty())?);
    let mut depth = 0;
    loop {
        let meta = directory.metadata()?;
        // Trusted ancestors cannot redirect the private installation path.
        // A root-owned sticky directory (e.g. /tmp) protects the owned entry.
        let root_sticky = meta.uid() == 0 && meta.mode() & 0o1000 != 0;
        ensure!(
            (meta.uid() == 0 || meta.uid() == uid) && (meta.mode() & 0o022 == 0 || root_sticky),
            "installation ancestry is writable or owned by an untrusted user"
        );
        match parts.next() {
            Some(Component::Normal(name)) => {
                depth += 1;
                ensure!(depth <= MAX_ANCESTORS, "installation path is too deep");
                directory = File::from(openat(&directory, name, flags, Mode::empty())?);
            }
            Some(_) => bail!("installation path contains an unsafe component"),
            None => {
                ensure!(
                    depth != 0 && meta.mode() & 0o7777 == PRIVATE_DIR_MODE,
                    "installation directory must have mode 0700"
                );
                require_current_owner(&meta)?;
                return Ok(directory);
            }
        }
    }
}

fn enroll_at(home: &Path) -> Result<VerifyingKey> {
    let directory =
        private_installation(home).context("opening Firecracker control installation")?;
    let mut seed = Zeroizing::new([0; SEED_BYTES]);
    rand::rngs::SysRng
        .try_fill_bytes(seed.as_mut())
        .context("generating Firecracker control credential")?;
    // The ancestry checks exclude other UIDs from redirecting this path.
    // This store is not a boundary against the installation UID or root.
    match write_private_new(&home.join(FILE_NAME), seed.as_ref())
        .context("durably publishing Firecracker control credential")?
    {
        NewFile::Created => {}
        NewFile::AlreadyPresent => {
            bail!("Firecracker control credential already exists; refusing replacement");
        }
    }
    let expected = SigningKey::from_bytes(&seed).verifying_key();
    Ok(load_from_directory(&directory, &expected)?.public_key())
}

fn load_at(home: &Path, expected: &VerifyingKey) -> Result<ControlCredential> {
    let directory =
        private_installation(home).context("opening Firecracker control installation")?;
    load_from_directory(&directory, expected)
}

fn load_from_directory(directory: &File, expected: &VerifyingKey) -> Result<ControlCredential> {
    let mut file = File::from(
        openat(
            directory,
            FILE_NAME,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .context("opening existing Firecracker control credential")?,
    );
    let meta = file.metadata()?;
    require_current_owner(&meta)?;
    ensure!(
        meta.is_file()
            && meta.mode() & 0o7777 == PRIVATE_FILE_MODE
            && meta.nlink() == 1
            && meta.len() == SEED_BYTES as u64,
        "Firecracker control credential must be a single-link, 32-byte regular file with mode 0600"
    );
    let mut seed = Zeroizing::new([0; SEED_BYTES]);
    file.read_exact(seed.as_mut())
        .context("reading Firecracker control credential")?;
    let mut extra = Zeroizing::new([0]);
    ensure!(
        file.read(extra.as_mut())? == 0,
        "Firecracker control credential size changed"
    );
    let credential = ControlCredential(SigningKey::from_bytes(&seed));
    ensure!(
        credential.public_key() == *expected,
        "Firecracker control key does not match the enrolled public key"
    );
    Ok(credential)
}

#[cfg(test)]
mod tests;

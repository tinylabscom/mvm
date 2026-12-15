//! Private installation credential for the Linux Firecracker control purpose.
//!
//! Not caller identity, audit signing, or launch authority. This slice enrolls
//! and loads the key; it deliberately exposes no signing operation.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Component, Path};

use anyhow::{Context as _, Result, bail, ensure};
use ed25519_dalek::{SigningKey, VerifyingKey};
use mvm_core::private_fs::{PRIVATE_DIR_MODE, PRIVATE_FILE_MODE, require_current_owner};
use rand::TryRng as _;
use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags, open, openat};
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

// Keep the staging name tied to the verified installation FD even if the
// pathname is moved while enrollment is in progress.
struct Staged<'a> {
    directory: &'a File,
    name: String,
    present: bool,
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        if self.present {
            let _ = rustix::fs::unlinkat(self.directory, self.name.as_str(), AtFlags::empty());
        }
    }
}

fn publish_seed(directory: &File, seed: &[u8; SEED_BYTES]) -> Result<()> {
    let mut random = Zeroizing::new([0u8; 16]);
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for _ in 0..8 {
        rand::rngs::SysRng
            .try_fill_bytes(&mut *random)
            .context("generating private staging name")?;
        let mut staged = Staged {
            directory,
            name: format!(".firecracker-control-{}.tmp", hex::encode(*random)),
            present: false,
        };
        let fd = match openat(
            directory,
            staged.name.as_str(),
            flags,
            Mode::from_raw_mode(PRIVATE_FILE_MODE),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => return Err(error).context("opening private staging file"),
        };
        staged.present = true;
        let mut file = File::from(fd);
        file.set_permissions(std::fs::Permissions::from_mode(PRIVATE_FILE_MODE))?;
        file.write_all(seed)?;
        file.sync_all()?;
        match rustix::fs::renameat_with(
            directory,
            staged.name.as_str(),
            directory,
            FILE_NAME,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => staged.present = false,
            Err(rustix::io::Errno::EXIST) => {
                bail!("Firecracker control credential already exists; refusing replacement")
            }
            Err(
                rustix::io::Errno::NOSYS | rustix::io::Errno::INVAL | rustix::io::Errno::OPNOTSUPP,
            ) => {
                // linkat is exclusive even when no-replace rename is unavailable.
                match rustix::fs::linkat(
                    directory,
                    staged.name.as_str(),
                    directory,
                    FILE_NAME,
                    AtFlags::empty(),
                ) {
                    Ok(()) => {}
                    Err(rustix::io::Errno::EXIST) => {
                        bail!("Firecracker control credential already exists; refusing replacement")
                    }
                    Err(error) => return Err(error).context("publishing private credential"),
                }
                rustix::fs::unlinkat(directory, staged.name.as_str(), AtFlags::empty())
                    .context("removing private staging name")?;
                staged.present = false;
            }
            Err(error) => return Err(error).context("publishing private credential"),
        }
        directory
            .sync_all()
            .context("syncing private credential directory")?;
        return Ok(());
    }
    bail!("private credential staging names unavailable")
}

fn enroll_at(home: &Path) -> Result<VerifyingKey> {
    enroll_at_with(home, || Ok(()))
}

// The hook lets the native test move the pathname after the verified open,
// exercising the complete enrollment path rather than only its writer.
fn enroll_at_with(home: &Path, after_open: impl FnOnce() -> Result<()>) -> Result<VerifyingKey> {
    let directory =
        private_installation(home).context("opening Firecracker control installation")?;
    after_open()?;
    let mut seed = Zeroizing::new([0; SEED_BYTES]);
    rand::rngs::SysRng
        .try_fill_bytes(seed.as_mut())
        .context("generating Firecracker control credential")?;
    publish_seed(&directory, &seed).context("durably publishing Firecracker control credential")?;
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

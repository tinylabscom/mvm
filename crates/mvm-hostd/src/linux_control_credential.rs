//! Explicit Linux lifecycle-control key custody, separate from caller registration and host signers.
//!
//! This module only enrolls and loads a credential. It does not authorize a
//! lifecycle operation or expose a general-purpose signing operation.

#[cfg(test)]
use std::fs;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Component, Path};

use ed25519_dalek::{SigningKey, VerifyingKey};
use mvm_core::private_fs::{PRIVATE_DIR_MODE, PRIVATE_FILE_MODE};
use rand::TryRng as _;
use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags};
use zeroize::Zeroizing;

const DIRECTORY: &str = "lifecycle-control";
const CREDENTIAL: &str = "control-ed25519.v1";
const RECORD_LEN: usize = 64;

/// A loaded control-purpose seed and its validated public pin. Not printable or cloneable.
pub struct Credential {
    seed: Zeroizing<[u8; 32]>,
}

impl Credential {
    /// Return the public half for binding to an independently authorized operation.
    pub fn public_key(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.seed)
            .verifying_key()
            .to_bytes()
    }

    // The seed remains private until a reviewed, challenge-bound protocol exists.
    #[cfg(test)]
    fn seed(&self) -> &[u8; 32] {
        &self.seed
    }
}

/// Custody refusal; never includes secret bytes or native filesystem error text.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    #[error("control credential is not enrolled")]
    Missing,
    #[error("control credential already exists or conflicts with its public pin")]
    Conflict,
    #[error("control credential storage is insecure")]
    Insecure,
    #[error("control credential material is invalid")]
    Invalid,
    #[error("control credential storage unavailable")]
    Unavailable,
}

type Result<T> = std::result::Result<T, CredentialError>;

fn io_error(error: io::Error) -> CredentialError {
    if error.kind() == io::ErrorKind::NotFound {
        CredentialError::Missing
    } else {
        CredentialError::Unavailable
    }
}

fn verify_dir(file: &File) -> Result<()> {
    let meta = file.metadata().map_err(io_error)?;
    if !meta.is_dir()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.permissions().mode() & 0o7777 != PRIVATE_DIR_MODE
    {
        return Err(CredentialError::Insecure);
    }
    Ok(())
}

// Walk even the configured root's ancestors without following symlinks.
// Ownership/mode belong to the MVM home and its child, not / or $HOME.
fn open_home(home: &Path) -> Result<File> {
    if !home.is_absolute() {
        return Err(CredentialError::Insecure);
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = File::from(
        rustix::fs::open("/", flags, Mode::empty())
            .map_err(io::Error::from)
            .map_err(io_error)?,
    );
    let mut found = false;
    for component in home.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                found = true;
                dir = File::from(
                    rustix::fs::openat(&dir, name, flags, Mode::empty())
                        .map_err(io::Error::from)
                        .map_err(io_error)?,
                );
            }
            _ => return Err(CredentialError::Insecure),
        }
    }
    if !found {
        return Err(CredentialError::Insecure);
    }
    verify_dir(&dir)?;
    Ok(dir)
}

fn open_directory(home: &File) -> Result<File> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir = File::from(
        rustix::fs::openat(home, DIRECTORY, flags, Mode::empty())
            .map_err(io::Error::from)
            .map_err(io_error)?,
    );
    verify_dir(&dir)?;
    Ok(dir)
}

fn read(dir: &File) -> Result<Credential> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let mut file = File::from(
        rustix::fs::openat(dir, CREDENTIAL, flags, Mode::empty())
            .map_err(io::Error::from)
            .map_err(io_error)?,
    );
    let meta = file.metadata().map_err(io_error)?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.permissions().mode() & 0o7777 != PRIVATE_FILE_MODE
    {
        return Err(CredentialError::Insecure);
    }
    if meta.len() != RECORD_LEN as u64 {
        return Err(CredentialError::Invalid);
    }
    let mut record = Zeroizing::new([0u8; RECORD_LEN]);
    file.read_exact(&mut *record).map_err(io_error)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&record[..32]);
    let pin: [u8; 32] = record[32..]
        .try_into()
        .map_err(|_| CredentialError::Invalid)?;
    VerifyingKey::from_bytes(&pin).map_err(|_| CredentialError::Invalid)?;
    if SigningKey::from_bytes(&seed).verifying_key().to_bytes() != pin {
        return Err(CredentialError::Conflict);
    }
    Ok(Credential { seed })
}

// The temporary name remains tied to the verified directory handle, even if
// the pathname is subsequently renamed or replaced.
struct Staged<'a> {
    dir: &'a File,
    name: String,
    present: bool,
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        if self.present {
            let _ = rustix::fs::unlinkat(self.dir, self.name.as_str(), AtFlags::empty());
        }
    }
}

fn write_record(dir: &File, record: &[u8]) -> Result<()> {
    let mut random = Zeroizing::new([0u8; 16]);
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for _ in 0..8 {
        rand::rngs::SysRng
            .try_fill_bytes(&mut *random)
            .map_err(|_| CredentialError::Unavailable)?;
        let mut staged = Staged {
            dir,
            name: format!(".control-ed25519.{}.tmp", hex::encode(*random)),
            present: false,
        };
        let fd = match rustix::fs::openat(
            dir,
            staged.name.as_str(),
            flags,
            Mode::from_raw_mode(PRIVATE_FILE_MODE),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::EXIST) => continue,
            Err(err) => return Err(io_error(err.into())),
        };
        staged.present = true;
        let mut file = File::from(fd);
        file.set_permissions(std::fs::Permissions::from_mode(PRIVATE_FILE_MODE))
            .map_err(io_error)?;
        file.write_all(record).map_err(io_error)?;
        file.sync_all().map_err(io_error)?;
        match rustix::fs::renameat_with(
            dir,
            staged.name.as_str(),
            dir,
            CREDENTIAL,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => staged.present = false,
            Err(rustix::io::Errno::EXIST) => return Err(CredentialError::Conflict),
            Err(
                rustix::io::Errno::NOSYS | rustix::io::Errno::INVAL | rustix::io::Errno::OPNOTSUPP,
            ) => {
                // On a filesystem without no-replace rename, linkat is itself
                // exclusive; unlink the staging name before claiming success.
                match rustix::fs::linkat(
                    dir,
                    staged.name.as_str(),
                    dir,
                    CREDENTIAL,
                    AtFlags::empty(),
                ) {
                    Ok(()) => {}
                    Err(rustix::io::Errno::EXIST) => return Err(CredentialError::Conflict),
                    Err(err) => return Err(io_error(err.into())),
                }
                rustix::fs::unlinkat(dir, staged.name.as_str(), AtFlags::empty())
                    .map_err(io::Error::from)
                    .map_err(io_error)?;
                staged.present = false;
            }
            Err(err) => return Err(io_error(err.into())),
        }
        dir.sync_all().map_err(io_error)?;
        return Ok(());
    }
    Err(CredentialError::Unavailable)
}

/// Load only an existing credential and require its public half to match `expected_pin`.
///
/// No directory, file, mode, or pin is created or repaired on this path.
pub fn load(expected_pin: &[u8; 32]) -> Result<Credential> {
    let home = mvm_core::config::mvm_home_strict().map_err(io_error)?;
    load_at(&home, expected_pin)
}

/// Load from an explicit MVM home; used by native custody tests.
fn load_at(home: &Path, expected_pin: &[u8; 32]) -> Result<Credential> {
    VerifyingKey::from_bytes(expected_pin).map_err(|_| CredentialError::Invalid)?;
    let root = open_home(home)?;
    let dir = open_directory(&root)?;
    let credential = read(&dir)?;
    if credential.public_key() != *expected_pin {
        return Err(CredentialError::Conflict);
    }
    Ok(credential)
}

/// Explicit first-time enrollment only; an existing path is never replaced.
///
/// Creates only the dedicated private child of an already-private MVM home.
/// A crash before publication may leave a private empty directory or temporary
/// file; neither is interpreted as an enrolled credential.
pub fn enroll() -> Result<[u8; 32]> {
    let home = mvm_core::config::mvm_home_strict().map_err(io_error)?;
    enroll_at(&home)
}

/// Enroll at an explicit MVM home; used by native custody tests.
fn enroll_at(home: &Path) -> Result<[u8; 32]> {
    let root = open_home(home)?;
    match rustix::fs::mkdirat(&root, DIRECTORY, Mode::from_raw_mode(PRIVATE_DIR_MODE)) {
        Ok(()) => {}
        Err(rustix::io::Errno::EXIST) => {}
        Err(err) => return Err(io_error(err.into())),
    }
    let dir = open_directory(&root)?;
    root.sync_all().map_err(io_error)?;
    // Refuse existing (including dangling symlinks) before generating a seed.
    match rustix::fs::statat(&dir, CREDENTIAL, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => return Err(CredentialError::Conflict),
        Err(rustix::io::Errno::NOENT) => {}
        Err(err) => return Err(io_error(err.into())),
    }
    let mut record = Zeroizing::new([0u8; RECORD_LEN]);
    rand::rngs::SysRng
        .try_fill_bytes(&mut record[..32])
        .map_err(|_| CredentialError::Unavailable)?;
    let seed: &[u8; 32] = (&record[..32])
        .try_into()
        .map_err(|_| CredentialError::Invalid)?;
    let public = SigningKey::from_bytes(seed).verifying_key().to_bytes();
    record[32..].copy_from_slice(&public);
    write_record(&dir, &record[..])?;
    let loaded = read(&dir)?;
    if loaded.public_key() != public {
        return Err(CredentialError::Conflict);
    }
    Ok(public)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> tempfile::TempDir {
        let home = tempfile::tempdir().unwrap();
        fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
        home
    }

    #[test]
    fn explicit_enrollment_and_load_only() {
        let home = home();
        let pin = SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes();
        assert!(matches!(
            load_at(home.path(), &pin),
            Err(CredentialError::Missing)
        ));
        assert!(!home.path().join(DIRECTORY).exists());
        let enrolled = enroll_at(home.path()).unwrap();
        assert_eq!(
            load_at(home.path(), &enrolled).unwrap().public_key(),
            enrolled
        );
        assert!(
            load_at(home.path(), &enrolled)
                .unwrap()
                .seed()
                .iter()
                .any(|b| *b != 0)
        );
        assert!(matches!(
            enroll_at(home.path()),
            Err(CredentialError::Conflict)
        ));
        assert!(matches!(
            load_at(home.path(), &pin),
            Err(CredentialError::Conflict)
        ));
        assert_eq!(
            fs::metadata(home.path().join(DIRECTORY)).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(home.path().join(DIRECTORY).join(CREDENTIAL))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn concurrent_enrollment_has_exactly_one_winner() {
        let home = home();
        let outcomes: Vec<_> = std::thread::scope(|scope| {
            let tasks: Vec<_> = (0..12)
                .map(|_| scope.spawn(|| enroll_at(home.path())))
                .collect();
            tasks.into_iter().map(|task| task.join().unwrap()).collect()
        });
        let winners: Vec<_> = outcomes
            .iter()
            .filter_map(|outcome| outcome.as_ref().ok())
            .collect();
        assert_eq!(winners.len(), 1);
        assert_eq!(
            load_at(home.path(), winners[0]).unwrap().public_key(),
            *winners[0]
        );
        assert!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, Err(CredentialError::Conflict)))
                .count()
                == 11
        );
    }

    #[test]
    fn refuses_symlinks_and_insecure_modes_without_repair() {
        let home = home();
        let other = home.path().join("other");
        fs::create_dir(&other).unwrap();
        std::os::unix::fs::symlink(&other, home.path().join(DIRECTORY)).unwrap();
        assert!(enroll_at(home.path()).is_err());
        fs::remove_file(home.path().join(DIRECTORY)).unwrap();
        let pin = enroll_at(home.path()).unwrap();
        let file = home.path().join(DIRECTORY).join(CREDENTIAL);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_at(home.path(), &pin),
            Err(CredentialError::Insecure)
        ));
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o644);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(
            home.path().join(DIRECTORY),
            fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        assert!(matches!(
            load_at(home.path(), &pin),
            Err(CredentialError::Insecure)
        ));
        fs::set_permissions(
            home.path().join(DIRECTORY),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(home.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            load_at(home.path(), &pin),
            Err(CredentialError::Insecure)
        ));
        fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let link = home.path().join("linked-home");
        std::os::unix::fs::symlink(home.path(), &link).unwrap();
        assert!(load_at(&link, &pin).is_err());
        fs::remove_file(link).unwrap();
    }

    #[test]
    fn partial_tampered_and_symlinked_material_refuse() {
        let home = home();
        let pin = enroll_at(home.path()).unwrap();
        let path = home.path().join(DIRECTORY).join(CREDENTIAL);
        fs::write(&path, [4u8; 12]).unwrap();
        assert!(matches!(
            load_at(home.path(), &pin),
            Err(CredentialError::Invalid)
        ));
        let mut record = [0u8; RECORD_LEN];
        record[..32].copy_from_slice(&[4; 32]);
        record[32..].copy_from_slice(&pin);
        fs::write(&path, record).unwrap();
        assert!(matches!(
            load_at(home.path(), &pin),
            Err(CredentialError::Conflict)
        ));
        let invalid = (0u8..=255)
            .map(|byte| [byte; 32])
            .find(|candidate| VerifyingKey::from_bytes(candidate).is_err())
            .expect("at least one non-curve encoding");
        assert!(matches!(
            load_at(home.path(), &invalid),
            Err(CredentialError::Invalid)
        ));
        record[32..].copy_from_slice(&invalid);
        fs::write(&path, record).unwrap();
        assert!(matches!(
            load_at(home.path(), &pin),
            Err(CredentialError::Invalid)
        ));
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(home.path().join("absent"), &path).unwrap();
        assert!(load_at(home.path(), &pin).is_err());
        assert!(matches!(
            enroll_at(home.path()),
            Err(CredentialError::Conflict)
        ));
    }

    #[test]
    fn hard_links_and_nonregular_files_refuse() {
        let home = home();
        let pin = enroll_at(home.path()).unwrap();
        let path = home.path().join(DIRECTORY).join(CREDENTIAL);
        let second = home.path().join(DIRECTORY).join("second");
        fs::hard_link(&path, &second).unwrap();
        assert!(matches!(
            load_at(home.path(), &pin),
            Err(CredentialError::Insecure)
        ));
        fs::remove_file(&second).unwrap();
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(load_at(home.path(), &pin).is_err());
    }

    #[test]
    fn publication_stays_on_verified_directory_after_path_swap() {
        let home = home();
        let child = home.path().join(DIRECTORY);
        fs::create_dir(&child).unwrap();
        fs::set_permissions(&child, fs::Permissions::from_mode(0o700)).unwrap();
        let root = open_home(home.path()).unwrap();
        let opened = open_directory(&root).unwrap();
        let parked = home.path().join("original-control-directory");
        fs::rename(&child, &parked).unwrap();
        let substitute = home.path().join("substitute");
        fs::create_dir(&substitute).unwrap();
        std::os::unix::fs::symlink(&substitute, &child).unwrap();

        let mut bytes = Zeroizing::new([0u8; RECORD_LEN]);
        bytes[..32].copy_from_slice(&[6; 32]);
        let pin = SigningKey::from_bytes(&[6; 32]).verifying_key().to_bytes();
        bytes[32..].copy_from_slice(&pin);
        write_record(&opened, &bytes[..]).unwrap();

        assert!(parked.join(CREDENTIAL).is_file());
        assert!(!substitute.join(CREDENTIAL).exists());
        assert!(load_at(home.path(), &pin).is_err());
    }

    #[test]
    fn wrong_owner_refuses_when_test_runs_as_root() {
        if rustix::process::geteuid().as_raw() != 0 {
            return;
        }
        let home = home();
        let pin = enroll_at(home.path()).unwrap();
        let path = home.path().join(DIRECTORY).join(CREDENTIAL);
        std::os::unix::fs::chown(&path, Some(65534), None).unwrap();
        assert!(matches!(
            load_at(home.path(), &pin),
            Err(CredentialError::Insecure)
        ));
    }
}

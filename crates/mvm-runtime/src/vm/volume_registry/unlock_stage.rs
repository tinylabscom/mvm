//! Descriptor custody for a single managed-volume unlock stage.
//!
//! The lifecycle lock serializes MVM writers. The identity check and ensuing
//! rename or unlink are not atomic against same-user edits to the namespace.

use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{AtFlags, Mode, OFlags, open, openat, statat, unlinkat};
use rustix::io::Errno;

use super::{LocalVolumeState, UnlockFileIdentity, UnlockStageIdentity};

/// The exact name used by a managed volume's in-progress plaintext image.
pub fn unlock_staging_path(destination: &Path) -> PathBuf {
    destination.with_extension("unlocking")
}

/// The live private stage and its pinned parent. The client records its
/// identity under the lifecycle lock before opening the plaintext stream.
pub struct VolumeUnlockStage {
    paths: UnlockDirectory,
    file: File,
}

impl VolumeUnlockStage {
    /// Admit this parent, then exclusively create an empty stage without
    /// changing any existing file. Both names are checked before creation.
    pub fn create(
        destination: &Path,
        admit_storage: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<Self> {
        ensure!(
            cfg!(any(target_os = "linux", target_os = "macos")),
            "managed unlock requires exclusive rename support"
        );
        let paths = UnlockDirectory::open(destination)?;
        admit_storage(&paths.path)?;
        paths.verify_current_parent()?;
        for name in [&paths.destination, &paths.stage] {
            match statat(&paths.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                Err(Errno::NOENT) => {}
                Ok(_) => bail!(
                    "unlock output {} already exists",
                    paths.path.join(name).display()
                ),
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "inspecting unlock output {}",
                            paths.path.join(name).display()
                        )
                    });
                }
            }
        }
        let file = File::from(
            openat(
                &paths.fd,
                &paths.stage,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .with_context(|| {
                format!(
                    "creating private unlock staging {}",
                    paths.path.join(&paths.stage).display()
                )
            })?,
        );
        Ok(Self { paths, file })
    }

    /// The record that must be persisted before plaintext is written.
    pub fn identity(&self) -> Result<UnlockStageIdentity> {
        Ok(UnlockStageIdentity {
            parent: UnlockFileIdentity::of(&self.paths.fd.metadata()?)
                .context("capturing unlock parent birth identity")?,
            file: UnlockFileIdentity::of(&self.file.metadata()?)
                .context("capturing unlock stage birth identity")?,
        })
    }

    /// The already-created owner-only file; the caller first persists its identity.
    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    /// Validate and sync the owned image, then rename it without replacing
    /// an existing destination. A process interruption leaves exactly one name.
    pub fn publish(&self) -> Result<()> {
        validate_ext4(self.file.try_clone()?)?;
        self.file
            .sync_all()
            .context("syncing decrypted volume stage")?;
        self.paths.verify_current_parent()?;
        let named = self
            .paths
            .open_file(&self.paths.stage)?
            .context("unlock stage disappeared before publication")?;
        ensure!(
            same_file(&named, &self.file)?,
            "unlock stage identity changed before publication"
        );
        self.paths.rename_exclusive()
    }

    /// Reconcile a persisted unlock, removing or adopting only the recorded
    /// file in its recorded parent. Never infer ownership from file contents.
    pub fn recover(destination: &Path, identity: &UnlockStageIdentity) -> Result<LocalVolumeState> {
        let paths = UnlockDirectory::open(destination)?;
        ensure!(
            identity.parent.matches(&paths.fd.metadata()?),
            "unlock parent identity is unavailable or changed"
        );
        let stage = paths.open_file(&paths.stage)?;
        let published = paths.open_file(&paths.destination)?;
        match (stage, published) {
            (Some(stage), None) => {
                ensure!(
                    identity.file.matches(&stage.metadata()?),
                    "unlock stage identity is unavailable or changed"
                );
                paths.remove_stage(&stage)?;
                Ok(LocalVolumeState::Locked)
            }
            (None, Some(image)) => {
                ensure!(
                    identity.file.matches(&image.metadata()?),
                    "published unlock stage identity is unavailable or changed"
                );
                validate_ext4(image)?;
                Ok(LocalVolumeState::Unlocked)
            }
            (None, None) => Ok(LocalVolumeState::Locked),
            (Some(_), Some(_)) => bail!("both staged and published unlock paths are occupied"),
        }
    }
}

impl Drop for VolumeUnlockStage {
    fn drop(&mut self) {
        // Process interruption uses the persisted identity instead. During
        // this invocation the held descriptor protects against inode reuse.
        let _ = self.paths.remove_stage(&self.file);
    }
}

struct UnlockDirectory {
    path: PathBuf,
    fd: File,
    destination: OsString,
    stage: OsString,
}

impl UnlockDirectory {
    fn open(destination: &Path) -> Result<Self> {
        let path = destination
            .parent()
            .context("unlock image has no parent")?
            .to_owned();
        let fd = Self::open_parent(&path)?;
        let stage = unlock_staging_path(destination);
        let stage = stage
            .file_name()
            .context("unlock stage has no name")?
            .to_owned();
        let destination = destination
            .file_name()
            .context("unlock image has no name")?
            .to_owned();
        ensure!(
            stage != destination,
            "unlock stage and image have the same name"
        );
        let paths = Self {
            path,
            fd,
            destination,
            stage,
        };
        paths.require_private_parent()?;
        Ok(paths)
    }

    fn open_parent(path: &Path) -> Result<File> {
        open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(File::from)
        .with_context(|| format!("opening unlock directory {}", path.display()))
    }

    fn require_private_parent(&self) -> Result<()> {
        let metadata = self.fd.metadata()?;
        mvm_core::private_fs::require_current_owner(&metadata)
            .with_context(|| format!("refusing unlock directory {}", self.path.display()))?;
        ensure!(
            mvm_core::private_fs::mode_bits(&self.path, &metadata)? & 0o077 == 0,
            "unlock directory is not private: {}",
            self.path.display()
        );
        Ok(())
    }

    fn verify_current_parent(&self) -> Result<()> {
        let current = Self::open_parent(&self.path)?;
        ensure!(
            same_file(&current, &self.fd)?,
            "unlock parent identity changed"
        );
        self.require_private_parent()
    }

    fn open_file(&self, name: &OsStr) -> Result<Option<File>> {
        match openat(
            &self.fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let file = File::from(fd);
                ensure!(
                    file.metadata()?.is_file(),
                    "unlock output {} is not a regular file",
                    self.path.join(name).display()
                );
                Ok(Some(file))
            }
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error).with_context(|| {
                format!("opening unlock output {}", self.path.join(name).display())
            }),
        }
    }

    fn remove_stage(&self, owned: &File) -> Result<()> {
        if let Some(named) = self.open_file(&self.stage)? {
            ensure!(
                same_file(&named, owned)?,
                "unlock stage identity changed before cleanup"
            );
            unlinkat(&self.fd, &self.stage, AtFlags::empty())
                .context("removing owned unlock stage")?;
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn rename_exclusive(&self) -> Result<()> {
        use rustix::fs::{RenameFlags, renameat_with};
        renameat_with(
            &self.fd,
            &self.stage,
            &self.fd,
            &self.destination,
            RenameFlags::NOREPLACE,
        )
        .context("publishing unlocked image without replacing an existing destination")
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn rename_exclusive(&self) -> Result<()> {
        bail!("managed unlock requires exclusive rename support")
    }
}

impl UnlockFileIdentity {
    fn of(metadata: &Metadata) -> std::io::Result<Self> {
        Self::capture(metadata, metadata.created())
    }

    fn capture(
        metadata: &Metadata,
        created: std::io::Result<std::time::SystemTime>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            created: created?,
        })
    }

    fn matches(&self, metadata: &Metadata) -> bool {
        // Across process lifetimes inode numbers can be reused. Without a
        // birth time there is not enough evidence to delete or adopt a file.
        Self::of(metadata).is_ok_and(|actual| *self == actual)
    }
}

fn same_file(left: &File, right: &File) -> Result<bool> {
    let left = left.metadata()?;
    let right = right.metadata()?;
    Ok((left.dev(), left.ino()) == (right.dev(), right.ino()))
}

fn validate_ext4(file: File) -> Result<()> {
    ext4_view::Ext4::load(Box::new(file))
        .map(|_| ())
        .context("decrypted block volume is not ext4")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_tempdir() -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        mvm_core::private_fs::ensure_private_dir(temp.path()).unwrap();
        temp
    }

    #[test]
    fn publication_refuses_a_destination_occupied_after_stage_creation() {
        let temp = private_tempdir();
        let destination = temp.path().join("work.ext4");
        let mut stage = VolumeUnlockStage::create(&destination, |_| Ok(())).unwrap();
        let bytes = 3 * 1024 * 1024;
        stage.file_mut().set_len(bytes).unwrap();
        mvm_fs::ext4::mkfs::format_empty_ext4(stage.file_mut(), bytes).unwrap();
        std::fs::write(&destination, b"already there").unwrap();

        let error = stage.publish().unwrap_err();
        assert!(
            format!("{error:#}").contains("without replacing"),
            "{error:#}"
        );
        drop(stage);
        assert_eq!(std::fs::read(&destination).unwrap(), b"already there");
        assert!(!unlock_staging_path(&destination).exists());
    }

    #[test]
    fn identity_capture_requires_birth_times_for_both_descriptors() {
        let temp = private_tempdir();
        let destination = temp.path().join("work.ext4");
        let stage = VolumeUnlockStage::create(&destination, |_| Ok(())).unwrap();
        for metadata in [
            stage.paths.fd.metadata().unwrap(),
            stage.file.metadata().unwrap(),
        ] {
            let unavailable = std::io::ErrorKind::Unsupported;
            let error =
                UnlockFileIdentity::capture(&metadata, Err(unavailable.into())).unwrap_err();
            assert_eq!(error.kind(), unavailable);
        }
        assert_eq!(stage.file.metadata().unwrap().len(), 0);
        drop(stage);
        assert!(!unlock_staging_path(&destination).exists());
    }

    #[test]
    fn recovery_does_not_unlink_when_birth_identity_does_not_match() {
        let temp = private_tempdir();
        let destination = temp.path().join("work.ext4");
        let stage = VolumeUnlockStage::create(&destination, |_| Ok(())).unwrap();
        let mut identity = stage.identity().unwrap();
        identity.file.created = std::time::SystemTime::UNIX_EPOCH;

        let error = VolumeUnlockStage::recover(&destination, &identity).unwrap_err();
        assert!(
            format!("{error:#}").contains("identity is unavailable or changed"),
            "{error:#}"
        );
        assert!(unlock_staging_path(&destination).exists());
    }
}

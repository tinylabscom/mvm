//! Encrypted-volume lifecycle state machine: create, unlock, lock, and
//! crash recovery.
//!
//! An mvm-managed volume is authenticated ciphertext at rest (`MVSE`
//! whole-file AES-256-GCM over an ext4 image or a tar archive), with its data
//! key wrapped under a versioned local master KEK and bound to the ciphertext
//! content hash. The plaintext attachment artifact exists only between an
//! explicit unlock and the following lock. Every transition persists an
//! intermediate catalog state first, so an interrupted operation is driven
//! back to a terminal state by [`recover_local_volume_catalog`] before any
//! new lifecycle operation proceeds.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use mvm_core::crypto::key_rotation;
use mvm_core::crypto::rotation_policy;
use mvm_core::domain::volume::{MasterKeyState, OrgId, WrapAlgorithm, WrappedKey};
#[cfg(test)]
pub(crate) use mvm_runtime::vm::volume_registry::unlock_staging_path;
use mvm_runtime::vm::volume_registry::{
    LocalVolumeCatalog, LocalVolumeEncryption, LocalVolumeEntry, LocalVolumeKind, LocalVolumeState,
    MvmManagedVolumeEncryption, VolumeUnlockStage,
};
use rand::Rng;
use secrecy::ExposeSecret;

use super::lease::ensure_volume_not_attached;
use super::service::HostEncryptionProbe;

/// What the storage refusal and the override's audit entry call this data.
const MANAGED_VOLUME_PURPOSE: &str = "managed volume";

/// Require that managed-volume plaintext in `dir` would sit on verified
/// encrypted storage, or that the operator accepted unverified storage with
/// the audited development override.
///
/// `dir` itself is probed, not the volume root: a custom root can have a
/// different filesystem mounted below it.
pub(crate) fn admit_materialization_storage(
    dir: &Path,
    probe: &dyn HostEncryptionProbe,
) -> Result<()> {
    match probe.require_encrypted(dir) {
        Ok(()) => Ok(()),
        Err(refusal) => mvm_core::host_storage_encryption::admit_unverified_storage(
            dir,
            MANAGED_VOLUME_PURPOSE,
            refusal,
        ),
    }
}

/// Re-admit plaintext that already exists (an unlocked volume about to be
/// attached or launched): its directory is private and on admitted storage,
/// and the image is a regular file readable only by its owner. The image is
/// kept whatever the outcome, so a refusal never loses writable data.
pub(crate) fn admit_materialized_volume(
    path: &Path,
    probe: &dyn HostEncryptionProbe,
) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("materialized volume has no parent: {}", path.display()))?;
    ensure_private_dir(parent)?;
    admit_materialization_storage(parent, probe)?;
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting materialized volume {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!(
            "materialized volume must be a regular file: {}",
            path.display()
        );
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", path.display()))?;
    }
    Ok(())
}

/// Root for mvm-managed encrypted volume state (`encrypted/` + `unlocked/`).
pub(crate) fn default_mvm_volume_root() -> PathBuf {
    mvm_core::config::volumes_dir().join("mvm-managed")
}

/// Directory holding the local master KEK versions (`v<N>.bin`, 0600).
pub(crate) fn local_master_key_dir() -> PathBuf {
    mvm_core::config::volumes_dir()
        .join("master-keys")
        .join("local")
}

/// Exclusive host-wide lifecycle lock. Every mutating volume operation and
/// every launch-time lease acquisition serializes on this flock.
///
/// Whole-image operations can hold it longer than the wait budget. Contended
/// callers that time out can retry after the holder finishes.
pub(crate) fn acquire_volume_lifecycle_lock() -> Result<mvm_core::util::atomic_io::FileLock> {
    #[cfg(not(test))]
    const WAIT: std::time::Duration = std::time::Duration::from_secs(5);
    #[cfg(test)]
    const WAIT: std::time::Duration = std::time::Duration::from_millis(150);
    let deadline = std::time::Instant::now() + WAIT;
    loop {
        if let Some(lock) =
            mvm_core::util::atomic_io::FileLock::try_acquire(&LocalVolumeCatalog::path())?
        {
            return Ok(lock);
        }
        if std::time::Instant::now() >= deadline {
            anyhow::bail!("another local volume lifecycle operation is already in progress");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

pub(crate) fn lock_staging_path(ciphertext_path: &Path) -> PathBuf {
    ciphertext_path.with_extension("locking")
}

/// Create a volume directory with the whole chain under the mvm home private.
///
/// A copy that chmods only the leaf is the ancestor bug: `create_dir_all` makes every missing parent at the
/// process umask, so `~/.mvm/volumes/<id>/ciphertext` could arrive with two
/// world-readable directories above it holding the same encrypted state.
/// Delegating keeps one implementation of the rule rather than two that drift.
pub(crate) fn ensure_private_dir(path: &Path) -> Result<()> {
    mvm_core::config::create_private_dir(path)
        .with_context(|| format!("creating {} privately", path.display()))
}

/// Volume-name shape check: the same rule as [`VolumeName`], so a name the
/// request builders accept is one the catalog accepts.
///
/// [`VolumeName`]: mvm_core::domain::volume::VolumeName
pub(crate) fn validate_volume_name(name: &str) -> Result<()> {
    mvm_core::domain::volume::VolumeName::new(name).map(drop)
}

fn validate_materialized_volume(entry: &LocalVolumeEntry) -> Result<()> {
    let host_path = Path::new(&entry.host_path);
    match &entry.kind {
        LocalVolumeKind::BlockImage { .. } if !host_path.is_file() => bail!(
            "materialized block volume {:?} is missing: {}",
            entry.volume_name,
            host_path.display()
        ),
        LocalVolumeKind::BlockImage { .. } => ext4_view::Ext4::load_from_path(host_path)
            .map(|_| ())
            .with_context(|| {
                format!(
                    "materialized block volume {:?} is not ext4: {}",
                    entry.volume_name,
                    host_path.display()
                )
            }),
    }
}

fn remove_materialized_volume(entry: &LocalVolumeEntry) -> Result<()> {
    let host_path = Path::new(&entry.host_path);
    remove_file_if_present(host_path)
        .with_context(|| format!("removing block volume {}", host_path.display()))
}

fn remove_file_if_present(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn managed_encryption_mut<'a>(
    catalog: &'a mut LocalVolumeCatalog,
    volume_name: &str,
) -> Result<&'a mut MvmManagedVolumeEncryption> {
    let entry = catalog.get_mut(volume_name).with_context(|| {
        format!("local volume {volume_name:?} disappeared during lifecycle transition")
    })?;
    let LocalVolumeEncryption::MvmManaged(encryption) = &mut entry.encryption else {
        bail!("local volume {volume_name:?} changed encryption mode during lifecycle transition");
    };
    Ok(encryption)
}

pub(crate) fn set_local_volume_state(
    catalog: &mut LocalVolumeCatalog,
    volume_name: &str,
    state: LocalVolumeState,
) -> Result<()> {
    let encryption = managed_encryption_mut(catalog, volume_name)?;
    encryption.state = state;
    if matches!(state, LocalVolumeState::Locked | LocalVolumeState::Unlocked) {
        encryption.unlock_stage = None;
    }
    Ok(())
}

/// Load the catalog and drive every interrupted lifecycle transition back to
/// a terminal state. Idempotent; must run under the lifecycle lock.
pub(crate) fn recover_local_volume_catalog() -> Result<LocalVolumeCatalog> {
    let mut catalog = LocalVolumeCatalog::load()?;
    let names = catalog.volumes.keys().cloned().collect::<Vec<_>>();
    let mut changed = false;
    let mut deleted = Vec::new();

    for name in names {
        let entry = catalog
            .get(&name)
            .with_context(|| format!("local volume {name:?} disappeared during recovery"))?
            .clone();
        let LocalVolumeEncryption::MvmManaged(encryption) = &entry.encryption else {
            continue;
        };
        match encryption.state {
            LocalVolumeState::Locked | LocalVolumeState::Unlocked => {}
            LocalVolumeState::Unlocking => {
                let identity = encryption.unlock_stage.as_ref().with_context(|| {
                    format!("recovering interrupted unlock for volume {name:?} refused: no recorded unlock stage identity")
                })?;
                let state = VolumeUnlockStage::recover(Path::new(&entry.host_path), identity)
                    .with_context(|| {
                        format!("recovering interrupted unlock for volume {name:?}")
                    })?;
                set_local_volume_state(&mut catalog, &name, state)?;
                changed = true;
            }
            LocalVolumeState::Locking => {
                let staging = lock_staging_path(Path::new(&encryption.ciphertext_path));
                if staging.exists() {
                    fs::remove_file(&staging).with_context(|| {
                        format!("removing interrupted seal {}", staging.display())
                    })?;
                }
                validate_materialized_volume(&entry)
                    .with_context(|| format!("recovering interrupted seal for volume {name:?}"))?;
                set_local_volume_state(&mut catalog, &name, LocalVolumeState::Unlocked)?;
                changed = true;
            }
            LocalVolumeState::Publishing => {
                let ciphertext = PathBuf::from(&encryption.ciphertext_path);
                let staging = lock_staging_path(&ciphertext);
                if staging.exists() {
                    fs::rename(&staging, &ciphertext).with_context(|| {
                        format!(
                            "publishing recovered sealed volume {} -> {}",
                            staging.display(),
                            ciphertext.display()
                        )
                    })?;
                }
                let actual = ciphertext_content_hash(&ciphertext)?;
                if !encryption.wrapped_key.binding_matches_content(&actual) {
                    bail!(
                        "recovering volume {name:?} refused: published ciphertext binding mismatch"
                    );
                }
                finish_publishing(&mut catalog, &entry)?;
                changed = true;
            }
            LocalVolumeState::Restoring => {
                let ciphertext = PathBuf::from(&encryption.ciphertext_path);
                let staging = ciphertext.with_extension("restoring");
                if staging.exists() {
                    fs::rename(&staging, &ciphertext).with_context(|| {
                        format!(
                            "publishing recovered restored volume {} -> {}",
                            staging.display(),
                            ciphertext.display()
                        )
                    })?;
                }
                let actual = ciphertext_content_hash(&ciphertext)?;
                if !encryption.wrapped_key.binding_matches_content(&actual) {
                    bail!(
                        "recovering volume {name:?} refused: restored ciphertext binding mismatch"
                    );
                }
                set_local_volume_state(&mut catalog, &name, LocalVolumeState::Locked)?;
                changed = true;
            }
            // A deletion that keeps failing (a read-only or immutable root)
            // stays `Deleting`, which every operation refuses, rather than
            // blocking recovery for every other volume. Rerunning `rm` reports
            // the real error.
            LocalVolumeState::Deleting => match remove_managed_artifacts(&entry) {
                Ok(()) => {
                    catalog.volumes.remove(&name);
                    deleted.push((name, encryption.ciphertext_path.clone()));
                    changed = true;
                }
                Err(error) => tracing::warn!(
                    volume = %name,
                    error = %format!("{error:#}"),
                    "could not finish an interrupted volume deletion; rerun `volume rm`"
                ),
            },
        }
    }
    if changed {
        catalog.save()?;
    }
    // After the save, so a failed save cannot audit a deletion twice.
    for (name, ciphertext) in deleted {
        mvm_core::audit_emit!(
            VolumeDelete,
            "volume={name} ciphertext={ciphertext} state=deleted"
        );
    }
    Ok(catalog)
}

/// Create an mvm-managed encrypted block volume: an empty ext4 image sealed
/// as authenticated ciphertext, registered locked.
pub(crate) fn create_mvm_managed(
    volume_name: &str,
    root: Option<&Path>,
    capacity_mib: u32,
    probe: &dyn HostEncryptionProbe,
) -> Result<LocalVolumeEntry> {
    let root = match root {
        Some(root) => root.to_path_buf(),
        None => default_mvm_volume_root(),
    };
    if !root.is_absolute() {
        bail!(
            "managed volume root must be absolute, got {}",
            root.display()
        );
    }
    ensure_private_dir(&root)?;
    let ciphertext_dir = root.join("encrypted");
    let plaintext_dir = root.join("unlocked");
    ensure_private_dir(&ciphertext_dir)?;
    ensure_private_dir(&plaintext_dir)?;
    // Before a key is minted or a byte is written: this is where every later
    // unlock of the volume puts its plaintext.
    admit_materialization_storage(&plaintext_dir, probe)?;

    let ciphertext_path = ciphertext_dir.join(format!("{volume_name}.mvve"));
    let host_path = plaintext_dir.join(format!("{volume_name}.ext4"));
    if ciphertext_path.exists() || host_path.exists() {
        bail!(
            "managed volume {volume_name:?} already has on-disk state under {}",
            root.display()
        );
    }

    if capacity_mib == 0 {
        bail!("volume size must be greater than zero");
    }
    let size_bytes = u64::from(capacity_mib)
        .checked_mul(1024 * 1024)
        .context("volume size overflow")?;

    let (mut wrapped_key, dek) = generate_wrapped_volume_key()?;
    let mut scratch = tempfile::NamedTempFile::new_in(&plaintext_dir)
        .context("creating empty block-volume scratch file")?;
    scratch
        .as_file_mut()
        .set_len(size_bytes)
        .context("sizing empty block-volume image")?;
    mvm_fs::ext4::mkfs::format_empty_ext4(scratch.as_file_mut(), size_bytes)
        .context("formatting empty block-volume image as ext4")?;
    scratch
        .as_file()
        .sync_all()
        .context("syncing empty block-volume image")?;
    let content_hash =
        write_encrypted_volume_file(scratch.path(), &ciphertext_path, dek.expose_secret())?;
    // Bind the DEK to the ciphertext archive it now protects.
    wrapped_key.rebind_content(content_hash);

    let mut catalog = LocalVolumeCatalog::load()?;
    let entry = LocalVolumeEntry {
        volume_name: volume_name.to_string(),
        host_path: host_path.to_string_lossy().into_owned(),
        encrypted: true,
        kind: LocalVolumeKind::BlockImage {
            size_mib: capacity_mib,
        },
        encryption: LocalVolumeEncryption::MvmManaged(MvmManagedVolumeEncryption {
            state: LocalVolumeState::Locked,
            unlock_stage: None,
            ciphertext_path: ciphertext_path.to_string_lossy().into_owned(),
            wrapped_key,
        }),
        created_at: mvm_core::util::time::utc_now(),
    };
    catalog.add(entry.clone())?;
    catalog.save()?;
    mvm_core::audit_emit!(
        VolumeCreate,
        "volume={volume_name} ciphertext={} state=locked",
        ciphertext_path.display()
    );
    Ok(entry)
}

/// Opportunistically roll the local master KEK when it is past its 90-day
/// lifetime, re-wrapping the catalog's mvm-managed volume keys onto the new
/// KEK. Invoked whenever a managed volume key is minted — the closest thing
/// to a periodic "on use" trigger the local lifecycle has.
///
/// Cheap and non-destructive: re-wrapping leaves the underlying DEK (and the
/// on-disk ciphertext) untouched, so an existing volume keeps decrypting.
/// Best-effort scope — only keys already at the current active version are
/// swept (a single re-wrap can't span mixed versions); a volume wrapped under
/// an older legacy KEK keeps unlocking via its recorded version and the
/// retained legacy key file.
fn maybe_rotate_local_master_key() -> Result<()> {
    let active_dir = local_master_key_dir();
    let manifest = key_rotation::load_manifest(&active_dir)?;
    let Some(active_version) = manifest
        .entries
        .iter()
        .find(|e| e.state == MasterKeyState::Active)
        .map(|e| e.version)
    else {
        return Ok(()); // nothing minted yet — the first key isn't a rotation
    };

    let mut catalog = LocalVolumeCatalog::load()?;
    let mut names: Vec<String> = Vec::new();
    let mut sweep: Vec<WrappedKey> = Vec::new();
    for (name, entry) in catalog.volumes.iter() {
        if let LocalVolumeEncryption::MvmManaged(enc) = &entry.encryption
            && enc.wrapped_key.master_key_version == active_version
        {
            names.push(name.clone());
            sweep.push(enc.wrapped_key.clone());
        }
    }

    let org = OrgId::new("local").context("constructing local org id")?;
    let decision = rotation_policy::rotate_if_due(
        &active_dir,
        &org,
        &mut sweep,
        rotation_policy::default_interval(),
        mvm_core::util::time::utc_timestamp_now(),
    )?;

    if let rotation_policy::RotationDecision::Rotated {
        from_version,
        to_version,
        migrated,
    } = decision
    {
        for (name, rewrapped) in names.into_iter().zip(sweep) {
            if let Some(LocalVolumeEntry {
                encryption: LocalVolumeEncryption::MvmManaged(enc),
                ..
            }) = catalog.volumes.get_mut(&name)
            {
                enc.wrapped_key = rewrapped;
            }
        }
        catalog.save()?;
        tracing::info!(
            from = from_version,
            to = to_version,
            migrated,
            "rotated local master KEK and re-wrapped volume keys"
        );
    }
    Ok(())
}

pub(crate) fn generate_wrapped_volume_key() -> Result<(WrappedKey, secrecy::SecretBox<Vec<u8>>)> {
    // Roll the KEK first if it's past its lifetime, then mint under the
    // (possibly fresh) active version.
    maybe_rotate_local_master_key()?;
    let active_dir = local_master_key_dir();
    let manifest = key_rotation::load_manifest(&active_dir)?;
    let version = if manifest.latest_version() == 0 {
        let org_id = OrgId::new("local").context("constructing local org id")?;
        key_rotation::rotate_master_key(&active_dir, &org_id)?.version
    } else {
        manifest.latest_version()
    };
    let master = key_rotation::load_master_key(&active_dir, version)?;
    let mut dek = vec![0u8; mvm_core::crypto::snapshot_encryption::KEY_SIZE];
    rand::rng().fill_bytes(&mut dek);
    let wrapped = mvm_core::crypto::snapshot_crypto::encrypt(&dek, master.expose_secret())
        .context("wrapping volume data key")?;
    Ok((
        WrappedKey {
            master_key_version: version,
            wrapped,
            algorithm: WrapAlgorithm::Aes256Gcm,
            // Bound to the ciphertext archive once it exists (the caller sets
            // this via `rebind_content` after writing the archive).
            bound: None,
        },
        secrecy::SecretBox::new(Box::new(dek)),
    ))
}

/// sha256-hex of a ciphertext archive — the per-volume content-hash a DEK
/// binds to.
pub(crate) fn ciphertext_content_hash(path: &Path) -> Result<String> {
    mvm_core::crypto::image_verify::sha256_file(path)
        .with_context(|| format!("hashing ciphertext archive {}", path.display()))
}

pub(crate) fn unwrap_volume_key(entry: &LocalVolumeEntry) -> Result<secrecy::SecretBox<Vec<u8>>> {
    let enc = match &entry.encryption {
        LocalVolumeEncryption::MvmManaged(enc) => enc,
        LocalVolumeEncryption::HostBacked => {
            bail!(
                "volume {:?} is host-backed, not mvm-managed",
                entry.volume_name
            )
        }
    };
    // Admit gate: refuse a DEK presented against a different ciphertext
    // than it was bound to (a swapped archive). Unbound keys pass. Runs
    // before the master is even loaded.
    let actual = ciphertext_content_hash(Path::new(&enc.ciphertext_path))?;
    if !enc.wrapped_key.binding_matches_content(&actual) {
        bail!(
            "volume {:?} DEK binding mismatch: ciphertext content_hash does not \
             match the artifact this key was bound to; refusing to unwrap",
            entry.volume_name
        );
    }
    let master =
        key_rotation::load_master_key(&local_master_key_dir(), enc.wrapped_key.master_key_version)
            .with_context(|| format!("loading master key for volume {:?}", entry.volume_name))?;
    let dek = match enc.wrapped_key.algorithm {
        WrapAlgorithm::Aes256Gcm => mvm_core::crypto::snapshot_crypto::decrypt(
            &enc.wrapped_key.wrapped,
            master.expose_secret(),
        )
        .with_context(|| format!("unwrapping data key for volume {:?}", entry.volume_name))?,
        WrapAlgorithm::AesKwp => {
            bail!("AES-KWP wrapped local volume keys are not supported by the local service")
        }
    };
    if dek.len() != mvm_core::crypto::snapshot_encryption::KEY_SIZE {
        bail!(
            "unwrapped data key for volume {:?} is {} bytes, expected {}",
            entry.volume_name,
            dek.len(),
            mvm_core::crypto::snapshot_encryption::KEY_SIZE
        );
    }
    Ok(secrecy::SecretBox::new(Box::new(dek)))
}

/// Prefix of the private directories a seal stages its ciphertext in.
const SEAL_STAGING_PREFIX: &str = ".seal-";

/// Seal `src_file` into `ciphertext_path` and return the archive's SHA-256 hex digest.
///
/// Only ciphertext is written: it is streamed from the plaintext into a
/// private staging directory beside the destination and renamed into place, so
/// no plaintext copy ever sits next to the ciphertext and a reader never sees
/// a partial archive at `ciphertext_path`.
pub(crate) fn write_encrypted_volume_file(
    src_file: &Path,
    ciphertext_path: &Path,
    dek: &[u8],
) -> Result<String> {
    let parent = ciphertext_path
        .parent()
        .with_context(|| format!("ciphertext has no parent: {}", ciphertext_path.display()))?;
    ensure_private_dir(parent)?;
    mvm_runtime::private_staging::reclaim_abandoned(parent, SEAL_STAGING_PREFIX);
    let staging = mvm_runtime::private_staging::create(parent, SEAL_STAGING_PREFIX)
        .context("creating private seal staging")?;
    let staged = staging.path().join("sealed.mvve");
    let hash = mvm_core::crypto::snapshot_encryption::encrypt_file(src_file, &staged, dek)
        .with_context(|| format!("encrypting block volume {}", src_file.display()))?;
    fs::rename(&staged, ciphertext_path).with_context(|| {
        format!(
            "publishing encrypted block volume {} -> {}",
            staged.display(),
            ciphertext_path.display()
        )
    })?;
    Ok(hash)
}

fn decrypt_volume_file(
    ciphertext_path: &Path,
    mut stage: VolumeUnlockStage,
    dek: &[u8],
) -> Result<()> {
    mvm_core::crypto::snapshot_encryption::decrypt_file_into(
        ciphertext_path,
        stage.file_mut(),
        dek,
    )
    .with_context(|| format!("decrypting block volume {}", ciphertext_path.display()))?;
    stage.publish()
}

/// Decrypt a managed volume into its private plaintext attachment artifact.
/// The caller holds the lifecycle lock and passes a recovered catalog. The
/// owned empty stage is recorded as Unlocking before any plaintext is written.
pub(crate) fn unlock_volume_locked(
    catalog: &mut LocalVolumeCatalog,
    volume_name: &str,
    probe: &dyn HostEncryptionProbe,
) -> Result<()> {
    let entry = catalog
        .get(volume_name)
        .with_context(|| format!("no managed local volume named {volume_name:?}"))?
        .clone();
    let dek = unwrap_volume_key(&entry)?;
    let ciphertext_path = match &entry.encryption {
        LocalVolumeEncryption::MvmManaged(enc) => {
            if enc.state == LocalVolumeState::Unlocked {
                bail!("volume {volume_name:?} is already unlocked");
            }
            if enc.state == LocalVolumeState::Deleting {
                bail!("volume {volume_name:?} is being deleted; rerun `volume rm` to finish");
            }
            PathBuf::from(&enc.ciphertext_path)
        }
        LocalVolumeEncryption::HostBacked => {
            bail!("volume {volume_name:?} is host-backed and does not need unlock")
        }
    };
    let host_path = Path::new(&entry.host_path);
    let stage = VolumeUnlockStage::create(host_path, |parent| {
        admit_materialization_storage(parent, probe)
    })
    .with_context(|| format!("unlocking volume {volume_name:?}"))?;
    let encryption = managed_encryption_mut(catalog, volume_name)?;
    encryption.unlock_stage = Some(stage.identity()?);
    encryption.state = LocalVolumeState::Unlocking;
    catalog.save()?;
    decrypt_volume_file(&ciphertext_path, stage, dek.expose_secret())?;
    set_local_volume_state(catalog, volume_name, LocalVolumeState::Unlocked)?;
    catalog.save()?;
    mvm_core::audit_emit!(VolumeOpen, "volume={volume_name} state=unlocked");
    Ok(())
}

/// Seal a managed volume back into authenticated ciphertext and remove the
/// plaintext attachment artifact. The caller holds the lifecycle lock and
/// passes a recovered catalog.
pub(crate) fn lock_volume_locked(
    catalog: &mut LocalVolumeCatalog,
    volume_name: &str,
) -> Result<()> {
    let entry = catalog
        .get(volume_name)
        .with_context(|| format!("no managed local volume named {volume_name:?}"))?
        .clone();
    if let LocalVolumeEncryption::MvmManaged(enc) = &entry.encryption
        && enc.state == LocalVolumeState::Deleting
    {
        bail!("volume {volume_name:?} is being deleted; rerun `volume rm` to finish");
    }
    ensure_volume_not_attached(&entry, "lock")?;
    let dek = unwrap_volume_key(&entry)?;
    let ciphertext_path = match &entry.encryption {
        LocalVolumeEncryption::MvmManaged(enc) => {
            if enc.state == LocalVolumeState::Locked {
                bail!("volume {volume_name:?} is already locked");
            }
            PathBuf::from(&enc.ciphertext_path)
        }
        LocalVolumeEncryption::HostBacked => {
            bail!("volume {volume_name:?} is host-backed and cannot be sealed")
        }
    };
    let host_path = PathBuf::from(&entry.host_path);
    match &entry.kind {
        LocalVolumeKind::BlockImage { .. } if !host_path.is_file() => bail!(
            "plaintext block volume {} is missing; cannot lock",
            host_path.display()
        ),
        LocalVolumeKind::BlockImage { .. } => {
            ext4_view::Ext4::load_from_path(&host_path).with_context(|| {
                format!(
                    "plaintext block volume {} is not a valid ext4 image",
                    host_path.display()
                )
            })?;
        }
    }
    set_local_volume_state(catalog, volume_name, LocalVolumeState::Locking)?;
    catalog.save()?;
    let tmp_ciphertext = lock_staging_path(&ciphertext_path);
    let new_hash = write_encrypted_volume_file(&host_path, &tmp_ciphertext, dek.expose_secret())?;
    let catalog_entry = catalog
        .get_mut(volume_name)
        .with_context(|| format!("volume {volume_name:?} disappeared while sealing"))?;
    let LocalVolumeEncryption::MvmManaged(encryption) = &mut catalog_entry.encryption else {
        bail!("volume {volume_name:?} changed encryption mode while sealing");
    };
    encryption.wrapped_key.rebind_content(new_hash);
    encryption.state = LocalVolumeState::Publishing;
    catalog.save()?;
    fs::rename(&tmp_ciphertext, &ciphertext_path).with_context(|| {
        format!(
            "replacing encrypted archive {} -> {}",
            tmp_ciphertext.display(),
            ciphertext_path.display()
        )
    })?;
    finish_publishing(catalog, &entry)?;
    catalog.save()?;
    mvm_core::audit_emit!(VolumeLock, "volume={volume_name} state=locked");
    Ok(())
}

/// The replacement archive is in place. Retire plaintext before allowing a
/// caller to persist Locked; a removal failure leaves Publishing recoverable.
fn finish_publishing(catalog: &mut LocalVolumeCatalog, entry: &LocalVolumeEntry) -> Result<()> {
    remove_materialized_volume(entry)?;
    set_local_volume_state(catalog, &entry.volume_name, LocalVolumeState::Locked)
}

/// Destroy a managed volume: its plaintext, its ciphertext, and the catalog
/// entry that holds its wrapped data key. The caller holds the lifecycle lock,
/// passes a recovered catalog, and has proven nothing uses the volume.
///
/// The `Deleting` state is persisted before the first file goes, so an
/// interrupted deletion is finished by [`recover_local_volume_catalog`] and the
/// volume is never unlocked or attached again in between.
pub(crate) fn delete_volume_locked(
    catalog: &mut LocalVolumeCatalog,
    volume_name: &str,
) -> Result<()> {
    let entry = catalog
        .get(volume_name)
        .with_context(|| format!("no managed local volume named {volume_name:?}"))?
        .clone();
    let [_, ciphertext] = managed_artifacts(&entry)?;
    set_local_volume_state(catalog, volume_name, LocalVolumeState::Deleting)?;
    catalog.save()?;
    remove_managed_artifacts(&entry)?;
    catalog.volumes.remove(volume_name);
    catalog.save()?;
    mvm_core::audit_emit!(
        VolumeDelete,
        "volume={volume_name} ciphertext={} state=deleted",
        ciphertext.display()
    );
    Ok(())
}

/// The plaintext and ciphertext paths of a managed volume, once proven to be
/// the volume's own files in the layout [`create_mvm_managed`] writes:
/// `<root>/unlocked/<name>.ext4` and `<root>/encrypted/<name>.mvve`. Neither
/// file nor its directory may be a symlink, and an existing file must be a
/// regular file; anything else is refused rather than deleted.
pub(crate) fn managed_artifacts(entry: &LocalVolumeEntry) -> Result<[PathBuf; 2]> {
    let name = &entry.volume_name;
    let LocalVolumeEncryption::MvmManaged(encryption) = &entry.encryption else {
        bail!(
            "volume {name:?} is host-backed: its data lives in host storage mvm does not own, \
             so it will not delete it"
        );
    };
    let plaintext = PathBuf::from(&entry.host_path);
    let ciphertext = PathBuf::from(&encryption.ciphertext_path);
    for path in [&plaintext, &ciphertext] {
        let normalized = path.is_absolute()
            && path.components().all(|component| {
                matches!(
                    component,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            });
        if !normalized {
            bail!(
                "volume {name:?} records a path that is not absolute and normalized: {}; \
                 refusing to delete",
                path.display()
            );
        }
    }
    fn root_of<'a>(path: &'a Path, dir: &str, file: String) -> Option<&'a Path> {
        let parent = path.parent()?;
        (path.file_name()? == file.as_str() && parent.file_name()? == dir)
            .then(|| parent.parent())
            .flatten()
    }
    let plaintext_root = root_of(&plaintext, "unlocked", format!("{name}.ext4"));
    let ciphertext_root = root_of(&ciphertext, "encrypted", format!("{name}.mvve"));
    if plaintext_root.is_none() || plaintext_root != ciphertext_root {
        bail!("volume {name:?} records files outside its managed locations; refusing to delete");
    }
    for path in [&plaintext, &ciphertext] {
        let dir = path.parent().expect("layout checked above");
        for (candidate, want_dir) in [(dir, true), (path.as_path(), false)] {
            let metadata = match fs::symlink_metadata(candidate) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("inspecting {}", candidate.display()));
                }
            };
            let kind = metadata.file_type();
            if (want_dir && !kind.is_dir()) || (!want_dir && !kind.is_file()) {
                bail!(
                    "{} is not a regular {}; refusing to delete volume {name:?}",
                    candidate.display(),
                    if want_dir { "directory" } else { "file" }
                );
            }
        }
    }
    Ok([plaintext, ciphertext])
}

/// Remove a managed volume's plaintext, then its ciphertext, and make the
/// unlinks durable. Already-missing files are fine, so a repeated or resumed
/// deletion converges. Callers drop the catalog entry only after this
/// returns, so a power loss cannot keep plaintext with no entry to finish it.
fn remove_managed_artifacts(entry: &LocalVolumeEntry) -> Result<()> {
    let artifacts = managed_artifacts(entry)?;
    for path in &artifacts {
        remove_file_if_present(path).with_context(|| format!("removing {}", path.display()))?;
    }
    for dir in artifacts.iter().filter_map(|path| path.parent()) {
        match File::open(dir) {
            Ok(handle) => handle
                .sync_all()
                .with_context(|| format!("syncing {}", dir.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| format!("opening {}", dir.display())),
        }
    }
    Ok(())
}

/// Tolerant re-seal used by lease release: seals the volume when (and only
/// when) it is a managed volume currently unlocked. Missing, host-backed, or
/// already-locked volumes are a no-op, so a repeated release stays
/// idempotent. Returns `true` when a seal actually happened.
pub(crate) fn relock_if_unlocked(
    catalog: &mut LocalVolumeCatalog,
    volume_name: &str,
) -> Result<bool> {
    let Some(entry) = catalog.get(volume_name) else {
        return Ok(false);
    };
    match &entry.encryption {
        LocalVolumeEncryption::MvmManaged(enc) if enc.state == LocalVolumeState::Unlocked => {
            lock_volume_locked(catalog, volume_name)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mvm_core::crypto::snapshot_encryption::{
        DEFAULT_CHUNK_SIZE, KEY_SIZE, encrypt_file_in_place_using_chunk_size,
    };

    #[test]
    fn failed_decryption_preserves_archive_and_never_publishes_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        ensure_private_dir(dir.path()).unwrap();
        let archive = dir.path().join("work.mvve");
        let image = dir.path().join("work.ext4");
        let key = [0x45; KEY_SIZE];
        let wrong_key = [0x3a; KEY_SIZE];
        fs::write(&archive, [0x42; 96]).unwrap();
        encrypt_file_in_place_using_chunk_size(&archive, &key, 64).unwrap();
        let authentic = fs::read(&archive).unwrap();
        let mut corrupt = authentic.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        let truncated = &authentic[..authentic.len() - 1];
        let mut oversized_frame = authentic.clone();
        oversized_frame[8..12].copy_from_slice(&(DEFAULT_CHUNK_SIZE as u32 + 1).to_le_bytes());

        for (bytes, dek, reason) in [
            (authentic.as_slice(), &wrong_key, "authentication failure"),
            (corrupt.as_slice(), &key, "authentication failure"),
            (truncated, &key, "authentication failure"),
            (oversized_frame.as_slice(), &key, "chunk size exceeds"),
            (authentic.as_slice(), &key, "not ext4"),
        ] {
            fs::write(&archive, bytes).unwrap();
            let stage = VolumeUnlockStage::create(&image, |_| Ok(())).unwrap();
            let error = decrypt_volume_file(&archive, stage, dek).unwrap_err();
            assert!(format!("{error:#}").contains(reason), "{error:#}");
            assert_eq!(fs::read(&archive).unwrap(), bytes);
            assert!(!image.exists());
            assert!(!unlock_staging_path(&image).exists());
            assert!(!image.with_extension("dec.tmp").exists());
        }
    }

    #[test]
    fn unlock_create_new_does_not_remove_an_existing_stage() {
        let dir = tempfile::tempdir().unwrap();
        ensure_private_dir(dir.path()).unwrap();
        let image = dir.path().join("work.ext4");
        let stage = unlock_staging_path(&image);
        fs::write(&stage, b"existing bytes").unwrap();

        let error = VolumeUnlockStage::create(&image, |_| Ok(())).err().unwrap();
        assert!(format!("{error:#}").contains("already exists"), "{error:#}");
        assert_eq!(fs::read(&stage).unwrap(), b"existing bytes");
        assert!(!image.exists());
    }
}

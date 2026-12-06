//! Instance-snapshot store.
//!
//! `mvmctl pause <vm>` quiesces the running VM, asks Firecracker
//! for a snapshot, seals the bytes with the HMAC envelope (now
//! including a monotonic per-instance epoch), and stops the
//! VM. `mvmctl resume <vm>` verifies the envelope, asks Firecracker
//! to load the snapshot, then re-establishes vsock auth via
//! `PostRestore`. This module owns the disk layout + seal/verify
//! helpers; the actual Firecracker quiesce/load lives behind a
//! `SnapshotIO` trait so the substrate is fully unit-testable
//! without a live KVM host.
//!
//! # On-disk layout
//!
//! ```text
//! ~/.mvm/instances/<vm-name>/
//!     snapshot/
//!         vmstate.bin       (encrypted Firecracker VM state, mode 0600)
//!         mem.bin           (encrypted guest memory image, mode 0600)
//!         integrity.json    (HMAC sidecar, mode 0600)
//!         .epoch            (monotonic counter, mode 0600)
//!     .capture-<pid>-*/     (a pause's private staging, mode 0700)
//!     .restore-<pid>-*/     (a resume's decrypted copy, mode 0700)
//!     .snapshot.previous/   (the replaced snapshot, only mid-publish)
//! ```
//!
//! A pause captures, encrypts and seals inside its own staging and only then
//! replaces `snapshot/`, so the published snapshot is always a complete one.
//! Staging whose owning process died is reclaimed by the next pause, resume or
//! reconcile; a publication interrupted between its renames is finished by
//! [`recover_publication`].
//!
//! The directory itself is mode `0700` (consistent with the
//! existing `~/.mvm` discipline). All snapshot files are
//! mode `0600` so a co-tenant on the same host can't read another
//! sandbox's memory image even if `~/.mvm/instances/` were ever
//! made world-readable by mistake.
//!
//! # Encryption is required
//!
//! Both artifacts are always encrypted (AES-256-GCM, chunked) under the
//! snapshot key, and the HMAC envelope covers the ciphertext. A pause admits
//! the key ([`super::snapshot_key`]) before it asks the VMM to capture
//! anything, so a missing, unreadable, or malformed key refuses the pause
//! with nothing written. There is no setting that writes a plaintext
//! snapshot.
//!
//! Resume decrypts an encrypted snapshot with the same key. A snapshot sealed
//! unencrypted by an older `mvmctl` still resumes when no key is configured;
//! once a key is configured it is refused unless
//! `MVM_ALLOW_UNENCRYPTED_SNAPSHOT=1` is set for that resume.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use mvm_core::crypto::snapshot_encryption;
use mvm_core::crypto::snapshot_hmac::{
    EpochStore, IntegritySidecar, MEM_FILENAME, SIDECAR_FILENAME, SnapshotIntegrityParams,
    VMSTATE_FILENAME, VerifyError, files_in, load_or_init_key, seal, verify,
};

use secrecy::ExposeSecret;

pub use super::snapshot_key::{
    SNAPSHOT_TENANT_ID, SNAPSHOT_TENANT_KEY_ENV, SnapshotKey, SnapshotKeyError,
    admit_host_snapshot_key,
};

/// Env var that lets a resume load a snapshot sealed unencrypted by an older
/// `mvmctl` while a snapshot key is configured. It affects resume only: a
/// pause always encrypts.
pub const ALLOW_UNENCRYPTED_ENV: &str = "MVM_ALLOW_UNENCRYPTED_SNAPSHOT";

/// Filename of the persistent epoch counter inside an
/// instance-snapshot dir. Hidden by default (`.epoch`) so a casual
/// `ls` doesn't show it next to the bin files.
pub const EPOCH_FILENAME: &str = ".epoch";

/// Returns the `~/.mvm/instances/<vm-name>/` directory. Doesn't
/// create it — callers that need to write into it use
/// `prepare_instance_snapshot_dir` instead.
pub fn instance_dir(vm_name: &str) -> PathBuf {
    mvm_core::config::instance_dir(vm_name)
}

/// Returns `~/.mvm/instances/<vm-name>/snapshot/`.
pub fn snapshot_dir(vm_name: &str) -> PathBuf {
    mvm_core::config::instance_snapshot_dir(vm_name)
}

/// Create `<instance>/snapshot/` with mode 0700 if it doesn't
/// already exist. Returns the path. Idempotent.
pub fn prepare_instance_snapshot_dir(vm_name: &str) -> Result<PathBuf> {
    let dir = snapshot_dir(vm_name);
    ensure_dir_with_mode(&dir, 0o700)?;
    Ok(dir)
}

/// Pause + seal one VM's snapshot under an admitted snapshot `key`. Returns
/// the sealed sidecar so callers can record what they sealed.
///
/// Callers admit the key first ([`admit_host_snapshot_key`]), before anything
/// else touches the VM, so that without a usable key nothing is captured, and
/// hold the machine's lifecycle lock ([`lock_resume`]) for the whole call.
///
/// The capture never touches the published snapshot until it is complete:
///
/// 1. Finish any publication an earlier pause was interrupted in, and reclaim
///    capture staging whose owner died.
/// 2. Create a private staging directory (mode 0700, owned by this process)
///    beside the snapshot, before the VMM writes a byte.
/// 3. Ask the IO impl to write `vmstate.bin` + `mem.bin` into it, tighten
///    them to 0600, and encrypt both in place under `key`.
/// 4. Record the next epoch and seal the HMAC envelope, still in staging.
/// 5. Publish: move the previous snapshot aside, rename the staging into
///    place, then drop the previous one.
///
/// A failure at any step removes the staging and leaves the previous snapshot,
/// with its epoch, exactly as it was.
pub fn pause_and_seal<IO: SnapshotIO + ?Sized>(
    vm_name: &str,
    io: &IO,
    key: &SnapshotKey,
) -> Result<IntegritySidecar> {
    let dir = snapshot_dir(vm_name);
    let parent = instance_dir(vm_name);
    ensure_dir_with_mode(&parent, 0o700)?;
    recover_publication(&dir)?;
    reclaim_abandoned_staging(&parent);

    let staged = crate::private_staging::create(&parent, CAPTURE_STAGING_PREFIX)
        .with_context(|| format!("staging the capture of VM {vm_name:?}"))?;
    // An interrupt exits without running destructors; the staging holds
    // plaintext guest memory until it is encrypted, so remove it from there too.
    let _remove_on_interrupt = {
        let path = staged.path().to_path_buf();
        crate::interrupt_cleanup::on_interrupt("capture staging", move || {
            let _ = std::fs::remove_dir_all(&path);
        })
    };
    let runtime =
        mvm_vmm::host::runtime_meta::read(vm_name)?.and_then(|meta| meta.runtime_launch_binding);
    let sidecar = seal_into(staged.path(), &dir, io, key, runtime.as_ref())?;
    publish(staged, &dir)?;
    Ok(sidecar)
}

/// Capture, encrypt and seal into `staged`, numbering the epoch after the one
/// published at `published`.
fn seal_into<IO: SnapshotIO + ?Sized>(
    staged: &Path,
    published: &Path,
    io: &IO,
    key: &SnapshotKey,
    runtime: Option<&mvm_core::protocol::runtime_release::RuntimeLaunchBinding>,
) -> Result<IntegritySidecar> {
    io.create_snapshot(staged)
        .with_context(|| format!("Firecracker create_snapshot({})", staged.display()))?;
    crate::checkpoint::runtime_binding::verify_capture(runtime, &io.runtime_artifacts()?)?;
    tighten_snapshot_file_modes(staged)?;

    // The HMAC envelope below covers the ciphertext, so a tampered artifact
    // fails the seal check before AEAD decryption is attempted on resume.
    encrypt_artifacts(staged, key)
        .with_context(|| format!("encrypting snapshot artifacts at {}", staged.display()))?;

    let hmac_path =
        mvm_core::crypto::snapshot_hmac::default_key_path(Path::new(&mvm_core::config::mvm_home()));
    let hmac_key = load_or_init_key(&hmac_path)
        .with_context(|| format!("loading HMAC key {}", hmac_path.display()))?;
    let files = files_in(staged);
    let mvmctl_version = env!("CARGO_PKG_VERSION");

    let next_epoch = EpochStore::new(published.join(EPOCH_FILENAME))
        .load()
        .checked_add(1)
        .context("snapshot epoch counter overflowed u64")?;
    EpochStore::new(staged.join(EPOCH_FILENAME))
        .advance(next_epoch)
        .with_context(|| format!("recording epoch {next_epoch} in {}", staged.display()))?;

    seal(
        staged,
        &SnapshotIntegrityParams::new(&files, next_epoch, mvmctl_version, hmac_key.expose_secret())
            .with_runtime_binding(runtime),
    )
    .with_context(|| format!("sealing instance snapshot at {}", staged.display()))
}

/// Prefix of the private directory a pause captures into before publishing.
const CAPTURE_STAGING_PREFIX: &str = ".capture-";

/// Where the published snapshot waits while its replacement is renamed into
/// place. Only a pause holding the machine's lifecycle lock creates it.
fn previous_generation(dir: &Path) -> PathBuf {
    let name = dir
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    dir.with_file_name(format!(".{name}.previous"))
}

/// Replace the snapshot at `dir` with the complete, sealed `staged` one.
///
/// Every file is synced before the first rename. The previous snapshot is
/// renamed aside, not removed, until its replacement is in place, so a crash
/// between the two renames leaves it for [`recover_publication`] to put back.
fn publish(staged: tempfile::TempDir, dir: &Path) -> Result<()> {
    use mvm_core::util::atomic_io::{sync_dir, sync_file};
    let parent = dir.parent().context("snapshot directory has no parent")?;
    for entry in std::fs::read_dir(staged.path())? {
        sync_file(&entry?.path())?;
    }
    sync_dir(staged.path())?;

    let previous = previous_generation(dir);
    let replaced = dir.exists();
    if replaced {
        std::fs::rename(dir, &previous)
            .with_context(|| format!("setting aside the published snapshot {}", dir.display()))?;
    }
    if let Err(error) = std::fs::rename(staged.path(), dir) {
        if replaced {
            std::fs::rename(&previous, dir).with_context(|| {
                format!(
                    "restoring the previous snapshot after publication failed ({error});                      it is kept at {}",
                    previous.display()
                )
            })?;
        }
        return Err(error).with_context(|| format!("publishing {}", dir.display()));
    }
    // The rename moved the staging; nothing is left for the guard to remove.
    let _ = staged.keep();
    sync_dir(parent)?;
    if replaced && let Err(error) = std::fs::remove_dir_all(&previous) {
        // Published either way; the next pause or reconcile removes it.
        tracing::warn!(path = %previous.display(), %error, "could not remove the replaced snapshot");
    }
    Ok(())
}

/// Finish a publication a pause was interrupted in. The caller holds the
/// machine's lifecycle lock, so no pause is publishing now.
///
/// - The previous generation set aside, and no snapshot published: the pause
///   died between its two renames, so the previous snapshot is put back.
/// - Both present: the new snapshot was published, so the previous one goes.
///
/// Returns what it did, for the caller to record.
pub fn recover_publication(dir: &Path) -> Result<Option<PublicationRecovery>> {
    let previous = previous_generation(dir);
    if !previous.exists() {
        return Ok(None);
    }
    if dir.exists() {
        std::fs::remove_dir_all(&previous)
            .with_context(|| format!("removing the replaced snapshot {}", previous.display()))?;
        return Ok(Some(PublicationRecovery::ReplacedRemoved));
    }
    std::fs::rename(&previous, dir)
        .with_context(|| format!("restoring the snapshot set aside at {}", previous.display()))?;
    if let Some(parent) = dir.parent() {
        mvm_core::util::atomic_io::sync_dir(parent)?;
    }
    Ok(Some(PublicationRecovery::PreviousRestored))
}

/// What [`recover_publication`] found and did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationRecovery {
    /// A pause died before publishing its replacement; the snapshot it had set
    /// aside is published again.
    PreviousRestored,
    /// A pause published its replacement but died before removing the
    /// snapshot it replaced; that one is removed.
    ReplacedRemoved,
}

impl PublicationRecovery {
    /// The audit action for this recovery.
    pub fn action(self) -> &'static str {
        match self {
            Self::PreviousRestored => "snapshot_previous_restored",
            Self::ReplacedRemoved => "snapshot_replaced_removed",
        }
    }
}

/// The lock file that serializes lifecycle transitions of one machine:
/// `<instance_dir>/resume`, where `instance_dir` is
/// `<mvm_home>/instances/<vm-name>/`.
fn resume_lock_path(instance_dir: &Path) -> PathBuf {
    instance_dir.join("resume")
}

/// Hold the per-machine resume lock, blocking until any other resume of the
/// same machine has finished.
///
/// A resume holds it from before the snapshot is restored until its guest is
/// admitted or refused. That keeps a second resume from restoring over a
/// guest the first is still admitting, and lets a reconcile tell a resume in
/// progress from one whose process died. A full-VM fork holds its child's the
/// same way until the child is confirmed or stopped, and a stop or reconcile
/// takes it before removing a state dir.
pub fn lock_resume(vm_name: &str) -> Result<mvm_core::util::atomic_io::FileLock> {
    let path = resume_lock_path(&mvm_core::config::instance_dir(vm_name));
    mvm_core::util::atomic_io::FileLock::acquire(&path)
        .with_context(|| format!("locking resume of VM {vm_name:?}"))
}

/// A named guard for a complete machine transition, using the existing resume lock.
///
/// Passing the guard through nested start/stop operations avoids reacquiring
/// the same non-reentrant file lock between an instance check and its replacement.
pub struct MachineLifecycleLock {
    name: String,
    _lock: mvm_core::util::atomic_io::FileLock,
}

impl MachineLifecycleLock {
    /// Serialize with start, stop, pause and fork for this name.
    pub fn acquire(name: &str) -> Result<Self> {
        mvm_core::naming::validate_vm_name(name)?;
        Ok(Self {
            name: name.to_owned(),
            _lock: lock_resume(name)?,
        })
    }

    /// Refuse an occupied lifecycle gate rather than waiting for an active transition.
    pub fn try_acquire(name: &str) -> Result<Option<Self>> {
        mvm_core::naming::validate_vm_name(name)?;
        Ok(try_lock_resume(name)?.map(|lock| Self {
            name: name.to_owned(),
            _lock: lock,
        }))
    }

    /// The machine name protected by this guard.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Refuse accidental use of one machine's guard for another machine.
    pub fn require_name(&self, name: &str) -> Result<()> {
        anyhow::ensure!(
            self.name == name,
            "lifecycle lock belongs to a different machine"
        );
        Ok(())
    }

    /// Refuse a cold launch over a reserved or previously claimed warm child,
    /// and retire the mark a dead fork left under this name.
    pub fn require_cold_state(&self) -> Result<()> {
        super::name_custody::NameCustody::require_cold_state(&self.name)?;
        super::admission::retire_stale_fork_mark(&mvm_core::config::vm_state_dir(&self.name))
    }

    /// Authenticate a committed child before ordinary persistent lifecycle actions.
    pub fn require_persistent_lifecycle(&self) -> Result<()> {
        super::name_custody::NameCustody::require_persistent_lifecycle(&self.name)
    }

    /// Permit a pending but authenticated child to be stopped, never declared ready.
    pub fn require_stop_lifecycle(&self) -> Result<()> {
        super::name_custody::NameCustody::require_stop_lifecycle(&self.name)
    }

    /// Refuse deletion of a pending child until stop has been confirmed.
    pub fn require_removal_lifecycle(&self) -> Result<()> {
        super::name_custody::NameCustody::require_removal_lifecycle(&self.name)
    }

    /// Whether this child has a committed warm marker; authenticate before acting.
    pub fn has_committed_warm(&self) -> Result<bool> {
        super::name_custody::NameCustody::has_committed_warm(&self.name)
    }

    /// Whether a warm claim is still pending.
    pub fn has_pending_warm(&self) -> Result<bool> {
        super::name_custody::NameCustody::has_pending_warm(&self.name)
    }

    /// Whether backend-confirmed stop has durable recovery authority.
    pub fn has_confirmed_stop(&self) -> Result<bool> {
        super::name_custody::NameCustody::has_confirmed_stop(&self.name)
    }

    /// Settle an authenticated pending marker after backend-confirmed stop.
    pub fn settle_pending_after_stop(&self) -> Result<()> {
        super::name_custody::NameCustody::settle_pending_after_stop(&self.name)
    }

    /// Persist confirmed-stop recovery authority before reaping runtime state.
    pub fn mark_confirmed_stop(&self) -> Result<()> {
        super::name_custody::NameCustody::mark_confirmed_stop(&self.name)
    }

    /// Clear stop recovery authority only after runtime state is gone.
    pub fn clear_confirmed_stop(&self) -> Result<()> {
        super::name_custody::NameCustody::clear_confirmed_stop(&self.name)
    }

    /// Reap stopped state without trying to acquire the already-held lock again.
    pub fn reap_unowned_state(&self) -> Result<bool> {
        crate::vm::reconcile::reap_unowned_state_dir_locked(&mvm_core::config::vm_state_dir(
            &self.name,
        ))
        .map_err(anyhow::Error::msg)
    }

    /// Remove saved instance state without unlinking the lock other callers wait on.
    pub fn remove_saved_state(&self) -> Result<()> {
        remove_saved_state_in(&mvm_core::config::instance_dir(&self.name))
    }

    /// Best effort: a kept or unremovable evidence dir never fails the removal.
    pub fn drop_runtime_evidence(&self) {
        if let Err(error) = crate::runtime_evidence::remove_retired_vm_evidence(&self.name) {
            tracing::warn!(machine = %self.name, %error, "runtime evidence left in place");
        }
    }
}

/// Clear instance payloads without replacing the inode used by lifecycle waiters.
pub(crate) fn remove_saved_state_in(directory: &Path) -> Result<()> {
    let lock_path = resume_lock_path(directory).with_extension("lock");
    for entry in std::fs::read_dir(directory)
        .with_context(|| format!("reading saved state {}", directory.display()))?
    {
        let entry =
            entry.with_context(|| format!("listing saved state {}", directory.display()))?;
        if entry.path() == lock_path {
            continue;
        }
        if entry
            .file_type()
            .with_context(|| format!("inspecting saved state {}", entry.path().display()))?
            .is_dir()
        {
            std::fs::remove_dir_all(entry.path())
                .with_context(|| format!("removing saved directory {}", entry.path().display()))?;
        } else {
            std::fs::remove_file(entry.path())
                .with_context(|| format!("removing saved file {}", entry.path().display()))?;
        }
    }
    Ok(())
}

/// Take the per-machine resume lock only if no resume of the machine holds it.
/// `None` means a resume is in progress.
pub fn try_lock_resume(vm_name: &str) -> Result<Option<mvm_core::util::atomic_io::FileLock>> {
    try_lock_resume_in(&mvm_core::config::instance_dir(vm_name))
}

/// [`try_lock_resume`] for the machine whose instance directory is
/// `instance_dir`, for callers rooted somewhere other than the process-wide
/// mvm home.
pub fn try_lock_resume_in(
    instance_dir: &Path,
) -> Result<Option<mvm_core::util::atomic_io::FileLock>> {
    mvm_core::util::atomic_io::FileLock::try_acquire(&resume_lock_path(instance_dir)).with_context(
        || {
            format!(
                "checking for a resume of {} in progress",
                instance_dir.display()
            )
        },
    )
}

/// Verify + load one VM's own instance snapshot (`~/.mvm/instances/<vm-name>/snapshot/`).
/// Thin wrapper around [`verify_and_resume_from_dir`] for the common case
/// where the sealed envelope lives at the canonical per-VM path. Tests and
/// conformance witnesses can call [`verify_and_resume_from_dir`] with an
/// isolated sealed directory.
///
/// Returns the verified sidecar so the caller can audit it before
/// resuming Firecracker.
pub fn verify_and_resume<IO: SnapshotIO + ?Sized>(
    vm_name: &str,
    io: &IO,
) -> Result<IntegritySidecar> {
    let dir = snapshot_dir(vm_name);
    // A pause interrupted between its two renames leaves the snapshot it was
    // replacing set aside; publish it again before looking for one. The
    // caller holds the machine's lifecycle lock, so no pause is mid-publish.
    recover_publication(&dir)?;
    verify_and_resume_from_dir(&dir, io)
}

/// Verify + load a sealed snapshot at a caller-supplied `dir`, then run the
/// device-model guard before resuming vCPUs.
///
/// Honours `MVM_ALLOW_STALE_SNAPSHOT=1` for both the version-mismatch and the
/// epoch-rollback branches; refuses both by default.
///
/// Ordering is the security property this function exists to enforce:
/// verify the HMAC envelope → decrypt → load the snapshot PAUSED → read the
/// restored device model → refuse (and tear down) on any NIC → only then
/// resume vCPUs. A NIC-carrying snapshot must never execute a single guest
/// instruction, so `resume` is reachable only past the guard.
///
/// Returns the verified sidecar so the caller can audit it before
/// resuming Firecracker.
pub fn verify_and_resume_from_dir<IO: SnapshotIO + ?Sized>(
    dir: &Path,
    io: &IO,
) -> Result<IntegritySidecar> {
    if !dir.exists() {
        bail!(
            "no instance snapshot directory at {} — pause the VM first",
            dir.display()
        );
    }
    let key_path =
        mvm_core::crypto::snapshot_hmac::default_key_path(Path::new(&mvm_core::config::mvm_home()));
    let key = load_or_init_key(&key_path)
        .with_context(|| format!("loading HMAC key {}", key_path.display()))?;
    let files = files_in(dir);
    let mvmctl_version = env!("CARGO_PKG_VERSION");
    let allow_stale = std::env::var("MVM_ALLOW_STALE_SNAPSHOT").as_deref() == Ok("1");

    let store = EpochStore::new(dir.join(EPOCH_FILENAME));
    let min_epoch = store.load();

    let sidecar = match verify(
        dir,
        &files,
        min_epoch,
        mvmctl_version,
        key.expose_secret(),
        allow_stale,
    ) {
        Ok(s) => s,
        Err(e) => return Err(map_verify_error(e, dir)),
    };
    if let Some(runtime) = sidecar.runtime_launch_binding.as_ref() {
        crate::runtime_evidence::verify_runtime_binding(runtime)?;
    }

    // HMAC verify passed → the artifacts on disk are the bytes that were
    // sealed. If they're AES-GCM-encrypted (MVSE magic), they are decrypted
    // into a private staging directory and loaded from there, so the sealed
    // ciphertext is never modified and a later resume verifies it again. The
    // staging directory is removed when this function returns, whether the
    // load succeeded or not.
    // Staging left behind by a process that died mid-restore holds decrypted
    // guest memory; remove it on every restore, encrypted or not.
    reclaim_abandoned_staging(dir.parent().unwrap_or(dir));
    let staged = stage_artifacts_for_load(dir)
        .with_context(|| format!("decrypting snapshot artifacts at {}", dir.display()))?;
    let load_dir = staged.as_ref().map_or(dir, |staged| staged.dir.path());
    // Asked before the load replaces the paused VMM.
    mvm_core::util::cancel::check()?;

    mvm_vmm::snapshot::guarded_load_resume_with(io, load_dir, || {
        crate::checkpoint::runtime_binding::verify_capture(
            sidecar.runtime_launch_binding.as_ref(),
            &io.runtime_artifacts()?,
        )
    })
    .map_err(LoadBegan::new)?;
    Ok(sidecar)
}

/// Marks a restore failure from the load onwards: before it, no VMM was acted
/// on.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct LoadBegan(anyhow::Error);

impl LoadBegan {
    /// Mark `error` as one that ended a restore from its load onwards.
    pub fn new(error: anyhow::Error) -> Self {
        Self(error)
    }

    /// The failure the restore ended in.
    pub fn inner(&self) -> &anyhow::Error {
        &self.0
    }
}

/// Load a sealed snapshot at `dir` into a fresh VMM, then run the no-NIC
/// device-model guard strictly between load and resume — resuming vCPUs only
/// if the guard passes.
///
/// Factored out of [`verify_and_resume_from_dir`] so a caller whose content
/// integrity is already established by a different mechanism (the fork
/// restore path verifies a checkpoint's content-address and audit-chain
/// lineage upstream, not the instance-snapshot HMAC envelope) can reuse the
/// load → guard → resume ordering without layering a second, wrong integrity
/// check on top. `verify_and_resume_from_dir` is the only caller that also
/// runs the HMAC verify + decrypt step first; this function does neither —
/// callers are responsible for establishing their own content integrity
/// before calling it.
///
/// Fail closed: never resume a NIC-carrying restore. Best-effort tear down
/// the paused VMM on refusal so it does not linger — the caller's `dir` stays
/// sealed on disk, so a retry (after e.g. re-sealing a clean snapshot) is
/// still possible.
// The snapshot seam (SnapshotIO, the device-model guard, and the guarded
// load paths) lives in mvm-vmm so concrete backends can implement it without
// depending on this crate. Re-exported here at its original paths.
// The Firecracker SnapshotIO moved to the backend that implements it;
// re-exported here so callers keep resolving it at its original path.
pub use mvm_vmm::driver::fc::HeldGuestDials;
pub use mvm_vmm::fc::io::FirecrackerIO;
pub use mvm_vmm::snapshot::{
    CannedIO, SnapshotIO, assert_vsock_only_device_model, guarded_fork_load_paused,
    guarded_fork_load_resume, guarded_load_resume,
};

// Post-restore signal and primed-barrier primitives live in mvm-vmm so the
// VmmDriver seam can use them without a runtime dependency cycle.
pub use mvm_vmm::post_restore::{
    ChildIdentity, POST_RESTORE_CLAIM_READY_TIMEOUT, POST_RESTORE_PROBE_INTERVAL,
    POST_RESTORE_READY_TIMEOUT, PostRestoreOutcome, PostRestoreSignal, PrimedOutcome,
    PrimedSignalSource, ReseedShortfall, VsockPostRestoreSignal, VsockPrimedSignalSource,
    await_primed_barrier, describe_missing_reseed, signal_post_restore, wait_for_primed_polling,
};

/// Encrypt the freshly captured `vmstate.bin` and `mem.bin` in place under
/// `key`. Both must exist: a capture that produced neither is not sealed.
///
/// Every capture is encrypted, including bytes that already begin with the
/// encrypted-file magic. The capture is guest-controlled data, so a guest
/// could otherwise place a forged header at the start of its memory and have
/// it stored in the clear.
fn encrypt_artifacts(dir: &Path, key: &SnapshotKey) -> Result<()> {
    for name in [VMSTATE_FILENAME, MEM_FILENAME] {
        let p = dir.join(name);
        if !p.exists() {
            bail!(
                "the VMM did not write {name} into {}; nothing was sealed",
                dir.display()
            );
        }
        snapshot_encryption::encrypt_file_in_place(&p, key.expose())
            .with_context(|| format!("encrypting {}", p.display()))?;
    }
    Ok(())
}

/// A restore's staging directory, removed on drop and, since a process that
/// exits on an interrupt runs no destructors, by an interrupt cleanup
/// registered before any plaintext is written into it. A resume that owns its
/// cancellation drops it; the cleanup is for the exit that gives up on one.
struct RestoreStaging {
    dir: tempfile::TempDir,
    _remove_on_interrupt: crate::interrupt_cleanup::InterruptCleanup,
}

impl RestoreStaging {
    fn new(dir: tempfile::TempDir) -> Self {
        let path = dir.path().to_path_buf();
        let remove = crate::interrupt_cleanup::on_interrupt("restore staging", move || {
            // Moved aside first: the thread still writing then fails to open a
            // new file by path instead of adding one behind the removal.
            let aside = path.with_extension("interrupted");
            let doomed = if std::fs::rename(&path, &aside).is_ok() {
                aside
            } else {
                path
            };
            let _ = std::fs::remove_dir_all(doomed);
        });
        Self {
            dir,
            _remove_on_interrupt: remove,
        }
    }
}

/// Prefix of the private directory a restore decrypts sealed artifacts into.
/// The owning process's pid follows it, so a directory left behind by a
/// process that died mid-restore can be told from one still in use.
const RESTORE_STAGING_PREFIX: &str = ".restore-";

/// Prepare the artifacts in `dir` for loading, decrypting them into a private
/// staging directory when they carry the MVSE magic.
///
/// Returns `None` when the sealed files can be loaded as they are, and the
/// staging directory otherwise: a sibling of `dir`, mode 0700, holding mode
/// 0600 copies of both artifacts with the encrypted ones decrypted. The sealed
/// files are never modified, because the HMAC seal covers the ciphertext: a
/// snapshot decrypted in place would fail verification on every later resume,
/// and would leave decrypted guest memory on disk. Dropping the returned
/// directory removes the plaintext.
///
/// The snapshot key comes from the same sources a pause uses. A source that
/// cannot be read or holds a malformed key refuses the restore, as it refuses
/// a pause. With no key configured, an encrypted artifact is refused and an
/// unencrypted one (sealed by an older `mvmctl`) loads as it is.
///
/// Refuses to fall through silently when a key *is* configured but the
/// artifacts are unencrypted (downgrade attack or a snapshot sealed before
/// encryption was required); set `MVM_ALLOW_UNENCRYPTED_SNAPSHOT=1` to resume
/// such a snapshot once.
fn stage_artifacts_for_load(dir: &Path) -> Result<Option<RestoreStaging>> {
    stage_artifacts_with(dir, &snapshot_encryption::decrypt_file_in_place)
}

/// [`stage_artifacts_for_load`] with the decryption of each copy injected.
fn stage_artifacts_with(
    dir: &Path,
    decrypt: &dyn Fn(&Path, &[u8]) -> Result<()>,
) -> Result<Option<RestoreStaging>> {
    let dek_opt = match admit_host_snapshot_key() {
        Ok(key) => Some(key),
        Err(SnapshotKeyError::Missing) => None,
        Err(refusal) => return Err(refusal.into()),
    };

    let mut present = Vec::new();
    let mut any_encrypted = false;
    for name in [VMSTATE_FILENAME, MEM_FILENAME] {
        let p = dir.join(name);
        if !p.exists() {
            continue;
        }
        let is_encrypted = snapshot_encryption::probe(&p)?.is_some();
        match (is_encrypted, &dek_opt) {
            (true, Some(_)) => any_encrypted = true,
            (true, None) => {
                bail!(
                    "{} is AES-GCM encrypted but no snapshot key is configured — \
                     configure the key it was paused under ({SNAPSHOT_TENANT_KEY_ENV}, or \
                     /var/lib/mvm/keys/{SNAPSHOT_TENANT_ID}.key), then resume again",
                    p.display()
                );
            }
            (false, Some(_)) => {
                if std::env::var(ALLOW_UNENCRYPTED_ENV).as_deref() != Ok("1") {
                    bail!(
                        "{} is not encrypted but a snapshot key is configured — \
                         refusing to resume (set {ALLOW_UNENCRYPTED_ENV}=1 to resume \
                         a snapshot sealed by an older mvmctl once)",
                        p.display()
                    );
                }
                // Operator opted in to the migration escape.
            }
            (false, None) => {
                // Unencrypted artifact, no DEK configured.
            }
        }
        present.push((name, is_encrypted));
    }
    let Some(dek) = dek_opt.filter(|_| any_encrypted) else {
        return Ok(None);
    };

    let parent = dir.parent().unwrap_or(dir);
    let staged = crate::private_staging::create(parent, RESTORE_STAGING_PREFIX)
        .context("creating a restore staging directory")?;
    let staged = RestoreStaging::new(staged);
    for (name, is_encrypted) in present {
        mvm_core::util::cancel::check()?;
        let copy = staged.dir.path().join(name);
        std::fs::copy(dir.join(name), &copy)
            .with_context(|| format!("staging {name} for restore"))?;
        std::fs::set_permissions(&copy, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .with_context(|| format!("restricting {}", copy.display()))?;
        if is_encrypted {
            decrypt(&copy, dek.expose())
                .with_context(|| format!("decrypting {}", dir.join(name).display()))?;
        }
    }
    Ok(Some(staged))
}

/// Remove capture and restore staging in `parent` (a machine's instance
/// directory) whose owning process is gone, and return what was removed.
///
/// A process killed mid-pause or mid-restore, or one built to abort on panic,
/// cannot remove its own staging, and each holds plaintext guest memory: a
/// capture's before it is encrypted, a restore's after it is decrypted. A
/// directory whose owner is still alive belongs to an operation in progress
/// and is left alone. Every pause and restore runs this, and so does
/// reconcile, for each machine's instance directory.
pub fn reclaim_abandoned_staging(parent: &Path) -> Vec<PathBuf> {
    let mut reclaimed = crate::private_staging::reclaim_abandoned(parent, CAPTURE_STAGING_PREFIX);
    reclaimed.extend(crate::private_staging::reclaim_abandoned(
        parent,
        RESTORE_STAGING_PREFIX,
    ));
    reclaimed
}

/// Drop the on-disk snapshot files + sidecar + epoch counter for
/// one VM, along with a previous generation an interrupted pause set aside
/// (left in place, a later recovery would publish it again). The instance
/// directory itself stays so other state (e.g. forwarded-port records) isn't
/// disturbed. Returns `true` if anything was removed.
pub fn delete_instance_snapshot(vm_name: &str) -> Result<bool> {
    let dir = snapshot_dir(vm_name);
    let mut removed = false;
    for path in [previous_generation(&dir), dir] {
        if path.exists() {
            std::fs::remove_dir_all(&path)
                .with_context(|| format!("removing {}", path.display()))?;
            removed = true;
        }
    }
    Ok(removed)
}

/// One row of the snapshot listing. Cheap value type so callers
/// can render it however they want (table, JSON, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceSnapshotEntry {
    pub vm_name: String,
    pub vmstate_size_bytes: u64,
    pub mem_size_bytes: u64,
    /// `Some(s)` when an integrity sidecar exists and parses;
    /// `None` when the snapshot is unsealed (legacy or
    /// in-progress).
    pub sidecar: Option<IntegritySidecar>,
}

/// Walk `~/.mvm/instances/*/snapshot/` and report every snapshot
/// dir we find. Errors on a single entry don't fail the whole
/// listing — a VM with a broken sidecar still surfaces with
/// `sidecar = None` so the operator can investigate.
pub fn list_instance_snapshots() -> Result<Vec<InstanceSnapshotEntry>> {
    let root = mvm_core::config::instances_root();
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&root).with_context(|| format!("read_dir {}", root.display()))? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let vm_name = entry.file_name().to_string_lossy().into_owned();
        let snap = entry.path().join("snapshot");
        if !snap.is_dir() {
            continue;
        }
        let vmstate_size = std::fs::metadata(snap.join(VMSTATE_FILENAME))
            .map(|m| m.len())
            .unwrap_or(0);
        let mem_size = std::fs::metadata(snap.join(MEM_FILENAME))
            .map(|m| m.len())
            .unwrap_or(0);
        let sidecar = std::fs::read(snap.join(SIDECAR_FILENAME))
            .ok()
            .and_then(|raw| serde_json::from_slice::<IntegritySidecar>(&raw).ok());
        out.push(InstanceSnapshotEntry {
            vm_name,
            vmstate_size_bytes: vmstate_size,
            mem_size_bytes: mem_size,
            sidecar,
        });
    }
    out.sort_by(|a, b| a.vm_name.cmp(&b.vm_name));
    Ok(out)
}

// ============================================================================
// Helpers
// ============================================================================

fn ensure_dir_with_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !path.exists() {
        std::fs::create_dir_all(path)
            .with_context(|| format!("create_dir_all {}", path.display()))?;
    }
    let perms = std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(path, perms)
        .with_context(|| format!("chmod {:o} {}", mode, path.display()))?;
    Ok(())
}

fn tighten_snapshot_file_modes(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for name in [VMSTATE_FILENAME, MEM_FILENAME] {
        let p = dir.join(name);
        if !p.exists() {
            continue;
        }
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(&p, perms)
            .with_context(|| format!("chmod 0600 {}", p.display()))?;
    }
    Ok(())
}

fn map_verify_error(err: VerifyError, dir: &Path) -> anyhow::Error {
    match err {
        VerifyError::SidecarMissing { .. } => anyhow::anyhow!(
            "instance snapshot at {} has no integrity sidecar — refusing to resume \
             (a fresh `mvmctl pause` would seal one)",
            dir.display()
        ),
        VerifyError::EpochRollback { got, expected } => anyhow::anyhow!(
            "instance snapshot at {} appears to be a replayed older state \
             (sealed epoch {got}, persisted high-water {expected}). Set \
             MVM_ALLOW_STALE_SNAPSHOT=1 to override.",
            dir.display()
        ),
        VerifyError::TagMismatch => anyhow::anyhow!(
            "instance snapshot at {} failed HMAC verification — files have been \
             tampered or the host key changed. Refusing to resume.",
            dir.display()
        ),
        other => anyhow::anyhow!(
            "instance snapshot at {} failed verification: {other}",
            dir.display()
        ),
    }
}

// ============================================================================
// Test-only IO impls
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use mvm_core::util::test_env::TestEnv;
    use mvm_vmm::fc::io::FirecrackerIO;
    use mvm_vmm::host::shell::{run_in_vm, shell_quote};
    use std::os::unix::fs::PermissionsExt;

    /// Run a closure with `MVM_HOME` overridden to a tempdir
    /// so each test gets an isolated `~/.mvm/instances/...` tree.
    /// The override is restored on drop. Tests that touch the data
    /// dir take this guard; serialisation across tests is via
    /// `DATA_DIR_LOCK` since `set_var` is process-global.
    struct DataDirGuard {
        _guard: std::sync::MutexGuard<'static, ()>,
        env: TestEnv,
        _tmp: tempfile::TempDir,
    }

    impl DataDirGuard {
        fn new() -> Self {
            let lock = super::super::DATA_DIR_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let tmp = tempfile::tempdir().expect("tempdir");
            let mut env = TestEnv::new();
            env.set("MVM_HOME", tmp.path());
            // Pausing requires a snapshot key; tests that exercise its
            // absence remove it.
            env.set(SNAPSHOT_TENANT_KEY_ENV, TEST_DEK_HEX);
            DataDirGuard {
                _guard: lock,
                env,
                _tmp: tmp,
            }
        }
    }

    /// Admit the host's snapshot key and pause under it, as a pause does.
    fn seal_under_host_key<IO: SnapshotIO + ?Sized>(vm: &str, io: &IO) -> Result<IntegritySidecar> {
        let key = admit_host_snapshot_key()?;
        pause_and_seal(vm, io, &key)
    }

    fn canned() -> CannedIO {
        CannedIO::new(b"vmstate-bytes".to_vec(), b"memory-image".to_vec())
    }

    #[test]
    fn a_resume_in_progress_holds_the_machine_resume_lock() {
        let _g = DataDirGuard::new();
        let held = lock_resume("vm-lock").expect("locked");
        assert!(
            try_lock_resume("vm-lock").expect("probe").is_none(),
            "a resume in progress is visible"
        );
        assert!(
            try_lock_resume("vm-other").expect("probe").is_some(),
            "the lock is per machine"
        );
        drop(held);
        assert!(try_lock_resume("vm-lock").expect("probe").is_some());
    }

    #[test]
    fn a_named_transition_uses_the_resume_lock_and_reaps_without_relocking() {
        let _g = DataDirGuard::new();
        let state = mvm_core::config::vm_state_dir("transition");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("old-state"), b"stopped").unwrap();
        let guard = MachineLifecycleLock::acquire("transition").unwrap();
        assert!(guard.require_name("another-machine").is_err());
        assert!(try_lock_resume("transition").unwrap().is_none());
        assert!(guard.reap_unowned_state().unwrap());
        assert!(!state.exists());
        let saved = mvm_core::config::instance_dir("transition").join("snapshot");
        std::fs::create_dir_all(&saved).unwrap();
        std::fs::write(saved.join("old-snapshot"), b"old").unwrap();
        guard.remove_saved_state().unwrap();
        assert!(!saved.exists());
        assert!(
            try_lock_resume("transition").unwrap().is_none(),
            "removal must not replace the lock inode"
        );
        drop(guard);
        assert!(try_lock_resume("transition").unwrap().is_some());
    }

    #[test]
    fn snapshot_dir_lives_under_data_dir() {
        let _g = DataDirGuard::new();
        let dir = snapshot_dir("vm-1");
        assert!(dir.starts_with(mvm_core::config::mvm_home()));
        assert!(dir.ends_with("instances/vm-1/snapshot"));
    }

    #[test]
    fn pause_and_seal_creates_files_with_mode_0600() {
        let _g = DataDirGuard::new();
        let sidecar = seal_under_host_key("vm-1", &canned()).unwrap();
        assert_eq!(sidecar.epoch, 1);
        let dir = snapshot_dir("vm-1");
        for name in [VMSTATE_FILENAME, MEM_FILENAME, SIDECAR_FILENAME] {
            let p = dir.join(name);
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name} should be mode 0600");
        }
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "snapshot dir should be mode 0700");
    }

    /// Encryption rewrites both artifacts at 0600, which hides this step
    /// from `pause_and_seal_creates_files_with_mode_0600`. The plaintext the
    /// VMM wrote sits on disk until then, so it is tightened on its own.
    #[test]
    fn plaintext_artifacts_are_tightened_before_encryption() {
        let tmp = tempfile::tempdir().unwrap();
        for name in [VMSTATE_FILENAME, MEM_FILENAME] {
            let p = tmp.path().join(name);
            std::fs::write(&p, b"plaintext").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        tighten_snapshot_file_modes(tmp.path()).unwrap();
        for name in [VMSTATE_FILENAME, MEM_FILENAME] {
            let mode = std::fs::metadata(tmp.path().join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name} should be mode 0600");
        }

        let empty = tempfile::tempdir().unwrap();
        tighten_snapshot_file_modes(empty.path()).expect("an absent artifact is skipped");
    }

    #[test]
    fn pause_and_seal_advances_epoch() {
        let _g = DataDirGuard::new();
        let s1 = seal_under_host_key("vm-1", &canned()).unwrap();
        let s2 = seal_under_host_key("vm-1", &canned()).unwrap();
        let s3 = seal_under_host_key("vm-1", &canned()).unwrap();
        assert_eq!(s1.epoch, 1);
        assert_eq!(s2.epoch, 2);
        assert_eq!(s3.epoch, 3);
    }

    #[test]
    fn verify_and_resume_accepts_freshly_sealed_snapshot() {
        let _g = DataDirGuard::new();
        let sealed = seal_under_host_key("vm-1", &canned()).unwrap();
        let verified = verify_and_resume("vm-1", &canned()).unwrap();
        assert_eq!(verified, sealed);
    }

    #[test]
    fn verify_and_resume_rejects_tampered_mem() {
        let _g = DataDirGuard::new();
        seal_under_host_key("vm-1", &canned()).unwrap();
        let mem_path = snapshot_dir("vm-1").join(MEM_FILENAME);
        let mut bytes = std::fs::read(&mem_path).unwrap();
        bytes[0] ^= 0xff;
        std::fs::write(&mem_path, &bytes).unwrap();
        let err = verify_and_resume("vm-1", &canned()).unwrap_err();
        assert!(
            err.to_string().contains("HMAC verification"),
            "expected HMAC mismatch, got {err}"
        );
    }

    #[test]
    fn verify_and_resume_rejects_replayed_older_envelope() {
        // Seal at epoch 1, copy the bytes aside, seal again at
        // epoch 2 (overwriting), then restore the epoch-1 files +
        // sidecar to disk and re-verify. The persistent epoch
        // counter still reads 2, so the verifier must refuse.
        let _g = DataDirGuard::new();
        let dir = snapshot_dir("vm-1");
        let _ = seal_under_host_key("vm-1", &canned()).unwrap();
        let v1_vmstate = std::fs::read(dir.join(VMSTATE_FILENAME)).unwrap();
        let v1_mem = std::fs::read(dir.join(MEM_FILENAME)).unwrap();
        let v1_sidecar = std::fs::read(dir.join(SIDECAR_FILENAME)).unwrap();

        let _ = seal_under_host_key("vm-1", &canned()).unwrap();
        // Roll the visible files back to the epoch-1 state, but
        // leave the persisted epoch counter at 2.
        std::fs::write(dir.join(VMSTATE_FILENAME), &v1_vmstate).unwrap();
        std::fs::write(dir.join(MEM_FILENAME), &v1_mem).unwrap();
        std::fs::write(dir.join(SIDECAR_FILENAME), &v1_sidecar).unwrap();

        let err = verify_and_resume("vm-1", &canned()).unwrap_err();
        assert!(
            err.to_string().contains("replayed"),
            "expected replay rejection, got {err}"
        );
    }

    #[test]
    fn verify_and_resume_errors_when_snapshot_dir_missing() {
        let _g = DataDirGuard::new();
        let err = verify_and_resume("nope", &canned()).unwrap_err();
        assert!(err.to_string().contains("no instance snapshot directory"));
    }

    // ──────────────────────────────────────────────────────────────
    // Device-model guard ordering (load_paused → guard → resume)
    // ──────────────────────────────────────────────────────────────

    #[test]
    fn verify_and_resume_refuses_nic_on_restore() {
        let _g = DataDirGuard::new();
        seal_under_host_key("vm-nic", &canned()).unwrap();
        let spy =
            CannedIO::new(b"spy-vmstate".to_vec(), b"spy-mem".to_vec()).with_network_interfaces(1);
        let err = verify_and_resume("vm-nic", &spy).unwrap_err();
        assert!(err.to_string().contains("device-model guard"), "got: {err}");
        let calls = spy.calls();
        assert!(
            calls.contains(&"teardown_paused"),
            "a refused restore must tear down the paused VMM: {calls:?}"
        );
        assert!(
            !calls.contains(&"resume"),
            "resume must never run when the guard refuses: {calls:?}"
        );
    }

    #[test]
    fn verify_and_resume_resumes_vsock_only_restore() {
        let _g = DataDirGuard::new();
        seal_under_host_key("vm-clean", &canned()).unwrap();
        let spy = CannedIO::new(b"spy-vmstate".to_vec(), b"spy-mem".to_vec());
        verify_and_resume("vm-clean", &spy).expect("a no-NIC restore must resume");
        let calls = spy.calls();
        assert!(
            calls.contains(&"resume"),
            "a clean restore must resume: {calls:?}"
        );
        assert!(
            !calls.contains(&"teardown_paused"),
            "a clean restore must not tear down: {calls:?}"
        );
    }

    #[test]
    fn load_guard_resume_ordering() {
        let _g = DataDirGuard::new();
        seal_under_host_key("vm-order", &canned()).unwrap();
        let spy = CannedIO::new(b"spy-vmstate".to_vec(), b"spy-mem".to_vec());
        verify_and_resume("vm-order", &spy).unwrap();
        assert_eq!(
            spy.calls(),
            vec!["load_paused", "restored_device_model", "resume"],
            "the guard must run strictly between load and resume"
        );
    }

    // ──────────────────────────────────────────────────────────────
    // `guarded_load_resume` — the fork-restore path's witness. Fork restore
    // calls this directly (no HMAC verify — its integrity is established
    // upstream by the checkpoint lineage's content-address + audit-chain
    // check), so these exercise the guard reached via that bare entry point
    // rather than only through `verify_and_resume`.
    // ──────────────────────────────────────────────────────────────

    #[test]
    fn fork_restore_refuses_nic() {
        let spy =
            CannedIO::new(b"spy-vmstate".to_vec(), b"spy-mem".to_vec()).with_network_interfaces(1);
        let dir = tempfile::tempdir().unwrap();
        let err = guarded_load_resume(&spy, dir.path()).unwrap_err();
        assert!(err.to_string().contains("device-model guard"), "got: {err}");
        let calls = spy.calls();
        assert!(
            calls.contains(&"teardown_paused"),
            "a refused restore must tear down the paused VMM: {calls:?}"
        );
        assert!(
            !calls.contains(&"resume"),
            "resume must never run when the guard refuses: {calls:?}"
        );
    }

    #[test]
    fn guarded_load_resume_resumes_when_vsock_only() {
        let spy = CannedIO::new(b"spy-vmstate".to_vec(), b"spy-mem".to_vec());
        let dir = tempfile::tempdir().unwrap();
        guarded_load_resume(&spy, dir.path()).expect("a no-NIC restore must resume");
        let calls = spy.calls();
        assert_eq!(
            calls,
            vec!["load_paused", "restored_device_model", "resume"],
            "load, guard, then resume — in order"
        );
    }

    /// A fork inherits its parent's device model, so it gets the same guard.
    /// The fork load is the one that preserves the child's already-remapped
    /// vsock path, which is why it is a distinct call from `load_paused`.
    #[test]
    fn guarded_fork_load_resume_resumes_when_vsock_only() {
        let spy = CannedIO::new(b"spy-vmstate".to_vec(), b"spy-mem".to_vec());
        let dir = tempfile::tempdir().unwrap();
        guarded_fork_load_resume(&spy, dir.path()).expect("a no-NIC fork must resume");
        let calls = spy.calls();
        assert_eq!(
            calls,
            vec!["load_fork_paused", "restored_device_model", "resume"],
            "fork load, guard, then resume — in order"
        );
    }

    #[test]
    fn guarded_fork_load_paused_leaves_clean_child_paused() {
        let spy = CannedIO::new(b"spy-vmstate".to_vec(), b"spy-mem".to_vec());
        let dir = tempfile::tempdir().unwrap();
        guarded_fork_load_paused(&spy, dir.path()).expect("a no-NIC fork must stay paused");
        assert_eq!(
            spy.calls(),
            vec!["load_fork_paused", "restored_device_model"],
            "preload must guard the child without resuming it"
        );
    }

    /// The regression this guards: a fork that loads paused and is never
    /// checked would either sit paused forever or, once resumed, reach
    /// userspace carrying an unaudited NIC.
    #[test]
    fn guarded_fork_load_resume_refuses_nic_on_restore() {
        let spy =
            CannedIO::new(b"spy-vmstate".to_vec(), b"spy-mem".to_vec()).with_network_interfaces(1);
        let dir = tempfile::tempdir().unwrap();
        let err = guarded_fork_load_resume(&spy, dir.path()).unwrap_err();
        assert!(err.to_string().contains("device-model guard"), "got: {err}");
        let calls = spy.calls();
        assert!(
            calls.contains(&"teardown_paused"),
            "a refused fork must tear down the paused VMM: {calls:?}"
        );
        assert!(
            !calls.contains(&"resume"),
            "resume must never run when the guard refuses a fork: {calls:?}"
        );
    }

    #[test]
    fn delete_instance_snapshot_removes_files() {
        let _g = DataDirGuard::new();
        seal_under_host_key("vm-1", &canned()).unwrap();
        assert!(delete_instance_snapshot("vm-1").unwrap());
        assert!(!snapshot_dir("vm-1").exists());
        // Idempotent — second delete returns false.
        assert!(!delete_instance_snapshot("vm-1").unwrap());
    }

    #[test]
    fn list_instance_snapshots_returns_each_sealed_vm() {
        let _g = DataDirGuard::new();
        seal_under_host_key("alpha", &canned()).unwrap();
        seal_under_host_key("beta", &canned()).unwrap();
        let entries = list_instance_snapshots().unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.vm_name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "beta"]);
        for entry in &entries {
            let sidecar = entry.sidecar.as_ref().expect("sealed → sidecar parses");
            assert_eq!(sidecar.epoch, 1);
            assert!(entry.vmstate_size_bytes > 0);
            assert!(entry.mem_size_bytes > 0);
        }
    }

    #[test]
    fn list_handles_unsealed_snapshot_gracefully() {
        let _g = DataDirGuard::new();
        // Manually create an unsealed snapshot (vmstate + mem but
        // no integrity.json) — the listing should report it with
        // `sidecar = None` rather than failing.
        let dir = prepare_instance_snapshot_dir("ghost").unwrap();
        std::fs::write(dir.join(VMSTATE_FILENAME), b"vmstate").unwrap();
        std::fs::write(dir.join(MEM_FILENAME), b"mem").unwrap();
        let entries = list_instance_snapshots().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].vm_name, "ghost");
        assert!(entries[0].sidecar.is_none());
    }

    #[test]
    fn list_returns_empty_when_root_missing() {
        let _g = DataDirGuard::new();
        assert!(list_instance_snapshots().unwrap().is_empty());
    }

    // ──────────────────────────────────────────────────────────────
    // Encryption integration
    // ──────────────────────────────────────────────────────────────

    /// 32-byte tenant DEK, hex-encoded, suitable for the env-var
    /// provider via `MVM_TENANT_KEY_LOCAL`.
    const TEST_DEK_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn pause_and_seal_encrypts_vmstate_and_mem_when_key_is_configured() {
        let mut g = DataDirGuard::new();
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, TEST_DEK_HEX);
        let _s = seal_under_host_key("vm-encrypt", &canned()).unwrap();
        let dir = snapshot_dir("vm-encrypt");
        // Both artifact files must now begin with the MVSE magic.
        for name in [VMSTATE_FILENAME, MEM_FILENAME] {
            let header = mvm_core::crypto::snapshot_encryption::probe(&dir.join(name))
                .unwrap()
                .unwrap_or_else(|| panic!("{name} should be encrypted (MVSE magic missing)"));
            assert_eq!(
                header.version,
                mvm_core::crypto::snapshot_encryption::SCHEMA_VERSION
            );
        }
        // And the on-disk vmstate must NOT contain the plaintext
        // sentinel CannedIO writes (`b"vmstate-bytes"`) — confirms
        // the file is genuinely encrypted, not just magic-tagged.
        let ct = std::fs::read(dir.join(VMSTATE_FILENAME)).unwrap();
        assert!(
            !ct.windows(13).any(|w| w == b"vmstate-bytes"),
            "plaintext leaked into ciphertext"
        );
    }

    /// Without a key, a pause is refused before anything is captured: no
    /// snapshot directory, so no plaintext guest memory, is ever written.
    #[test]
    fn pause_and_seal_refuses_before_capture_when_no_key() {
        let mut g = DataDirGuard::new();
        g.env.remove(SNAPSHOT_TENANT_KEY_ENV);
        let err = seal_under_host_key("vm-plain", &canned()).unwrap_err();
        assert_eq!(
            err.downcast_ref::<SnapshotKeyError>(),
            Some(&SnapshotKeyError::Missing),
            "{err:#}"
        );
        assert!(format!("{err:#}").contains(SNAPSHOT_TENANT_KEY_ENV));
        assert!(!snapshot_dir("vm-plain").exists(), "nothing was captured");
    }

    /// A malformed key refuses the pause before capture, and the refusal does
    /// not quote the key.
    #[test]
    fn pause_and_seal_refuses_before_capture_when_key_is_invalid() {
        let mut g = DataDirGuard::new();
        let bad = "9z".repeat(32);
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, &bad);
        let err = seal_under_host_key("vm-badkey", &canned()).unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<SnapshotKeyError>(),
                Some(SnapshotKeyError::Invalid { .. })
            ),
            "{err:#}"
        );
        assert!(!format!("{err:#} {err:?}").contains("9z"), "{err:#}");
        assert!(!snapshot_dir("vm-badkey").exists(), "nothing was captured");
    }

    /// A pause under an admitted key encrypts with that key, whatever the
    /// host's sources say afterwards.
    #[test]
    fn pause_and_seal_encrypts_under_the_admitted_key() {
        let mut g = DataDirGuard::new();
        let key = admit_host_snapshot_key().expect("admitted");
        g.env.remove(SNAPSHOT_TENANT_KEY_ENV);
        pause_and_seal("vm-held", &canned(), &key).expect("sealed");
        let mem = snapshot_dir("vm-held").join(MEM_FILENAME);
        let copy = g._tmp.path().join("mem.copy");
        std::fs::copy(&mem, &copy).unwrap();
        mvm_core::crypto::snapshot_encryption::decrypt_file_in_place(&copy, key.expose())
            .expect("decrypts under the admitted key");
        assert_eq!(std::fs::read(&copy).unwrap(), b"memory-image");
    }

    /// Guest memory that happens to start with the encrypted-file header is
    /// still encrypted: the capture is guest-controlled, so a forged header
    /// must not get it stored in the clear.
    #[test]
    fn a_capture_that_looks_encrypted_is_still_encrypted() {
        use mvm_core::crypto::snapshot_encryption::{HEADER_SIZE, MAGIC, SCHEMA_VERSION};
        let _g = DataDirGuard::new();
        let mut forged = vec![0u8; HEADER_SIZE];
        forged[..4].copy_from_slice(MAGIC);
        forged[4] = SCHEMA_VERSION;
        forged.extend_from_slice(b"guest-secret-memory");
        let io = CannedIO::new(b"vmstate-bytes".to_vec(), forged.clone());
        seal_under_host_key("vm-forged", &io).expect("sealed");
        let stored = std::fs::read(snapshot_dir("vm-forged").join(MEM_FILENAME)).unwrap();
        assert!(
            !stored.windows(19).any(|w| w == b"guest-secret-memory"),
            "the forged capture was stored in the clear"
        );
        let probe = LoadProbe::new();
        verify_and_resume("vm-forged", &probe).expect("resumed");
        let (_, _, mem) = probe.loaded.borrow().clone().expect("loaded");
        assert_eq!(mem, forged, "the guest gets back exactly what it had");
    }

    /// Seal a snapshot the way an `mvmctl` that did not require encryption
    /// did: plaintext artifacts under a valid HMAC envelope.
    fn seal_legacy_plaintext(vm: &str) {
        let dir = prepare_instance_snapshot_dir(vm).unwrap();
        canned().create_snapshot(&dir).unwrap();
        let key_path = mvm_core::crypto::snapshot_hmac::default_key_path(Path::new(
            &mvm_core::config::mvm_home(),
        ));
        let key = load_or_init_key(&key_path).unwrap();
        let epoch = EpochStore::new(dir.join(EPOCH_FILENAME)).next().unwrap();
        mvm_core::crypto::snapshot_hmac::seal(
            &dir,
            &SnapshotIntegrityParams::new(
                &files_in(&dir),
                epoch,
                env!("CARGO_PKG_VERSION"),
                key.expose_secret(),
            ),
        )
        .unwrap();
    }

    /// A snapshot sealed unencrypted by an older `mvmctl` still resumes on a
    /// host with no key configured.
    #[test]
    fn a_legacy_plaintext_snapshot_resumes_without_a_key() {
        let mut g = DataDirGuard::new();
        g.env.remove(SNAPSHOT_TENANT_KEY_ENV);
        seal_legacy_plaintext("vm-legacy");
        verify_and_resume("vm-legacy", &canned()).expect("resumed");
    }

    /// A malformed key refuses a restore as it refuses a pause, rather than
    /// being treated as no key.
    #[test]
    fn verify_and_resume_refuses_when_the_key_is_invalid() {
        let mut g = DataDirGuard::new();
        seal_under_host_key("vm-badkey-rs", &canned()).unwrap();
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, "not-hex");
        let err = verify_and_resume("vm-badkey-rs", &canned()).unwrap_err();
        assert!(
            err.chain().any(|cause| matches!(
                cause.downcast_ref::<SnapshotKeyError>(),
                Some(SnapshotKeyError::Invalid { .. })
            )),
            "{err:#}"
        );
    }

    /// Loads through [`CannedIO`], recording what the VMM would have read at
    /// load time: the directory and the bytes of both artifacts in it.
    struct LoadProbe {
        inner: CannedIO,
        loaded: std::cell::RefCell<Option<Loaded>>,
    }

    /// The directory a load read from, and the vmstate and memory bytes in it.
    type Loaded = (PathBuf, Vec<u8>, Vec<u8>);

    impl LoadProbe {
        fn new() -> Self {
            Self {
                inner: canned(),
                loaded: std::cell::RefCell::new(None),
            }
        }
    }

    impl SnapshotIO for LoadProbe {
        fn runtime_artifacts(&self) -> Result<mvm_vmm::runtime_artifacts::RuntimeArtifacts> {
            self.inner.runtime_artifacts()
        }

        fn create_snapshot(&self, dir: &Path) -> Result<()> {
            self.inner.create_snapshot(dir)
        }
        fn load_snapshot_paused(&self, dir: &Path) -> Result<()> {
            *self.loaded.borrow_mut() = Some((
                dir.to_path_buf(),
                std::fs::read(dir.join(VMSTATE_FILENAME))?,
                std::fs::read(dir.join(MEM_FILENAME))?,
            ));
            self.inner.load_snapshot_paused(dir)
        }
        fn load_snapshot_for_fork_paused(&self, dir: &Path) -> Result<()> {
            self.inner.load_snapshot_for_fork_paused(dir)
        }
        fn restored_network_interface_count(&self) -> Result<usize> {
            self.inner.restored_network_interface_count()
        }
        fn resume(&self) -> Result<()> {
            self.inner.resume()
        }
        fn teardown_paused(&self) -> Result<()> {
            self.inner.teardown_paused()
        }
    }

    /// No `.restore-*` staging directory is left beside the sealed snapshot.
    fn staging_dirs(vm: &str) -> Vec<PathBuf> {
        let parent = snapshot_dir(vm).parent().unwrap().to_path_buf();
        std::fs::read_dir(parent)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(RESTORE_STAGING_PREFIX))
            })
            .collect()
    }

    #[test]
    fn verify_and_resume_round_trips_encrypted_snapshot() {
        let mut g = DataDirGuard::new();
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, TEST_DEK_HEX);
        let sealed = seal_under_host_key("vm-rt", &canned()).unwrap();
        let probe = LoadProbe::new();
        let verified = verify_and_resume("vm-rt", &probe).unwrap();
        assert_eq!(verified, sealed);
        // The VMM read plaintext, from a private staging directory rather
        // than the sealed one.
        let (load_dir, vmstate, mem) = probe.loaded.borrow().clone().expect("loaded");
        assert_eq!(vmstate, b"vmstate-bytes");
        assert_eq!(mem, b"memory-image");
        assert_ne!(load_dir, snapshot_dir("vm-rt"));
    }

    /// The sealed ciphertext is never modified, so a resume that is refused
    /// or torn down can be retried and verifies again; and no decrypted
    /// artifact is left on disk after either resume.
    #[test]
    fn an_encrypted_snapshot_resumes_again_and_leaves_no_plaintext() {
        let mut g = DataDirGuard::new();
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, TEST_DEK_HEX);
        let sealed = seal_under_host_key("vm-again", &canned()).unwrap();
        let dir = snapshot_dir("vm-again");
        let ciphertext = std::fs::read(dir.join(MEM_FILENAME)).unwrap();

        verify_and_resume("vm-again", &canned()).expect("first resume");
        assert_eq!(
            std::fs::read(dir.join(MEM_FILENAME)).unwrap(),
            ciphertext,
            "the sealed file is untouched"
        );
        assert!(staging_dirs("vm-again").is_empty(), "no plaintext left");

        let again = verify_and_resume("vm-again", &canned()).expect("the retry verifies again");
        assert_eq!(again, sealed);
        assert!(staging_dirs("vm-again").is_empty(), "no plaintext left");
    }

    /// A load that fails still removes the decrypted staging copies.
    #[test]
    fn a_failed_load_leaves_no_plaintext() {
        let mut g = DataDirGuard::new();
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, TEST_DEK_HEX);
        seal_under_host_key("vm-fail", &canned()).unwrap();
        let refusing = canned().with_network_interfaces(1);
        verify_and_resume("vm-fail", &refusing).expect_err("the device-model guard refuses");
        assert!(staging_dirs("vm-fail").is_empty(), "no plaintext left");
        verify_and_resume("vm-fail", &canned()).expect("still verifies");
    }

    /// Loads through [`CannedIO`] and interrupts the process mid-load, as
    /// Ctrl-C would: the cleanups the SIGINT handler runs are run while the
    /// staging directory exists.
    struct InterruptedLoad(CannedIO);

    impl SnapshotIO for InterruptedLoad {
        fn runtime_artifacts(&self) -> Result<mvm_vmm::runtime_artifacts::RuntimeArtifacts> {
            self.0.runtime_artifacts()
        }

        fn create_snapshot(&self, dir: &Path) -> Result<()> {
            self.0.create_snapshot(dir)
        }
        fn load_snapshot_paused(&self, dir: &Path) -> Result<()> {
            assert!(dir.exists(), "the staging directory exists during the load");
            crate::interrupt_cleanup::run_all();
            assert!(!dir.exists(), "the interrupt removed the decrypted copies");
            bail!("interrupted")
        }
        fn load_snapshot_for_fork_paused(&self, dir: &Path) -> Result<()> {
            self.0.load_snapshot_for_fork_paused(dir)
        }
        fn restored_network_interface_count(&self) -> Result<usize> {
            self.0.restored_network_interface_count()
        }
        fn resume(&self) -> Result<()> {
            self.0.resume()
        }
        fn teardown_paused(&self) -> Result<()> {
            self.0.teardown_paused()
        }
    }

    /// An interrupt exits without destructors, so it must remove the staging
    /// directory itself.
    #[test]
    fn an_interrupt_mid_load_removes_the_plaintext() {
        let mut g = DataDirGuard::new();
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, TEST_DEK_HEX);
        seal_under_host_key("vm-int", &canned()).unwrap();
        verify_and_resume("vm-int", &InterruptedLoad(canned())).expect_err("interrupted");
        assert!(staging_dirs("vm-int").is_empty(), "no plaintext left");
    }

    /// An interrupt during decryption must find the plaintext already
    /// registered for removal.
    #[test]
    fn an_interrupt_mid_decryption_removes_the_plaintext() {
        let mut g = DataDirGuard::new();
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, TEST_DEK_HEX);
        seal_under_host_key("vm-dec", &canned()).unwrap();
        let staged = stage_artifacts_with(&snapshot_dir("vm-dec"), &|copy, _| {
            std::fs::write(copy.with_extension("dec.tmp"), b"guest memory")?;
            crate::interrupt_cleanup::run_all();
            assert!(staging_dirs("vm-dec").is_empty(), "no plaintext left");
            bail!("the process would have exited")
        });
        assert!(staged.is_err());
    }

    /// A resume that owns its cancellation stops between artifacts, drops the
    /// staging itself and never loads.
    #[test]
    fn a_cancellation_mid_decryption_stops_there_and_loads_nothing() {
        let mut g = DataDirGuard::new();
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, TEST_DEK_HEX);
        seal_under_host_key("vm-cancel", &canned()).unwrap();
        let _owner = mvm_core::util::cancel::own();
        let interrupt = mvm_core::util::cancel::requester();
        let decrypted = std::cell::Cell::new(0);
        let staged = stage_artifacts_with(&snapshot_dir("vm-cancel"), &|_, _| {
            decrypted.set(decrypted.get() + 1);
            interrupt(2);
            Ok(())
        });
        assert!(staged.is_err());
        assert_eq!(decrypted.get(), 1, "nothing more is decrypted");
        assert!(staging_dirs("vm-cancel").is_empty(), "no plaintext left");
        let io = canned();
        verify_and_resume("vm-cancel", &io).expect_err("cancelled");
        assert!(io.calls().is_empty(), "{:?}", io.calls());
    }

    /// Abandoned staging is removed on every restore, not only on one that
    /// decrypts: a restore with no tenant key still cleans up after an
    /// earlier, keyed one.
    #[test]
    fn an_unencrypted_restore_still_removes_abandoned_staging() {
        let mut g = DataDirGuard::new();
        g.env.remove(SNAPSHOT_TENANT_KEY_ENV);
        seal_legacy_plaintext("vm-plain-stale");
        let parent = snapshot_dir("vm-plain-stale")
            .parent()
            .unwrap()
            .to_path_buf();
        let abandoned = parent.join(format!("{RESTORE_STAGING_PREFIX}{}-x", i32::MAX));
        std::fs::create_dir(&abandoned).unwrap();
        verify_and_resume("vm-plain-stale", &canned()).expect("resumed");
        assert!(!abandoned.exists());
    }

    /// A staging directory abandoned by a process that died mid-restore is
    /// removed by the next restore; one owned by a live process is not.
    #[test]
    fn an_abandoned_staging_directory_is_removed() {
        let mut g = DataDirGuard::new();
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, TEST_DEK_HEX);
        seal_under_host_key("vm-stale", &canned()).unwrap();
        let parent = snapshot_dir("vm-stale").parent().unwrap().to_path_buf();
        // No process has this pid: it is above the kernel's pid limit.
        let abandoned = parent.join(format!("{RESTORE_STAGING_PREFIX}{}-x", i32::MAX));
        // This test's own process is alive for the whole test.
        let live = parent.join(format!("{RESTORE_STAGING_PREFIX}{}-x", std::process::id()));
        std::fs::create_dir(&abandoned).unwrap();
        std::fs::create_dir(&live).unwrap();
        verify_and_resume("vm-stale", &canned()).expect("resumed");
        assert!(!abandoned.exists(), "the abandoned plaintext is removed");
        assert!(live.exists(), "a live owner's staging is left alone");
    }

    /// What a capture saw: the directory it wrote into and that directory's
    /// mode at the moment the VMM wrote. Optionally fails after writing its
    /// plaintext, as a VMM that dies mid-snapshot does.
    struct CaptureProbe {
        inner: CannedIO,
        fail_after_write: bool,
        seen: std::cell::RefCell<Option<(PathBuf, u32)>>,
    }

    impl CaptureProbe {
        fn new(fail_after_write: bool) -> Self {
            Self {
                inner: CannedIO::new(b"next-vmstate".to_vec(), b"next-memory".to_vec()),
                fail_after_write,
                seen: std::cell::RefCell::new(None),
            }
        }
    }

    impl SnapshotIO for CaptureProbe {
        fn runtime_artifacts(&self) -> Result<mvm_vmm::runtime_artifacts::RuntimeArtifacts> {
            self.inner.runtime_artifacts()
        }

        fn create_snapshot(&self, dir: &Path) -> Result<()> {
            let mode = std::fs::metadata(dir)?.permissions().mode() & 0o777;
            *self.seen.borrow_mut() = Some((dir.to_path_buf(), mode));
            self.inner.create_snapshot(dir)?;
            if self.fail_after_write {
                bail!("PUT /snapshot/create: connection reset");
            }
            Ok(())
        }
        fn load_snapshot_paused(&self, dir: &Path) -> Result<()> {
            self.inner.load_snapshot_paused(dir)
        }
        fn load_snapshot_for_fork_paused(&self, dir: &Path) -> Result<()> {
            self.inner.load_snapshot_for_fork_paused(dir)
        }
        fn restored_network_interface_count(&self) -> Result<usize> {
            self.inner.restored_network_interface_count()
        }
        fn resume(&self) -> Result<()> {
            self.inner.resume()
        }
        fn teardown_paused(&self) -> Result<()> {
            self.inner.teardown_paused()
        }
    }

    /// Entries of the instance directory other than the published snapshot
    /// and the lifecycle lock.
    fn leftovers(vm: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(instance_dir(vm))
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name != "snapshot" && name != "resume")
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_capture_writes_only_into_private_staging_it_then_publishes() {
        let _g = DataDirGuard::new();
        let probe = CaptureProbe::new(false);
        seal_under_host_key("vm-stage", &probe).unwrap();
        let (written, mode) = probe.seen.borrow().clone().expect("captured");
        assert_eq!(mode, 0o700, "staging is private before the VMM writes");
        assert_ne!(
            written,
            snapshot_dir("vm-stage"),
            "never into the published dir"
        );
        assert_eq!(written.parent(), Some(instance_dir("vm-stage").as_path()));
        assert!(
            !written.exists(),
            "the staging became the published snapshot"
        );
        assert!(
            leftovers("vm-stage").is_empty(),
            "{:?}",
            leftovers("vm-stage")
        );
        verify_and_resume("vm-stage", &canned()).expect("the published snapshot resumes");
    }

    #[test]
    fn capture_staging_is_private_under_a_permissive_umask() {
        let _g = DataDirGuard::new();
        // SAFETY: umask only swaps the process-wide mask and touches no memory; nextest runs each
        //         test in its own process.
        let previous = unsafe { libc::umask(0) };
        let probe = CaptureProbe::new(false);
        let sealed = seal_under_host_key("vm-umask", &probe);
        // SAFETY: restores the mask saved above; no memory is touched.
        unsafe { libc::umask(previous) };
        sealed.unwrap();
        assert_eq!(probe.seen.borrow().as_ref().unwrap().1, 0o700);
        let dir = snapshot_dir("vm-umask");
        for name in [VMSTATE_FILENAME, MEM_FILENAME, SIDECAR_FILENAME] {
            let mode = std::fs::metadata(dir.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name}");
        }
    }

    #[test]
    fn a_failed_capture_keeps_the_previous_snapshot_and_removes_its_plaintext() {
        let _g = DataDirGuard::new();
        let first = seal_under_host_key("vm-fail", &canned()).unwrap();
        let before = std::fs::read(snapshot_dir("vm-fail").join(MEM_FILENAME)).unwrap();

        let probe = CaptureProbe::new(true);
        let err = seal_under_host_key("vm-fail", &probe).unwrap_err();
        assert!(format!("{err:#}").contains("connection reset"), "{err:#}");

        assert!(
            leftovers("vm-fail").is_empty(),
            "{:?}",
            leftovers("vm-fail")
        );
        let after = std::fs::read(snapshot_dir("vm-fail").join(MEM_FILENAME)).unwrap();
        assert_eq!(after, before, "the published snapshot is untouched");
        let resumed = verify_and_resume("vm-fail", &canned()).expect("still resumes");
        assert_eq!(resumed, first, "same generation and epoch");
        // The next good pause numbers after the published one, not the failure.
        assert_eq!(seal_under_host_key("vm-fail", &canned()).unwrap().epoch, 2);
    }

    #[test]
    fn a_pause_interrupted_between_renames_is_rolled_back_on_resume() {
        let _g = DataDirGuard::new();
        let sealed = seal_under_host_key("vm-torn", &canned()).unwrap();
        let dir = snapshot_dir("vm-torn");
        // The state a pause leaves when it dies after setting the published
        // snapshot aside and before renaming its replacement into place.
        std::fs::rename(&dir, previous_generation(&dir)).unwrap();

        let resumed = verify_and_resume("vm-torn", &canned()).expect("recovered");
        assert_eq!(resumed, sealed);
        assert!(!previous_generation(&dir).exists());
    }

    #[test]
    fn recovery_restores_or_drops_the_previous_generation() {
        let _g = DataDirGuard::new();
        seal_under_host_key("vm-rec", &canned()).unwrap();
        let dir = snapshot_dir("vm-rec");
        assert_eq!(recover_publication(&dir).unwrap(), None, "nothing to do");

        std::fs::rename(&dir, previous_generation(&dir)).unwrap();
        assert_eq!(
            recover_publication(&dir).unwrap(),
            Some(PublicationRecovery::PreviousRestored)
        );
        assert!(dir.exists());

        // Published, but the replaced generation was never removed.
        std::fs::create_dir(previous_generation(&dir)).unwrap();
        assert_eq!(
            recover_publication(&dir).unwrap(),
            Some(PublicationRecovery::ReplacedRemoved)
        );
        assert!(dir.exists() && !previous_generation(&dir).exists());
    }

    #[test]
    fn abandoned_capture_staging_is_reclaimed_by_the_next_pause() {
        let _g = DataDirGuard::new();
        seal_under_host_key("vm-crash", &canned()).unwrap();
        let parent = instance_dir("vm-crash");
        // No process has this pid: it is above the kernel's pid limit.
        let abandoned = parent.join(format!("{CAPTURE_STAGING_PREFIX}{}-x", i32::MAX));
        std::fs::create_dir(&abandoned).unwrap();
        std::fs::write(abandoned.join(MEM_FILENAME), b"plaintext guest memory").unwrap();
        let live = parent.join(format!("{CAPTURE_STAGING_PREFIX}{}-x", std::process::id()));
        std::fs::create_dir(&live).unwrap();

        seal_under_host_key("vm-crash", &canned()).unwrap();
        assert!(!abandoned.exists(), "a dead capture's plaintext is removed");
        assert!(live.exists(), "a live owner's staging is left alone");
    }

    #[test]
    fn deleting_a_snapshot_also_drops_a_generation_set_aside() {
        let _g = DataDirGuard::new();
        seal_under_host_key("vm-del", &canned()).unwrap();
        let dir = snapshot_dir("vm-del");
        std::fs::rename(&dir, previous_generation(&dir)).unwrap();
        assert!(delete_instance_snapshot("vm-del").unwrap());
        assert_eq!(
            recover_publication(&dir).unwrap(),
            None,
            "nothing to resurrect"
        );
        assert!(!dir.exists());
    }

    #[test]
    fn verify_and_resume_rejects_encrypted_snapshot_with_wrong_key() {
        let mut g = DataDirGuard::new();
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, TEST_DEK_HEX);
        seal_under_host_key("vm-wk", &canned()).unwrap();
        // Swap to a different DEK and try to resume. HMAC verify
        // passes (it's keyed on the host HMAC key, not the DEK), so
        // we fail at the AEAD step.
        let wrong = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, wrong);
        let err = verify_and_resume("vm-wk", &canned()).unwrap_err();
        let s = err.to_string();
        assert!(
            s.contains("decrypting") || s.contains("authentication"),
            "want AEAD failure context, got: {s}"
        );
    }

    #[test]
    fn verify_and_resume_refuses_unencrypted_snapshot_when_key_configured() {
        let mut g = DataDirGuard::new();
        // A snapshot sealed unencrypted, before encryption was required.
        g.env.remove(SNAPSHOT_TENANT_KEY_ENV);
        seal_legacy_plaintext("vm-mix");

        // Now configure a key and try to resume. Refuse because the
        // snapshot was sealed before the DEK was
        // provisioned (downgrade vs v1 leftover indistinguishable
        // at this layer).
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, TEST_DEK_HEX);
        let err = verify_and_resume("vm-mix", &canned()).unwrap_err();
        let chained: String = err
            .chain()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(" | ");
        assert!(
            chained.contains("not encrypted") && chained.contains("snapshot key is configured"),
            "want unencrypted-with-key refusal, got: {chained}"
        );
    }

    #[test]
    fn verify_and_resume_v1_unencrypted_bypass_via_env() {
        // The escape for a snapshot sealed before encryption was required:
        // the operator opts in via MVM_ALLOW_UNENCRYPTED_SNAPSHOT=1 to resume
        // a legacy unencrypted snapshot under a key-configured tenant.
        let mut g = DataDirGuard::new();
        g.env.remove(SNAPSHOT_TENANT_KEY_ENV);
        seal_legacy_plaintext("vm-mig");

        g.env.set(SNAPSHOT_TENANT_KEY_ENV, TEST_DEK_HEX);
        g.env.set(ALLOW_UNENCRYPTED_ENV, "1");
        let result = verify_and_resume("vm-mig", &canned());
        assert!(
            result.is_ok(),
            "migration escape should let unencrypted v1 snapshot resume; got {:?}",
            result.err()
        );
    }

    #[test]
    fn verify_and_resume_refuses_encrypted_snapshot_when_key_missing() {
        let mut g = DataDirGuard::new();
        g.env.set(SNAPSHOT_TENANT_KEY_ENV, TEST_DEK_HEX);
        seal_under_host_key("vm-lost", &canned()).unwrap();
        // Operator lost the key. Resume must refuse rather than
        // silently produce gibberish.
        g.env.remove(SNAPSHOT_TENANT_KEY_ENV);
        let err = verify_and_resume("vm-lost", &canned()).unwrap_err();
        let chained: String = err
            .chain()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(" | ");
        assert!(
            chained.contains("encrypted") && chained.contains("no snapshot key is configured"),
            "want missing-DEK refusal, got: {chained}"
        );
    }

    // ──────────────────────────────────────────────────────────────
    // Live warm-restore timing harness
    //
    // Boots a real Firecracker VM against a real KVM host, snapshots it, and
    // times `guarded_load_resume` — the warm-restore path this module owns —
    // so the reported number measures the actual restore code instead of a
    // full CLI boot chase. The restored-device-model refusal is covered by
    // synthetic snapshot tests without attaching a network device. This
    // harness is `#[ignore]`d and gated on
    // `MVM_LIVE_KERNEL`/`MVM_LIVE_ROOTFS` + `/dev/kvm`: unset or absent, the
    // test prints a skip note and returns — a clean no-op everywhere except a
    // KVM host with the env wired up (the controller runs these, not CI).
    // ──────────────────────────────────────────────────────────────

    /// Kernel + rootfs paths for the live warm-restore tests, read from
    /// `MVM_LIVE_KERNEL`/`MVM_LIVE_ROOTFS`.
    struct LiveImages {
        kernel: PathBuf,
        rootfs: PathBuf,
    }

    /// Env gate for the live warm-restore tests: both path env vars set AND
    /// `/dev/kvm` present. Prints a skip note and returns `None` otherwise, so
    /// an accidental `--ignored` run on a non-KVM host is a clean pass rather
    /// than a failure.
    fn live_images() -> Option<LiveImages> {
        let kernel = std::env::var("MVM_LIVE_KERNEL").ok();
        let rootfs = std::env::var("MVM_LIVE_ROOTFS").ok();
        if kernel.is_none() || rootfs.is_none() || !Path::new("/dev/kvm").exists() {
            eprintln!(
                "skip: live warm-restore test needs MVM_LIVE_KERNEL + MVM_LIVE_ROOTFS + \
                 /dev/kvm — not present here"
            );
            return None;
        }
        Some(LiveImages {
            kernel: PathBuf::from(kernel.expect("checked above")),
            rootfs: PathBuf::from(rootfs.expect("checked above")),
        })
    }

    /// Boot the SOURCE Firecracker VM the live warm-restore tests snapshot:
    /// the API sequence validated live (boot-source, drive, InstanceStart).
    /// Sleeps ~1s after InstanceStart for the instance to come up.
    ///
    /// Deliberately no vsock device: a restored VMM must re-bind a vsock
    /// device's recorded host-side UDS path, and remapping that path is the
    /// production fork-restore path's job (a mount-namespace remap), not
    /// this timing/guard harness's — the memory-load/resume cost this test
    /// measures doesn't depend on vsock being present.
    fn boot_live_source_vm(images: &LiveImages, src_dir: &Path, rootfs_copy: &Path) -> Result<()> {
        let src_sock = src_dir.join("fc.socket");
        crate::microvm::start_vm_firecracker(
            &src_dir.to_string_lossy(),
            &src_sock.to_string_lossy(),
        )?;
        let sock = src_sock.to_string_lossy();

        crate::microvm::api_put_socket(
            &sock,
            "/boot-source",
            &crate::microvm::boot_source_body(
                &images.kernel.to_string_lossy(),
                "console=ttyS0 pci=off",
                None,
            ),
        )?;
        crate::microvm::api_put_socket(
            &sock,
            "/drives/blk0",
            &crate::microvm::FcDrive {
                drive_id: "blk0",
                path_on_host: &rootfs_copy.to_string_lossy(),
                is_root_device: true,
                is_read_only: false,
                discard: false,
            }
            .body(),
        )?;
        crate::microvm::api_put_socket(&sock, "/actions", r#"{"action_type":"InstanceStart"}"#)?;
        std::thread::sleep(std::time::Duration::from_secs(1));
        Ok(())
    }

    /// Best-effort: kill the Firecracker process in `vm_dir` (by its
    /// `fc.pid` file) so a live test doesn't leave a paused VMM running.
    /// Mirrors `FirecrackerIO::teardown_paused`.
    fn kill_live_vm(vm_dir: &Path) {
        let pid_file = vm_dir.join("fc.pid");
        if !pid_file.exists() {
            return;
        }
        let pid_file_str = pid_file.to_string_lossy();
        let q_pid = shell_quote(&pid_file_str);
        let _ = run_in_vm(&format!("kill -9 \"$(cat {q_pid})\" 2>/dev/null; sleep 1"));
    }

    #[test]
    #[ignore = "live: needs /dev/kvm + MVM_LIVE_KERNEL/ROOTFS"]
    fn warm_restore_latency_live() {
        let Some(images) = live_images() else {
            return;
        };

        let base = std::env::temp_dir().join(format!("mvm-warmtest-{}", std::process::id()));
        let src_dir = base.join("src");
        let dest_dir = base.join("dest");
        let snap_dir = base.join("snap");
        std::fs::create_dir_all(&src_dir).expect("create src dir");
        std::fs::create_dir_all(&dest_dir).expect("create dest dir");
        std::fs::create_dir_all(&snap_dir).expect("create snap dir");

        let rootfs_copy = src_dir.join("rootfs.ext4");
        std::fs::copy(&images.rootfs, &rootfs_copy).expect("copy rootfs into writable src dir");

        boot_live_source_vm(&images, &src_dir, &rootfs_copy).expect("boot source FC VM");

        let src_sock = src_dir.join("fc.socket");
        FirecrackerIO::new(src_sock)
            .create_snapshot(&snap_dir)
            .expect("create_snapshot on source VM");
        assert!(
            snap_dir.join(VMSTATE_FILENAME).exists(),
            "vmstate.bin must exist after snapshot"
        );
        assert!(
            snap_dir.join(MEM_FILENAME).exists(),
            "mem.bin must exist after snapshot"
        );

        kill_live_vm(&src_dir);

        // Time the warm restore — this is the number this test exists to produce.
        let dest_io = FirecrackerIO::new(dest_dir.join("fc.socket"));
        let t = std::time::Instant::now();
        guarded_load_resume(&dest_io, &snap_dir).expect("warm restore must resume");
        let ms = t.elapsed().as_millis();
        println!("WARM_RESTORE_MS={ms}");

        kill_live_vm(&dest_dir);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Live end-to-end measurement of the Firecracker warm-pool claim path
    /// captured through `FcDriver`. That rootfs is not available on this box,
    /// so this harness instead measures the load-bearing half of the claim:
    /// fresh Firecracker + snapshot load + resume from a pre-captured snapshot
    /// staged in a child directory. That is the same restore hot path the fork
    /// path uses once the checkpoint has been staged, and it is the number that
    /// bounds how fast a pooled claim can be.
    #[test]
    #[ignore = "live: needs /dev/kvm + MVM_LIVE_KERNEL/ROOTFS"]
    fn warm_pool_claim_latency_live() {
        let Some(images) = live_images() else {
            return;
        };
        let _guard = DataDirGuard::new();

        let pid = std::process::id();
        let parent_id = format!("mvm-warmclaim-parent-{pid}");
        let child_id = format!("mvm-warmclaim-child-{pid}");
        let parent_dir: std::path::PathBuf = crate::microvm::resolve_running_vm_dir(&parent_id)
            .expect("resolve parent VM dir")
            .into();
        let child_dir: std::path::PathBuf = crate::microvm::resolve_running_vm_dir(&child_id)
            .expect("resolve child VM dir")
            .into();
        std::fs::create_dir_all(&parent_dir).expect("create parent dir");
        std::fs::create_dir_all(&child_dir).expect("create child dir");

        // Boot the parent VM with the standard helper path (no agent wait).
        let parent_sock = parent_dir.join("fc.socket");
        crate::microvm::start_vm_firecracker(
            &parent_dir.to_string_lossy(),
            &parent_sock.to_string_lossy(),
        )
        .expect("start source FC VM");
        let sock = parent_sock.to_string_lossy();
        crate::microvm::api_put_socket(
            &sock,
            "/boot-source",
            &crate::microvm::boot_source_body(
                &images.kernel.to_string_lossy(),
                "console=ttyS0 pci=off",
                None,
            ),
        )
        .expect("configure boot source");
        crate::microvm::api_put_socket(
            &sock,
            "/drives/blk0",
            &crate::microvm::FcDrive {
                drive_id: "blk0",
                path_on_host: &images.rootfs.to_string_lossy(),
                is_root_device: true,
                is_read_only: false,
                discard: false,
            }
            .body(),
        )
        .expect("configure rootfs drive");
        crate::microvm::api_put_socket(&sock, "/actions", r#"{"action_type":"InstanceStart"}"#)
            .expect("start source VM");
        std::thread::sleep(std::time::Duration::from_secs(1));

        // Capture a full snapshot into the parent dir (the pool's asset).
        let src_io = FirecrackerIO::new(parent_sock);
        src_io
            .create_snapshot(&parent_dir)
            .expect("create snapshot on source VM");
        assert!(
            parent_dir.join(VMSTATE_FILENAME).exists(),
            "vmstate.bin must exist after snapshot"
        );
        assert!(
            parent_dir.join(MEM_FILENAME).exists(),
            "mem.bin must exist after snapshot"
        );

        // Stage the snapshot into the child dir before stopping the parent,
        // because `stop_vm` removes the parent's VM directory.
        for name in [VMSTATE_FILENAME, MEM_FILENAME] {
            let src = parent_dir.join(name);
            std::fs::copy(&src, child_dir.join(name))
                .unwrap_or_else(|e| panic!("copy {} to child dir: {}", src.display(), e));
        }
        crate::microvm::stop_vm(&parent_id).ok();

        // Time the warm-pool claim: fresh Firecracker + snapshot load + resume.
        let io = FirecrackerIO::new(child_dir.join("fc.socket"));
        let t = std::time::Instant::now();
        guarded_load_resume(&io, &child_dir).expect("warm claim restore must resume");
        let claim_ms = t.elapsed().as_millis();
        println!("WARM_POOL_CLAIM_MS={claim_ms}");

        crate::microvm::stop_vm(&child_id).ok();
        let _ = std::fs::remove_dir_all(&child_dir);
    }
}

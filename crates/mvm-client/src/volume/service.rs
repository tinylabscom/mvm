//! The object-safe volume service contract and its local implementation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use mvm_core::crypto::policy::validate_mount_path;
use mvm_core::naming::validate_vm_name;
use mvm_core::util::atomic_io::FileLock;
use mvm_runtime::image::RuntimeVolume;
use mvm_runtime::vm::volume_registry::{
    HostSnapshotSource, LocalVolumeEncryption, LocalVolumeEntry, LocalVolumeKind, LocalVolumeState,
    ResolvedVolumeSource, VolumeMountEntry, VolumeMountRegistry, VolumeMountSource,
};

use super::dto::{
    AccessMode, AttachmentRecord, AttachmentRequest, AttachmentSource, CreateBlockVolumeRequest,
    EncryptionState, HostSnapshotRecord, LaunchLeaseRequest, ReleaseOutcome, UnlockPolicy,
    VolumeRecord, VolumeSourceKind,
};
use super::lease::{self, AttachmentLeaseCatalog, AttachmentLeaseRecord, LaunchLease, LeaseIntent};
use super::lifecycle;
use super::ownership::{self, CreatedRegistration};

/// Verifies that a host path lives on encrypted backing storage.
///
/// Consulted wherever plaintext sits on the host: an unlocked managed volume
/// (sealed while locked, plaintext from unlock until the next lock) and an
/// ad-hoc source directory being snapshotted. The service layers the audited
/// development override over this probe's refusal. The check is diagnostic
/// work (platform tooling like `diskutil` / `lsblk`), so the composition root
/// injects it; [`LocalVolumeService::with_system_host_encryption_probe`] binds
/// the shared detector.
pub trait HostEncryptionProbe: Send + Sync {
    /// Return `Ok(())` only when `path` is confirmed to live on encrypted
    /// backing storage; unknown must fail closed.
    fn require_encrypted(&self, path: &Path) -> Result<()>;
}

/// Fail-closed default probe: verifies nothing. A service built on it can
/// still list, recover, lock, and release, but creating, unlocking,
/// attaching, or launching a managed volume needs a real probe (or the
/// development override).
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllHostEncryptionProbe;

impl HostEncryptionProbe for DenyAllHostEncryptionProbe {
    fn require_encrypted(&self, path: &Path) -> Result<()> {
        bail!(
            "cannot verify encrypted host backing for {}: this consumer has no host \
             encryption probe; build the volume service with the system probe",
            path.display()
        )
    }
}

struct FnProbe<F>(F);

impl<F> HostEncryptionProbe for FnProbe<F>
where
    F: Fn(&Path) -> Result<()> + Send + Sync,
{
    fn require_encrypted(&self, path: &Path) -> Result<()> {
        (self.0)(path)
    }
}

/// Wrap a closure as a [`HostEncryptionProbe`].
pub fn probe_from_fn<F>(probe: F) -> Box<dyn HostEncryptionProbe>
where
    F: Fn(&Path) -> Result<()> + Send + Sync + 'static,
{
    Box::new(FnProbe(probe))
}

/// The resolved, leased volume set for one launch.
///
/// Holds the exclusive attachment leases; drop it uncommitted (failed
/// launch, error unwind) and the leases roll back — re-sealing any volume the
/// service unlocked just in time — with nothing leaked. Call
/// [`LaunchPreparation::commit`] only after the backend start succeeds.
#[derive(Debug)]
pub struct LaunchPreparation {
    /// The merged launch volume list: explicit volumes plus every resolved
    /// registered attachment, in admission order.
    pub volumes: Vec<RuntimeVolume>,
    /// Registered host-directory snapshot images whose guest-visible contents
    /// must pass the instruction gate before launch.
    pub instruction_images: Vec<PathBuf>,
    /// Original materialization custody, separate from catalog attachment leases.
    #[cfg(unix)]
    pub writable_images: mvm_vmm::driver::prepared_disks::WritableVolumeImages,
    lease: LaunchLease,
}

impl LaunchPreparation {
    /// Persist the leases beyond this guard: the launch succeeded, and the
    /// owner's stop path releases them later.
    pub fn commit(&mut self) {
        self.lease.commit();
    }

    /// Catalog keys of the leases this launch took.
    pub fn lease_keys(&self) -> &[String] {
        self.lease.keys()
    }

    /// Move original image custody out for the one actual backend start.
    #[cfg(unix)]
    pub fn take_writable_images(
        &mut self,
    ) -> mvm_vmm::driver::prepared_disks::WritableVolumeImages {
        std::mem::take(&mut self.writable_images)
    }
}

/// Object-safe contract for the local encrypted-volume lifecycle.
///
/// Composes creation, unlock/lock, typed attachment preparation, exclusive
/// attachment leases, and metadata reporting behind one seam so every local
/// presentation surface shares a single policy and cleanup implementation.
/// All refusal paths fail closed before any VM boots: missing, locked,
/// changed, unencrypted, tampered, cross-scope, and unsupported attachments
/// are rejected during resolution.
pub trait VolumeService: Send + Sync {
    /// Drive any interrupted lifecycle transition back to a terminal state.
    /// Idempotent; every other operation also runs this first.
    fn recover(&self) -> Result<()>;

    /// List every managed local volume, without key material.
    fn list_volumes(&self) -> Result<Vec<VolumeRecord>>;

    /// Describe one managed local volume.
    fn describe_volume(&self, name: &str) -> Result<VolumeRecord>;

    /// Create a managed encrypted block volume (registered locked).
    fn create_block_volume(&self, request: &CreateBlockVolumeRequest) -> Result<VolumeRecord>;

    /// Decrypt a managed volume into its private attachment artifact.
    fn unlock_volume(&self, name: &str) -> Result<VolumeRecord>;

    /// Seal a managed volume and remove its plaintext attachment artifact.
    fn lock_volume(&self, name: &str) -> Result<VolumeRecord>;

    /// Register a typed attachment of a managed volume for an owner VM.
    fn prepare_attachment(&self, request: &AttachmentRequest) -> Result<AttachmentRecord>;

    /// Remove a registered attachment.
    fn detach(&self, owner: &str, guest_path: &str) -> Result<AttachmentRecord>;

    /// List an owner's registered attachments.
    fn list_attachments(&self, owner: &str) -> Result<Vec<AttachmentRecord>>;

    /// Resolve an owner's registered attachments against the catalog, apply
    /// the access-mode profile gate, optionally unlock just in time, and take
    /// exclusive block-attachment leases.
    fn acquire_launch_lease(&self, request: &LaunchLeaseRequest) -> Result<LaunchPreparation>;

    /// Release every lease `owner` holds and re-seal any just-in-time
    /// unlocked volume. Idempotent and safe after a crash.
    fn release_owner_leases(&self, owner: &str) -> Result<ReleaseOutcome>;

    /// Destroy a managed volume: plaintext, ciphertext, wrapped key, and
    /// catalog entry. Refused while any machine attaches, leases, or declares
    /// it, while it has snapshots, or when any of that cannot be read.
    fn delete_volume(&self, name: &str) -> Result<()>;
}

/// Local implementation composing the volume catalog, encryption lifecycle,
/// per-VM mount registry, lease catalog, and launch-time admission checks.
pub struct LocalVolumeService {
    probe: Box<dyn HostEncryptionProbe>,
}

impl std::fmt::Debug for LocalVolumeService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalVolumeService").finish_non_exhaustive()
    }
}

impl Default for LocalVolumeService {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalVolumeService {
    /// Service with the fail-closed host-encryption probe: metadata, recovery,
    /// sealing, and lease release work; anything that places plaintext on the
    /// host is refused.
    #[must_use]
    pub fn new() -> Self {
        Self {
            probe: Box::new(DenyAllHostEncryptionProbe),
        }
    }

    /// Service with a caller-supplied host-encryption probe.
    #[must_use]
    pub fn with_host_encryption_probe(probe: Box<dyn HostEncryptionProbe>) -> Self {
        Self { probe }
    }

    /// Service bound to the platform's real backing-storage detector, the one
    /// `mvmctl doctor` reports from. Unsupported or inconclusive detection
    /// still refuses.
    #[must_use]
    pub fn with_system_host_encryption_probe() -> Self {
        Self::with_host_encryption_probe(probe_from_fn(
            mvm_core::host_storage_encryption::require_host_path_encryption,
        ))
    }

    /// Run the host-encryption policy against a path.
    ///
    /// Exposed because snapshotting a directory into an image moves the
    /// materialization to the caller, and the *source* directory still has to
    /// satisfy the same at-rest policy it did when it was attached directly.
    /// Dropping that check silently would be a posture change hiding inside a
    /// refactor.
    pub fn require_host_encryption(&self, path: &Path) -> Result<()> {
        self.admit_host_storage(path)
    }

    /// The probe's verdict on a host directory snapshot, or the audited
    /// development override when the probe refuses.
    fn admit_host_storage(&self, path: &Path) -> Result<()> {
        self.probe.require_encrypted(path).or_else(|refusal| {
            mvm_core::host_storage_encryption::admit_unverified_storage(
                path,
                "host directory snapshot",
                refusal,
            )
        })
    }

    /// Register an already-materialized host-directory snapshot.
    ///
    /// A host *directory* cannot be served, so the caller snapshots it into an
    /// image and registers that block-image shape for launch.
    pub fn prepare_ad_hoc_snapshot_attachment(
        &self,
        request: &AttachmentRequest,
        source_dir: &Path,
        image: &Path,
        fingerprint: &str,
        size_mib: u32,
    ) -> Result<AttachmentRecord> {
        let _lock = lifecycle::acquire_volume_lifecycle_lock()?;
        lifecycle::recover_local_volume_catalog()?;
        lifecycle::validate_volume_name(request.volume.as_str())?;
        validate_snapshot_source(source_dir, fingerprint)?;
        validate_snapshot_image(image)?;
        register_attachment(
            request,
            image.to_string_lossy().into_owned(),
            LocalVolumeKind::BlockImage { size_mib },
            VolumeMountSource::AdHocHost,
            Some(HostSnapshotSource {
                source_path: source_dir.to_string_lossy().into_owned(),
                fingerprint: fingerprint.to_string(),
            }),
            &_lock,
        )
    }

    /// Point an existing ad-hoc snapshot registration at freshly selected
    /// image bytes and persist the source fingerprint that selected them.
    pub fn refresh_ad_hoc_snapshot_attachment(
        &self,
        owner: &str,
        guest_path: &str,
        image: &Path,
        fingerprint: &str,
        size_mib: u32,
    ) -> Result<AttachmentRecord> {
        validate_vm_name(owner).with_context(|| format!("invalid VM name: {owner:?}"))?;
        validate_snapshot_fingerprint(fingerprint)?;
        validate_snapshot_image(image)?;
        let canonical_guest = validate_mount_path(guest_path)
            .with_context(|| format!("registered guest path {guest_path:?} rejected"))?;
        let _lock = lifecycle::acquire_volume_lifecycle_lock()?;
        let mut registry = VolumeMountRegistry::load(owner)?;
        let entry = registry
            .mounts
            .get_mut(&canonical_guest)
            .with_context(|| format!("VM {owner:?} has no volume mount at {canonical_guest:?}"))?;
        if entry.source != VolumeMountSource::AdHocHost || entry.host_snapshot.is_none() {
            bail!(
                "volume {:?} at {:?} is not a refreshable host snapshot",
                entry.volume_name,
                entry.guest_path
            );
        }
        entry.host_path = image.to_string_lossy().into_owned();
        entry.kind = LocalVolumeKind::BlockImage { size_mib };
        entry
            .host_snapshot
            .as_mut()
            .expect("host snapshot presence checked above")
            .fingerprint = fingerprint.to_string();
        let refreshed = entry.clone();
        registry.save(owner)?;
        ownership::advance_epoch(owner, &_lock)?;
        Ok(attachment_record(owner, &refreshed))
    }

    /// Create an immutable encrypted snapshot of a locked managed volume.
    pub fn snapshot_volume(&self, name: &str, snapshot: &str) -> Result<()> {
        super::snapshot::create(name, snapshot)
    }

    /// Restore a locked managed volume from an immutable local snapshot.
    pub fn restore_volume(&self, name: &str, snapshot: &str) -> Result<()> {
        super::snapshot::restore(name, snapshot)
    }
}

impl VolumeService for LocalVolumeService {
    fn recover(&self) -> Result<()> {
        let _lock = lifecycle::acquire_volume_lifecycle_lock()?;
        lifecycle::recover_local_volume_catalog()?;
        Ok(())
    }

    fn list_volumes(&self) -> Result<Vec<VolumeRecord>> {
        let _lock = lifecycle::acquire_volume_lifecycle_lock()?;
        let catalog = lifecycle::recover_local_volume_catalog()?;
        let leases = AttachmentLeaseCatalog::load()?;
        catalog
            .iter()
            .map(|(_, entry)| volume_record(entry, &leases))
            .collect()
    }

    fn describe_volume(&self, name: &str) -> Result<VolumeRecord> {
        lifecycle::validate_volume_name(name)
            .with_context(|| format!("invalid volume name: {name:?}"))?;
        let _lock = lifecycle::acquire_volume_lifecycle_lock()?;
        let catalog = lifecycle::recover_local_volume_catalog()?;
        let entry = catalog
            .get(name)
            .with_context(|| format!("no managed local volume named {name:?}"))?;
        volume_record(entry, &AttachmentLeaseCatalog::load()?)
    }

    fn create_block_volume(&self, request: &CreateBlockVolumeRequest) -> Result<VolumeRecord> {
        lifecycle::validate_volume_name(request.name())
            .with_context(|| format!("invalid volume name: {:?}", request.name()))?;
        let _lock = lifecycle::acquire_volume_lifecycle_lock()?;
        lifecycle::recover_local_volume_catalog()?;
        let entry = lifecycle::create_mvm_managed(
            request.name(),
            request.root.as_deref(),
            request.capacity_mib,
            self.probe.as_ref(),
        )?;
        volume_record(&entry, &AttachmentLeaseCatalog::load()?)
    }

    fn unlock_volume(&self, name: &str) -> Result<VolumeRecord> {
        lifecycle::validate_volume_name(name)
            .with_context(|| format!("invalid volume name: {name:?}"))?;
        let _lock = lifecycle::acquire_volume_lifecycle_lock()?;
        let mut catalog = lifecycle::recover_local_volume_catalog()?;
        lifecycle::unlock_volume_locked(&mut catalog, name, self.probe.as_ref())?;
        let entry = catalog
            .get(name)
            .with_context(|| format!("volume {name:?} disappeared after unlock"))?;
        volume_record(entry, &AttachmentLeaseCatalog::load()?)
    }

    fn lock_volume(&self, name: &str) -> Result<VolumeRecord> {
        lifecycle::validate_volume_name(name)
            .with_context(|| format!("invalid volume name: {name:?}"))?;
        let _lock = lifecycle::acquire_volume_lifecycle_lock()?;
        let mut catalog = lifecycle::recover_local_volume_catalog()?;
        lifecycle::lock_volume_locked(&mut catalog, name)?;
        let entry = catalog
            .get(name)
            .with_context(|| format!("volume {name:?} disappeared after lock"))?;
        volume_record(entry, &AttachmentLeaseCatalog::load()?)
    }

    fn prepare_attachment(&self, request: &AttachmentRequest) -> Result<AttachmentRecord> {
        let lock = lifecycle::acquire_volume_lifecycle_lock()?;
        self.prepare_attachment_locked(request, &lock)
    }

    fn detach(&self, owner: &str, guest_path: &str) -> Result<AttachmentRecord> {
        let lock = lifecycle::acquire_volume_lifecycle_lock()?;
        detach_locked(owner, guest_path, &lock)
    }

    fn list_attachments(&self, owner: &str) -> Result<Vec<AttachmentRecord>> {
        validate_vm_name(owner).with_context(|| format!("invalid VM name: {owner:?}"))?;
        let registry = VolumeMountRegistry::load(owner)?;
        Ok(registry
            .iter()
            .map(|(_, entry)| attachment_record(owner, entry))
            .collect())
    }

    fn acquire_launch_lease(&self, request: &LaunchLeaseRequest) -> Result<LaunchPreparation> {
        // A launch with no volumes touches no shared state, so it must not
        // serialize with, or fail because of, every other launch on the host.
        if request.explicit.is_empty() && VolumeMountRegistry::load(&request.owner)?.is_empty() {
            return Ok(LaunchPreparation {
                volumes: Vec::new(),
                instruction_images: Vec::new(),
                #[cfg(unix)]
                writable_images: Vec::new(),
                lease: LaunchLease::acquire(&request.owner, Vec::new())?,
            });
        }
        let _lock = lifecycle::acquire_volume_lifecycle_lock()?;
        self.acquire_launch_lease_locked(request)
    }

    fn release_owner_leases(&self, owner: &str) -> Result<ReleaseOutcome> {
        // Only the owner's own launch adds its leases, so a read that finds
        // none means there is nothing to release and nothing to serialize on.
        if !lease::AttachmentLeaseCatalog::load()?
            .leases
            .values()
            .any(|lease| lease.vm_name == owner)
        {
            return Ok(ReleaseOutcome::default());
        }
        let _lock = lifecycle::acquire_volume_lifecycle_lock()?;
        lease::release_keys_for_owner(owner, None)
    }

    fn delete_volume(&self, name: &str) -> Result<()> {
        lifecycle::validate_volume_name(name)
            .with_context(|| format!("invalid volume name: {name:?}"))?;
        let _lock = lifecycle::acquire_volume_lifecycle_lock()?;
        let was_deleting = matches!(
            mvm_runtime::vm::volume_registry::LocalVolumeCatalog::load()?
                .get(name)
                .map(|entry| &entry.encryption),
            Some(LocalVolumeEncryption::MvmManaged(enc)) if enc.state == LocalVolumeState::Deleting
        );
        let mut catalog = lifecycle::recover_local_volume_catalog()?;
        // Recovery finished (and audited) the deletion this call asked for.
        if was_deleting && catalog.get(name).is_none() {
            return Ok(());
        }
        let entry = catalog
            .get(name)
            .with_context(|| format!("no managed local volume named {name:?}"))?
            .clone();
        // Before anything else reads the recorded paths.
        lifecycle::managed_artifacts(&entry)?;
        refuse_volume_in_use(&entry)?;
        lifecycle::delete_volume_locked(&mut catalog, name)
    }
}

/// Refuse to delete a volume anything still references: a lease, any owner's
/// attachment registry, a machine spec's declared volumes, or a snapshot.
/// Anything that cannot be read counts as a reference.
fn refuse_volume_in_use(entry: &LocalVolumeEntry) -> Result<()> {
    let name = entry.volume_name.as_str();
    let refused = || format!("refusing to delete volume {name:?}");
    lease::ensure_volume_not_attached(entry, "delete").with_context(refused)?;
    if let Some(lease) = AttachmentLeaseCatalog::load()
        .with_context(refused)?
        .leases
        .values()
        .find(|lease| lease.relock_volume.as_deref() == Some(name))
    {
        bail!(
            "cannot delete volume {name:?}: VM {:?} holds a launch lease on it",
            lease.vm_name
        );
    }
    for spec in mvm_runtime::machine::persist::list_machine_specs().with_context(refused)? {
        if spec
            .declared_volumes
            .iter()
            .any(|declared| declared == name)
        {
            bail!(
                "cannot delete volume {name:?}: machine {:?} declares it; remove the machine \
                 or the declaration first",
                spec.name
            );
        }
    }
    let instances = mvm_core::config::instances_root();
    let owners = match std::fs::read_dir(&instances) {
        Ok(owners) => owners.collect::<std::io::Result<Vec<_>>>(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
    .with_context(|| format!("listing {}", instances.display()))
    .with_context(refused)?;
    for owner in owners {
        let owner = owner
            .file_name()
            .into_string()
            .map_err(|raw| anyhow::anyhow!("instance directory {raw:?} is not UTF-8"))
            .with_context(refused)?;
        let registry = VolumeMountRegistry::load(&owner)
            .with_context(|| format!("reading the volume attachments of {owner:?}"))
            .with_context(refused)?;
        if let Some((guest, _)) = registry
            .iter()
            .find(|(_, mount)| mount.volume_name == name || mount.host_path == entry.host_path)
        {
            bail!("cannot delete volume {name:?}: machine {owner:?} attaches it at {guest:?}");
        }
    }
    let snapshots = super::snapshot::snapshot_volume_root(name);
    match std::fs::read_dir(&snapshots).map(|mut found| found.next().is_some()) {
        Ok(true) => bail!(
            "cannot delete volume {name:?}: it has snapshots under {}, which would keep its \
             data recoverable",
            snapshots.display()
        ),
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(error)
                .with_context(|| format!("listing {}", snapshots.display()))
                .with_context(refused);
        }
        _ => {}
    }
    Ok(())
}

impl LocalVolumeService {
    fn prepare_attachment_locked(
        &self,
        request: &AttachmentRequest,
        lock: &FileLock,
    ) -> Result<AttachmentRecord> {
        let catalog = lifecycle::recover_local_volume_catalog()?;
        let entry = catalog
            .get(request.volume.as_str())
            .with_context(|| {
                format!(
                    "no managed local volume named {:?}; create it before attaching",
                    request.volume.as_str()
                )
            })?
            .clone();
        if !entry.encrypted {
            bail!(
                "managed local volume {:?} is not marked encrypted",
                request.volume.as_str()
            );
        }
        if let LocalVolumeEncryption::MvmManaged(enc) = &entry.encryption
            && enc.state != LocalVolumeState::Unlocked
        {
            bail!(
                "managed local volume {:?} is locked; unlock it before attaching",
                request.volume.as_str()
            );
        }
        let host_path = Path::new(&entry.host_path);
        if !host_path.is_absolute() {
            bail!("host path must be absolute, got {:?}", entry.host_path);
        }
        if matches!(entry.encryption, LocalVolumeEncryption::MvmManaged(_)) && host_path.is_file() {
            lifecycle::admit_materialized_volume(host_path, self.probe.as_ref())
                .with_context(|| format!("attaching volume {:?}", request.volume.as_str()))?;
        }
        match &entry.kind {
            LocalVolumeKind::BlockImage { .. } if !host_path.is_file() => {
                bail!(
                    "managed block volume {:?} is not an existing file",
                    entry.host_path
                )
            }
            LocalVolumeKind::BlockImage { .. } => {
                ext4_view::Ext4::load_from_path(host_path).with_context(|| {
                    format!("managed block volume {:?} is not ext4", entry.host_path)
                })?;
            }
        }
        register_attachment(
            request,
            entry.host_path.clone(),
            entry.kind.clone(),
            VolumeMountSource::ManagedCatalog,
            None,
            lock,
        )
    }

    fn acquire_launch_lease_locked(
        &self,
        request: &LaunchLeaseRequest,
    ) -> Result<LaunchPreparation> {
        let registry = VolumeMountRegistry::load(&request.owner)?;
        if registry.is_empty() {
            enforce_profile_access(&request.explicit, request.profile)?;
            let intents = explicit_lease_intents(&request.owner, &request.explicit)?;
            lease::check_lease_conflicts(&intents)?;
            let lease = LaunchLease::acquire(&request.owner, intents)?;
            return Ok(LaunchPreparation {
                volumes: request.explicit.clone(),
                instruction_images: Vec::new(),
                #[cfg(unix)]
                writable_images: Vec::new(),
                lease,
            });
        }

        let mut catalog = lifecycle::recover_local_volume_catalog()?;

        // Just-in-time unlock: decrypt the locked managed volumes this launch
        // references (all of them, or only the listed ones), remembering them
        // so the final lease release re-seals them. Any later refusal in this
        // resolution re-seals immediately.
        //
        // The unlocks run inside the resolution, so a refusal on the second
        // volume (its storage, its key) also re-seals the first.
        let mut jit_unlocked: Vec<String> = Vec::new();
        let resolution = (|| -> Result<LaunchPreparation> {
            let unlock_all = request.unlock == UnlockPolicy::JustInTime;
            if unlock_all || !request.unlock_listed.is_empty() {
                for (_, mount) in registry.iter() {
                    if !unlock_all
                        && !request
                            .unlock_listed
                            .iter()
                            .any(|listed| listed.as_str() == mount.volume_name)
                    {
                        continue;
                    }
                    let Some(entry) = catalog.get(&mount.volume_name) else {
                        continue;
                    };
                    if let LocalVolumeEncryption::MvmManaged(enc) = &entry.encryption
                        && enc.state == LocalVolumeState::Locked
                    {
                        let name = entry.volume_name.clone();
                        lifecycle::unlock_volume_locked(&mut catalog, &name, self.probe.as_ref())
                            .with_context(|| format!("just-in-time unlock of volume {name:?}"))?;
                        jit_unlocked.push(name);
                    }
                }
            }

            let resolved = registry.resolve_for_launch(&catalog)?;

            let mut guest_paths = request
                .explicit
                .iter()
                .map(|volume| volume.guest.clone())
                .collect::<std::collections::BTreeSet<_>>();
            let mut volumes = request.explicit.clone();
            let mut instruction_images = Vec::new();
            volumes.reserve(resolved.len());
            let mut intents = explicit_lease_intents(&request.owner, &request.explicit)?;
            let relock_by_name: BTreeMap<&str, ()> = jit_unlocked
                .iter()
                .map(|name| (name.as_str(), ()))
                .collect();
            for attachment in &resolved {
                let guest = attachment.guest_path.as_str().to_string();
                if !guest_paths.insert(guest.clone()) {
                    bail!(
                        "duplicate guest mount path {guest:?} between explicit and registered \
                         volumes"
                    );
                }
                match attachment.source {
                    // Unlocked just now by this launch: its storage was
                    // admitted a moment ago, under the same lock.
                    ResolvedVolumeSource::MvmManaged
                        if relock_by_name.contains_key(attachment.volume_name.as_str()) => {}
                    // Unlocked earlier, possibly on storage or with a mode
                    // that has changed since: admit it again.
                    ResolvedVolumeSource::MvmManaged => lifecycle::admit_materialized_volume(
                        &attachment.host_path,
                        self.probe.as_ref(),
                    )
                    .with_context(|| {
                        format!(
                            "registered volume {:?} no longer satisfies the storage policy",
                            attachment.volume_name
                        )
                    })?,
                    ResolvedVolumeSource::HostBackedCatalog | ResolvedVolumeSource::AdHocHost => {
                        self.admit_host_storage(&attachment.host_path)
                            .with_context(|| {
                                format!(
                                    "registered volume {:?} no longer has encrypted host backing",
                                    attachment.volume_name
                                )
                            })?
                    }
                }
                let vm_volume = attachment.as_vm_volume();
                let mut runtime_volume = RuntimeVolume::from(&vm_volume);
                if registry
                    .mounts
                    .get(&guest)
                    .is_some_and(|entry| entry.host_snapshot.is_some())
                {
                    instruction_images.push(attachment.host_path.clone());
                    runtime_volume.materialized_image =
                        Some(attachment.host_path.display().to_string());
                }
                if matches!(attachment.kind, LocalVolumeKind::BlockImage { .. }) {
                    intents.push(LeaseIntent {
                        key: lease::lease_key(&attachment.host_path)?,
                        record: AttachmentLeaseRecord {
                            vm_name: request.owner.clone(),
                            volume_name: runtime_volume.guest.clone(),
                            read_only: runtime_volume.read_only,
                            acquired_at: mvm_core::util::time::utc_now(),
                            relock_volume: relock_by_name
                                .contains_key(attachment.volume_name.as_str())
                                .then(|| attachment.volume_name.as_str().to_string()),
                        },
                    });
                }
                volumes.push(runtime_volume);
            }
            enforce_profile_access(&volumes, request.profile)?;
            lease::check_lease_conflicts(&intents)?;
            let lease = LaunchLease::acquire(&request.owner, intents)?;
            Ok(LaunchPreparation {
                volumes,
                instruction_images,
                #[cfg(unix)]
                writable_images: Vec::new(),
                lease,
            })
        })();

        match resolution {
            Ok(prepared) => Ok(prepared),
            Err(error) => {
                // Leak-free refusal: re-seal everything unlocked just in time
                // before surfacing the refusal.
                for name in &jit_unlocked {
                    if let Err(relock_error) = lifecycle::relock_if_unlocked(&mut catalog, name) {
                        tracing::error!(
                            volume = %name,
                            error = %relock_error,
                            "failed to re-seal a just-in-time unlocked volume after a refused \
                             launch"
                        );
                    }
                }
                Err(error)
            }
        }
    }
}

/// Refuse any writable volume in the launch when the admitted profile does
/// not grant writable disk images.
fn enforce_profile_access(
    volumes: &[RuntimeVolume],
    profile: super::dto::AdmittedProfile,
) -> Result<()> {
    match volumes.iter().find(|volume| !volume.read_only) {
        Some(volume) => profile.require_read_write(&format!(
            "read-write attachment at guest path {:?}",
            volume.guest
        )),
        None => Ok(()),
    }
}

/// Lease intents for the caller-supplied explicit block-volume list.
fn explicit_lease_intents(owner: &str, explicit: &[RuntimeVolume]) -> Result<Vec<LeaseIntent>> {
    explicit
        .iter()
        .filter(|volume| volume.materialized_image.is_none())
        .map(|volume| {
            Ok(LeaseIntent {
                key: lease::lease_key(Path::new(&volume.host))?,
                record: AttachmentLeaseRecord {
                    vm_name: owner.to_string(),
                    volume_name: volume.guest.clone(),
                    read_only: volume.read_only,
                    acquired_at: mvm_core::util::time::utc_now(),
                    relock_volume: None,
                },
            })
        })
        .collect()
}

fn register_attachment(
    request: &AttachmentRequest,
    host_path: String,
    kind: LocalVolumeKind,
    source: VolumeMountSource,
    host_snapshot: Option<HostSnapshotSource>,
    lock: &FileLock,
) -> Result<AttachmentRecord> {
    // Same policy check the guest agent runs; canonicalizes the guest path.
    let canonical_guest = validate_mount_path(&request.guest_path)
        .with_context(|| format!("guest path {:?} rejected by policy", request.guest_path))?;
    let mut registry = VolumeMountRegistry::load(&request.owner)?;
    let entry = VolumeMountEntry {
        volume_name: request.volume.as_str().to_string(),
        host_path,
        guest_path: canonical_guest,
        read_only: request.access.is_read_only(),
        kind,
        attached_at: mvm_core::util::time::utc_now(),
        source,
        host_snapshot,
    };
    registry.add(entry.clone())?;
    registry.save(&request.owner)?;
    ownership::advance_epoch(&request.owner, lock)?;
    mvm_core::audit_emit!(VmVolumeAdd, vm: &request.owner, "volume={} host={} guest={} ro={}" ,
        entry.volume_name, entry.host_path, entry.guest_path, entry.read_only
    );
    Ok(attachment_record(&request.owner, &entry))
}

fn detach_locked(owner: &str, guest_path: &str, lock: &FileLock) -> Result<AttachmentRecord> {
    validate_vm_name(owner).with_context(|| format!("invalid VM name: {owner:?}"))?;
    let mut registry = VolumeMountRegistry::load(owner)?;
    let dropped = registry
        .remove(guest_path)
        .with_context(|| format!("VM {owner:?} has no volume mount at {guest_path:?}"))?;
    registry.save(owner)?;
    ownership::advance_epoch(owner, lock)?;
    mvm_core::audit_emit!(VmVolumeRemove, vm: owner, "volume={} guest={}" ,
        dropped.volume_name, dropped.guest_path
    );
    Ok(attachment_record(owner, &dropped))
}

/// Remove `owner`'s attachment registry file when it holds no attachment, so
/// a machine whose creation was rolled back leaves no registry behind. A
/// registry with entries (registrations made before the machine existed) is
/// kept.
pub fn remove_empty_attachment_registry(owner: &str) -> Result<()> {
    validate_vm_name(owner).with_context(|| format!("invalid VM name: {owner:?}"))?;
    let _lock = lifecycle::acquire_volume_lifecycle_lock()?;
    if !VolumeMountRegistry::load(owner)?.is_empty() {
        return Ok(());
    }
    let path = VolumeMountRegistry::path_for(owner);
    match std::fs::remove_file(&path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(error).with_context(|| format!("removing {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// What settling a transient attempt's receipt did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionRelease {
    /// Everything the attempt created is gone.
    Released,
    /// Cleanup could not prove the resources are still the attempt's own, so
    /// it left them in place.
    Retained(String),
}

impl LocalVolumeService {
    /// Register the volumes a transient attempt declared, all under one hold
    /// of the lifecycle lock, and record exactly the registrations it created
    /// in the attempt's receipt. A refusal part-way, or a receipt that cannot
    /// be written, unwinds the registrations made so far before returning.
    pub(crate) fn register_session_volumes(
        &self,
        owner: &str,
        requests: &[AttachmentRequest],
        root: &Path,
    ) -> Result<()> {
        let lock = lifecycle::acquire_volume_lifecycle_lock()?;
        let mut created = Vec::with_capacity(requests.len());
        let outcome = requests
            .iter()
            .try_for_each(|request| {
                let record = self.prepare_attachment_locked(request, &lock)?;
                created.push(CreatedRegistration {
                    volume: record.volume,
                    guest_path: record.guest_path,
                });
                Ok(())
            })
            .and_then(|()| {
                let epoch = ownership::read_epoch(owner)?;
                let registered = created.clone();
                ownership::update_receipt(root, owner, &lock, |receipt| {
                    receipt.epoch = epoch;
                    receipt.created = registered;
                })
            });
        if let Err(error) = outcome {
            for registration in created.iter().rev() {
                if let Err(unwind) = detach_locked(owner, &registration.guest_path, &lock) {
                    tracing::warn!(error = %unwind, machine = owner, "unwinding a refused volume batch failed");
                }
            }
            return Err(error);
        }
        Ok(())
    }

    /// Whether `owner` holds any registration or lease at all.
    fn holds_volume_resources(&self, owner: &str) -> Result<bool> {
        let registered = !VolumeMountRegistry::load(owner)?.is_empty();
        let leased = AttachmentLeaseCatalog::load()?
            .leases
            .values()
            .any(|lease| lease.vm_name == owner);
        Ok(registered || leased)
    }

    /// Release only the leases a transient attempt recorded. With no receipt
    /// there is no proof which leases are its own, so any lease the owner
    /// holds is left in place.
    pub(crate) fn release_session_leases(
        &self,
        owner: &str,
        root: &Path,
    ) -> Result<SessionRelease> {
        let _lock = lifecycle::acquire_volume_lifecycle_lock()?;
        match ownership::load_receipt(root, owner) {
            Ok(Some(receipt)) => {
                lease::release_keys_for_owner(owner, Some(&receipt.lease_keys))?;
                Ok(SessionRelease::Released)
            }
            Ok(None) if !self.holds_volume_resources(owner)? => Ok(SessionRelease::Released),
            Ok(None) => Ok(SessionRelease::Retained("no ownership receipt".into())),
            Err(error) => Ok(SessionRelease::Retained(format!(
                "ownership receipt unreadable: {error:#}"
            ))),
        }
    }

    /// Undo a transient attempt using its receipt, and only its receipt.
    ///
    /// A missing or unreadable receipt, or registrations changed since the
    /// attempt wrote it, retain everything: the resources may no longer be the
    /// attempt's own, and a wrong guess destroys someone else's data.
    pub(crate) fn release_session(&self, owner: &str, root: &Path) -> Result<SessionRelease> {
        let lock = lifecycle::acquire_volume_lifecycle_lock()?;
        let sidecar = crate::secret::refs::sidecar_path(root, owner)?;
        let receipt = match ownership::load_receipt(root, owner) {
            Ok(Some(receipt)) => receipt,
            Ok(None) => {
                let holds = self.holds_volume_resources(owner)? || sidecar.exists();
                return Ok(if holds {
                    SessionRelease::Retained("no ownership receipt".into())
                } else {
                    SessionRelease::Released
                });
            }
            Err(error) => {
                return Ok(SessionRelease::Retained(format!(
                    "ownership receipt unreadable: {error:#}"
                )));
            }
        };
        match receipt.matches_current_epoch(owner) {
            Ok(true) => {}
            Ok(false) => {
                return Ok(SessionRelease::Retained(
                    "volume registrations changed since launch".into(),
                ));
            }
            Err(error) => {
                return Ok(SessionRelease::Retained(format!(
                    "registration epoch unreadable: {error:#}"
                )));
            }
        }
        let current = ownership::file_digest(&sidecar)?;
        if current != receipt.secret_refs_sha256 {
            return Ok(SessionRelease::Retained(
                "secret references changed since launch".into(),
            ));
        }
        let registry = VolumeMountRegistry::load(owner)?;
        for registration in &receipt.created {
            if registry
                .mounts
                .get(&registration.guest_path)
                .is_some_and(|entry| entry.volume_name == registration.volume)
            {
                detach_locked(owner, &registration.guest_path, &lock)?;
            }
        }
        lease::release_keys_for_owner(owner, Some(&receipt.lease_keys))?;
        crate::secret::refs::clear_refs(root, owner)?;
        ownership::remove_receipt(root, owner, &lock)?;
        Ok(SessionRelease::Released)
    }
}

fn attachment_record(owner: &str, entry: &VolumeMountEntry) -> AttachmentRecord {
    AttachmentRecord {
        owner: owner.to_string(),
        volume: entry.volume_name.clone(),
        guest_path: entry.guest_path.clone(),
        access: AccessMode::from_read_only(entry.read_only),
        host_path: entry.host_path.clone(),
        source: match entry.source {
            VolumeMountSource::AdHocHost => AttachmentSource::AdHocHost,
            VolumeMountSource::ManagedCatalog | VolumeMountSource::Legacy => {
                AttachmentSource::ManagedCatalog
            }
        },
        host_snapshot: entry
            .host_snapshot
            .as_ref()
            .map(|snapshot| HostSnapshotRecord {
                source_path: snapshot.source_path.clone(),
                fingerprint: snapshot.fingerprint.clone(),
            }),
        attached_at: entry.attached_at.clone(),
    }
}

fn validate_snapshot_source(source_dir: &Path, fingerprint: &str) -> Result<()> {
    if !source_dir.is_absolute() {
        bail!(
            "snapshot source path must be absolute, got {}",
            source_dir.display()
        );
    }
    if !source_dir.is_dir() {
        bail!(
            "snapshot source path {} is not an existing directory",
            source_dir.display()
        );
    }
    validate_snapshot_fingerprint(fingerprint)
}

fn validate_snapshot_fingerprint(fingerprint: &str) -> Result<()> {
    if fingerprint.len() != 64 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("host snapshot fingerprint must be 64 hexadecimal characters");
    }
    Ok(())
}

fn validate_snapshot_image(image: &Path) -> Result<()> {
    if !image.is_absolute() {
        bail!("image path must be absolute, got {}", image.display());
    }
    let metadata = std::fs::symlink_metadata(image)
        .with_context(|| format!("image path {} is not an existing file", image.display()))?;
    if !metadata.file_type().is_file() {
        bail!("image path {} is not an existing file", image.display());
    }
    ext4_view::Ext4::load_from_path(image)
        .with_context(|| format!("{} is not a valid ext4 image", image.display()))?;
    Ok(())
}

fn volume_record(
    entry: &LocalVolumeEntry,
    leases: &AttachmentLeaseCatalog,
) -> Result<VolumeRecord> {
    let (source, encryption, host_artifact) = match (&entry.kind, &entry.encryption) {
        (LocalVolumeKind::BlockImage { size_mib }, LocalVolumeEncryption::HostBacked) => (
            VolumeSourceKind::ManagedBlock {
                capacity_mib: *size_mib,
            },
            EncryptionState::HostBacked,
            Some(entry.host_path.clone()),
        ),
        (LocalVolumeKind::BlockImage { size_mib }, LocalVolumeEncryption::MvmManaged(enc)) => (
            VolumeSourceKind::ManagedBlock {
                capacity_mib: *size_mib,
            },
            managed_encryption_state(enc.state),
            (enc.state == LocalVolumeState::Unlocked).then(|| entry.host_path.clone()),
        ),
    };
    // Best-effort lease correlation: a host path whose parent no longer
    // exists cannot hold a live lease, so an unkeyable path reports detached.
    let attached_to = lease::lease_key(Path::new(&entry.host_path))
        .ok()
        .and_then(|key| leases.leases.get(&key).map(|lease| lease.vm_name.clone()));
    Ok(VolumeRecord {
        name: entry.volume_name.clone(),
        source,
        encryption,
        host_artifact,
        created_at: entry.created_at.clone(),
        attached_to,
    })
}

fn managed_encryption_state(state: LocalVolumeState) -> EncryptionState {
    match state {
        LocalVolumeState::Locked => EncryptionState::Locked,
        LocalVolumeState::Unlocked => EncryptionState::Unlocked,
        LocalVolumeState::Unlocking
        | LocalVolumeState::Locking
        | LocalVolumeState::Publishing
        | LocalVolumeState::Restoring
        | LocalVolumeState::Deleting => EncryptionState::Recovering,
    }
}

/// Default managed-volume root helper for callers that surface paths (the
/// CLI's `--root` default documentation).
#[must_use]
pub fn default_block_volume_root() -> PathBuf {
    lifecycle::default_mvm_volume_root()
}

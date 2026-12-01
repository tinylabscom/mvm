//! Cold-start caller registration at the trusted launcher/supervisor boundary.
//!
//! The startup transport is trusted under the host's authorized-launcher policy.
//! A generic signed plan is not registration authority. No producer endpoint or
//! warm handoff may call this installation path with producer-selected bytes.

use mvm_contract::timestamp::UtcTimestamp;
use std::io::Read as _;

use anyhow::{Context, Result};
use ed25519_dalek::VerifyingKey;
use mvm_core::crypto::entrypoint_delegation::{RegistrationChallenge, VerifiedCallerProof};
use mvm_core::plan::{ExecutionPlan, SignedExecutionPlan};
use mvm_core::vm_backend::caller_registration::CallerRegistration;
use mvm_core::{atomic_io, config};

use crate::audit::host_keypair;
use crate::plan_admission::AdmittedPlan;

#[path = "caller_replay.rs"]
mod replay;

/// Fixed, payload-free category emitted only when durable replay consumption
/// rejects an already-spent registration.
pub const CALLER_REGISTRATION_REPLAY_DENIED: &str = "MVM_CALLER_REGISTRATION_REPLAY_DENIED";

/// Immutable verified registration, owned by exactly one capture owner.
/// Deliberately not deserializable, cloneable, or constructible by a producer.
pub struct RegisteredCaller {
    proof: VerifiedCallerProof,
}

impl RegisteredCaller {
    pub fn challenge(&self) -> &RegistrationChallenge {
        self.proof.challenge()
    }

    /// Preserve the existing numeric-only protected routing format without
    /// weakening its path validation. Decimal u128 is a lossless UUID encoding.
    pub(crate) fn capture_run(&self) -> String {
        self.challenge().binding.run.as_u128().to_string()
    }
}

/// Verified cold-start state. This still must consume its one-shot startup slot.
pub struct VerifiedCallerLaunch {
    plan: ExecutionPlan,
    caller: RegisteredCaller,
    vm: String,
}

/// Only durable consumption can mint this non-cloneable owner capability.
pub struct ConsumedCallerLaunch {
    plan: ExecutionPlan,
    caller: RegisteredCaller,
    vm: String,
    consumed_at: UtcTimestamp,
}

pub struct PreparedCallerStartup {
    pub launch: Box<ConsumedCallerLaunch>,
    pub initramfs: Option<Vec<u8>>,
}

/// Adopted inputs remain untrusted until the original consumed caller binds them.
pub struct StartupFiles {
    kernel: Option<std::fs::File>,
    images: Option<[std::fs::File; 4]>,
    restore: Option<[std::fs::File; 2]>,
    writable: Vec<(usize, mvm_core::util::writable_image::LockedWritableImage)>,
    readonly_data: ReadOnlyDataStartupFiles,
}

/// Adopted DATA files, consumed once by their declared disk, never by pathname.
pub struct ReadOnlyDataStartupFiles {
    disks: Vec<(usize, Option<std::fs::File>)>,
}

impl ReadOnlyDataStartupFiles {
    /// Absence permits legacy path handling; a consumed supplied slot is an error.
    pub fn take_disk(&mut self, disk: usize) -> Result<Option<std::fs::File>> {
        let Some((_, file)) = self.disks.iter_mut().find(|(index, _)| *index == disk) else {
            return Ok(None);
        };
        file.take()
            .map(Some)
            .context("read-only DATA disk already consumed; refusing path fallback")
    }
}

/// Sidecars stay here after their backings move into the actual disk devices.
pub struct WritableStartupFiles {
    disks: Vec<WritableStartupDisk>,
}

struct WritableStartupDisk {
    disk: usize,
    backing: Option<std::fs::File>,
    _sidecar: std::fs::File,
}

impl WritableStartupFiles {
    /// Consume a backing only for its declared persistent-writable table slot.
    pub fn take_disk(&mut self, disk: usize) -> Result<Option<std::fs::File>> {
        let Some(entry) = self.disks.iter_mut().find(|entry| entry.disk == disk) else {
            return Ok(None);
        };
        entry
            .backing
            .take()
            .map(Some)
            .context("writable backing already consumed")
    }
}

/// Original caller, original kernel and authenticated image files, still owned.
/// No DTO or raw-file constructor can mint this group.
pub struct BoundCallerBoot {
    launch: Box<ConsumedCallerLaunch>,
    kernel: std::fs::File,
    images: CheckedBootImageFiles,
}

/// Verified files for fixed disk slots; metadata/hash remain held, not attached.
pub struct CheckedBootImageFiles {
    rootfs: Option<std::fs::File>,
    verity: Option<std::fs::File>,
    _metadata: std::fs::File,
    _root_hash: std::fs::File,
    _facts: mvm_core::registry_pack_boot::AuthenticatedBootImageExpectations,
    cmdline: String,
}

impl CheckedBootImageFiles {
    pub fn cmdline(&self) -> &str {
        &self.cmdline
    }

    /// A checked slot may be consumed once; absence never permits path fallback.
    pub fn take_disk(&mut self, index: usize) -> Result<Option<std::fs::File>> {
        match index {
            0 => self
                .rootfs
                .take()
                .map(Some)
                .context("checked rootfs already consumed"),
            1 => self
                .verity
                .take()
                .map(Some)
                .context("checked verity already consumed"),
            _ => Ok(None),
        }
    }
}

impl BoundCallerBoot {
    pub fn into_startup(
        self,
    ) -> (
        Box<ConsumedCallerLaunch>,
        std::fs::File,
        CheckedBootImageFiles,
    ) {
        (self.launch, self.kernel, self.images)
    }
}

/// Validate the COMPLETE locator set without adopting or closing any input.
pub fn preflight_startup_files(
    cfg: &mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig,
) -> Result<()> {
    cfg.validate_readonly_data_disks()
        .map_err(anyhow::Error::msg)?;
    let mut readonly = cfg.kernel_fd.into_iter().collect::<Vec<_>>();
    if let Some(table) = cfg.boot_image_fds {
        anyhow::ensure!(
            cfg.kernel_fd.is_some(),
            "image table requires original kernel descriptor"
        );
        readonly.extend(table.descriptors());
    }
    if let Some(restore) = cfg.restore_fds {
        readonly.extend([restore.ram, restore.frame]);
    }
    readonly.extend(cfg.readonly_data_disk_fds.iter().map(|disk| disk.fd));
    let writable = cfg
        .writable_disk_fds
        .iter()
        .flat_map(|disk| [disk.backing, disk.sidecar])
        .collect::<Vec<_>>();
    let all = cfg.startup_descriptors();
    validate_descriptor_namespace(&all)?;
    validate_startup_descriptors(&readonly)?;
    validate_writable_descriptors(&writable)?;
    validate_writable_disk_table(cfg)?;
    validate_diagnostics_descriptor(
        &all,
        std::env::var_os("MVM_HVF_STARTUP_DIAGNOSTICS_FD").as_deref(),
    )?;
    if cfg.boot_image_fds.is_some() {
        anyhow::ensure!(
            cfg.restore_fds.is_none() && cfg.restore_ram.is_none() && cfg.restore_frame.is_none(),
            "checked boot images cannot enter restore"
        );
        cfg.boot_image_claims().map_err(anyhow::Error::msg)?;
        mvm_vmm::host::hvf_supervisor::refuse_bootarg_overrides()?;
    }
    Ok(())
}

/// Preflight the complete set again, then adopt each descriptor exactly once.
pub fn adopt_startup_files(
    cfg: &mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig,
) -> Result<StartupFiles> {
    use mvm_vmm::host::restore_image::protect_inherited_file;
    use std::os::fd::FromRawFd;

    preflight_startup_files(cfg)?;
    // SAFETY: complete non-owning preflight established live, distinct descriptors
    // transferred exclusively to this startup. Own ALL of them before any
    // fallible protection, locking or content check can return.
    let adopt = |fd| unsafe { std::fs::File::from_raw_fd(fd) };
    let kernel = cfg.kernel_fd.map(adopt);
    let images = cfg
        .boot_image_fds
        .map(|table| table.descriptors().map(adopt));
    let restore = cfg
        .restore_fds
        .map(|table| [table.ram, table.frame].map(adopt));
    let writable = cfg
        .writable_disk_fds
        .iter()
        .map(|disk| (disk.disk, adopt(disk.backing), adopt(disk.sidecar)))
        .collect::<Vec<_>>();
    let readonly_data = cfg
        .readonly_data_disk_fds
        .iter()
        .map(|disk| (disk.disk, adopt(disk.fd)))
        .collect::<Vec<_>>();

    for file in kernel
        .iter()
        .chain(images.iter().flatten())
        .chain(restore.iter().flatten())
        .chain(readonly_data.iter().map(|(_, file)| file))
    {
        protect_inherited_file(file)?;
    }
    let writable = writable
        .into_iter()
        .map(|(disk, backing, sidecar)| {
            let image =
                mvm_core::util::writable_image::LockedWritableImage::acquire(backing, sidecar)?;
            Ok((disk, image))
        })
        .collect::<Result<Vec<_>>>()?;
    let readonly_data = readonly_data
        .into_iter()
        .zip(&cfg.readonly_data_disk_fds)
        .map(|((disk, file), declaration)| {
            mvm_vmm::host::restore_image::verify_private_file(
                &file,
                declaration.expected.len,
                &declaration.expected.sha256,
            )?;
            Ok((disk, Some(file)))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(StartupFiles {
        kernel,
        images,
        restore,
        writable,
        readonly_data: ReadOnlyDataStartupFiles {
            disks: readonly_data,
        },
    })
}

fn validate_diagnostics_descriptor(fds: &[i32], value: Option<&std::ffi::OsStr>) -> Result<()> {
    let Some(value) = value else { return Ok(()) };
    let text = value
        .to_str()
        .context("invalid diagnostics descriptor encoding")?;
    let fd: i32 = text
        .parse()
        .context("invalid diagnostics descriptor locator")?;
    anyhow::ensure!(
        fd > 2 && text == fd.to_string() && !fds.contains(&fd),
        "diagnostics descriptor collides with startup files"
    );
    // SAFETY: metadata inspection only; neither rejection nor success adopts/closes.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fd is inspected without ownership conversion.
    let flags = unsafe {
        if libc::fstat(fd, &mut stat) != 0 {
            -1
        } else {
            libc::fcntl(fd, libc::F_GETFL)
        }
    };
    anyhow::ensure!(
        flags >= 0
            && flags & libc::O_ACCMODE == libc::O_WRONLY
            && stat.st_mode & libc::S_IFMT == libc::S_IFIFO,
        "invalid diagnostics pipe"
    );
    Ok(())
}

fn validate_descriptor_namespace(fds: &[i32]) -> Result<()> {
    let mut numbers = std::collections::BTreeSet::new();
    let mut inodes = std::collections::BTreeSet::new();
    for fd in fds {
        anyhow::ensure!(
            *fd > 2 && numbers.insert(*fd),
            "duplicate or reserved startup descriptor"
        );
        // SAFETY: fstat initializes this plain data; it is read only on success.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        anyhow::ensure!(
            // SAFETY: only descriptor metadata is inspected, without taking ownership.
            unsafe { libc::fstat(*fd, &mut stat) } == 0
                && inodes.insert((stat.st_dev, stat.st_ino)),
            "startup descriptors alias an underlying object"
        );
    }
    Ok(())
}

fn descriptor_role(fd: i32) -> Result<(libc::stat, i32)> {
    // SAFETY: fstat initializes this plain data; it is read only on success.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: only descriptor metadata is inspected, without taking ownership.
    let status = unsafe {
        if libc::fstat(fd, &mut stat) != 0 {
            -1
        } else {
            libc::fcntl(fd, libc::F_GETFL)
        }
    };
    Ok((stat, status))
}

fn validate_startup_descriptors(fds: &[i32]) -> Result<()> {
    validate_descriptor_namespace(fds)?;
    for fd in fds {
        mvm_vmm::host::restore_image::validate_private_descriptor(*fd)?;
    }
    Ok(())
}

fn validate_writable_descriptors(fds: &[i32]) -> Result<()> {
    validate_descriptor_namespace(fds)?;
    for fd in fds {
        let (stat, status) = descriptor_role(*fd)?;
        anyhow::ensure!(
            status >= 0
                && (status & libc::O_ACCMODE) == libc::O_RDWR
                && status & libc::O_APPEND == 0
                && (stat.st_mode & libc::S_IFMT) == libc::S_IFREG
                && stat.st_nlink > 0,
            "writable startup descriptor is not a linked non-append read-write file"
        );
    }
    Ok(())
}

fn validate_writable_disk_table(
    cfg: &mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig,
) -> Result<()> {
    if cfg.writable_disk_fds.is_empty()
        && (cfg.exclusive_image_lock.is_some() || cfg.trusted_builder_egress)
    {
        return Ok(());
    }
    let expected = cfg
        .disks
        .iter()
        .enumerate()
        .filter(|(_, disk)| !disk.read_only && !disk.ephemeral)
        .map(|(index, _)| index)
        .collect::<std::collections::BTreeSet<_>>();
    let supplied = cfg
        .writable_disk_fds
        .iter()
        .map(|disk| disk.disk)
        .collect::<std::collections::BTreeSet<_>>();
    anyhow::ensure!(
        supplied.len() == cfg.writable_disk_fds.len() && supplied == expected,
        "writable descriptor table does not cover the exact persistent disk set"
    );
    Ok(())
}

struct BootReader<'a> {
    file: &'a std::fs::File,
    offset: u64,
}

impl std::io::Read for BootReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        use std::os::unix::fs::FileExt;
        let count = self.file.read_at(out, self.offset)?;
        self.offset = self
            .offset
            .checked_add(count as u64)
            .ok_or_else(|| std::io::Error::other("boot reader offset overflow"))?;
        Ok(count)
    }
}

impl StartupFiles {
    /// Transfer already-owned restore files without readopting descriptor numbers.
    pub fn take_restore(&mut self) -> Option<[std::fs::File; 2]> {
        self.restore.take()
    }

    /// Separate DATA custody before consuming the kernel/caller group.
    pub fn take_readonly_data(&mut self) -> ReadOnlyDataStartupFiles {
        ReadOnlyDataStartupFiles {
            disks: std::mem::take(&mut self.readonly_data.disks),
        }
    }

    /// Split writer custody from kernel/caller consumption without reopening anything.
    pub fn take_writable(&mut self) -> WritableStartupFiles {
        WritableStartupFiles {
            disks: std::mem::take(&mut self.writable)
                .into_iter()
                .map(|(disk, image)| {
                    let (backing, sidecar) = image.into_files();
                    WritableStartupDisk {
                        disk,
                        backing: Some(backing),
                        _sidecar: sidecar,
                    }
                })
                .collect(),
        }
    }

    pub fn into_legacy_kernel(self) -> Result<Option<std::fs::File>> {
        anyhow::ensure!(
            self.images.is_none() && self.restore.is_none() && self.readonly_data.disks.is_empty(),
            "checked images or unconsumed restore/DATA files cannot use legacy kernel startup"
        );
        Ok(self.kernel)
    }

    pub fn bind(
        self,
        launch: Box<ConsumedCallerLaunch>,
        cfg: &mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig,
    ) -> Result<BoundCallerBoot> {
        use mvm_core::registry_pack_boot::BootImageAsset as Role;
        anyhow::ensure!(
            self.restore.is_none(),
            "checked images cannot consume restore files"
        );
        anyhow::ensure!(
            cfg.readonly_data_disk_fds.is_empty() && self.readonly_data.disks.is_empty(),
            "checked entrypoint authority does not allow DATA descriptors"
        );
        anyhow::ensure!(
            launch.vm == cfg.vm_name,
            "boot image caller identity mismatch"
        );
        let claims = cfg.boot_image_claims().map_err(anyhow::Error::msg)?;
        mvm_vmm::host::hvf_supervisor::refuse_bootarg_overrides()?;
        let kernel = self.kernel.context("original kernel missing")?;
        let [rootfs, verity, metadata, root_hash] =
            self.images.context("checked image files missing")?;
        // Only the verifier-consumed roothash field is projected; unused defaults
        // are NOT resource, runtime, helper, or admission facts.
        let projection = mvm_core::vm_backend::VmStartConfig {
            roothash: Some(claims.root_hash().to_owned()),
            ..Default::default()
        };
        let (facts, declaration) =
            reopen_caller_image(&launch.plan, &launch.vm, &projection, &root_hash, &kernel)?;
        verify_kernel_contents(&kernel, &declaration)?;
        for (role, file) in [
            (Role::Rootfs, &rootfs),
            (Role::Verity, &verity),
            (Role::Metadata, &metadata),
            (Role::RootHash, &root_hash),
        ] {
            facts.verify_reader(role, BootReader { file, offset: 0 })?;
        }
        Ok(BoundCallerBoot {
            launch,
            kernel,
            images: CheckedBootImageFiles {
                rootfs: Some(rootfs),
                verity: Some(verity),
                _metadata: metadata,
                _root_hash: root_hash,
                _facts: facts,
                cmdline: claims.cmdline().to_owned(),
            },
        })
    }
}

fn verify_kernel_contents(
    file: &std::fs::File,
    declaration: &mvm_core::image_set::MemberArtifact,
) -> Result<()> {
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file() && metadata.len() == declaration.size,
        "held kernel differs from the authenticated size"
    );
    verify_kernel_digest(BootReader { file, offset: 0 }, declaration)
}

fn verify_kernel_digest(
    reader: impl std::io::Read,
    declaration: &mvm_core::image_set::MemberArtifact,
) -> Result<()> {
    let bound = declaration
        .size
        .checked_add(1)
        .context("kernel size overflow")?;
    let mut bounded = reader.take(bound);
    let digest = mvm_core::crypto::image_verify::sha256_reader(&mut bounded)?;
    anyhow::ensure!(
        bound.checked_sub(bounded.limit()) == Some(declaration.size)
            && digest == declaration.sha256.as_str(),
        "held kernel differs from its authenticated bytes"
    );
    Ok(())
}

fn reopen_caller_image(
    plan: &ExecutionPlan,
    vm: &str,
    projection: &mvm_core::vm_backend::VmStartConfig,
    root_hash: &std::fs::File,
    kernel: &std::fs::File,
) -> Result<(
    mvm_core::registry_pack_boot::AuthenticatedBootImageExpectations,
    mvm_core::image_set::MemberArtifact,
)> {
    use mvm_core::registry_pack::{
        AuthenticatedRegistryManifest as _, PackPin, RegistryPackImage, VerifiedRegistryManifest,
    };
    use mvm_core::registry_pack_boot::{AuthenticatedBootImageExpectations, BuiltPackBootContract};
    use mvm_core::vm_backend::BackendKind;
    let arch = mvm_core::arch::GuestArch::Aarch64;
    let backend = BackendKind::Hvf;
    let protocols = mvm_build::stage0_kernel::current_image_set_protocol_support();
    // A local build's members are its signed identities; it never also binds a pack.
    if mvm_core::registry_pack_boot::local_build_identities(plan)?.is_some() {
        let pinned = plan
            .environment
            .as_ref()
            .context("a local-build plan pins no kernel")?;
        let facts = AuthenticatedBootImageExpectations::for_local_build(
            plan,
            projection,
            BootReader {
                file: root_hash,
                offset: 0,
            },
        )?;
        let kernel = mvm_core::image_set::MemberArtifact {
            name: mvm_core::image_set::ArtifactName::new("vmlinux")?,
            format: mvm_core::image_set::ArtifactFormat::Kernel(
                mvm_core::kernel_format::KernelFormat::Image,
            ),
            sha256: mvm_core::packs::Sha256Hex::new(&pinned.kernel_sha256)?,
            // The plan pins the kernel by digest alone, which binds its length.
            size: kernel.metadata()?.len(),
        };
        return Ok((facts, kernel));
    }
    let mut selected = None;
    for asset in plan
        .asset_identities
        .iter()
        .filter(|asset| asset.kind == mvm_core::plan::AssetKind::RegistryPack)
    {
        let pin = PackPin::new(
            asset.name.parse()?,
            mvm_core::packs::Sha256Hex::new(&asset.digest)?,
        )?;
        let lock =
            mvm_core::registry_pack_store::load_pack_lockfile(&config::pack_lockfile_path())?;
        let policy = mvm_core::registry_pack_store::load_publisher_policy_or_official_default(
            &config::registry_pack_publisher_policy_path(),
        )?;
        let (_, verified) = mvm_core::registry_pack_store::open_installed_registry_manifest(
            &config::registry_pack_cache_dir(),
            &lock,
            &policy.policy,
            pin.reference(),
        )?;
        anyhow::ensure!(
            verified.manifest_sha256() == pin.manifest_sha256(),
            "caller pack pin changed"
        );
        match verified {
            VerifiedRegistryManifest::Legacy(verified) => {
                if matches!(verified.manifest().image, Some(RegistryPackImage::Built(_))) {
                    anyhow::ensure!(selected.is_none(), "ambiguous caller boot image");
                    let contract = BuiltPackBootContract::open_for_admission(&pin, &protocols)?;
                    contract.verify_plan(plan, arch, backend)?;
                    selected = Some((
                        contract.capture_image_expectations(
                            plan,
                            projection,
                            arch,
                            backend,
                            BootReader {
                                file: root_hash,
                                offset: 0,
                            },
                        )?,
                        contract.kernel(arch, backend)?,
                    ));
                }
            }
            VerifiedRegistryManifest::RuntimeLayer(_) => {
                anyhow::bail!("a runtime layer cannot be used as a caller boot image");
            }
            VerifiedRegistryManifest::Application(_) => {
                use mvm_core::plan::bundle::{
                    ArtifactRole, BundleRegistry, FsBundleResolver, FsTrustStore,
                    verify_canonical_plan_bundle,
                };
                anyhow::ensure!(selected.is_none(), "ambiguous caller boot image");
                let registry = BundleRegistry::default_path()?;
                let store =
                    mvm_core::registry_pack::application_bundle::ApplicationInstallStore::new(
                        config::registry_pack_cache_dir(),
                        config::pack_lockfile_path(),
                        registry.root(),
                    );
                let trust = FsTrustStore::default_path()?;
                let application =
                    mvm_core::registry_pack::application_bundle::resolve_installed_application_bundle(
                        pin.reference(),
                        &store,
                        &config::registry_pack_publisher_policy_path(),
                        &trust,
                    )?;
                let original = application.bundle().plan_artifact();
                anyhow::ensure!(
                    plan.bundle.as_ref() == Some(&original),
                    "caller application differs from original bundle"
                );
                let archive = registry.archive_path(&original.bundle_sha256);
                let trust =
                    mvm_core::registry_pack::application_bundle::trust_for_installed_archive(
                        trust, &archive,
                    );
                let owner =
                    std::sync::Arc::new(mvm_core::canonical_linux::prepare_canonical_linux(
                        &archive, &original, backend, protocols, &trust,
                    )?);
                anyhow::ensure!(owner.arch() == arch, "caller kernel architecture differs");
                // This projection is only for independent byte authentication.
                // It cannot recreate admission or claim a native handoff.
                let mut config = mvm_core::vm_backend::VmStartConfig {
                    name: vm.into(),
                    roothash: projection.roothash.clone(),
                    ..Default::default()
                };
                owner.bind_to_config(&mut config)?;
                // Reuse the admission verifier: schema, signature, pin and
                // canonical-proof errors must not be treated as a legacy bundle.
                let verified = verify_canonical_plan_bundle(
                    &original,
                    &FsBundleResolver::new(registry.root()),
                    &mvm_core::registry_pack::application_bundle::trust_for_installed_archive(
                        &trust,
                        &registry.archive_path(&original.bundle_sha256),
                    ),
                    &owner,
                    &config,
                    backend,
                    &protocols,
                )?;
                owner.verify_bundle_manifest(&verified.manifest)?;
                let installed = registry.install_dir(&original.bundle_sha256);
                for artifact in &application.bundle().manifest.artifacts {
                    match artifact.role {
                        ArtifactRole::Rootfs => {
                            config.rootfs_path =
                                installed.join(&artifact.path).display().to_string();
                        }
                        ArtifactRole::VerityHashSidecar => {
                            config.verity_path =
                                Some(installed.join(&artifact.path).display().to_string());
                        }
                        _ => {}
                    }
                }
                let facts = AuthenticatedBootImageExpectations::for_application(
                    &application,
                    plan,
                    &config,
                )?;
                anyhow::ensure!(
                    plan.environment.as_ref().is_some_and(
                        |environment| environment.kernel_sha256 == owner.kernel_sha256()
                    ),
                    "caller plan kernel differs from canonical declaration"
                );
                selected = Some((facts, owner.kernel_declaration().clone()));
            }
        }
    }
    selected.context("caller plan has no authenticated boot image")
}

/// Verify and durably consume opt-in before any boot setup, status publication,
/// timers, PID, or guest execution. Later input/setup failures remain spent.
/// Opt-out returns without touching its legacy setup order.
pub fn prepare_startup(
    cfg: &mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig,
) -> Result<Option<PreparedCallerStartup>> {
    cfg.validate_readonly_data_disks()
        .map_err(anyhow::Error::msg)?;
    let Some(registration) = cfg.caller_registration.as_ref() else {
        anyhow::ensure!(
            cfg.boot_image_fds.is_none(),
            "verified boot images require actual consumed caller admission"
        );
        return Ok(None);
    };
    anyhow::ensure!(
        !cfg.trusted_builder_egress
            && cfg.handoff_socket.is_none()
            && cfg.restore_ram.is_none()
            && cfg.restore_frame.is_none()
            && cfg.restore_fds.is_none(),
        "caller registration currently requires a cold workload launch"
    );
    anyhow::ensure!(
        matches!(
            cfg.initramfs,
            Some(mvm_vmm::host::hvf_supervisor::HvfInitramfs::Checked { .. })
        ),
        "checked startup requires an initramfs with its verified runtime digest"
    );
    mvm_core::naming::validate_vm_name(&cfg.vm_name)?;
    anyhow::ensure!(
        cfg.pid_file.parent() == Some(config::vm_state_dir(&cfg.vm_name).as_path()),
        "caller startup state does not match its instance"
    );
    let signed = serde_json::from_value(
        cfg.plan
            .clone()
            .context("caller registration requires a signed plan")?,
    )
    .map_err(|_| anyhow::anyhow!("caller registration requires a signed plan"))?;
    let launch = verify_cold_start(&cfg.vm_name, &signed, registration)?.consume(&cfg.vm_name)?;
    let initramfs = load_boot_inputs(cfg)?;
    Ok(Some(PreparedCallerStartup { launch, initramfs }))
}

/// The actual supervisor input read, shared with opt-out startup at its existing
/// point in that path. No capture owner or guest is created by this function.
pub fn load_boot_inputs(
    cfg: &mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig,
) -> Result<Option<Vec<u8>>> {
    if cfg.kernel_fd.is_none() {
        anyhow::ensure!(
            cfg.kernel.is_file(),
            "kernel {} is not a readable file",
            cfg.kernel.display()
        );
    }
    cfg.initramfs.as_ref().map(read_initramfs).transpose()
}

/// The largest initramfs a checked startup reads, the same bound the runtime
/// check puts on a retained runtime artifact.
const INITRAMFS_LIMIT: u64 = 1024 * 1024 * 1024;

/// Read the initramfs once. In checked startup those exact bytes must hash to
/// the digest the verified runtime declares, and the VMM loads this buffer, so
/// nothing swapped on disk after the check can reach the guest.
fn read_initramfs(initramfs: &mvm_vmm::host::hvf_supervisor::HvfInitramfs) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let (path, expected) = match initramfs {
        mvm_vmm::host::hvf_supervisor::HvfInitramfs::Path(path) => {
            return std::fs::read(path).context("read initramfs");
        }
        mvm_vmm::host::hvf_supervisor::HvfInitramfs::Checked { path, sha256 } => (path, sha256),
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening initramfs {}", path.display()))?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file()
            && metadata.mode() & 0o777 == 0o400
            // SAFETY: geteuid has no arguments or memory preconditions.
            && metadata.uid() == unsafe { libc::geteuid() },
        "initramfs is not a private read-only regular file"
    );
    anyhow::ensure!(
        metadata.len() <= INITRAMFS_LIMIT,
        "initramfs exceeds {INITRAMFS_LIMIT} bytes"
    );
    let mut bytes = Vec::new();
    file.take(INITRAMFS_LIMIT + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= INITRAMFS_LIMIT,
        "initramfs exceeds {INITRAMFS_LIMIT} bytes"
    );
    anyhow::ensure!(
        mvm_core::plan::bundle::sha256_hex(&bytes) == *expected,
        "initramfs differs from its verified runtime declaration"
    );
    Ok(bytes)
}

/// Mint only after actual plan admission and possession of the pinned native key.
/// The result is launch data, not a reusable authorization token.
pub fn admit_caller(
    admitted: &AdmittedPlan,
    vm: &str,
    expected: RegistrationChallenge,
    proof: VerifiedCallerProof,
) -> Result<CallerRegistration> {
    let now = unix_now()?;
    let registration = CallerRegistration {
        vm: vm.into(),
        expected,
        proof: proof.proof().clone(),
    };
    registration.verify_context(vm, admitted.plan(), now)?;
    Ok(registration)
}

/// Verify only a trusted cold-launch record, never a later producer request.
/// The root comes from the canonical host public-key location, not the config's
/// audit signing-key path or any root supplied alongside the signed plan.
pub fn verify_cold_start(
    vm: &str,
    signed: &SignedExecutionPlan,
    registration: &CallerRegistration,
) -> Result<VerifiedCallerLaunch> {
    let now = unix_now()?;
    let key = canonical_public_key()?;
    let plan =
        mvm_core::plan::verify_plan(signed, &[(host_keypair::host_signer_id().as_str(), &key)])
            .map_err(|_| anyhow::anyhow!("caller launch plan signature rejected"))?;
    mvm_core::plan::content_id::verify_plan_id(&plan)
        .map_err(|_| anyhow::anyhow!("caller launch plan content rejected"))?;
    mvm_core::plan::validity::check_window(&plan, mvm_core::util::time::utc_timestamp_now())
        .map_err(|_| anyhow::anyhow!("caller launch plan validity rejected"))?;
    let proof = registration
        .verify_context(vm, &plan, now)
        .map_err(|_| anyhow::anyhow!("caller launch possession or binding rejected"))?;
    Ok(VerifiedCallerLaunch {
        plan,
        caller: RegisteredCaller { proof },
        vm: vm.into(),
    })
}

impl VerifiedCallerLaunch {
    pub(crate) fn consume(self, vm: &str) -> Result<Box<ConsumedCallerLaunch>> {
        anyhow::ensure!(self.vm == vm, "caller launch owner mismatch");
        let consumed_at = mvm_core::util::time::try_utc_timestamp_now()?;
        let consumed_secs =
            u64::try_from(consumed_at.unix_secs()).context("caller launch clock is invalid")?;
        mvm_core::plan::validity::check_window(&self.plan, consumed_at)
            .map_err(|_| anyhow::anyhow!("caller launch expired before installation"))?;
        self.caller
            .proof
            .proof()
            .verify(self.caller.challenge(), consumed_secs)
            .map_err(|_| anyhow::anyhow!("caller launch expired before installation"))?;
        mvm_core::naming::validate_vm_name(vm)?;
        let state = config::vm_state_dir(vm);
        match std::fs::symlink_metadata(&state) {
            Ok(metadata) => anyhow::ensure!(
                metadata.file_type().is_dir(),
                "caller launch state must be a real directory"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        config::create_private_dir(&state)?;
        let parent = state
            .parent()
            .context("caller launch state has no parent")?;
        anyhow::ensure!(
            std::fs::canonicalize(&state)? == std::fs::canonicalize(parent)?.join(vm),
            "caller launch state is not contained"
        );
        replay::consume(&self.caller, consumed_secs)?;
        // One fixed private replay slot per managed VM, not attacker-selected
        // filenames or an unbounded nonce directory. Failed setup stays spent:
        // retrying those same launch bytes must never restore authority. Normal
        // instance teardown removes the slot with the rest of managed VM state.
        // This marker is replay bookkeeping, never registration authority.
        let marker = state.join("caller-registration.used");
        let run = self.caller.challenge().binding.run.to_string();
        anyhow::ensure!(
            matches!(
                atomic_io::write_private_new(&marker, run.as_bytes())?,
                atomic_io::NewFile::Created
            ),
            "caller launch was already consumed; tear down the failed instance and obtain fresh admission"
        );
        Ok(Box::new(ConsumedCallerLaunch {
            plan: self.plan,
            caller: self.caller,
            vm: self.vm,
            consumed_at,
        }))
    }
}

impl ConsumedCallerLaunch {
    pub(crate) fn into_owner(self, vm: &str) -> Result<(ExecutionPlan, RegisteredCaller)> {
        self.into_owner_at(vm, mvm_core::util::time::utc_timestamp_now())
    }

    fn into_owner_at(
        self,
        vm: &str,
        now: UtcTimestamp,
    ) -> Result<(ExecutionPlan, RegisteredCaller)> {
        anyhow::ensure!(self.vm == vm, "consumed caller launch owner mismatch");
        let now_secs =
            u64::try_from(now.unix_secs()).context("caller activation clock is invalid")?;
        anyhow::ensure!(
            now >= self.consumed_at,
            "caller activation clock moved backwards"
        );
        mvm_core::plan::validity::check_window(&self.plan, now)
            .map_err(|_| anyhow::anyhow!("caller launch expired during boot setup"))?;
        self.caller
            .proof
            .proof()
            .verify(self.caller.challenge(), now_secs)
            .map_err(|_| anyhow::anyhow!("caller registration expired during boot setup"))?;
        Ok((self.plan, self.caller))
    }
}

fn canonical_public_key() -> Result<VerifyingKey> {
    let path = config::mvm_keys_dir().join(host_keypair::PUBLIC_FILENAME);
    let metadata = std::fs::symlink_metadata(&path)?;
    anyhow::ensure!(
        metadata.file_type().is_file() && metadata.len() == 32,
        "canonical host public key is invalid"
    );
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    let mut bytes = [0; 32];
    file.read_exact(&mut bytes)?;
    anyhow::ensure!(
        file.read(&mut [0; 1])? == 0,
        "canonical host public key is invalid"
    );
    VerifyingKey::from_bytes(&bytes).context("canonical host public key is invalid")
}

fn unix_now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

#[cfg(test)]
#[path = "caller_registration_tests.rs"]
mod tests;

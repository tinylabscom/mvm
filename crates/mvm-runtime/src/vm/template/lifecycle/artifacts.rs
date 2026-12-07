//! Artifact resolution and installation: mapping a template/slot to its
//! on-disk kernel/rootfs/sidecar paths, and installing a finished dev
//! build's outputs into a slot's revision directory.

use anyhow::{Context, Result};
use mvm_core::arch::GuestArch;
use mvm_core::manifest::{PersistedManifest, slot_current_symlink, slot_revision_dir};
use mvm_core::template::{
    TemplateRevision, TemplateSpec, template_current_symlink, template_revision_dir,
};
use mvm_core::util::atomic_io;
use tracing::instrument;

use super::slots::template_load_slot;

#[cfg(test)]
thread_local!(static FLUSHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

// The install's flushes go through these three, so a test can count them: a
// cached launch reinstalls its revision and must pay for none.
fn sync_dir(path: &std::path::Path) -> Result<()> {
    #[cfg(test)]
    FLUSHES.set(FLUSHES.get() + 1);
    atomic_io::sync_dir(path)
}

fn sync_file(path: &std::path::Path) -> Result<()> {
    #[cfg(test)]
    FLUSHES.set(FLUSHES.get() + 1);
    atomic_io::sync_file(path)
}

fn submit_file_data(file: &std::fs::File) -> Result<()> {
    #[cfg(test)]
    FLUSHES.set(FLUSHES.get() + 1);
    atomic_io::submit_file_data(file)
}

pub(super) fn slot_kernel_source(
    built_vmlinux: &std::path::Path,
    cache_root: &std::path::Path,
    arch: GuestArch,
    sealed: bool,
) -> Result<std::path::PathBuf> {
    if built_vmlinux.is_file() {
        return Ok(built_vmlinux.to_path_buf());
    }
    let arch_str = arch.to_string();
    let builder_kernel = cache_root
        .join("builder-vm")
        .join(&arch_str)
        .join("vmlinux");
    let verified_workload_kernel = || {
        let (resolution, _label) =
            mvm_build::kernel_fetch::resolve_kernel_for_workload(cache_root, &arch_str, false);
        match resolution {
            mvm_build::kernel_fetch::KernelResolution::Cached(verified) => {
                Some(verified.path().to_path_buf())
            }
            mvm_build::kernel_fetch::KernelResolution::NeedsBuild(_)
            | mvm_build::kernel_fetch::KernelResolution::NeedsFetch(_) => None,
        }
    };

    // A workload guest needs the workload kernel, on every arch.
    //
    // The builder kernel has no device-mapper, and not by accident:
    // mvm-images' builder kernel lists `BLK_DEV_DM` and `DM_VERITY` among the
    // options it force-drops, because the builder VM boots `ro` with no
    // roothash and never opens a dm device — "verified boot is a
    // workload-kernel concern", in its words. So a workload booted on it dies
    // in activation the moment dm-verity reaches for /dev/mapper/control, which
    // is a device its kernel was deliberately built without.
    //
    // AArch64 already preferred the workload kernel and said dm-verity was why.
    // x86_64 preferred the builder kernel to avoid disturbing an established
    // boot path — but the path it protected cannot mount a sealed rootfs, so
    // what it preserved was the failure. The builder kernel stays as the
    // fallback: a host with no workload kernel cached is better served booting
    // something than refusing, and an unsealed guest never opens dm at all.
    if let Some(workload_kernel) = verified_workload_kernel() {
        return Ok(workload_kernel);
    }
    let workload_path =
        mvm_build::kernel_fetch::cached_kernel_path(cache_root, &arch_str, "workload");
    // The builder kernel cannot open the dm-verity root a sealed build boots from.
    anyhow::ensure!(
        !sealed,
        "a sealed build boots only on the workload kernel, which carries dm-verity, and no \
         verified workload kernel is cached at {} (create one with `mvmctl kernel build --which \
         workload`)",
        workload_path.display()
    );
    if builder_kernel.is_file() {
        return Ok(builder_kernel);
    }
    anyhow::bail!(
        "flake build produced no vmlinux at {} and no verified workload kernel is cached at {} \
         (create one with `mvmctl kernel build --which workload`)",
        built_vmlinux.display(),
        workload_path.display()
    )
}

pub(super) fn slot_sidecar_source(build_dir: &std::path::Path) -> Result<std::path::PathBuf> {
    let sidecar = build_dir.join(mvm_build::builder_vm::SIDECAR_FILENAME);
    if sidecar.is_file() {
        return Ok(sidecar);
    }
    anyhow::bail!(
        "flake build produced no runtime sidecar at {}",
        sidecar.display()
    )
}

/// Host-side artifact sources resolved from a finished dev build,
/// ready to install into a template slot's revision directory.
/// Bundled into a struct so [`install_revision_artifacts`] takes one
/// argument per concern instead of one per file.
pub(super) struct RevisionArtifactSources {
    pub(super) kernel: std::path::PathBuf,
    pub(super) initrd: Option<std::path::PathBuf>,
    pub(super) rootfs: std::path::PathBuf,
    pub(super) sidecar: std::path::PathBuf,
    /// OCI image tarball a flake's `mkGuest` emits via
    /// `dockerTools.streamLayeredImage`. Best-effort: installed only
    /// if this path exists.
    pub(super) oci_tarball: std::path::PathBuf,
    pub(super) fc_base_json: String,
}

/// Installs one dev build's resolved artifacts into a template
/// slot's revision directory and repoints the slot's `current`
/// symlink at it.
///
/// `sources` and `rev_dst` are both host paths — the finished build
/// lives under the dev-build cache and the slot under the templates
/// tree, both on the host filesystem — so this is a plain host-to-host
/// file install, never a VM operation.
pub(super) fn install_revision_artifacts(
    sources: &RevisionArtifactSources,
    rev_dst: &std::path::Path,
    current_symlink: &std::path::Path,
    revision_hash: &str,
) -> Result<()> {
    std::fs::create_dir_all(rev_dst)
        .with_context(|| format!("creating revision directory {}", rev_dst.display()))?;

    // Nothing in the revision changes until the rootfs and its pair verify.
    let staged = stage_rootfs(&sources.rootfs, rev_dst)?;
    // A cached launch reinstalls the revision `current` already names and
    // changes no pair: there is nothing new to publish, so it skips the flushes.
    let publishes = match &staged {
        StagedRootfs::Sealed(_) => true,
        StagedRootfs::Unsealed if has_pair(rev_dst) => true,
        StagedRootfs::Unsealed | StagedRootfs::KeptPair => {
            std::fs::read_link(current_symlink).ok() != Some(current_target(revision_hash))
        }
    };

    copy_artifact(&sources.kernel, &rev_dst.join("vmlinux"))?;

    if let Some(initrd) = &sources.initrd {
        copy_artifact(initrd, &rev_dst.join("initrd"))?;
    }

    staged.place_into(&sources.rootfs, rev_dst)?;

    copy_artifact(
        &sources.sidecar,
        &rev_dst.join(mvm_build::builder_vm::SIDECAR_FILENAME),
    )?;

    if sources.oci_tarball.is_file() {
        copy_artifact(&sources.oci_tarball, &rev_dst.join("image.tar.gz"))?;
    }

    std::fs::write(rev_dst.join("fc-base.json"), &sources.fc_base_json)
        .with_context(|| format!("writing {}/fc-base.json", rev_dst.display()))?;

    if !publishes {
        return Ok(());
    }
    // The revision must be on disk before `current` can name it.
    sync_revision(rev_dst)?;
    relink_current(current_symlink, revision_hash)?;
    sync_dir(
        current_symlink
            .parent()
            .with_context(|| format!("{} has no directory", current_symlink.display()))?,
    )
}

/// Make a revision's files and names survive a power loss: each file is
/// submitted, then the directory flushes cover them. `rev_dst` is
/// `<slot>/artifacts/revisions/<rev>`, so its two ancestors hold the new names.
fn sync_revision(rev_dst: &std::path::Path) -> Result<()> {
    for entry in
        std::fs::read_dir(rev_dst).with_context(|| format!("reading {}", rev_dst.display()))?
    {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            let file = std::fs::File::open(entry.path())
                .with_context(|| format!("opening {}", entry.path().display()))?;
            submit_file_data(&file)
                .with_context(|| format!("syncing {}", entry.path().display()))?;
        }
    }
    rev_dst.ancestors().take(3).try_for_each(sync_dir)
}

/// Whether a build is sealed: its sidecar declares it, or it carries either
/// half of a dm-verity pair. A link at either name counts, so the probe refuses
/// it rather than reading it as unsealed; so does a declaration without a pair.
pub(super) fn build_is_sealed(build_dir: &std::path::Path) -> Result<bool> {
    Ok(mvm_build::builder_output::sidecar_declares_sealed(build_dir)? || has_pair(build_dir))
}

/// The dm-verity pair beside a rootfs.
const PAIR: [&str; 2] = ["rootfs.verity", "rootfs.roothash"];

/// Whether `dir` holds either half of a pair, a dangling link included.
fn has_pair(dir: &std::path::Path) -> bool {
    PAIR.iter()
        .any(|name| std::fs::symlink_metadata(dir.join(name)).is_ok())
}

/// A staged sealed rootfs enters the revision pair first and rootfs last, so a
/// new rootfs never sits beside an old pair. For a revision that already had a
/// pair, a crash between renames leaves the old rootfs under a newer tree or
/// pair: it still probes sealed, and a read of a block the pair does not
/// describe fails with EIO in the guest. A brand-new revision can be left with
/// a tree and no root hash, which the probe refuses; `current` does not name
/// it yet anyway: the install relinks it last. Each rename is flushed before
/// the next, so a power loss cannot reorder them.
const SEALED_PLACEMENT: [&str; 3] = ["rootfs.verity", "rootfs.roothash", "rootfs.ext4"];

/// A build's rootfs and its dm-verity pair, checked before the revision is
/// touched, so a refusal leaves the live revision exactly as it was.
enum StagedRootfs {
    /// An unsealed build: its rootfs goes in and any old pair comes out.
    Unsealed,
    /// The same build again: the revision's pair is kept.
    KeptPair,
    /// A sealed build's rootfs and pair, verified in this private directory.
    Sealed(std::path::PathBuf),
}

/// Stage and verify a build's rootfs for the revision at `rev_dst`.
///
/// The pair is never copied by name. The build's rootfs is copied into a
/// private directory, its pair recomputed there, and the stage refused unless
/// that root hash is the build's. A refusal (half a pair, a link or malformed
/// root hash, bytes that seal to another hash, or a failed write) changes
/// nothing in the revision. A new revision being built therefore ends with no
/// pair, and a live one keeps its sealed rootfs and pair.
///
/// A revision whose pair is byte-identical to the build's keeps it without a
/// recompute: an earlier install verified that pair over the then-current build
/// bytes. The rootfs is not re-read, so a change of any size to the build's
/// rootfs after that install is kept, not refused here: dm-verity serves none
/// of the changed blocks, and a read of one fails with EIO in the guest. A boot
/// that never reads a changed block can still succeed.
///
/// The writer reads the whole rootfs into memory, so a recompute needs memory
/// the size of the image. It runs when a build's pair differs from the
/// revision's: a fresh build or image, never a cached launch of the same build.
fn stage_rootfs(built_rootfs: &std::path::Path, rev_dst: &std::path::Path) -> Result<StagedRootfs> {
    let built_dir = built_rootfs
        .parent()
        .with_context(|| format!("rootfs {} has no directory", built_rootfs.display()))?;
    // A crashed install leaves its directory, and the copy in it pins an image.
    // A live install's directory is left alone; a reused pid only keeps a stale one.
    for entry in
        std::fs::read_dir(rev_dst).with_context(|| format!("reading {}", rev_dst.display()))?
    {
        let entry = entry?;
        let name = entry.file_name();
        let Some(pid) = name
            .to_string_lossy()
            .strip_prefix(".reseal-")
            .map(str::to_owned)
        else {
            continue;
        };
        let live = pid
            .parse::<libc::pid_t>()
            .is_ok_and(|pid| pid != std::process::id() as libc::pid_t && process_is_alive(pid));
        if entry.file_type()?.is_dir() && !live {
            std::fs::remove_dir_all(entry.path())
                .with_context(|| format!("removing {}", entry.path().display()))?;
        }
    }
    if !build_is_sealed(built_dir)? {
        return Ok(StagedRootfs::Unsealed);
    }
    let refusal = || {
        format!(
            "build {} is sealed but its dm-verity pair is missing, incomplete or malformed; \
             refusing to install it unsealed",
            built_dir.display()
        )
    };
    let (_, built) = crate::microvm::probe_verity_sidecar(&built_rootfs.to_string_lossy())
        .with_context(refusal)?;
    let built = built.with_context(refusal)?;
    // A reinstall of the same build (every cached `--flake` launch) already holds
    // the pair an earlier install verified over these build bytes: keep it.
    if PAIR.iter().all(|name| {
        matches!(
            (std::fs::read(built_dir.join(name)), std::fs::read(rev_dst.join(name))),
            (Ok(built), Ok(installed)) if built == installed
        )
    }) {
        return Ok(StagedRootfs::KeptPair);
    }
    let scratch = rev_dst.join(format!(".reseal-{}", std::process::id()));
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
        .create(&scratch)
        .with_context(|| format!("creating {}", scratch.display()))?;
    let staged = (|| -> Result<()> {
        let rootfs = scratch.join("rootfs.ext4");
        copy_artifact(built_rootfs, &rootfs)?;
        let resealed = mvm_build::rootfs::emit_verity_sidecars(&rootfs)
            .with_context(|| format!("sealing {}", built_rootfs.display()))?;
        anyhow::ensure!(
            resealed.eq_ignore_ascii_case(&built),
            "build rootfs {} seals to {resealed}, not the build's root hash {built}",
            built_rootfs.display()
        );
        Ok(())
    })();
    match staged {
        Ok(()) => Ok(StagedRootfs::Sealed(scratch)),
        Err(error) => {
            // The refusal stays the error; a leftover directory is swept next time.
            if let Err(cleanup) = std::fs::remove_dir_all(&scratch) {
                tracing::warn!(path = %scratch.display(), %cleanup, "could not remove a refused stage");
            }
            Err(error)
        }
    }
}

/// Whether `pid` names a running process (one this user may not signal counts).
fn process_is_alive(pid: libc::pid_t) -> bool {
    // SAFETY: signal 0 sends nothing; kill only checks that `pid` exists.
    let signalled = unsafe { libc::kill(pid, 0) } == 0;
    signalled || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

impl StagedRootfs {
    /// Put the staged rootfs, and its pair or none, into the revision.
    fn place_into(self, built_rootfs: &std::path::Path, rev_dst: &std::path::Path) -> Result<()> {
        match self {
            Self::Unsealed => {
                // Rootfs first: a failure before the pair goes leaves the old
                // pair, which refuses the new bytes, never old bytes unsealed.
                copy_artifact(built_rootfs, &rev_dst.join("rootfs.ext4"))?;
                if !has_pair(rev_dst) {
                    return Ok(());
                }
                // On disk before the pair goes, so a power loss cannot undo
                // the new rootfs and keep the removals.
                sync_file(&rev_dst.join("rootfs.ext4"))?;
                sync_dir(rev_dst)?;
                for path in PAIR.map(|name| rev_dst.join(name)) {
                    match std::fs::remove_file(&path) {
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                            return Err(e).with_context(|| format!("removing {}", path.display()));
                        }
                        _ => {}
                    }
                }
                Ok(())
            }
            Self::KeptPair => copy_artifact(built_rootfs, &rev_dst.join("rootfs.ext4")),
            Self::Sealed(scratch) => {
                for name in SEALED_PLACEMENT {
                    sync_file(&scratch.join(name))?;
                    std::fs::rename(scratch.join(name), rev_dst.join(name))
                        .with_context(|| format!("installing {name} into {}", rev_dst.display()))?;
                    sync_dir(rev_dst)?;
                }
                std::fs::remove_dir_all(&scratch)
                    .with_context(|| format!("removing {}", scratch.display()))
            }
        }
    }
}

/// Installs one build output into the revision directory, owner-writable.
///
/// The sources are Nix store outputs and so read-only, and a revision is
/// reinstalled whenever a build resolves to a revision that is already
/// installed — the dev-build cache hands back the same revision for unchanged
/// inputs, and an image build keys its revision by rootfs content. A copy
/// that kept the source's mode would leave a read-only file the reinstall
/// cannot overwrite; the running microVM also opens the installed rootfs
/// read-write.
fn copy_artifact(src: &std::path::Path, dst: &std::path::Path) -> Result<()> {
    mvm_core::util::atomic_io::copy_writable(src, dst)?;
    Ok(())
}

/// Repoints `current_symlink` at `artifacts/revisions/<revision_hash>`
/// — a relative target so the slot stays portable across host
/// filesystems. Mirrors `ln -snf`: removes whatever is already at
/// `current_symlink` first, since `symlink()` errors if the
/// destination already exists.
fn relink_current(current_symlink: &std::path::Path, revision_hash: &str) -> Result<()> {
    if std::fs::symlink_metadata(current_symlink).is_ok() {
        std::fs::remove_file(current_symlink)
            .with_context(|| format!("removing existing symlink {}", current_symlink.display()))?;
    }
    let target = current_target(revision_hash);
    std::os::unix::fs::symlink(&target, current_symlink).with_context(|| {
        format!(
            "linking {} -> {}",
            current_symlink.display(),
            target.display()
        )
    })
}

/// What a slot's `current` link holds when it names `revision_hash`.
fn current_target(revision_hash: &str) -> std::path::PathBuf {
    format!("artifacts/revisions/{revision_hash}").into()
}

/// Read a slot's `current` symlink and return the revision hash it
/// points at. Mirrors [`current_revision_id`] for the slot-keyed world.
#[instrument(skip_all, fields(slot_hash = slot_hash))]
pub fn current_revision_id_for_slot(slot_hash: &str) -> Result<String> {
    use std::os::unix::ffi::OsStrExt;

    let link = slot_current_symlink(slot_hash);
    let target = std::fs::read_link(&link)
        .with_context(|| format!("Slot has no current revision: {}", link))?;
    let raw = target.as_os_str().as_bytes();
    let raw = std::str::from_utf8(raw)
        .unwrap_or_default()
        .trim()
        .to_string();
    // Symlink target is relative `artifacts/revisions/<rev>`; strip the
    // prefix to recover the bare revision hash.
    let rev = raw
        .strip_prefix("artifacts/revisions/")
        .unwrap_or(&raw)
        .to_string();
    if rev.is_empty() {
        anyhow::bail!("Slot current symlink is empty: {}", link);
    }
    Ok(rev)
}

/// Resolve a slot to its current artifact paths. Mirrors
/// [`template_artifacts`] but keyed by slot hash; returns the
/// [`PersistedManifest`] in place of [`TemplateSpec`].
///
/// Returns `(persisted_manifest, vmlinux, initrd, rootfs, revision_hash)`.
#[instrument(skip_all, fields(slot_hash = slot_hash))]
pub fn template_artifacts_for_slot(
    slot_hash: &str,
) -> Result<(PersistedManifest, String, Option<String>, String, String)> {
    let persisted = template_load_slot(slot_hash)?;
    let rev = current_revision_id_for_slot(slot_hash)?;
    template_artifacts_for_slot_revision_with_manifest(slot_hash, &rev, persisted)
}

/// Resolve a specific stored revision in a manifest-keyed slot.
///
/// Unlike [`template_artifacts_for_slot`], this never follows the slot's
/// `current` symlink. Callers use it for content-addressed restore, where
/// selecting the current revision would silently boot newer artifacts than
/// the recorded node names.
#[instrument(skip_all, fields(slot_hash = slot_hash, revision = revision_hash))]
pub fn template_artifacts_for_slot_revision(
    slot_hash: &str,
    revision_hash: &str,
) -> Result<(PersistedManifest, String, Option<String>, String, String)> {
    let persisted = template_load_slot(slot_hash)?;
    template_artifacts_for_slot_revision_with_manifest(slot_hash, revision_hash, persisted)
}

fn template_artifacts_for_slot_revision_with_manifest(
    slot_hash: &str,
    revision_hash: &str,
    persisted: PersistedManifest,
) -> Result<(PersistedManifest, String, Option<String>, String, String)> {
    validate_slot_revision(revision_hash)?;
    let rev_dir = slot_revision_dir(slot_hash, revision_hash);

    let vmlinux = format!("{rev_dir}/vmlinux");
    let rootfs = format!("{rev_dir}/rootfs.ext4");
    let initrd_candidate = format!("{rev_dir}/initrd");

    if !std::path::Path::new(&vmlinux).exists() {
        anyhow::bail!(
            "Slot '{}' has no vmlinux (run `mvmctl build {}`)",
            slot_hash,
            persisted.manifest_path
        );
    }
    if !std::path::Path::new(&rootfs).exists() {
        anyhow::bail!(
            "Slot '{}' has no rootfs (run `mvmctl build {}`)",
            slot_hash,
            persisted.manifest_path
        );
    }

    let has_initrd = std::path::Path::new(&initrd_candidate).exists();
    let initrd_path = if has_initrd {
        Some(initrd_candidate)
    } else {
        None
    };

    Ok((
        persisted,
        vmlinux,
        initrd_path,
        rootfs,
        revision_hash.to_string(),
    ))
}

/// Resolve a bundle-sha256 reference through
/// [`mvm_core::plan::BundleRegistry`] (default path
/// `~/.mvm/bundles/<sha>/`). Returns the same shape as
/// [`template_artifacts`] / [`template_artifacts_for_slot`] so the
/// dispatch fan-in is uniform.
///
/// `revision_hash` for a bundle equals the bundle sha — bundles are
/// content-addressed, so the "revision" of a content-addressed unit
/// is just its hash. `TemplateSpec.template_id` is set the same way.
///
/// `vcpus` / `mem_mib` come from operator config defaults because
/// the bundle manifest doesn't carry resources today (a future
/// schema bump would let bundles declare them; for now `mvmctl machine run`
/// `--cpus` / `--memory` override). The CLI surfaces this as a
/// "bundle X uses default resources" info line so users aren't
/// surprised when no per-template defaults flow through.
pub(super) fn bundle_artifacts_for_sha(
    bundle_sha256: &str,
) -> Result<(TemplateSpec, String, Option<String>, String, String)> {
    use mvm_core::plan::ArtifactRole;

    let registry = mvm_core::plan::BundleRegistry::default_path()
        .context("resolving default bundle registry root")?;
    let installed = match registry
        .find(bundle_sha256)
        .with_context(|| format!("looking up bundle {bundle_sha256} in registry"))?
    {
        Some(installed) => installed,
        None => {
            super::snapshot::installed_bundle_verified_manifest(bundle_sha256)?
                .with_context(|| {
                    format!(
                        "no installed bundle for {bundle_sha256} — run `mvmctl bundle install` first"
                    )
                })?;
            let archive = registry.archive_path(bundle_sha256);
            let trust = super::snapshot::release_trust_for_installed_archive(&archive)?;
            match super::snapshot::host_verifying_key()? {
                Some(key) => {
                    let id = mvm_core::plan::bundle::key_id_from_pubkey(&key);
                    let trust = mvm_core::plan::bundle::LocalBundleTrustStore::new(trust, id, key);
                    registry.materialize_cached(bundle_sha256, &trust)?
                }
                None => registry.materialize_cached(bundle_sha256, &trust)?,
            }
        }
    };

    let kernel = installed
        .path_for_role(&ArtifactRole::Kernel)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "bundle {bundle_sha256} has no Kernel artifact — manifest is missing a vmlinux entry"
            )
        })?
        .to_string_lossy()
        .into_owned();
    let rootfs = installed
        .path_for_role(&ArtifactRole::Rootfs)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "bundle {bundle_sha256} has no Rootfs artifact — manifest is missing a rootfs entry"
            )
        })?
        .to_string_lossy()
        .into_owned();
    let initrd = installed
        .path_for_role(&ArtifactRole::Initrd)
        .map(|p| p.to_string_lossy().into_owned());

    // Resource resolution: bundle manifest's `resources` field
    // wins when set (BUNDLE_SCHEMA_VERSION 2+ bundles ship this).
    // Falls back to operator config for v1 bundles or when the
    // publisher chose to omit. CLI `--cpus` / `--memory` still
    // override both at `mvmctl machine run` time.
    let user_cfg = mvm_core::user_config::load(None);
    let (vcpus_u32, mem_mib) = match installed.manifest.resources.as_ref() {
        Some(r) => (r.vcpus, r.mem_mib),
        None => (user_cfg.default_cpus, user_cfg.default_memory_mib),
    };
    let now = mvm_core::util::time::utc_now_rfc3339();
    let spec = TemplateSpec {
        schema_version: mvm_core::template::CURRENT_SCHEMA_VERSION,
        template_id: bundle_sha256.to_string(),
        flake_ref: format!("bundle:{bundle_sha256}"),
        profile: installed.manifest.profile.clone().unwrap_or_default(),
        vcpus: u8::try_from(vcpus_u32.min(u32::from(u8::MAX))).unwrap_or(u8::MAX),
        mem_mib,
        mem_initial_mib: None,
        data_disk_mib: 0,
        created_at: installed.manifest.created_at.clone(),
        updated_at: now,
        default_network_policy: None,
    };

    // Bundle sha == revision, since bundles are content-addressed.
    Ok((spec, kernel, initrd, rootfs, bundle_sha256.to_string()))
}

/// Validate a stored slot revision label as a single path component.
///
/// Revision labels need not be hexadecimal hashes.
pub fn validate_slot_revision(revision: &str) -> Result<()> {
    if revision.is_empty()
        || revision.contains('/')
        || revision.contains('\\')
        || revision == "."
        || revision == ".."
    {
        anyhow::bail!("invalid slot revision hash {revision:?}");
    }
    Ok(())
}

/// Resolve a revision within its slot, including intermediate symlink targets.
/// These checks assume the tree is not concurrently modified by an attacker.
pub(super) fn checked_slot_revision_dir(
    slot_hash: &str,
    revision: &str,
) -> Result<std::path::PathBuf> {
    validate_slot_revision(revision)?;
    let slot = std::fs::canonicalize(mvm_core::manifest::slot_dir(slot_hash))?;
    let revisions = std::fs::canonicalize(slot.join("artifacts/revisions"))?;
    anyhow::ensure!(
        revisions.starts_with(&slot),
        "slot revisions directory escapes slot"
    );
    let path = std::fs::canonicalize(revisions.join(revision))?;
    anyhow::ensure!(
        path.starts_with(&revisions) && path.is_dir(),
        "slot revision escapes revisions directory or is not a directory"
    );
    Ok(path)
}

/// Resolve a regular file within a revision. Internal symlinks are allowed;
/// escaping symlinks and non-regular files are rejected before opening.
pub(super) fn checked_revision_file(
    revision_dir: &std::path::Path,
    name: &str,
) -> Result<std::path::PathBuf> {
    use std::path::{Component, Path};

    anyhow::ensure!(
        !name.is_empty()
            && !name.contains('\\')
            && Path::new(name)
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
        "invalid revision artifact path {name:?}"
    );
    let path = std::fs::canonicalize(revision_dir.join(name))?;
    anyhow::ensure!(
        path.starts_with(revision_dir),
        "revision artifact {name:?} escapes revision directory"
    );
    anyhow::ensure!(
        std::fs::metadata(&path)?.is_file(),
        "revision artifact {name:?} is not a regular file"
    );
    Ok(path)
}

/// Verify a slot's artifacts against its `checksums.json`. Returns
/// `Ok(())` if every recorded file matches; an error otherwise listing
/// which file mismatched. The checksums file is written by
/// `template_push_slot` and is also produced inline by
/// `template_build_from_manifest` once push lands; until then a slot
/// without a `checksums.json` errors with a hint.
///
/// `revision` selects a specific revision; `None` resolves the slot's
/// `current` symlink.
#[instrument(skip_all, fields(slot_hash = slot_hash, revision = ?revision))]
pub fn template_verify_slot(slot_hash: &str, revision: Option<&str>) -> Result<()> {
    let rev = match revision {
        Some(r) => r.to_string(),
        None => current_revision_id_for_slot(slot_hash)?,
    };
    let rev_dir = checked_slot_revision_dir(slot_hash, &rev).with_context(|| {
        missing_checksums_message(
            &std::path::Path::new(&slot_revision_dir(slot_hash, &rev)).join("checksums.json"),
        )
    })?;
    verify_slot_revision_dir(slot_hash, &rev, &rev_dir)
}

fn missing_checksums_message(path: &std::path::Path) -> String {
    format!(
        "Missing {} — checksums are written by `mvmctl manifest push` (slice 8b not yet shipped). Run `mvmctl build --force` to repopulate the slot, then verify will work after push lands.",
        path.display()
    )
}

fn verify_slot_revision_dir(slot_hash: &str, rev: &str, rev_dir: &std::path::Path) -> Result<()> {
    let sums_path = rev_dir.join("checksums.json");
    let sums_bytes = checked_revision_file(rev_dir, "checksums.json")
        .and_then(|path| Ok(std::fs::read(path)?))
        .with_context(|| missing_checksums_message(&sums_path))?;
    let checksums: Checksums = serde_json::from_slice(&sums_bytes)
        .with_context(|| format!("Corrupt {}", sums_path.display()))?;

    let mut mismatches = Vec::new();
    for (name, expected_hex) in &checksums.files {
        let path = match checked_revision_file(rev_dir, name) {
            Ok(path) => path,
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                mismatches.push(format!("{}: missing", name));
                continue;
            }
            Err(error) => return Err(error),
        };
        let actual = sha256_hex(&path)?;
        if &actual != expected_hex {
            mismatches.push(format!(
                "{}: expected {}, got {}",
                name,
                &expected_hex[..expected_hex.len().min(12)],
                &actual[..actual.len().min(12)]
            ));
        }
    }

    if !mismatches.is_empty() {
        anyhow::bail!(
            "Slot {} revision {} failed verification:\n  - {}",
            slot_hash,
            rev,
            mismatches.join("\n  - ")
        );
    }
    Ok(())
}

/// Load the current revision metadata for a template (if any).
///
/// Returns `None` if the template has no built revision or if `revision.json`
/// cannot be read/parsed.
pub fn template_load_current_revision(id: &str) -> Result<Option<TemplateRevision>> {
    let rev = match current_revision_id(id) {
        Ok(r) => r,
        Err(_) => return Ok(None),
    };
    let rev_dir = template_revision_dir(id, &rev);
    let meta_path = format!("{}/revision.json", rev_dir);
    let data = match std::fs::read_to_string(&meta_path) {
        Ok(d) if !d.trim().is_empty() => d,
        _ => return Ok(None),
    };
    let revision: TemplateRevision = serde_json::from_str(&data)
        .with_context(|| format!("Corrupt revision.json for template {}", id))?;
    Ok(Some(revision))
}

/// Artifact integrity manifest used by template push/pull.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct Checksums {
    #[serde(default)]
    pub schema_version: u32,
    pub template_id: String,
    pub revision_hash: String,
    pub files: std::collections::BTreeMap<String, String>,
}

#[instrument(skip_all, fields(template_id))]
pub fn current_revision_id(template_id: &str) -> Result<String> {
    use std::os::unix::ffi::OsStrExt;

    let link = template_current_symlink(template_id);
    let target = std::fs::read_link(&link)
        .with_context(|| format!("Template has no current revision: {}", template_id))?;
    let raw = target.as_os_str().as_bytes();
    let raw = std::str::from_utf8(raw)
        .unwrap_or_default()
        .trim()
        .to_string();
    let rev = raw.strip_prefix("revisions/").unwrap_or(&raw).to_string();
    if rev.is_empty() {
        anyhow::bail!("Template current symlink is empty: {}", link);
    }
    Ok(rev)
}

/// Compute the SHA-256 hex digest of a file.
pub fn sha256_hex(path: &std::path::Path) -> Result<String> {
    let bytes =
        std::fs::read(path).with_context(|| format!("Failed to read {}", path.display()))?;
    Ok(mvm_contract::hash::sha256_hex(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_kernel_source_prefers_built_kernel() {
        let tmp = tempfile::tempdir().unwrap();
        let built = tmp.path().join("build").join("vmlinux");
        std::fs::create_dir_all(built.parent().unwrap()).unwrap();
        std::fs::write(&built, b"built-kernel").unwrap();
        let cache = tmp.path().join("cache");

        let selected = slot_kernel_source(&built, &cache, GuestArch::X86_64, false).unwrap();

        assert_eq!(selected, built);
    }

    #[test]
    fn slot_kernel_source_prefers_verified_workload_kernel_for_aarch64() {
        let tmp = tempfile::tempdir().unwrap();
        let built = tmp.path().join("build").join("vmlinux");
        let workload = mvm_build::kernel_fetch::cached_kernel_path(
            &tmp.path().join("cache"),
            "aarch64",
            "workload",
        );
        std::fs::create_dir_all(workload.parent().unwrap()).unwrap();
        std::fs::write(&workload, b"workload-kernel").unwrap();
        mvm_build::kernel_fetch::record_kernel_digest(&workload).unwrap();

        let selected =
            slot_kernel_source(&built, &tmp.path().join("cache"), GuestArch::Aarch64, false)
                .unwrap();

        assert_eq!(selected, workload);
    }

    /// x86_64 takes the workload kernel over the builder kernel, same as
    /// aarch64.
    ///
    /// This test asserted the opposite, and the behaviour it pinned is the
    /// bug: mvm-images' builder kernel force-drops `BLK_DEV_DM` and
    /// `DM_VERITY` because the builder VM boots `ro` with no roothash and
    /// never opens a dm device — "verified boot is a workload-kernel concern".
    /// So a sealed workload booted on the builder kernel died in activation on
    /// `open /dev/mapper/control: No such file or directory`, a device its
    /// kernel was deliberately built without, and the nightly
    /// documented-surface lane was red on it.
    ///
    /// The preference existed to avoid disturbing an established boot path.
    /// What it preserved was the failure.
    #[test]
    fn slot_kernel_source_prefers_the_workload_kernel_on_x86_64_too() {
        let tmp = tempfile::tempdir().unwrap();
        let built = tmp.path().join("build").join("vmlinux");
        let cache = tmp.path().join("cache");
        let builder = cache.join("builder-vm").join("x86_64").join("vmlinux");
        let workload = mvm_build::kernel_fetch::cached_kernel_path(&cache, "x86_64", "workload");
        std::fs::create_dir_all(builder.parent().unwrap()).unwrap();
        std::fs::write(&builder, b"builder-kernel").unwrap();
        std::fs::create_dir_all(workload.parent().unwrap()).unwrap();
        std::fs::write(&workload, b"workload-kernel").unwrap();
        mvm_build::kernel_fetch::record_kernel_digest(&workload).unwrap();

        let selected = slot_kernel_source(&built, &cache, GuestArch::X86_64, false).unwrap();

        assert_eq!(
            selected, workload,
            "a workload guest needs the kernel that carries device-mapper"
        );
    }

    /// The builder kernel remains the fallback when no workload kernel is
    /// cached.
    ///
    /// Refusing outright would strand a host that can still boot an unsealed
    /// guest, which never opens a dm device at all. The ordering is a
    /// preference, not a requirement.
    #[test]
    fn slot_kernel_source_falls_back_to_the_builder_kernel_when_no_workload_kernel_is_cached() {
        let tmp = tempfile::tempdir().unwrap();
        let built = tmp.path().join("build").join("vmlinux");
        let cache = tmp.path().join("cache");
        let builder = cache.join("builder-vm").join("x86_64").join("vmlinux");
        std::fs::create_dir_all(builder.parent().unwrap()).unwrap();
        std::fs::write(&builder, b"builder-kernel").unwrap();

        let selected = slot_kernel_source(&built, &cache, GuestArch::X86_64, false).unwrap();

        assert_eq!(selected, builder);
    }

    /// The builder kernel has no dm-verity, so a sealed build never falls back
    /// to it: the install refuses and names the workload kernel.
    #[test]
    fn a_sealed_build_refuses_the_builder_kernel_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let built = tmp.path().join("build").join("vmlinux");
        let cache = tmp.path().join("cache");
        let builder = cache.join("builder-vm").join("x86_64").join("vmlinux");
        std::fs::create_dir_all(builder.parent().unwrap()).unwrap();
        std::fs::write(&builder, b"builder-kernel").unwrap();

        let error = slot_kernel_source(&built, &cache, GuestArch::X86_64, true)
            .expect_err("a sealed build needs dm-verity")
            .to_string();

        assert!(error.contains("sealed"), "{error}");
        assert!(
            error.contains("mvmctl kernel build --which workload"),
            "{error}"
        );
    }

    #[test]
    fn slot_kernel_source_uses_verified_workload_kernel_for_x86_64_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let built = tmp.path().join("build").join("vmlinux");
        let cache = tmp.path().join("cache");
        let workload = mvm_build::kernel_fetch::cached_kernel_path(&cache, "x86_64", "workload");
        std::fs::create_dir_all(workload.parent().unwrap()).unwrap();
        std::fs::write(&workload, b"workload-kernel").unwrap();
        mvm_build::kernel_fetch::record_kernel_digest(&workload).unwrap();

        let selected = slot_kernel_source(&built, &cache, GuestArch::X86_64, false).unwrap();

        assert_eq!(selected, workload);
    }

    #[test]
    fn slot_kernel_source_falls_back_to_builder_kernel_when_workload_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let built = tmp.path().join("build").join("vmlinux");
        let fallback = tmp
            .path()
            .join("cache")
            .join("builder-vm")
            .join("x86_64")
            .join("vmlinux");
        std::fs::create_dir_all(fallback.parent().unwrap()).unwrap();
        std::fs::write(&fallback, b"fallback-kernel").unwrap();

        let selected =
            slot_kernel_source(&built, &tmp.path().join("cache"), GuestArch::X86_64, false)
                .unwrap();

        assert_eq!(selected, fallback);
    }

    #[test]
    fn slot_kernel_source_errors_without_built_or_fallback_kernel() {
        let tmp = tempfile::tempdir().unwrap();
        let built = tmp.path().join("build").join("vmlinux");
        let err = slot_kernel_source(&built, &tmp.path().join("cache"), GuestArch::X86_64, false)
            .unwrap_err()
            .to_string();

        assert!(err.contains("flake build produced no vmlinux"));
        assert!(err.contains("kernels/x86_64/workload/vmlinux"));
    }

    #[test]
    fn slot_sidecar_source_selects_builder_sidecar() {
        let tmp = tempfile::tempdir().unwrap();
        let sidecar = tmp.path().join(mvm_build::builder_vm::SIDECAR_FILENAME);
        std::fs::write(&sidecar, b"{\"overlay_aware\":true}").unwrap();

        let selected = slot_sidecar_source(tmp.path()).unwrap();

        assert_eq!(selected, sidecar);
    }

    #[test]
    fn slot_sidecar_source_errors_without_builder_sidecar() {
        let tmp = tempfile::tempdir().unwrap();
        let err = slot_sidecar_source(tmp.path()).unwrap_err().to_string();

        assert!(err.contains("flake build produced no runtime sidecar"));
        assert!(err.contains(mvm_build::builder_vm::SIDECAR_FILENAME));
    }

    // -----------------------------------------------------------------
    // install_revision_artifacts (pure helper, no VM). This is the
    // host-to-host copy that `template_build_from_manifest` used to
    // wrongly shell through `run_in_vm` — both the build output and
    // the slot's revision directory are host paths.
    // -----------------------------------------------------------------

    fn fake_sources(build: &std::path::Path) -> RevisionArtifactSources {
        RevisionArtifactSources {
            kernel: build.join("vmlinux"),
            initrd: Some(build.join("initrd")),
            rootfs: build.join("rootfs.ext4"),
            sidecar: build.join(mvm_build::builder_vm::SIDECAR_FILENAME),
            // Deliberately does not exist: exercises the best-effort
            // "only install if present" path.
            oci_tarball: build.join("image.tar.gz"),
            fc_base_json: "{\"boot-source\":{}}".to_string(),
        }
    }

    #[test]
    fn install_revision_artifacts_copies_kernel_rootfs_and_relinks_current_without_a_vm() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let build = tmp.path().join("build");
        std::fs::create_dir_all(&build).unwrap();
        std::fs::write(build.join("vmlinux"), b"K").unwrap();
        std::fs::write(build.join("initrd"), b"I").unwrap();
        std::fs::write(build.join("rootfs.ext4"), b"R").unwrap();
        std::fs::write(build.join(mvm_build::builder_vm::SIDECAR_FILENAME), b"{}").unwrap();
        // Nix store outputs are read-only; the helper must chmod the
        // installed rootfs writable regardless.
        std::fs::set_permissions(
            build.join("rootfs.ext4"),
            std::fs::Permissions::from_mode(0o444),
        )
        .unwrap();

        let slot_dir = tmp.path().join("slot");
        let rev_dst = slot_dir.join("artifacts").join("revisions").join("rev-1");
        let current_link = slot_dir.join("current");
        let sources = fake_sources(&build);

        install_revision_artifacts(&sources, &rev_dst, &current_link, "rev-1").unwrap();

        assert_eq!(std::fs::read(rev_dst.join("vmlinux")).unwrap(), b"K");
        assert_eq!(std::fs::read(rev_dst.join("initrd")).unwrap(), b"I");
        assert_eq!(std::fs::read(rev_dst.join("rootfs.ext4")).unwrap(), b"R");
        assert_eq!(
            std::fs::read(rev_dst.join(mvm_build::builder_vm::SIDECAR_FILENAME)).unwrap(),
            b"{}"
        );
        assert_eq!(
            std::fs::read(rev_dst.join("fc-base.json")).unwrap(),
            sources.fc_base_json.as_bytes()
        );
        // Best-effort OCI tarball was never created by the test fixture.
        assert!(!rev_dst.join("image.tar.gz").exists());

        let rootfs_mode = std::fs::metadata(rev_dst.join("rootfs.ext4"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            rootfs_mode & 0o200,
            0o200,
            "installed rootfs must be owner-writable"
        );

        let target = std::fs::read_link(&current_link).unwrap();
        assert_eq!(
            target,
            std::path::PathBuf::from("artifacts/revisions/rev-1")
        );
    }

    /// Reinstalling a revision that is already installed — what a dev-build
    /// cache hit does — must succeed even though every source is a read-only
    /// Nix output. The first install used to copy `mvm-meta.json` in at 0444,
    /// and the second was refused with "Permission denied" opening it.
    #[cfg(unix)]
    #[test]
    fn install_revision_artifacts_reinstalls_over_read_only_nix_outputs() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let build = tmp.path().join("build");
        std::fs::create_dir_all(&build).unwrap();
        let files: [(&str, &[u8]); 5] = [
            ("vmlinux", b"K"),
            ("initrd", b"I"),
            ("rootfs.ext4", b"R"),
            (mvm_build::builder_vm::SIDECAR_FILENAME, b"{\"v\":1}"),
            ("image.tar.gz", b"OCI"),
        ];
        for (name, bytes) in files {
            let path = build.join(name);
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        }

        let slot_dir = tmp.path().join("slot");
        let rev_dst = slot_dir.join("artifacts").join("revisions").join("rev-1");
        let current_link = slot_dir.join("current");
        let sources = fake_sources(&build);

        install_revision_artifacts(&sources, &rev_dst, &current_link, "rev-1").unwrap();
        install_revision_artifacts(&sources, &rev_dst, &current_link, "rev-1")
            .expect("reinstalling an already-installed revision must succeed");

        for (name, bytes) in files {
            let dest = rev_dst.join(name);
            assert_eq!(
                std::fs::read(&dest).unwrap(),
                bytes,
                "{} must carry the source's bytes",
                dest.display()
            );
            let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
            assert_eq!(
                mode & 0o200,
                0o200,
                "{} must be owner-writable",
                dest.display()
            );
        }
        assert_eq!(
            std::fs::read_link(&current_link).unwrap(),
            std::path::PathBuf::from("artifacts/revisions/rev-1")
        );
    }

    #[test]
    fn install_revision_artifacts_installs_oci_tarball_when_present() {
        let tmp = tempfile::tempdir().unwrap();
        let build = tmp.path().join("build");
        std::fs::create_dir_all(&build).unwrap();
        std::fs::write(build.join("vmlinux"), b"K").unwrap();
        std::fs::write(build.join("rootfs.ext4"), b"R").unwrap();
        std::fs::write(build.join(mvm_build::builder_vm::SIDECAR_FILENAME), b"{}").unwrap();
        std::fs::write(build.join("image.tar.gz"), b"OCI").unwrap();

        let rev_dst = tmp.path().join("slot/artifacts/revisions/rev-1");
        let current_link = tmp.path().join("slot/current");
        let mut sources = fake_sources(&build);
        sources.initrd = None;

        install_revision_artifacts(&sources, &rev_dst, &current_link, "rev-1").unwrap();

        assert_eq!(std::fs::read(rev_dst.join("image.tar.gz")).unwrap(), b"OCI");
        assert!(!rev_dst.join("initrd").exists());
    }

    /// A sealed build directory: an image with an ext4 superblock (4 KiB
    /// blocks), sealed by the same writer the build uses, plus the sidecar.
    fn sealed_build(root: &std::path::Path) -> (std::path::PathBuf, String) {
        let build = root.join("build");
        std::fs::create_dir_all(&build).unwrap();
        let mut image = vec![0u8; 8192];
        image[1048..1052].copy_from_slice(&2u32.to_le_bytes());
        image[1080..1082].copy_from_slice(&0xEF53u16.to_le_bytes());
        image[4096..4100].copy_from_slice(b"data");
        std::fs::write(build.join("rootfs.ext4"), &image).unwrap();
        std::fs::write(build.join("vmlinux"), b"K").unwrap();
        std::fs::write(build.join(mvm_build::builder_vm::SIDECAR_FILENAME), b"{}").unwrap();
        let roothash = mvm_build::rootfs::emit_verity_sidecars(&build.join("rootfs.ext4")).unwrap();
        (build, roothash)
    }

    fn install_sealed(
        build: &std::path::Path,
        root: &std::path::Path,
    ) -> Result<std::path::PathBuf> {
        let rev_dst = root.join("slot/artifacts/revisions/rev-1");
        let mut sources = fake_sources(build);
        sources.initrd = None;
        install_revision_artifacts(&sources, &rev_dst, &root.join("slot/current"), "rev-1")?;
        Ok(rev_dst)
    }

    /// The next build of the same slot: other rootfs bytes, sealed again.
    fn rebuild(build: &std::path::Path) -> String {
        let mut image = std::fs::read(build.join("rootfs.ext4")).unwrap();
        image[4096..4100].copy_from_slice(b"next");
        std::fs::write(build.join("rootfs.ext4"), &image).unwrap();
        mvm_build::rootfs::emit_verity_sidecars(&build.join("rootfs.ext4")).unwrap()
    }

    #[test]
    fn a_revision_installed_from_a_sealed_build_exposes_the_builds_verity_pair() {
        let tmp = tempfile::tempdir().unwrap();
        let (build, roothash) = sealed_build(tmp.path());

        let rev_dst = install_sealed(&build, tmp.path()).unwrap();

        let (verity, probed) = crate::microvm::probe_verity_sidecar(
            &rev_dst.join("rootfs.ext4").display().to_string(),
        )
        .unwrap();
        assert_eq!(probed.as_deref(), Some(roothash.as_str()));
        assert_eq!(
            std::fs::read(verity.expect("tree beside the revision rootfs")).unwrap(),
            std::fs::read(build.join("rootfs.verity")).unwrap()
        );
        assert!(
            std::fs::read_dir(&rev_dst).unwrap().all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".reseal")),
            "the private sealing directory is removed"
        );
    }

    #[test]
    fn a_tampered_or_half_verity_pair_is_refused_and_leaves_the_live_revision_untouched() {
        type Tamper = fn(&std::path::Path);
        let malformed = "incomplete or malformed";
        let cases: [(&str, Tamper, &str); 5] = [
            (
                "foreign root hash",
                |b| {
                    std::fs::write(b.join("rootfs.roothash"), format!("{}\n", "a".repeat(64)))
                        .unwrap()
                },
                "seals to",
            ),
            (
                "malformed root hash",
                |b| std::fs::write(b.join("rootfs.roothash"), b"not-a-hash").unwrap(),
                malformed,
            ),
            (
                "missing root hash",
                |b| std::fs::remove_file(b.join("rootfs.roothash")).unwrap(),
                malformed,
            ),
            (
                "missing tree",
                |b| std::fs::remove_file(b.join("rootfs.verity")).unwrap(),
                malformed,
            ),
            (
                "dangling tree link and no root hash",
                |b| {
                    std::fs::remove_file(b.join("rootfs.verity")).unwrap();
                    std::fs::remove_file(b.join("rootfs.roothash")).unwrap();
                    std::os::unix::fs::symlink(b.join("gone"), b.join("rootfs.verity")).unwrap();
                },
                malformed,
            ),
        ];
        for (what, tamper, expected) in cases {
            let tmp = tempfile::tempdir().unwrap();
            let (build, _) = sealed_build(tmp.path());
            let rev_dst = install_sealed(&build, tmp.path()).unwrap();
            let before = revision_snapshot(tmp.path());
            tamper(&build);

            let error = format!("{:#}", install_sealed(&build, tmp.path()).expect_err(what));

            assert!(error.contains(expected), "{what}: {error}");
            assert_eq!(revision_snapshot(tmp.path()), before, "{what}");
            assert!(
                crate::microvm::probe_verity_sidecar(
                    &rev_dst.join("rootfs.ext4").display().to_string()
                )
                .unwrap()
                .1
                .is_some(),
                "{what}: the live revision stays sealed"
            );
        }
    }

    /// Every file of the installed slot, by relative path, and where `current`
    /// points: what a refused install must leave byte-identical.
    fn revision_snapshot(
        root: &std::path::Path,
    ) -> (
        std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
        std::path::PathBuf,
    ) {
        let rev_dst = root.join("slot/artifacts/revisions/rev-1");
        let files = std::fs::read_dir(&rev_dst)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (
                    path.strip_prefix(&rev_dst).unwrap().to_path_buf(),
                    std::fs::read(&path).unwrap(),
                )
            })
            .collect();
        (
            files,
            std::fs::read_link(root.join("slot/current")).unwrap(),
        )
    }

    /// A changed build pair over rootfs bytes it does not describe is refused,
    /// and the sealed revision `current` names is left exactly as it was.
    #[test]
    fn a_refused_reseal_leaves_the_live_revision_and_current_byte_identical() {
        let tmp = tempfile::tempdir().unwrap();
        let (build, roothash) = sealed_build(tmp.path());
        let rev_dst = install_sealed(&build, tmp.path()).unwrap();
        let before = revision_snapshot(tmp.path());
        let pair = PAIR.map(|name| std::fs::read(build.join(name)).unwrap());
        rebuild(&build);
        // The build's pair now describes other bytes than its rootfs.
        let mut image = std::fs::read(build.join("rootfs.ext4")).unwrap();
        image[4096] ^= 1;
        std::fs::write(build.join("rootfs.ext4"), &image).unwrap();
        assert_ne!(
            PAIR.map(|name| std::fs::read(build.join(name)).unwrap()),
            pair
        );

        let error = format!(
            "{:#}",
            install_sealed(&build, tmp.path()).expect_err("refused")
        );

        assert!(error.contains("seals to"), "{error}");
        assert_eq!(revision_snapshot(tmp.path()), before);
        let (_, probed) = crate::microvm::probe_verity_sidecar(
            &rev_dst.join("rootfs.ext4").display().to_string(),
        )
        .unwrap();
        assert_eq!(probed.as_deref(), Some(roothash.as_str()));
    }

    /// A crash at any point while a verified rootfs is placed into a revision
    /// that already had a pair leaves it still probing sealed, and never a new
    /// rootfs beside an old pair. (A brand-new revision is not named by
    /// `current` until the install relinks it last.)
    #[test]
    fn every_intermediate_placement_of_a_sealed_revision_still_probes_sealed() {
        for crashed_after in 0..SEALED_PLACEMENT.len() {
            let tmp = tempfile::tempdir().unwrap();
            let (build, old) = sealed_build(tmp.path());
            let rev_dst = install_sealed(&build, tmp.path()).unwrap();
            let new = rebuild(&build);
            let StagedRootfs::Sealed(scratch) =
                stage_rootfs(&build.join("rootfs.ext4"), &rev_dst).unwrap()
            else {
                panic!("a changed build stages a sealed rootfs");
            };
            for name in &SEALED_PLACEMENT[..crashed_after] {
                std::fs::rename(scratch.join(name), rev_dst.join(name)).unwrap();
            }

            let (_, probed) = crate::microvm::probe_verity_sidecar(
                &rev_dst.join("rootfs.ext4").display().to_string(),
            )
            .unwrap();
            let probed = probed.expect("still sealed");
            let new_rootfs = std::fs::read(rev_dst.join("rootfs.ext4")).unwrap()
                == std::fs::read(build.join("rootfs.ext4")).unwrap();
            assert!(
                !new_rootfs || probed == new,
                "after {crashed_after} renames: a new rootfs sits beside the old pair"
            );
            assert!(probed == old || probed == new, "after {crashed_after}");
        }
    }

    #[test]
    fn a_reinstall_that_fails_to_write_keeps_the_previous_pair() {
        let tmp = tempfile::tempdir().unwrap();
        let (build, roothash) = sealed_build(tmp.path());
        let rev_dst = install_sealed(&build, tmp.path()).unwrap();
        let previous_tree = std::fs::read(rev_dst.join("rootfs.verity")).unwrap();
        rebuild(&build);
        // The private directory cannot be created, so the new pair is never written.
        std::fs::write(rev_dst.join(format!(".reseal-{}", std::process::id())), b"").unwrap();

        let error = format!(
            "{:#}",
            install_sealed(&build, tmp.path()).expect_err("blocked")
        );

        assert!(error.contains("creating"), "{error}");
        let (verity, probed) = crate::microvm::probe_verity_sidecar(
            &rev_dst.join("rootfs.ext4").display().to_string(),
        )
        .unwrap();
        assert_eq!(probed.as_deref(), Some(roothash.as_str()));
        assert_eq!(
            std::fs::read(verity.expect("previous tree kept")).unwrap(),
            previous_tree
        );
    }

    /// A build whose sidecar declares it sealed but carries no pair (a reused
    /// cache directory, or one from before the host sealed builds) is sealed:
    /// it gets no builder kernel and is refused, never installed unsealed.
    #[test]
    fn a_build_declared_sealed_without_its_pair_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let (build, _) = sealed_build(tmp.path());
        std::fs::remove_file(build.join("rootfs.verity")).unwrap();
        std::fs::remove_file(build.join("rootfs.roothash")).unwrap();
        std::fs::write(
            build.join(mvm_build::builder_vm::SIDECAR_FILENAME),
            br#"{"sealed":true}"#,
        )
        .unwrap();
        let cache = tmp.path().join("cache");
        let builder = cache.join("builder-vm").join("x86_64").join("vmlinux");
        std::fs::create_dir_all(builder.parent().unwrap()).unwrap();
        std::fs::write(&builder, b"builder-kernel").unwrap();

        let sealed = build_is_sealed(&build).unwrap();
        let kernel = slot_kernel_source(&build.join("none"), &cache, GuestArch::X86_64, sealed);
        let install = install_sealed(&build, tmp.path());

        assert!(sealed);
        let kernel = format!("{:#}", kernel.expect_err("no builder kernel"));
        assert!(
            kernel.contains("mvmctl kernel build --which workload"),
            "{kernel}"
        );
        let install = format!("{:#}", install.expect_err("not installed unsealed"));
        assert!(install.contains("incomplete or malformed"), "{install}");
    }

    #[test]
    fn a_stale_sealing_directory_is_removed_and_does_not_block_an_install() {
        let tmp = tempfile::tempdir().unwrap();
        let (build, _) = sealed_build(tmp.path());
        let rev_dst = install_sealed(&build, tmp.path()).unwrap();
        let roothash = rebuild(&build);
        let stale = rev_dst.join(format!(".reseal-{}", std::process::id()));
        std::fs::create_dir(&stale).unwrap();
        std::fs::hard_link(rev_dst.join("rootfs.ext4"), stale.join("rootfs.ext4")).unwrap();

        install_sealed(&build, tmp.path()).expect("a crashed run's directory is cleared");

        assert!(!stale.exists(), "the stale link is released");
        let (_, probed) = crate::microvm::probe_verity_sidecar(
            &rev_dst.join("rootfs.ext4").display().to_string(),
        )
        .unwrap();
        assert_eq!(probed.as_deref(), Some(roothash.as_str()));
    }

    #[test]
    fn a_reinstall_whose_rootfs_cannot_be_sealed_keeps_the_previous_pair() {
        let tmp = tempfile::tempdir().unwrap();
        let (build, roothash) = sealed_build(tmp.path());
        let rev_dst = install_sealed(&build, tmp.path()).unwrap();
        let previous_tree = std::fs::read(rev_dst.join("rootfs.verity")).unwrap();
        std::fs::write(build.join("rootfs.ext4"), b"no superblock").unwrap();
        // A different build pair, so the reseal runs and fails inside the writer.
        std::fs::write(
            build.join("rootfs.roothash"),
            format!("{}\n", "d".repeat(64)),
        )
        .unwrap();

        let error = format!(
            "{:#}",
            install_sealed(&build, tmp.path()).expect_err("unsealable")
        );

        assert!(error.contains("sealing"), "{error}");
        assert_eq!(
            std::fs::read(rev_dst.join("rootfs.verity")).unwrap(),
            previous_tree
        );
        assert_eq!(
            std::fs::read_to_string(rev_dst.join("rootfs.roothash"))
                .unwrap()
                .trim(),
            roothash
        );
        assert!(
            std::fs::read_dir(&rev_dst).unwrap().all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".reseal")),
            "the private sealing directory is removed"
        );
    }

    /// A cached launch reinstalls the same build: the pair the first install
    /// verified is kept, not recomputed; a changed build pair still reseals.
    #[test]
    fn reinstalling_the_same_build_keeps_its_verified_pair_without_resealing() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let (build, _) = sealed_build(tmp.path());
        let rev_dst = install_sealed(&build, tmp.path()).unwrap();
        let inodes = |dir: &std::path::Path| {
            ["rootfs.verity", "rootfs.roothash"]
                .map(|name| std::fs::metadata(dir.join(name)).unwrap().ino())
        };
        let first = inodes(&rev_dst);

        install_sealed(&build, tmp.path()).unwrap();

        assert_eq!(
            inodes(&rev_dst),
            first,
            "the pair is neither recomputed nor moved"
        );

        let next = rebuild(&build);

        install_sealed(&build, tmp.path()).unwrap();

        let (_, probed) = crate::microvm::probe_verity_sidecar(
            &rev_dst.join("rootfs.ext4").display().to_string(),
        )
        .unwrap();
        assert_eq!(
            probed.as_deref(),
            Some(next.as_str()),
            "a changed build reseals"
        );
    }

    /// The trade-off of keeping the pair: a build rootfs changed after the first
    /// install, with its pair unchanged, is installed with the kept pair, which
    /// no longer describes the bytes; dm-verity refuses the changed blocks.
    #[test]
    fn a_changed_build_rootfs_under_an_unchanged_pair_keeps_the_pair() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let (build, roothash) = sealed_build(tmp.path());
        let rev_dst = install_sealed(&build, tmp.path()).unwrap();
        let tree = std::fs::metadata(rev_dst.join("rootfs.verity"))
            .unwrap()
            .ino();
        let mut image = std::fs::read(build.join("rootfs.ext4")).unwrap();
        image[4096] ^= 1;
        std::fs::write(build.join("rootfs.ext4"), &image).unwrap();

        install_sealed(&build, tmp.path()).expect("the pair is kept, not rechecked");

        assert_eq!(
            std::fs::metadata(rev_dst.join("rootfs.verity"))
                .unwrap()
                .ino(),
            tree
        );
        let elsewhere = tmp.path().join("recompute");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::copy(rev_dst.join("rootfs.ext4"), elsewhere.join("rootfs.ext4")).unwrap();
        let actual =
            mvm_build::rootfs::emit_verity_sidecars(&elsewhere.join("rootfs.ext4")).unwrap();
        assert_ne!(
            actual, roothash,
            "the kept root hash no longer describes the rootfs"
        );
        assert_eq!(
            std::fs::read_to_string(rev_dst.join("rootfs.roothash"))
                .unwrap()
                .trim(),
            roothash
        );
    }

    #[test]
    fn a_stale_sealing_directory_is_removed_even_when_the_pair_is_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let (build, _) = sealed_build(tmp.path());
        let rev_dst = install_sealed(&build, tmp.path()).unwrap();
        // A pid no process holds: what a crashed install leaves.
        let stale = rev_dst.join(format!(".reseal-{}", libc::pid_t::MAX));
        std::fs::create_dir(&stale).unwrap();
        std::fs::hard_link(rev_dst.join("rootfs.ext4"), stale.join("rootfs.ext4")).unwrap();

        install_sealed(&build, tmp.path()).unwrap();

        assert!(!stale.exists(), "the orphaned image link is released");
    }

    /// A concurrent install's scratch directory, named by a live pid, is not
    /// swept from under it.
    #[test]
    fn a_live_installs_sealing_directory_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let (build, _) = sealed_build(tmp.path());
        let rev_dst = install_sealed(&build, tmp.path()).unwrap();
        rebuild(&build);
        let live = rev_dst.join(format!(".reseal-{}", std::os::unix::process::parent_id()));
        std::fs::create_dir(&live).unwrap();

        install_sealed(&build, tmp.path()).unwrap();

        assert!(live.is_dir(), "a live install keeps its directory");
    }

    /// An unsealed build replaces the rootfs before it drops the pair, so a
    /// failed copy leaves the old sealed rootfs with its pair, never unsealed.
    #[test]
    fn an_unsealed_reinstall_that_fails_to_copy_keeps_the_previous_pair() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let (build, roothash) = sealed_build(tmp.path());
        let rev_dst = install_sealed(&build, tmp.path()).unwrap();
        for name in PAIR {
            std::fs::remove_file(build.join(name)).unwrap();
        }
        let rootfs = build.join("rootfs.ext4");
        std::fs::set_permissions(&rootfs, std::fs::Permissions::from_mode(0o000)).unwrap();

        let result = install_sealed(&build, tmp.path());

        std::fs::set_permissions(&rootfs, std::fs::Permissions::from_mode(0o600)).unwrap();
        result.expect_err("the build rootfs cannot be read");
        let (_, probed) = crate::microvm::probe_verity_sidecar(
            &rev_dst.join("rootfs.ext4").display().to_string(),
        )
        .unwrap();
        assert_eq!(probed.as_deref(), Some(roothash.as_str()));
    }

    #[test]
    fn an_unsealed_build_leaves_no_pair_even_over_a_sealed_reinstall() {
        let tmp = tempfile::tempdir().unwrap();
        let (build, _) = sealed_build(tmp.path());
        install_sealed(&build, tmp.path()).unwrap();
        std::fs::remove_file(build.join("rootfs.verity")).unwrap();
        std::fs::remove_file(build.join("rootfs.roothash")).unwrap();

        let rev_dst = install_sealed(&build, tmp.path()).unwrap();

        assert_eq!(
            crate::microvm::probe_verity_sidecar(
                &rev_dst.join("rootfs.ext4").display().to_string()
            )
            .unwrap(),
            (None, None)
        );
    }

    /// A cached launch reinstalls the revision `current` already names, sealed
    /// or not, and sits on the launch path: it flushes nothing.
    #[test]
    fn reinstalling_the_current_revision_flushes_nothing() {
        for sealed in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let (build, _) = sealed_build(tmp.path());
            if !sealed {
                for name in PAIR {
                    std::fs::remove_file(build.join(name)).unwrap();
                }
            }
            FLUSHES.set(0);
            install_sealed(&build, tmp.path()).unwrap();
            assert!(
                FLUSHES.get() > 0,
                "sealed={sealed}: a first install flushes"
            );

            FLUSHES.set(0);
            install_sealed(&build, tmp.path()).unwrap();

            assert_eq!(FLUSHES.get(), 0, "sealed={sealed}");
        }
    }

    #[test]
    fn install_revision_artifacts_overwrites_an_existing_current_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let build = tmp.path().join("build");
        std::fs::create_dir_all(&build).unwrap();
        std::fs::write(build.join("vmlinux"), b"K").unwrap();
        std::fs::write(build.join("rootfs.ext4"), b"R").unwrap();
        std::fs::write(build.join(mvm_build::builder_vm::SIDECAR_FILENAME), b"{}").unwrap();

        let slot_dir = tmp.path().join("slot");
        std::fs::create_dir_all(&slot_dir).unwrap();
        let current_link = slot_dir.join("current");
        std::os::unix::fs::symlink("artifacts/revisions/rev-0", &current_link).unwrap();

        let rev_dst = slot_dir.join("artifacts").join("revisions").join("rev-1");
        let mut sources = fake_sources(&build);
        sources.initrd = None;

        install_revision_artifacts(&sources, &rev_dst, &current_link, "rev-1").unwrap();

        let target = std::fs::read_link(&current_link).unwrap();
        assert_eq!(
            target,
            std::path::PathBuf::from("artifacts/revisions/rev-1")
        );
    }

    #[test]
    fn test_checksums_serde_roundtrip() {
        let mut files = std::collections::BTreeMap::new();
        files.insert("vmlinux".to_string(), "abc123".to_string());
        files.insert("rootfs.squashfs".to_string(), "def456".to_string());
        let checksums = Checksums {
            schema_version: 1,
            template_id: "gateway".to_string(),
            revision_hash: "rev-abc".to_string(),
            files,
        };
        let json = serde_json::to_string(&checksums).unwrap();
        let parsed: Checksums = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.template_id, "gateway");
        assert_eq!(parsed.revision_hash, "rev-abc");
        assert_eq!(parsed.files.len(), 2);
        assert_eq!(parsed.files["vmlinux"], "abc123");
    }

    #[test]
    fn test_checksums_empty_files() {
        let checksums = Checksums {
            schema_version: 1,
            template_id: "empty".to_string(),
            revision_hash: "rev-000".to_string(),
            files: std::collections::BTreeMap::new(),
        };
        let json = serde_json::to_string(&checksums).unwrap();
        let parsed: Checksums = serde_json::from_str(&json).unwrap();
        assert!(parsed.files.is_empty());
    }

    #[test]
    fn test_checksums_files_sorted() {
        let mut files = std::collections::BTreeMap::new();
        files.insert("z-file".to_string(), "zzz".to_string());
        files.insert("a-file".to_string(), "aaa".to_string());
        files.insert("m-file".to_string(), "mmm".to_string());
        let checksums = Checksums {
            schema_version: 1,
            template_id: "t".to_string(),
            revision_hash: "r".to_string(),
            files,
        };
        let json = serde_json::to_string(&checksums).unwrap();
        // BTreeMap serializes in sorted order
        let keys: Vec<&str> = checksums.files.keys().map(|s| s.as_str()).collect();
        assert_eq!(keys, vec!["a-file", "m-file", "z-file"]);
        // Roundtrip preserves order
        let parsed: Checksums = serde_json::from_str(&json).unwrap();
        let parsed_keys: Vec<&str> = parsed.files.keys().map(|s| s.as_str()).collect();
        assert_eq!(parsed_keys, vec!["a-file", "m-file", "z-file"]);
    }
}

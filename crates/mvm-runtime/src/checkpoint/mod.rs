//! Host-side checkpoint store + the fs_quick capture/fork operations.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use mvm_core::checkpoint::{
    CheckpointClass, CheckpointDigest, CheckpointId, CheckpointMeta, ContentBlob, SessionBinding,
};
use mvm_fs::snapshot_store::{FsSnapshotStore, SnapshotId, SnapshotStore};
use mvm_fs::trusted_snapshot::TrustedSnapshotBackend;

mod capture_custody;
mod catalog;
mod chunks;
mod custody;
mod diff;
#[cfg(test)]
mod durability_tests;
mod embedded_devices;
mod gc;
mod materialization;
mod params;
#[cfg(test)]
mod protected_tests;
mod protection;
mod restore_content;
mod retention;
mod sealed;
mod staging;
mod verify;

pub use capture_custody::{
    CaptureCustodyFailure, capture_vm_full, capture_vm_full_into_snapshot_store,
    capture_vm_full_to_trusted_snapshot_backend,
};
use capture_custody::{CaptureGuardGroup, CaptureStorage, CaptureWriterState, run_capture_writer};
pub use custody::{
    CheckpointKeyCustody, CheckpointKeyError, HostKeyCustody, TenantKeyFailure, derive_domain_keys,
    tenant_of,
};
pub use diff::{BlobDelta, BlobStatus, CheckpointDiff, LineageRelation, diff_checkpoints};
pub use params::{
    CaptureFsQuickParams, CaptureFsQuickParamsBuilder, CaptureVmFullParams,
    CaptureVmFullParamsBuilder, ForkParams, ForkParamsBuilder, ForkParentLiveness, WorkspaceVolume,
    checked_workspace_blob_name, workspace_blob_name,
};
use restore_content::{
    content_with_load_memory_digest, reseed_forked_identity_drive, validate_fork_verity_binding,
};

pub use gc::{ContentPruneReport, prune_unreferenced_content};
pub use materialization::materialized_source;
pub use protection::verify_content_at_rest;
pub use retention::{
    Retention, RetentionCut, RetentionVerdict, dependent_children, direct_retention,
    retention_verdicts,
};
/// Chunk payloads decrypted from content directories under a root, for tests
/// that must show a path decrypts nothing.
#[cfg(test)]
pub(crate) use sealed::chunk_opens;
pub use verify::{
    CheckpointChainAnchor, checkpoint_ancestry, checkpoint_children, materialize_checkpoint_blobs,
    materialize_chunked_blobs, materialized_blob_len, materialized_blob_sha256, verify_content,
    verify_lineage,
};
use verify::{
    ensure_same_tenant, materialize_checkpoint_manifest, verify_checkpoint_against_chain,
    verify_content_except,
};

pub use mvm_core::checkpoint::SUPERVISOR_CONFIG_BLOB as SUPERVISOR_CONFIG_FILE_NAME;

/// Filesystem-backed registry over `config::checkpoints_dir()` (or any root,
/// for tests). Layout: `<root>/<id>/meta.json` + `<root>/<id>/content/`, plus
/// `<root>/.staging/` for captures still being written (see `staging`).
///
/// A store with key custody seals every capture and opens protected records;
/// one without it captures the legacy unprotected layout and refuses to open a
/// protected record. Either reads a legacy record as legacy: a record's
/// protection is stated in its own digest-sealed metadata, never inferred.
#[derive(Clone)]
pub struct CheckpointStore {
    root: PathBuf,
    custody: Option<Arc<dyn CheckpointKeyCustody>>,
    _storage_owner: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

impl CheckpointStore {
    /// Production constructor — the canonical `~/.mvm/checkpoints` path, under
    /// the host's key custody, so every capture is protected.
    pub fn open() -> Self {
        Self::at(mvm_core::config::checkpoints_dir()).with_key_custody(Arc::new(HostKeyCustody))
    }

    /// An explicit root with no key custody: captures are unprotected and
    /// protected records cannot be opened until custody is attached with
    /// [`Self::with_key_custody`]. The compatibility constructor, for tests
    /// and embedders that hold no keys. This does not own an external root
    /// deletion guard: `at(tempdir.path())` does NOT retain that TempDir.
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            custody: None,
            _storage_owner: None,
        }
    }

    /// An actual temporary storage owner, moved rather than recreated from its
    /// pathname. Capture failures retain this same owner and key-custody Arc.
    pub fn owning_tempdir(directory: tempfile::TempDir) -> Self {
        Self {
            root: directory.path().to_path_buf(),
            custody: None,
            _storage_owner: Some(Arc::new(directory)),
        }
    }

    pub fn dir_for(&self, id: &CheckpointId) -> PathBuf {
        self.root.join(id.as_str())
    }

    pub fn content_dir(&self, id: &CheckpointId) -> PathBuf {
        self.dir_for(id).join("content")
    }

    fn meta_path(&self, id: &CheckpointId) -> PathBuf {
        self.dir_for(id).join("meta.json")
    }

    /// Write `meta` in place of any record already stored under its id.
    ///
    /// Atomic and durable: a crash leaves the old record or the new one, never
    /// a torn one — a torn record would make every [`Self::list`] fail.
    pub fn write_meta(&self, meta: &CheckpointMeta) -> Result<()> {
        CheckpointId::try_from_path_component(meta.id.as_str())?;
        let json = serde_json::to_vec_pretty(meta).context("serializing checkpoint meta")?;
        if !self.root.exists() {
            mvm_core::private_fs::ensure_private_dir(&self.root)
                .context("creating checkpoint store")?;
        }
        // A metadata-only branch does not go through capture staging. Its
        // directory must meet the same owner-only rule before publication.
        mvm_core::private_fs::create_owned_private_dir(self.dir_for(&meta.id))
            .context("preparing private checkpoint record directory")?;
        let path = self.meta_path(&meta.id);
        mvm_core::atomic_io::atomic_write_durable(&path, &json)
            .with_context(|| format!("writing {}", path.display()))?;
        // The record may have created its checkpoint's directory; make that
        // name durable too.
        mvm_core::atomic_io::sync_dir(&self.root)
    }

    pub fn read_meta(&self, id: &CheckpointId) -> Result<CheckpointMeta> {
        let path = self.meta_path(id);
        let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn list(&self) -> Result<Vec<CheckpointMeta>> {
        catalog::list(self)
    }

    /// Observe metadata for a removal plan, refusing incomplete visible directories.
    ///
    /// Unlike [`Self::list`], every observed non-hidden directory must carry
    /// readable metadata: a missing record cannot establish absent dependents.
    /// Missing roots, hidden staging and non-directory entries retain the
    /// ordinary listing behavior.
    ///
    /// This read acquires no lock, grants no deletion authority and is not
    /// atomic with concurrent publication, pin changes or deletion.
    ///
    /// # Errors
    ///
    /// Missing, unreadable, malformed, unsafe or misbound metadata refuses the
    /// whole observation before a caller can build its removal plan.
    pub fn list_for_removal(&self) -> Result<Vec<CheckpointMeta>> {
        catalog::list_for_removal(self)
    }

    pub fn by_tag(&self, tag: &str) -> Result<Vec<CheckpointMeta>> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|m| m.tag.as_deref() == Some(tag))
            .collect())
    }

    /// Checkpoints whose parent hash-link is `parent_digest` (its parent's
    /// content-address). Lineage is derived by digest, not by mutable name.
    pub fn children_of(&self, parent_digest: &CheckpointDigest) -> Result<Vec<CheckpointMeta>> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|m| m.parent.as_ref() == Some(parent_digest))
            .collect())
    }

    /// Look up a checkpoint by its content-address ([`CheckpointMeta::meta_digest`]).
    /// Scans `list()`; `Ok(None)` when no stored record carries that digest.
    pub fn by_digest(&self, digest: &CheckpointDigest) -> Result<Option<CheckpointMeta>> {
        Ok(self.list()?.into_iter().find(|m| &m.meta_digest == digest))
    }

    pub fn remove(&self, id: &CheckpointId) -> Result<()> {
        let dir = self.dir_for(id);
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("removing {}", dir.display()));
            }
        }
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// The child a restore is about to bring up: its fresh identity, its state dir
/// (checkpoint blobs already cloned there), and the CPU share its admitted plan
/// was granted.
///
/// `cpu_grant` rides along rather than being looked up by the restorer because
/// the value that reaches the spawn must be the one that passed
/// [`ensure_child_grants_within_parent`] — a restorer re-reading the plan could
/// bind a number the subset check never saw.
pub struct RestoredChild<'a> {
    /// Fresh, registry-unique name the restored guest runs under.
    pub vm_name: &'a str,
    /// The child's state dir, holding its own copies of every checkpoint blob.
    pub state_dir: &'a Path,
    /// The CPU share the child's admitted plan grants, or `None` for a plan
    /// that grants none — which means unbounded, not zero.
    pub cpu_grant: Option<mvm_contract::grants::CpuGrant>,
    /// The parent's content manifest, already verified against the signed
    /// chain. A restorer that verifies blobs on load checks them against this.
    pub content: &'a [ContentBlob],
    /// Digest captured immediately after minting this child's fresh identity.
    /// Absent for an inherited identity or a checkpoint with no identity drive.
    pub reseeded_identity_sha256: Option<&'a str>,
    /// The child's own admitted plan, validated by this fork before the
    /// restorer runs. Never the parent's.
    pub plan_json: Option<&'a str>,
}

/// Stages a forked child's snapshot into position and starts the VM. Taken as a
/// seam so [`fork_vm_full`] is testable without a live hypervisor, and so the
/// VMM-specific restorers can live in `mvm-vmm` without this crate naming
/// them: `FcForkRestorer` loads Firecracker's snapshot triple, `HvfForkRestorer`
/// maps private RAM and restores the frame. Any `Fn(&RestoredChild)` closure is
/// a restorer that verifies nothing itself.
pub trait ForkRestorer {
    /// Blobs this restorer verifies against [`RestoredChild::content`] on the
    /// exact bytes it loads, so the fork need not hash them first.
    fn verifies_on_load(&self) -> &'static [&'static str] {
        &[]
    }

    /// Bring the child up from its staged copies.
    fn restore(&self, child: &RestoredChild<'_>) -> Result<()>;
}

impl<F: Fn(&RestoredChild<'_>) -> Result<()>> ForkRestorer for F {
    fn restore(&self, child: &RestoredChild<'_>) -> Result<()> {
        self(child)
    }
}

impl ForkRestorer for mvm_vmm::fc::FcForkRestorer {
    fn restore(&self, child: &RestoredChild<'_>) -> Result<()> {
        let required_blob_sha = |name: &str| {
            child
                .content
                .iter()
                .find(|blob| blob.name == name)
                .map(|blob| blob.sha256.as_str())
                .with_context(|| {
                    format!("Firecracker checkpoint has no authenticated {name} evidence")
                })
        };
        self.restore_fork(
            child.vm_name,
            child.state_dir,
            child.cpu_grant,
            &mvm_vmm::fc::ForkRuntimeEvidence {
                observation_sha256: required_blob_sha("runtime-artifacts.json")?,
                anchors_sha256: required_blob_sha("device-anchors.json")?,
                reseeded_identity_sha256: child.reseeded_identity_sha256,
            },
        )
    }
}

/// The restorer [`fork_vm_full`] takes.
pub type ForkRestore<'a> = dyn ForkRestorer + 'a;

/// Branch a new sandbox lineage from a checkpoint: verify the source content's
/// integrity AND its content-address against the signed audit chain, CoW-clone
/// it into `dest_dir`, and record a child checkpoint whose `parent` hash-links
/// to the source. Boot of the child is the caller's job.
///
/// The parent is verified against the signed chain (`anchor`) before any bytes
/// are cloned, so a fork never builds on a checkpoint whose sealed record was
/// edited after it was audited — fail-closed.
///
/// fs_quick only — a vm_full checkpoint carries saved memory and must be forked
/// through [`fork_vm_full`], which restores the memory state into the new
/// identity.
pub fn fork_checkpoint(
    store: &CheckpointStore,
    params: ForkParams,
    anchor: &dyn CheckpointChainAnchor,
) -> Result<CheckpointMeta> {
    let parent = store.read_meta(&params.checkpoint)?;
    if parent.class != CheckpointClass::FsQuick {
        anyhow::bail!(
            "cannot fork checkpoint '{}' (class vm_full) via fork_checkpoint; use fork_vm_full",
            parent.id
        );
    }

    verify_content(store, &parent)?;
    // The parent's sealed record must still match the digest the host signed at
    // creation — refuse to branch from a checkpoint edited after it was audited.
    verify_checkpoint_against_chain(anchor, &parent)?;

    materialize_checkpoint_blobs(store, &parent, &params.dest_dir)?;

    let child = CheckpointMeta::builder(
        params.child_id,
        CheckpointClass::FsQuick,
        params.child_vm_name,
    )
    .parent(Some(parent.meta_digest.clone()))
    .created_unix(params.created_unix)
    .content(parent.content.clone())
    .key_domain(parent.key_domain.clone())
    .protection(parent.protection)
    .supervisor_config_digest(parent.supervisor_config_digest)
    .runtime_overlay_version(parent.runtime_overlay_version)
    .runtime_launch_binding(parent.runtime_launch_binding)
    // An fs_quick branch presents no plan of its own, so the child inherits
    // rather than restates the parent's permission set — inheritance is the
    // only shape that cannot widen.
    .grants(parent.grants.clone())
    // A fork starts a new lineage, not a continuation of the parent's durable
    // agent session: carrying the binding forward would claim the child is
    // the same session at the same generation and journal cursor as a parent
    // that may still be running, which is two live sandboxes asserting one
    // identity. The child is unbound until something binds it fresh.
    .session(None)
    .build();
    store.write_meta(&child)?;
    Ok(child)
}

/// Branch a new VM identity from a vm_full checkpoint and boot it from the
/// saved machine state.
///
/// Backend-neutral: the clone, the verity-binding check and the lineage record
/// are the same for every VMM, and `restorer` owns the VMM-specific load
/// (Firecracker's `PUT /snapshot/load`, HVF's private RAM mapping plus frame
/// restore). The child's blobs are cloned into `dest_dir` and it boots from its
/// OWN copies, never the parent's.
pub fn fork_vm_full(
    store: &CheckpointStore,
    params: ForkParams,
    restore: &ForkRestore<'_>,
    anchor: &dyn CheckpointChainAnchor,
) -> Result<CheckpointMeta> {
    fork_vm_full_with_verified_runtime(store, params, restore, anchor, None, None, None)
}

/// A restored child whose post-spawn checkpoint commit failed and whose stop
/// could not be confirmed. Keep this typed so callers record unsealed recovery
/// evidence rather than claiming a clean failed launch.
#[derive(Debug, thiserror::Error)]
#[error("forked child {name} may still be running after {primary:#}; stop failed: {stop:#}")]
pub struct ForkStopUncertain {
    pub name: String,
    pub primary: anyhow::Error,
    pub stop: anyhow::Error,
}

type ForkStopCallback<'a> = dyn Fn(&str) -> Result<()> + 'a;

/// Fork after pre-admission verification of the authenticated parent, binding
/// the child's admitted image to the same checked checkpoint and stopping it
/// if metadata commit fails after the VMM has already started.
/// Neither runtime proof nor authority can be minted from serialized launch data.
pub fn fork_vm_full_verified_with_rollback(
    store: &CheckpointStore,
    params: ForkParams,
    restore: &ForkRestore<'_>,
    anchor: &dyn CheckpointChainAnchor,
    runtime: &VerifiedRetainedRuntime,
    admitted_image_sha256: &str,
    stop_child: &dyn Fn(&str) -> Result<()>,
) -> Result<CheckpointMeta> {
    fork_vm_full_with_verified_runtime(
        store,
        params,
        restore,
        anchor,
        Some(runtime),
        Some(admitted_image_sha256),
        Some(stop_child),
    )
}

fn fork_vm_full_with_verified_runtime(
    store: &CheckpointStore,
    params: ForkParams,
    restore: &ForkRestore<'_>,
    anchor: &dyn CheckpointChainAnchor,
    runtime: Option<&VerifiedRetainedRuntime>,
    admitted_image_sha256: Option<&str>,
    stop_child: Option<&ForkStopCallback<'_>>,
) -> Result<CheckpointMeta> {
    // A library caller can reach this boot seam without going through the
    // CLI's launch guard. Keep activation out until the child is restored.
    let _activation_barrier =
        mvm_core::host_interface::activation_barrier::ActivationBarrier::shared()?;
    let parent = store.read_meta(&params.checkpoint)?;
    if parent.class != CheckpointClass::VmFull {
        anyhow::bail!(
            "cannot fork_vm_full checkpoint '{}' (class fs_quick); use fork_checkpoint",
            parent.id
        );
    }
    if params.child_id == parent.id {
        anyhow::bail!(
            "cannot fork checkpoint '{}': child checkpoint id must differ from the parent",
            parent.id
        );
    }
    if params.child_vm_name == parent.vm_name {
        anyhow::bail!(
            "cannot fork checkpoint '{}': child VM name must differ from the parent '{}'",
            parent.id,
            parent.vm_name
        );
    }
    verify_content_except(store, &parent, restore.verifies_on_load())?;
    // Same fail-closed posture as fork_checkpoint: the parent's sealed record
    // must still match the digest the host signed at creation before we clone.
    verify_checkpoint_against_chain(anchor, &parent)?;
    if let Some(runtime) = runtime {
        anyhow::ensure!(
            runtime.matches_checkpoint(&parent),
            "fork runtime metadata differs from the authenticated checkpoint"
        );
    } else {
        verify_checkpoint_runtime(store, &parent)?;
    }
    if let Some(admitted_image_sha256) = admitted_image_sha256 {
        // Use the same authenticated parent object the retained-runtime and
        // content checks above accepted. A separate metadata read could bind
        // the admitted image to one checkpoint and restore another.
        let restored_rootfs =
            materialized_blob_sha256(store, &parent, mvm_core::checkpoint::ROOTFS_BLOB)?;
        anyhow::ensure!(
            restored_rootfs == admitted_image_sha256,
            "admitted child image differs from the authenticated restored rootfs"
        );
    }

    if params.parent_liveness == ForkParentLiveness::MustBeStopped && vm_is_running(&parent.vm_name)
    {
        anyhow::bail!(
            "cannot fork checkpoint '{}': parent VM '{}' is still running; stop it first",
            parent.id,
            parent.vm_name
        );
    }

    let child_grants = validate_child_fork_plan(&params, parent.grants.as_ref())?;
    // `validate_child_fork_plan` has already refused a missing or blank tenant.
    ensure_same_tenant(
        anchor,
        &parent,
        params.child_tenant_id.as_deref().unwrap_or_default(),
    )?;

    // Clone the captured triple into the child's state dir, then boot the child
    // from its OWN copies — never the parent's live blobs.
    let materialized = materialize_checkpoint_manifest(store, &parent, &params.dest_dir)?;

    // A fork branches a new VM identity, so it must never boot on the parent's
    // FlowMux signing key. The captured identity drive was just cloned into the
    // child's dir with the rest of the content; mint a fresh one over it.
    let reseeded_identity_sha256 =
        reseed_forked_identity_drive(&params.child_vm_name, &params.dest_dir)?;

    validate_fork_verity_binding(&parent, &params.dest_dir)?;

    // The bound rides on the spawn, so the grant that just cleared the subset
    // check is what the restorer starts the child's VMM under. Without this the
    // check would decide only what may be *recorded* for the child, and a child
    // admitted to 1.5 cores would restore with no quota at all.
    let content = if parent.protection.is_sealed() {
        materialized
    } else {
        content_with_load_memory_digest(
            &parent.content,
            &params.dest_dir.join(mvm_core::checkpoint::MEMORY_BLOB),
        )?
    };
    restore.restore(&RestoredChild {
        reseeded_identity_sha256: reseeded_identity_sha256.as_deref(),
        plan_json: params.child_plan_json.as_deref(),
        vm_name: &params.child_vm_name,
        state_dir: &params.dest_dir,
        cpu_grant: child_grants.as_ref().and_then(|grants| grants.cpu),
        content: &content,
    })?;

    let child_name = params.child_vm_name.clone();
    let child = CheckpointMeta::builder(
        params.child_id,
        CheckpointClass::VmFull,
        params.child_vm_name,
    )
    .parent(Some(parent.meta_digest.clone()))
    .created_unix(params.created_unix)
    .content(parent.content.clone())
    .key_domain(parent.key_domain.clone())
    .protection(parent.protection)
    .supervisor_config_digest(parent.supervisor_config_digest)
    .runtime_overlay_version(parent.runtime_overlay_version)
    .runtime_launch_binding(parent.runtime_launch_binding)
    // The child's OWN grants, already checked to sit inside the parent's. A
    // grandchild is then bounded by what this restore actually got, not by the
    // wider set its grandparent held.
    .grants(child_grants)
    // Same reasoning as fork_checkpoint: forking a vm_full checkpoint starts a
    // new sandbox lineage, so the child does not inherit the parent's durable
    // agent session binding. It boots as its own identity with its own
    // generation, and something else must bind it to a session before that
    // binding is meaningful.
    .session(None)
    .build();
    if let Err(error) = store.write_meta(&child) {
        if let Some(stop_child) = stop_child {
            match stop_child(&child_name) {
                Ok(()) => {
                    return Err(error.context("stopped fork child after checkpoint commit failure"));
                }
                Err(stop) => {
                    return Err(ForkStopUncertain {
                        name: child_name,
                        primary: error,
                        stop,
                    }
                    .into());
                }
            }
        }
        return Err(error);
    }
    Ok(child)
}

/// Validate the child admission envelope before a vm_full restore starts a VMM,
/// returning the permission set the child is admitted to run under.
///
/// The trusted-key signature check happens in the admission supervisor; this
/// boundary still refuses missing, malformed, tenant-mismatched, stale, and
/// incorrectly content-addressed envelopes before any child bytes are cloned.
///
/// It also refuses a child asking for more than `parent_grants`. Every other
/// check here passes for a child that simply wants a bigger permission set: the
/// child plan is separately signed and internally consistent, so without this
/// comparison restore is a laundering path — admit tight, snapshot, restore
/// loose. `parent_grants` comes off the parent's sealed checkpoint record,
/// which is verified against the signed chain before this runs.
fn validate_child_fork_plan(
    params: &ForkParams,
    parent_grants: Option<&mvm_contract::grants::Grants>,
) -> Result<Option<mvm_contract::grants::Grants>> {
    let plan_json = params
        .child_plan_json
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("vm_full fork requires an admitted child plan"))?;
    let tenant_id = params
        .child_tenant_id
        .as_deref()
        .filter(|tenant| !tenant.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("vm_full fork requires an admitted child tenant"))?;
    let signed: mvm_core::plan::SignedExecutionPlan = serde_json::from_str(plan_json)
        .context("decoding the admitted child SignedExecutionPlan")?;
    anyhow::ensure!(
        signed.0.signature.len() == 64,
        "admitted child plan signature must be 64 bytes"
    );
    anyhow::ensure!(
        !signed.0.signer_id.trim().is_empty(),
        "admitted child plan signer id must not be empty"
    );
    let plan: mvm_core::plan::ExecutionPlan = serde_json::from_slice(&signed.0.payload)
        .context("decoding the admitted child ExecutionPlan payload")?;
    mvm_core::plan::verify_plan_id(&plan).context("validating the admitted child plan id")?;
    anyhow::ensure!(
        plan.tenant.0 == tenant_id,
        "admitted child plan tenant '{}' does not match '{}',",
        plan.tenant.0,
        tenant_id
    );
    let now = mvm_core::util::time::try_utc_timestamp_now().context(
        "the host clock is unusable, so the admitted child plan's validity cannot be checked",
    )?;
    anyhow::ensure!(
        plan.valid_from <= now && now < plan.valid_until,
        "admitted child plan is outside its validity window"
    );
    ensure_child_grants_within_parent(plan.grants.as_ref(), parent_grants)?;
    Ok(plan.grants)
}

/// Refuse a child whose grants exceed the permission set its parent checkpoint
/// was sealed under.
///
/// The one decision point for "may this child run under these grants, given the
/// parent it came from". Both restore paths call it — the vm_full fork and the
/// warm-pool claim — because two implementations of a rule like this drift, and
/// a path without one is exactly the hole this exists to close.
///
/// Either side being `None` means `Grants::default()`, never "unchecked". That
/// leaves CPU and wall clock open (absent means unbounded) while holding egress
/// closed (absent means deny-all); skipping the call instead would silently open
/// egress on the very paths that most need it shut.
pub fn ensure_child_grants_within_parent(
    child: Option<&mvm_contract::grants::Grants>,
    parent: Option<&mvm_contract::grants::Grants>,
) -> Result<()> {
    let unbounded_cpu_deny_all_egress = mvm_contract::grants::Grants::default();
    mvm_contract::grants::subset::grants_are_subset(
        child.unwrap_or(&unbounded_cpu_deny_all_egress),
        parent.unwrap_or(&unbounded_cpu_deny_all_egress),
    )
    .map_err(|widening| {
        anyhow::anyhow!(
            "admitted child plan exceeds the permission set its parent checkpoint was \
             captured under: {widening}"
        )
    })
}

/// Liveness probe for a VM by name: any backend pid marker whose process still
/// exists. Missing or malformed markers are treated as stopped.
///
/// Delegates to the shared marker list so a backend cannot be live here and
/// stopped elsewhere. This gates the refuse-to-fork-a-live-parent rule, so a
/// marker this probe does not know reads as stopped and lets a fork through —
/// `vm_is_running_covers_every_catalog_pid_marker` holds the shared list to
/// every backend the catalog registers. Delegating also picks up the
/// `EPERM`-means-alive rule, which matters for a root-owned Firecracker: a bare
/// `kill(pid, 0) == 0` reads that as stopped.
pub fn vm_is_running(vm_name: &str) -> bool {
    mvm_vmm::host::process_liveness::state_dir_has_live_process(&mvm_core::config::vm_state_dir(
        vm_name,
    ))
}

pub use mvm_core::checkpoint::DeviceAnchors;
pub use mvm_vmm::checkpoint::VmFullControl;

pub(crate) mod runtime_binding;
pub use runtime_binding::{VerifiedRetainedRuntime, verify_checkpoint_runtime};
pub(crate) use runtime_binding::{metadata_blob_sha256, verify_checkpoint_runtime_at};

/// Record how long into a checkpoint capture a step finished. A standby's
/// capture runs in a detached refill, so the same trace file the warm claim
/// writes (`MVM_HVF_AGENT_DEBUG`) carries these.
fn record_capture_phase(started: std::time::Instant, phase: &'static str) {
    mvm_vmm::agent_debug::phase("checkpoint-capture", started, format_args!("phase={phase}"));
}

fn capture_vm_full_inner(
    store: &CheckpointStore,
    params: CaptureVmFullParams,
    control: &dyn VmFullControl,
    snapshot_store: Option<&FsSnapshotStore>,
    trusted_backend: Option<&dyn TrustedSnapshotBackend>,
) -> Result<CheckpointMeta> {
    let capture_started = std::time::Instant::now();
    validate_step_lineage(store, params.parent.as_ref(), params.session.as_ref())?;
    // Keys and staging are admitted before the VM is paused or anything is
    // written, so a capture that cannot be protected never starts.
    let protection = protection::CaptureProtection::admit(store, &params.key_domain)?;
    // Everything is written under a private staging name and appears under
    // the checkpoint's own name only once it is complete and durable.
    let staged = staging::StagedCapture::begin_for_vm(store, &params.id, &params.vm_name)?;
    let mut guards = CaptureGuardGroup {
        storage: Some(Box::new(CaptureStorage {
            staged: Some(staged),
            protection,
        })),
        writer: CaptureWriterState::NotStarted,
    };
    let mut resume_failure = None;
    let attempt = (|| {
        let storage = guards.storage.as_mut().expect("original capture storage");
        let protection = &storage.protection;
        let content_dir = storage
            .staged
            .as_ref()
            .expect("original capture guard")
            .content_dir();

        let memory = content_dir.join("memory.bin");
        let rootfs_dst = content_dir.join("rootfs.ext4");
        let machine_id = content_dir.join("machine-id");
        let workspace = params
            .workspace_volumes
            .iter()
            .map(|volume| Ok((volume.blob_name()?, volume.image.clone())))
            .collect::<Result<Vec<(String, PathBuf)>>>()?;

        control.pause().context("pausing VM for vm_full capture")?;
        record_capture_phase(capture_started, "paused");
        // From here, RESUME on every exit path so a failure never strands the guest.
        let captured = (|| {
            let actual = control
                .runtime_artifacts()
                .context("querying the paused VM's runtime artifacts")?;
            runtime_binding::verify_capture(params.runtime_launch_binding.as_ref(), &actual)?;
            if let Some(source) = params.supervisor_config_src.as_deref() {
                runtime_binding::capture_supervisor_config(
                    source,
                    &content_dir.join(SUPERVISOR_CONFIG_FILE_NAME),
                    &actual,
                )?;
            }
            std::fs::write(
                content_dir.join(runtime_binding::EVIDENCE_BLOB),
                serde_json::to_vec(&actual)?,
            )
            .context("writing paused-runtime capture evidence")?;
            record_capture_phase(capture_started, "evidence_written");
            run_capture_writer(
                &mut guards.writer,
                storage.staged.as_ref().expect("original capture guard"),
                || control.save_memory(&memory),
            )
            .context("saving machine memory")?;
            record_capture_phase(capture_started, "memory_saved");
            let live_rootfs = control.rootfs_path()?;
            crate::base::cow::clone_rootfs_for_instance(&live_rootfs, &rootfs_dst)
                .context("cloning rootfs in the pause window")?;
            record_capture_phase(capture_started, "rootfs_cloned");
            // The workspace is frozen with the machine: a clone taken after resume
            // could hold writes the captured memory never made.
            for (blob, image) in &workspace {
                crate::base::cow::clone_rootfs_for_instance(image, &content_dir.join(blob))
                    .with_context(|| format!("cloning workspace volume {}", image.display()))?;
            }
            // Collect the machine-id sidecar when the backend wrote one.
            // Backends that do not have a machine-id concept (e.g. Firecracker) skip
            // this step — the blob is absent from the manifest and restore does not
            // require it.
            let sidecar = PathBuf::from(format!("{}.machine-id", memory.display()));
            if sidecar.exists() {
                std::fs::rename(&sidecar, &machine_id)
                    .or_else(|_| std::fs::copy(&sidecar, &machine_id).map(|_| ()))
                    .with_context(|| {
                        format!("collecting machine-id sidecar {}", sidecar.display())
                    })?;
            }
            Ok::<(), anyhow::Error>(())
        })();
        let resumed =
            if params.retain_paused && control.retain_paused_after_capture() && captured.is_ok() {
                Ok(())
            } else {
                control.resume()
            };
        match (captured, resumed) {
            (Err(primary), Err(resume)) => {
                resume_failure = Some(resume);
                return Err(primary);
            }
            (Err(primary), Ok(())) => return Err(primary),
            (Ok(()), Err(resume)) => {
                return Err(resume).context("resuming VM after vm_full capture");
            }
            (Ok(()), Ok(())) => {}
        }
        record_capture_phase(capture_started, "resumed");

        let domain = &params.key_domain;
        let rootfs_blob = protection.store_chunked(
            store,
            domain,
            &content_dir,
            "rootfs.ext4",
            &rootfs_dst,
            true,
        )?;
        record_capture_phase(capture_started, "rootfs_stored");
        let memory_blob =
            protection.store_chunked(store, domain, &content_dir, "memory.bin", &memory, false)?;
        record_capture_phase(capture_started, "memory_stored");
        let mut content = vec![
            rootfs_blob,
            memory_blob,
            ContentBlob {
                name: runtime_binding::EVIDENCE_BLOB.into(),
                sha256: sha256_file_hex(&content_dir.join(runtime_binding::EVIDENCE_BLOB))?,
            },
        ];

        for (blob, _) in &workspace {
            content.push(ContentBlob {
                name: blob.clone(),
                sha256: sha256_file_hex(&content_dir.join(blob))?,
            });
        }

        // Include the machine-id blob when the backend wrote one.
        if machine_id.exists() {
            content.push(ContentBlob {
                name: "machine-id".into(),
                sha256: sha256_file_hex(&machine_id)?,
            });
        }

        // Include any extra blobs the backend wrote alongside save_memory
        // (e.g. Firecracker's vmstate.bin).
        let extra = run_capture_writer(
            &mut guards.writer,
            storage.staged.as_ref().expect("original capture guard"),
            || control.extra_content(&content_dir),
        )?;
        for blob in extra {
            content.push(blob);
        }

        // Persist the launch config into the checkpoint when the backend provides one.
        // Restore needs it to rebuild the state dir the stop reaped. Backends that do
        // not persist a supervisor config omit this blob.
        if params.supervisor_config_src.is_some() {
            let config_dst = content_dir.join(SUPERVISOR_CONFIG_FILE_NAME);
            content.push(ContentBlob {
                name: SUPERVISOR_CONFIG_FILE_NAME.into(),
                sha256: sha256_file_hex(&config_dst)?,
            });
        }

        // Mirror the fs_quick path: copy guest sidecars (mvm-meta.json,
        // rootfs.verity, rootfs.roothash) so that forks of this
        // vm_full checkpoint can read them from their content dir and boot through
        // the runtime-meta gate plus verity reconstruction.
        // The sidecar read is from the static source dir — outside the pause window
        // is fine.
        let live_rootfs_for_sidecar = control.rootfs_path()?;
        for sidecar_blob in copy_guest_sidecars_if_present(&live_rootfs_for_sidecar, &content_dir)?
        {
            content.push(sidecar_blob);
        }

        // Capture the absolute host paths the snapshot embeds, so a forked child
        // can remap them to its own copies without editing Firecracker bitcode.
        let anchors = control.device_anchors()?;
        let anchor_files = control.device_anchor_files()?;
        let embedded_files = embedded_devices::embedded_device_files(&anchors, &anchor_files)?;
        let anchors_path = content_dir.join("device-anchors.json");
        std::fs::write(
            &anchors_path,
            serde_json::to_string_pretty(&anchors).context("serializing device anchors")?,
        )
        .with_context(|| format!("writing {}", anchors_path.display()))?;
        content.push(ContentBlob {
            name: "device-anchors.json".into(),
            sha256: sha256_file_hex(&anchors_path)?,
        });

        // Copy the anchor files the snapshot references (verity sidecar, config,
        // secrets, transport identity) into the checkpoint so the child can
        // materialize its own copies.
        // The rootfs itself is already cloned above; the vsock UDS is recreated at
        // restore time and must not be copied while the parent is bound to it.
        for src in embedded_files {
            let name = src
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("anchor path has no file name: {}", src.display()))?
                .to_string_lossy();
            // A verity anchor is also a guest sidecar when it sits beside the
            // captured rootfs. Keep one manifest entry for the shared bytes; the
            // checkpoint content directory is already the canonical copy.
            if content.iter().any(|blob| blob.name == name) {
                continue;
            }
            let dst = content_dir.join(name.as_ref());
            std::fs::copy(src, &dst)
                .with_context(|| format!("copying anchor {} to checkpoint", src.display()))?;
            content.push(ContentBlob {
                name: name.into_owned(),
                sha256: sha256_file_hex(&dst)?,
            });
        }

        // A protected capture is sealed in full here, before any mirror sees the
        // content dir, so a mirror only ever copies opaque objects.
        record_capture_phase(capture_started, "blobs_collected");
        let content = protection.finish(store, &content_dir, content)?;
        record_capture_phase(capture_started, "protection_finished");

        let snapshot_id = if let Some(backend) = trusted_backend {
            if snapshot_store.is_some() {
                anyhow::bail!("capture configured with both snapshot backends");
            }
            let id = format!(
                "trusted-checkpoint-{}-content-{}",
                params.id,
                mvm_core::checkpoint::content_manifest_digest(&content)
            );
            let manifest_digest =
                mvm_core::checkpoint::content_manifest_digest(&content).to_string();
            let snapshot_id = SnapshotId::with_digest(id.clone(), manifest_digest.clone());
            let identity = mvm_core::crypto::snapshot_sign::host_snapshot_identity()
                .context("load host identity for checkpoint snapshot manifest")?;
            mvm_core::crypto::snapshot_sign::sign_manifest(
                &content_dir,
                &manifest_digest,
                &identity.signing,
            )
            .with_context(|| format!("sign trusted checkpoint snapshot manifest {id}"))?;
            backend
                .stage(&snapshot_id, &content_dir)
                .map_err(anyhow::Error::from)
                .with_context(|| format!("staging trusted checkpoint snapshot {id}"))?;
            if let Err(error) = backend
                .seal(&snapshot_id)
                .map_err(anyhow::Error::from)
                .with_context(|| format!("sealing trusted checkpoint snapshot {id}"))
            {
                let _ = backend.remove(&snapshot_id);
                return Err(error);
            }
            Some(id)
        } else {
            snapshot_store
                .map(|snapshots| {
                    let id = format!(
                        "checkpoint-{}-content-{}",
                        params.id,
                        mvm_core::checkpoint::content_manifest_digest(&content)
                    );
                    let manifest_digest =
                        mvm_core::checkpoint::content_manifest_digest(&content).to_string();
                    let snapshot_id = SnapshotId::with_digest(id.clone(), manifest_digest.clone());
                    snapshots
                        .create(&snapshot_id, &content_dir)
                        .with_context(|| format!("staging checkpoint snapshot {id}"))?;
                    record_capture_phase(capture_started, "snapshot_staged");
                    let identity = mvm_core::crypto::snapshot_sign::host_snapshot_identity()
                        .context("load host identity for checkpoint snapshot manifest")?;
                    mvm_core::crypto::snapshot_sign::sign_manifest(
                        &snapshots.root().join(&id),
                        &manifest_digest,
                        &identity.signing,
                    )
                    .with_context(|| format!("sign checkpoint snapshot manifest {id}"))?;
                    record_capture_phase(capture_started, "snapshot_signed");
                    Ok::<_, anyhow::Error>(Some(id))
                })
                .transpose()?
                .flatten()
        };

        // Snapshot backends still consume a materialized directory. Keep the two
        // large files through that staging step, then remove only these redundant
        // private staging copies. Their synced chunk objects and canonical indexes
        // are the checkpoint representation published below.
        protection::remove_source(&rootfs_dst)?;
        protection::remove_source(&memory)?;
        record_capture_phase(capture_started, "sources_removed");

        let meta = CheckpointMeta::builder(params.id, CheckpointClass::VmFull, params.vm_name)
            .tag(params.tag)
            .parent(params.parent)
            .created_unix(params.created_unix)
            .content(content)
            .supervisor_config_digest(params.supervisor_config_digest)
            .runtime_overlay_version(params.runtime_overlay_version)
            .runtime_launch_binding(params.runtime_launch_binding)
            .snapshot_id(snapshot_id)
            .grants(params.grants)
            .session(params.session)
            .key_domain(params.key_domain)
            .protection(protection.kind())
            .build();
        storage
            .staged
            .take()
            .expect("original staging consumed once")
            .commit(&meta)?;
        record_capture_phase(capture_started, "committed");
        Ok(meta)
    })();
    match attempt {
        Ok(meta) => Ok(meta),
        Err(primary) => Err(anyhow::Error::new(CaptureCustodyFailure {
            primary: Some(primary),
            resume: resume_failure,
            custody: std::sync::Mutex::new(Some(Box::new(guards))),
        })),
    }
}

fn validate_step_lineage(
    store: &CheckpointStore,
    parent: Option<&CheckpointDigest>,
    session: Option<&SessionBinding>,
) -> Result<()> {
    let Some(parent_digest) = parent else {
        return Ok(());
    };
    let child_session =
        session.context("a step checkpoint with a parent needs a session binding")?;
    let parent_meta = store
        .by_digest(parent_digest)?
        .with_context(|| format!("step checkpoint parent {parent_digest} does not exist"))?;
    let parent_session = parent_meta
        .session
        .context("step checkpoint parent has no session binding")?;
    if parent_session.session_id != child_session.session_id
        || parent_session.generation != child_session.generation
    {
        anyhow::bail!("step checkpoint parent belongs to another session generation");
    }
    if parent_session.journal_cursor >= child_session.journal_cursor {
        anyhow::bail!(
            "step checkpoint cursor {} must advance past parent cursor {}",
            child_session.journal_cursor,
            parent_session.journal_cursor
        );
    }
    Ok(())
}

/// Restores a vm_full checkpoint's saved state into a target VM, abstracted so
/// the orchestration is testable without a live hypervisor.
pub trait VmFullRestore {
    /// Materialize `rootfs_src` onto the target VM's rootfs, then restore the
    /// machine `memory` + `machine_id`, and resume. The target must already be
    /// stopped — callers must ensure no live supervisor is racing the rootfs.
    ///
    /// `config_src`, when present, is the launch config persisted in the
    /// checkpoint; the backend rebuilds the target state dir from it (every stop
    /// reaps the live one). `None` for legacy checkpoints — fall through to the
    /// existing live-state-dir behavior.
    ///
    /// `content` is the checkpoint's manifest, already verified against the
    /// signed chain.
    fn restore(
        &self,
        target_vm: &str,
        rootfs_src: &Path,
        memory: &Path,
        machine_id: &Path,
        config_src: Option<&Path>,
        content: &[ContentBlob],
    ) -> Result<()>;

    /// Blobs this restorer verifies against `content` on the exact bytes it
    /// loads, so [`restore_checkpoint`] need not hash them first.
    fn verifies_on_load(&self) -> &'static [&'static str] {
        &[]
    }
}

/// The same-identity restore mechanism for the VMM that produced `meta`.
///
/// Dispatch is on the machine-state blob the content manifest names, never on a
/// stored backend label: the bytes a restore would load are what decides which
/// VMM can load them, and a label can drift from them.
pub fn vm_full_restorer_for(meta: &CheckpointMeta) -> Result<Box<dyn VmFullRestore>> {
    match mvm_core::checkpoint::vm_full_origin(meta) {
        Some(mvm_core::checkpoint::VmFullOrigin::Hvf) => {
            Ok(Box::new(crate::hvf_restore::HvfVmFullRestore))
        }
        Some(mvm_core::checkpoint::VmFullOrigin::Firecracker) => anyhow::bail!(
            "checkpoint '{}' was captured on Firecracker, which loads a saved machine state \
             only into a fresh child identity; use `mvmctl machine warm-restore {}`",
            meta.id,
            meta.id
        ),
        Some(mvm_core::checkpoint::VmFullOrigin::Retired) => anyhow::bail!(
            "checkpoint '{}' was captured under a backend that has been removed; nothing on \
             this host can load its saved machine state",
            meta.id
        ),
        None => anyhow::bail!(
            "checkpoint '{}' names no saved machine state; there is nothing to restore",
            meta.id
        ),
    }
}

#[cfg(test)]
pub(crate) struct RestoreParams {
    pub checkpoint: CheckpointId,
    /// Name of the VM to restore into (must match the supervisor-config shape).
    pub target_vm: String,
    /// The tenant restoring it, which must be the tenant that created it.
    /// Supplied by the caller and not authenticated; see `ensure_same_tenant`.
    pub tenant: String,
}

/// Resume a VM under the identity and backend authenticated by its checkpoint.
///
/// One owned metadata value supplies the target identity, backend restorer,
/// content manifest, runtime binding, and chain check. Replacing the catalog
/// entry during the transaction cannot mix those fields across generations.
/// `expected_vm_name` only proves the caller locked that authenticated identity;
/// the checkpoint metadata remains the source of the actual restore target.
pub fn restore_same_identity_checkpoint(
    store: &CheckpointStore,
    checkpoint: CheckpointId,
    expected_vm_name: &str,
    tenant: String,
    anchor: &dyn CheckpointChainAnchor,
) -> Result<()> {
    let _activation_barrier =
        mvm_core::host_interface::activation_barrier::ActivationBarrier::shared()?;
    let meta = store.read_meta(&checkpoint)?;
    require_vm_full_restore(&meta)?;
    verify_checkpoint_against_chain(anchor, &meta)?;
    anyhow::ensure!(
        meta.vm_name == expected_vm_name,
        "same-identity restore target '{}' differs from authenticated checkpoint identity '{}'",
        expected_vm_name,
        meta.vm_name
    );
    let restore = vm_full_restorer_for(&meta)?;
    verify_restore_source(store, &meta, &tenant, restore.as_ref(), anchor)?;
    let target_vm = meta.vm_name.clone();
    restore_authenticated_checkpoint(store, &meta, &target_vm, restore.as_ref())
}

/// Test seam for the authenticated transaction with an injected restorer.
#[cfg(test)]
pub(crate) fn restore_checkpoint(
    store: &CheckpointStore,
    params: RestoreParams,
    restore: &dyn VmFullRestore,
    anchor: &dyn CheckpointChainAnchor,
) -> Result<()> {
    let _activation_barrier =
        mvm_core::host_interface::activation_barrier::ActivationBarrier::shared()?;
    let meta = store.read_meta(&params.checkpoint)?;
    require_vm_full_restore(&meta)?;
    verify_checkpoint_against_chain(anchor, &meta)?;
    anyhow::ensure!(
        params.target_vm == meta.vm_name,
        "same-identity restore target '{}' differs from authenticated checkpoint identity '{}'",
        params.target_vm,
        meta.vm_name
    );
    verify_restore_source(store, &meta, &params.tenant, restore, anchor)?;
    restore_authenticated_checkpoint(store, &meta, &params.target_vm, restore)
}

fn require_vm_full_restore(meta: &CheckpointMeta) -> Result<()> {
    if meta.class != CheckpointClass::VmFull {
        anyhow::bail!(
            "checkpoint '{}' is class fs_quick; restore applies to vm_full checkpoints \
             (fork an fs_quick checkpoint instead)",
            meta.id
        );
    }
    Ok(())
}

fn verify_restore_source(
    store: &CheckpointStore,
    meta: &CheckpointMeta,
    tenant: &str,
    restore: &dyn VmFullRestore,
    anchor: &dyn CheckpointChainAnchor,
) -> Result<()> {
    verify_content_except(store, meta, restore.verifies_on_load())?;
    verify_checkpoint_runtime(store, meta)?;
    ensure_same_tenant(anchor, meta, tenant)?;
    Ok(())
}

fn restore_authenticated_checkpoint(
    store: &CheckpointStore,
    meta: &CheckpointMeta,
    target_vm: &str,
    restore: &dyn VmFullRestore,
) -> Result<()> {
    // A restore killed before it returned left its plaintext behind.
    staging::reclaim_abandoned_restores(store.root());
    let materialized =
        crate::private_staging::create(store.root(), staging::RESTORE_MATERIALIZATION_PREFIX)
            .context("creating checkpoint restore materialization")?;
    // An interrupt exits without running destructors; remove it from there too.
    let _remove_on_interrupt = {
        let path = materialized.path().to_path_buf();
        crate::interrupt_cleanup::on_interrupt("checkpoint restore staging", move || {
            let _ = std::fs::remove_dir_all(&path);
        })
    };
    if meta.protection.is_sealed() {
        return protection::restore_protected(store, meta, target_vm, restore, materialized.path());
    }
    let rootfs = materialized_source(store, meta, "rootfs.ext4", materialized.path())?;
    let memory = materialized_source(store, meta, "memory.bin", materialized.path())?;
    let dir = store.content_dir(&meta.id);

    // The checkpoint carries the launch config (for checkpoints captured after
    // this landed). Hand it to the restore seam so the backend can rebuild the
    // target state dir the stop reaped. Older checkpoints lack it → `None`, and
    // the backend falls through to its legacy live-state-dir behavior.
    let stored_config = dir.join(SUPERVISOR_CONFIG_FILE_NAME);
    let config_src = stored_config.is_file().then_some(stored_config.as_path());

    let content = content_with_load_memory_digest(&meta.content, &memory)?;
    restore.restore(
        target_vm,
        &rootfs,
        &memory,
        &dir.join("machine-id"),
        config_src,
        &content,
    )
}

fn sha256_file_hex(path: &Path) -> Result<String> {
    mvm_core::crypto::image_verify::sha256_file(path)
        .with_context(|| format!("hashing {}", path.display()))
}

/// [`sha256_file_hex`] over `paths` concurrently, results in input order.
#[cfg(test)]
fn sha256_files_parallel(paths: Vec<PathBuf>) -> Vec<Result<String>> {
    mvm_fs::parallel::par_map(paths, |path| sha256_file_hex(&path))
}

/// Guest sidecar files that may sit next to `rootfs.ext4` and must be
/// carried into a checkpoint so that forks can reconstruct a verity boot.
const GUEST_SIDECAR_FILES: &[&str] = &[
    mvm_build::builder_vm::SIDECAR_FILENAME,
    "rootfs.verity",
    "rootfs.roothash",
    // A standby parent's public guest identity and telemetry marker. A
    // Firecracker parent's state dir is removed once it is captured, so the
    // checkpoint is the only place a later claim can learn what its restored
    // guest already holds.
    mvm_vmm::host::flowmux_identity::PUBLIC_IDENTITY_FILE,
    mvm_vmm::host::telemetry_provisioning::TELEMETRY_PROVISIONED_FILE,
];

/// Copy guest sidecars from the directory that contains `src_rootfs` into
/// `content_dir`, returning a `ContentBlob` for each one that exists.
///
/// Unsealed/dev images may have none of these; the function is a no-op for
/// absent files. Call from both `capture_fs_quick` and `capture_vm_full` so
/// that sidecar propagation stays DRY.
fn copy_guest_sidecars_if_present(
    src_rootfs: &Path,
    content_dir: &Path,
) -> Result<Vec<ContentBlob>> {
    let src_dir = src_rootfs
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut blobs = Vec::new();
    for name in GUEST_SIDECAR_FILES {
        let src_sidecar = src_dir.join(name);
        if !src_sidecar.exists() {
            continue;
        }
        let dst_sidecar = content_dir.join(name);
        std::fs::copy(&src_sidecar, &dst_sidecar).with_context(|| {
            format!(
                "copying {name} sidecar into checkpoint content dir {}",
                content_dir.display()
            )
        })?;
        blobs.push(ContentBlob {
            name: (*name).into(),
            sha256: sha256_file_hex(&dst_sidecar)?,
        });
    }
    Ok(blobs)
}

/// Freeze a quiesced VM's rootfs into an immutable fs_quick checkpoint via APFS
/// copy-on-write. Returns the persisted metadata. Audit binding is the caller's
/// responsibility (it owns the ExecutionPlan + signer).
pub fn capture_fs_quick(
    store: &CheckpointStore,
    params: CaptureFsQuickParams,
) -> Result<CheckpointMeta> {
    if !params.quiesced {
        anyhow::bail!(
            "refusing fs_quick checkpoint of a non-quiesced VM '{}': stop or pause it first",
            params.vm_name
        );
    }
    let protection = protection::CaptureProtection::admit(store, &params.key_domain)?;
    let staged = staging::StagedCapture::begin_for_vm(store, &params.id, &params.vm_name)?;
    let content_dir = staged.content_dir();

    let file_name = params
        .rootfs
        .file_name()
        .context("rootfs path has no file name")?;
    let dst = content_dir.join(file_name);
    crate::base::cow::clone_rootfs_for_instance(&params.rootfs, &dst)
        .context("cloning rootfs into checkpoint content")?;

    let name = file_name.to_string_lossy().into_owned();
    let mut content = vec![protection.store_chunked(
        store,
        &params.key_domain,
        &content_dir,
        &name,
        &dst,
        true,
    )?];
    protection::remove_source(&dst)?;

    // When the source rootfs directory carries guest sidecars (mvm-meta.json,
    // rootfs.verity, rootfs.roothash), include them so that any
    // fork materialised from this checkpoint can boot through the runtime-meta
    // gate and reconstruct a verity rootfs.
    for sidecar_blob in copy_guest_sidecars_if_present(&params.rootfs, &content_dir)? {
        content.push(sidecar_blob);
    }
    let content = protection.finish(store, &content_dir, content)?;

    let meta = CheckpointMeta::builder(params.id, CheckpointClass::FsQuick, params.vm_name)
        .tag(params.tag)
        .created_unix(params.created_unix)
        .content(content)
        .supervisor_config_digest(params.supervisor_config_digest)
        .runtime_overlay_version(params.runtime_overlay_version)
        .grants(params.grants)
        .key_domain(params.key_domain)
        .protection(protection.kind())
        .build();
    staged.commit(&meta)?;
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::verify::tests::{
        AgreeingAnchor, DisagreeingAnchor, TenantAnchor, UnauditedAnchor, unrelated_digest,
    };
    use super::*;
    use mvm_core::checkpoint::{
        ApprovalHead, CheckpointClass, CheckpointDigest, CheckpointId, CheckpointMeta, ContentBlob,
        SessionBinding,
    };

    fn meta(id: &str, tag: Option<&str>, parent: Option<CheckpointDigest>) -> CheckpointMeta {
        CheckpointMeta::builder(CheckpointId::new(id), CheckpointClass::FsQuick, "vm")
            .tag(tag.map(String::from))
            .parent(parent)
            .content(vec![ContentBlob {
                name: "rootfs.ext4".into(),
                sha256: "h".into(),
            }])
            .supervisor_config_digest("d")
            .created_unix(1)
            .build()
    }

    #[test]
    fn write_then_read_roundtrips() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path());
        let m = meta("c1", None, None);
        store.write_meta(&m).unwrap();
        assert_eq!(store.read_meta(&CheckpointId::new("c1")).unwrap(), m);
    }

    #[cfg(unix)]
    #[test]
    fn write_meta_refuses_a_symlink_record_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path());
        let checkpoint = meta("a", None, None);
        std::os::unix::fs::symlink(outside.path(), store.dir_for(&checkpoint.id)).unwrap();

        let error = store.write_meta(&checkpoint).unwrap_err();
        assert!(format!("{error:#}").contains("is not a plain directory"));
        assert!(!outside.path().join("meta.json").exists());
    }

    #[test]
    fn list_and_remove() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path());
        store.write_meta(&meta("a", None, None)).unwrap();
        store.write_meta(&meta("b", None, None)).unwrap();
        assert_eq!(store.list().unwrap().len(), 2);
        store.remove(&CheckpointId::new("a")).unwrap();
        store.remove(&CheckpointId::new("a")).unwrap();
        assert_eq!(store.list().unwrap().len(), 1);
    }

    #[test]
    fn by_tag_filters() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path());
        store.write_meta(&meta("a", Some("gold"), None)).unwrap();
        store.write_meta(&meta("b", None, None)).unwrap();
        let tagged = store.by_tag("gold").unwrap();
        assert_eq!(tagged.len(), 1);
        assert_eq!(tagged[0].id.as_str(), "a");
    }

    #[test]
    fn children_of_finds_lineage() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path());
        let parent = meta("parent", None, None);
        store.write_meta(&parent).unwrap();
        store
            .write_meta(&meta("child", None, Some(parent.meta_digest.clone())))
            .unwrap();
        let kids = store.children_of(&parent.meta_digest).unwrap();
        assert_eq!(kids.len(), 1);
        assert_eq!(kids[0].id.as_str(), "child");
    }

    #[test]
    fn content_dir_path_is_under_id() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path());
        let p = store.content_dir(&CheckpointId::new("c1"));
        assert_eq!(p, tmp.path().join("c1").join("content"));
    }

    use std::io::Write;

    fn write_fake_rootfs(dir: &Path) -> PathBuf {
        let p = dir.join("rootfs.ext4");
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(b"fake-ext4-bytes").unwrap();
        p
    }

    fn capture_in_domain(
        store: &CheckpointStore,
        tmp: &Path,
        id: &str,
        domain: &mvm_core::checkpoint::CheckpointKeyDomain,
    ) -> CheckpointMeta {
        let source = tmp.join(id);
        std::fs::create_dir_all(&source).unwrap();
        let rootfs = source.join("rootfs.ext4");
        std::fs::write(&rootfs, vec![0x6d; 3 * 1024 * 1024]).unwrap();
        let params = CaptureFsQuickParams::builder()
            .id(CheckpointId::new(id))
            .vm_name(format!("{id}-vm"))
            .rootfs(rootfs)
            .supervisor_config_digest("d".into())
            .created_unix(1)
            .quiesced(true)
            .key_domain(domain.clone())
            .build()
            .unwrap();
        capture_fs_quick(store, params).unwrap()
    }

    #[cfg(unix)]
    fn stored_inodes(store: &CheckpointStore, meta: &CheckpointMeta) -> Vec<(u64, u64)> {
        use std::os::unix::fs::MetadataExt as _;
        chunks::stored_chunk_paths(
            &store.content_dir(&meta.id),
            blob_named(meta, "rootfs.ext4"),
        )
        .unwrap()
        .into_iter()
        .map(|path| {
            let metadata = std::fs::metadata(path).unwrap();
            (metadata.dev(), metadata.ino())
        })
        .collect()
    }

    /// The domain is the tenant the capture names. Identical memory captured by
    /// two tenants lands in two pools and shares no stored object, while a
    /// second capture by the same tenant still deduplicates against the first.
    #[test]
    #[cfg(unix)]
    fn two_tenants_capturing_identical_bytes_share_no_object() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let a = mvm_core::checkpoint::CheckpointKeyDomain::tenant("tenant-a").unwrap();
        let b = mvm_core::checkpoint::CheckpointKeyDomain::tenant("tenant-b").unwrap();
        let first_a = capture_in_domain(&store, tmp.path(), "a1", &a);
        let second_a = capture_in_domain(&store, tmp.path(), "a2", &a);
        let first_b = capture_in_domain(&store, tmp.path(), "b1", &b);

        assert_eq!(first_a.key_domain, a);
        assert_eq!(first_b.key_domain, b);
        assert_eq!(
            store.read_meta(&first_b.id).unwrap().key_domain,
            b,
            "the domain is part of the sealed record"
        );
        assert_ne!(first_a.meta_digest, first_b.meta_digest);

        let a_inodes = stored_inodes(&store, &first_a);
        let b_inodes = stored_inodes(&store, &first_b);
        assert_eq!(a_inodes.len(), 3);
        assert_eq!(stored_inodes(&store, &second_a), a_inodes);
        assert!(
            a_inodes.iter().all(|inode| !b_inodes.contains(inode)),
            "tenant-b must not share a stored object with tenant-a"
        );
        assert_ne!(
            chunks::ObjectPool::new(store.root(), &a).unwrap().root(),
            chunks::ObjectPool::new(store.root(), &b).unwrap().root()
        );
        verify_content(&store, &first_b).unwrap();
    }

    #[test]
    fn a_capture_that_names_no_domain_is_filed_under_the_host() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let meta = seed_fs_quick_checkpoint(&store, tmp.path(), "p1");
        assert!(meta.key_domain.is_host());
    }

    #[test]
    fn capture_refuses_when_not_quiesced() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let rootfs = write_fake_rootfs(tmp.path());
        let params = CaptureFsQuickParams {
            id: CheckpointId::new("c1"),
            vm_name: "vm".into(),
            rootfs: rootfs.clone(),
            supervisor_config_digest: "d".into(),
            runtime_overlay_version: None,
            tag: None,
            created_unix: 7,
            quiesced: false,
            grants: None,
            key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
        };
        let err = capture_fs_quick(&store, params).unwrap_err();
        assert!(err.to_string().contains("quiesced"));
    }

    pub(super) fn seed_fs_quick_checkpoint(
        store: &CheckpointStore,
        tmp: &Path,
        id: &str,
    ) -> CheckpointMeta {
        let rootfs = write_fake_rootfs(tmp);
        capture_fs_quick(
            store,
            CaptureFsQuickParams {
                id: CheckpointId::new(id),
                vm_name: "parentvm".into(),
                rootfs,
                supervisor_config_digest: "d".into(),
                runtime_overlay_version: None,
                tag: None,
                created_unix: 1,
                quiesced: true,
                grants: None,
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
        )
        .unwrap()
    }

    pub(super) fn blob_named<'a>(meta: &'a CheckpointMeta, name: &str) -> &'a ContentBlob {
        meta.content
            .iter()
            .find(|blob| blob.name == name)
            .unwrap_or_else(|| panic!("checkpoint has no {name} blob"))
    }

    pub(super) fn first_stored_chunk(
        store: &CheckpointStore,
        meta: &CheckpointMeta,
        name: &str,
    ) -> PathBuf {
        let content_dir = store.content_dir(&meta.id);
        chunks::stored_chunk_paths(&content_dir, blob_named(meta, name))
            .unwrap()
            .into_iter()
            .next()
            .unwrap_or_else(|| panic!("checkpoint blob {name} has no stored chunks"))
    }

    pub(super) fn tamper_first_stored_chunk(
        store: &CheckpointStore,
        meta: &CheckpointMeta,
        name: &str,
    ) {
        let path = first_stored_chunk(store, meta, name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(not(unix))]
        {
            let mut permissions = std::fs::metadata(&path).unwrap().permissions();
            permissions.set_readonly(false);
            std::fs::set_permissions(&path, permissions).unwrap();
        }
        std::fs::write(path, b"tampered").unwrap();
    }

    fn test_session_binding() -> SessionBinding {
        SessionBinding {
            session_id: mvm_contract::protocol::agent_session::AgentSessionId::parse(
                "sess-fork-test",
            )
            .unwrap(),
            generation: 2,
            journal_cursor: 40,
            approval_head: ApprovalHead::parse(format!("sha256:{}", "ab".repeat(32))).unwrap(),
            replay_input_digest: None,
        }
    }

    /// Rewrites `meta`'s stored record to carry a `SessionBinding`. Used to
    /// build fork-test fixtures without requiring a live full-VM capture.
    fn bind_to_session(store: &CheckpointStore, meta: &CheckpointMeta) -> CheckpointMeta {
        let bound = CheckpointMeta::builder(meta.id.clone(), meta.class, meta.vm_name.clone())
            .tag(meta.tag.clone())
            .parent(meta.parent.clone())
            .created_unix(meta.created_unix)
            .content(meta.content.clone())
            .supervisor_config_digest(meta.supervisor_config_digest.clone())
            .runtime_overlay_version(meta.runtime_overlay_version.clone())
            .runtime_launch_binding(meta.runtime_launch_binding.clone())
            .grants(meta.grants.clone())
            .session(Some(test_session_binding()))
            .build();
        store.write_meta(&bound).unwrap();
        bound
    }

    #[test]
    fn step_lineage_requires_same_session_generation_and_forward_cursor() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fs_quick_checkpoint(&store, tmp.path(), "step-parent");
        let parent = bind_to_session(&store, &parent);
        let mut next = test_session_binding();
        next.journal_cursor += 1;
        validate_step_lineage(&store, Some(&parent.meta_digest), Some(&next)).unwrap();

        let mut stale = next.clone();
        stale.journal_cursor = 40;
        let error = validate_step_lineage(&store, Some(&parent.meta_digest), Some(&stale))
            .expect_err("a step cursor must advance");
        assert!(error.to_string().contains("must advance"), "{error:#}");

        let mut other_generation = next;
        other_generation.generation += 1;
        let error =
            validate_step_lineage(&store, Some(&parent.meta_digest), Some(&other_generation))
                .expect_err("a parent cannot cross session generations");
        assert!(
            error.to_string().contains("another session generation"),
            "{error:#}"
        );
    }

    #[test]
    fn fork_checkpoint_does_not_inherit_the_parent_session() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fs_quick_checkpoint(&store, tmp.path(), "p-session");
        let parent = bind_to_session(&store, &parent);
        assert!(parent.session.is_some());

        let dst = tmp.path().join("childvm-state");
        let child = fork_checkpoint(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id: CheckpointId::new("f-session"),
                child_vm_name: "childvm-session".into(),
                dest_dir: dst,
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: None,
                child_tenant_id: None,
            },
            &AgreeingAnchor,
        )
        .unwrap();

        // A fork branches a new lineage; it must not claim to be the parent's
        // session at the parent's generation and journal cursor.
        assert!(
            child.session.is_none(),
            "forked child must not inherit the parent's session binding"
        );
    }

    #[test]
    fn fork_clones_content_and_records_lineage() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fs_quick_checkpoint(&store, tmp.path(), "p1");
        let dst = tmp.path().join("childvm-state");
        let child = fork_checkpoint(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id: CheckpointId::new("f1"),
                child_vm_name: "childvm".into(),
                dest_dir: dst.clone(),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: None,
                child_tenant_id: None,
            },
            &AgreeingAnchor,
        )
        .unwrap();
        assert_eq!(child.parent.as_ref().unwrap(), &parent.meta_digest);
        assert_eq!(child.vm_name, "childvm");
        assert_eq!(
            std::fs::read(dst.join("rootfs.ext4")).unwrap(),
            b"fake-ext4-bytes"
        );
        // byte-identical clone → manifest hashes are preserved
        assert_eq!(child.content, parent.content);
        assert_eq!(store.children_of(&parent.meta_digest).unwrap().len(), 1);
    }

    #[test]
    fn fork_checkpoint_redirects_vm_full_to_fork_vm_full() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let m = CheckpointMeta::builder(CheckpointId::new("vf"), CheckpointClass::VmFull, "vm")
            .content(vec![ContentBlob {
                name: "rootfs.ext4".into(),
                sha256: "h".into(),
            }])
            .supervisor_config_digest("d")
            .created_unix(1)
            .build();
        store.write_meta(&m).unwrap();
        let err = fork_checkpoint(
            &store,
            ForkParams {
                checkpoint: m.id,
                child_id: CheckpointId::new("f"),
                child_vm_name: "c".into(),
                dest_dir: tmp.path().join("d"),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: None,
                child_tenant_id: None,
            },
            &AgreeingAnchor,
        )
        .unwrap_err();
        assert!(err.to_string().contains("vm_full"));
    }

    #[test]
    fn fork_refuses_tampered_content() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fs_quick_checkpoint(&store, tmp.path(), "p1");
        tamper_first_stored_chunk(&store, &parent, "rootfs.ext4");
        let err = fork_checkpoint(
            &store,
            ForkParams {
                checkpoint: parent.id,
                child_id: CheckpointId::new("f"),
                child_vm_name: "c".into(),
                dest_dir: tmp.path().join("d"),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: None,
                child_tenant_id: None,
            },
            &AgreeingAnchor,
        )
        .unwrap_err();
        assert!(err.to_string().contains("integrity") || err.to_string().contains("sha256"));
    }

    // ── capture sidecar tests ────────────────────────────────────────────────

    fn seed_fs_quick_with_sidecar(store: &CheckpointStore, tmp: &Path, id: &str) -> CheckpointMeta {
        let rootfs = write_fake_rootfs(tmp);
        std::fs::write(
            tmp.join(mvm_build::builder_vm::SIDECAR_FILENAME),
            br#"{"accessible":true,"overlay_aware":false}"#,
        )
        .unwrap();
        capture_fs_quick(
            store,
            CaptureFsQuickParams {
                id: CheckpointId::new(id),
                vm_name: "parentvm".into(),
                rootfs,
                supervisor_config_digest: "d".into(),
                runtime_overlay_version: None,
                tag: None,
                created_unix: 1,
                quiesced: true,
                grants: None,
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
        )
        .unwrap()
    }

    #[test]
    fn capture_includes_sidecar_blob_when_present() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let meta = seed_fs_quick_with_sidecar(&store, tmp.path(), "c1");
        assert_eq!(meta.content.len(), 2, "rootfs + sidecar blobs expected");
        let names: Vec<&str> = meta.content.iter().map(|b| b.name.as_str()).collect();
        assert!(names.contains(&"rootfs.ext4"));
        assert!(names.contains(&mvm_build::builder_vm::SIDECAR_FILENAME));
        // sha256 is non-empty
        let sidecar_blob = meta
            .content
            .iter()
            .find(|b| b.name == mvm_build::builder_vm::SIDECAR_FILENAME)
            .unwrap();
        assert!(!sidecar_blob.sha256.is_empty());
    }

    #[test]
    fn capture_includes_verity_sidecars_when_present() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let rootfs = write_fake_rootfs(tmp.path());
        std::fs::write(tmp.path().join("rootfs.verity"), b"verity-tree").unwrap();
        std::fs::write(tmp.path().join("rootfs.roothash"), b"abc123").unwrap();
        let meta = capture_fs_quick(
            &store,
            CaptureFsQuickParams {
                id: CheckpointId::new("c-verity"),
                vm_name: "parentvm".into(),
                rootfs,
                supervisor_config_digest: "d".into(),
                runtime_overlay_version: None,
                tag: None,
                created_unix: 1,
                quiesced: true,
                grants: None,
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
        )
        .unwrap();
        let names: Vec<&str> = meta.content.iter().map(|b| b.name.as_str()).collect();
        assert!(names.contains(&"rootfs.ext4"));
        assert!(names.contains(&"rootfs.verity"));
        assert!(names.contains(&"rootfs.roothash"));
        let roothash_blob = meta
            .content
            .iter()
            .find(|b| b.name == "rootfs.roothash")
            .unwrap();
        assert!(!roothash_blob.sha256.is_empty());
    }

    #[test]
    fn capture_has_single_blob_without_sidecar() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let meta = seed_fs_quick_checkpoint(&store, tmp.path(), "c1");
        assert_eq!(meta.content.len(), 1, "only rootfs blob when no sidecar");
        assert_eq!(meta.content[0].name, "rootfs.ext4");
    }

    #[test]
    fn fork_two_blob_checkpoint_materializes_both_files() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fs_quick_with_sidecar(&store, tmp.path(), "p1");
        assert_eq!(parent.content.len(), 2);
        let dst = tmp.path().join("childvm-state");
        let child = fork_checkpoint(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id: CheckpointId::new("f1"),
                child_vm_name: "childvm".into(),
                dest_dir: dst.clone(),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: None,
                child_tenant_id: None,
            },
            &AgreeingAnchor,
        )
        .unwrap();
        assert_eq!(child.content.len(), 2);
        assert!(
            dst.join("rootfs.ext4").exists(),
            "rootfs must be present in dest"
        );
        assert!(
            dst.join(mvm_build::builder_vm::SIDECAR_FILENAME).exists(),
            "sidecar must be present in dest"
        );
        // The lineage metadata carries the same two blob records as the parent.
        assert!(child.content.iter().any(|b| b.name == "rootfs.ext4"));
        assert!(
            child
                .content
                .iter()
                .any(|b| b.name == mvm_build::builder_vm::SIDECAR_FILENAME)
        );
    }

    use std::cell::RefCell;

    struct MockControl {
        rootfs: PathBuf,
        identity: Option<PathBuf>,
        events: RefCell<Vec<&'static str>>,
    }
    impl VmFullControl for MockControl {
        fn runtime_artifacts(&self) -> Result<mvm_vmm::runtime_artifacts::RuntimeArtifacts> {
            Ok(mvm_vmm::runtime_artifacts::RuntimeArtifacts {
                kernel: None,
                firecracker_drives: None,
                initramfs: None,
                disks: Vec::new(),
                kernel_cmdline: String::new(),
            })
        }

        fn pause(&self) -> Result<()> {
            self.events.borrow_mut().push("pause");
            Ok(())
        }
        fn resume(&self) -> Result<()> {
            self.events.borrow_mut().push("resume");
            Ok(())
        }
        fn save_memory(&self, memory_path: &Path) -> Result<()> {
            self.events.borrow_mut().push("save");
            std::fs::write(memory_path, b"mem").unwrap();
            std::fs::write(format!("{}.machine-id", memory_path.display()), b"mid").unwrap();
            std::fs::write(
                memory_path.with_file_name(mvm_core::checkpoint::HVF_FRAME_BLOB),
                b"mock-hvf-frame",
            )
            .unwrap();
            Ok(())
        }
        fn extra_content(&self, content_dir: &Path) -> Result<Vec<ContentBlob>> {
            let name = mvm_core::checkpoint::HVF_FRAME_BLOB;
            Ok(vec![ContentBlob {
                name: name.into(),
                sha256: sha256_file_hex(&content_dir.join(name))?,
            }])
        }
        fn rootfs_path(&self) -> Result<PathBuf> {
            Ok(self.rootfs.clone())
        }
        fn device_anchors(&self) -> Result<DeviceAnchors> {
            let dir = self.rootfs.parent().unwrap_or(Path::new("."));
            Ok(DeviceAnchors {
                rootfs: self.rootfs.clone(),
                rootfs_verity: dir
                    .join("rootfs.verity")
                    .is_file()
                    .then(|| dir.join("rootfs.verity")),
                config: None,
                secrets: None,
                identity: self.identity.clone(),
                vsock: dir.join("v.sock"),
            })
        }
    }

    /// A control that can hold its VM paused after a capture, as the HVF one
    /// does for the warm pool.
    struct RetainingControl(MockControl);
    impl VmFullControl for RetainingControl {
        fn runtime_artifacts(&self) -> Result<mvm_vmm::runtime_artifacts::RuntimeArtifacts> {
            self.0.runtime_artifacts()
        }

        fn pause(&self) -> Result<()> {
            self.0.pause()
        }
        fn resume(&self) -> Result<()> {
            self.0.resume()
        }
        fn save_memory(&self, memory_path: &Path) -> Result<()> {
            self.0.save_memory(memory_path)
        }
        fn rootfs_path(&self) -> Result<PathBuf> {
            self.0.rootfs_path()
        }
        fn device_anchors(&self) -> Result<DeviceAnchors> {
            self.0.device_anchors()
        }
        fn retain_paused_after_capture(&self) -> bool {
            true
        }
    }

    fn capture_with_retention(retain_paused: bool) -> Vec<&'static str> {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let rootfs = tmp.path().join("live-rootfs.ext4");
        std::fs::write(&rootfs, b"disk").unwrap();
        let ctl = RetainingControl(MockControl {
            rootfs,
            identity: None,
            events: RefCell::new(vec![]),
        });
        capture_vm_full(
            &store,
            CaptureVmFullParams {
                id: CheckpointId::new("retain"),
                vm_name: "vm".into(),
                supervisor_config_digest: "d".into(),
                runtime_overlay_version: None,
                runtime_launch_binding: None,
                supervisor_config_src: None,
                tag: None,
                created_unix: 9,
                retain_paused,
                grants: None,
                parent: None,
                session: None,
                workspace_volumes: Vec::new(),
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
            &ctl,
        )
        .unwrap();
        let events = ctl.0.events.borrow().clone();
        drop(ctl);
        events
    }

    /// Retention takes both: a backend that can hold the pause AND a caller
    /// that wants it. Only the warm pool wants it — for the pool the paused
    /// parent is the claim resource. A user checkpointing their own running VM
    /// must get it back running, so the CLI asks for no retention and the
    /// capture resumes even on a retention-capable backend.
    #[test]
    fn capture_resumes_unless_the_caller_asks_for_retention() {
        assert!(
            capture_with_retention(false).contains(&"resume"),
            "a caller that did not ask for retention must get its VM resumed"
        );
        assert!(
            !capture_with_retention(true).contains(&"resume"),
            "the warm pool keeps its captured parent paused"
        );
    }

    /// `machine fork` captures the live parent before it branches, so the
    /// capture is where a fork of a run that carries a human credential stops.
    /// It must stop before the pause: a refused capture that had already
    /// frozen the guest would still have read its memory.
    #[test]
    fn fork_refused_after_human_credential_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.set("MVM_HOME", tmp.path().join("home"));
        let vm = "credential-parent";
        std::fs::create_dir_all(mvm_core::config::vm_state_dir(vm)).unwrap();
        crate::vm::human_credential::begin_entry(vm).unwrap();
        crate::vm::human_credential::end_entry(vm).unwrap();

        let store = CheckpointStore::at(tmp.path().join("store"));
        let rootfs = tmp.path().join("live-rootfs.ext4");
        std::fs::write(&rootfs, b"disk").unwrap();
        let ctl = MockControl {
            rootfs: rootfs.clone(),
            identity: None,
            events: RefCell::new(vec![]),
        };
        let error = capture_vm_full(
            &store,
            CaptureVmFullParams {
                id: CheckpointId::new("after-credential"),
                vm_name: vm.into(),
                supervisor_config_digest: "d".into(),
                runtime_overlay_version: None,
                runtime_launch_binding: None,
                supervisor_config_src: None,
                tag: None,
                created_unix: 9,
                retain_paused: false,
                grants: None,
                parent: None,
                session: None,
                workspace_volumes: Vec::new(),
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
            &ctl,
        )
        .expect_err("a run that carries a human credential must not be captured for a fork");
        assert!(
            format!("{error:#}").contains("human credential"),
            "{error:#}"
        );
        assert!(
            ctl.events.borrow().is_empty(),
            "the refusal must come before the guest is paused"
        );

        let fs_quick = capture_fs_quick(
            &store,
            CaptureFsQuickParams::builder()
                .id(CheckpointId::new("after-credential-fs"))
                .vm_name(vm.to_string())
                .rootfs(rootfs)
                .supervisor_config_digest("d".to_string())
                .created_unix(9)
                .quiesced(true)
                .build()
                .unwrap(),
        );
        assert!(
            fs_quick.is_err(),
            "a filesystem checkpoint carries the session cookie too"
        );
    }

    #[test]
    fn capture_vm_full_orders_pause_save_clone_resume_and_builds_triple() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let rootfs = tmp.path().join("live-rootfs.ext4");
        std::fs::write(&rootfs, b"disk").unwrap();
        let ctl = MockControl {
            rootfs,
            identity: None,
            events: RefCell::new(vec![]),
        };
        let config = tmp.path().join("supervisor-config.json");
        std::fs::write(&config, br#"{"initramfs":null,"disks":[],"cmdline":null}"#).unwrap();
        let meta = capture_vm_full(
            &store,
            CaptureVmFullParams {
                id: CheckpointId::new("v1"),
                vm_name: "vm".into(),
                supervisor_config_digest: "d".into(),
                runtime_overlay_version: None,
                runtime_launch_binding: None,
                supervisor_config_src: Some(config),
                tag: None,
                created_unix: 9,
                retain_paused: false,
                grants: None,
                parent: None,
                session: None,
                workspace_volumes: Vec::new(),
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
            &ctl,
        )
        .unwrap();
        assert_eq!(*ctl.events.borrow(), vec!["pause", "save", "resume"]);
        assert_eq!(meta.class, CheckpointClass::VmFull);
        let names: Vec<_> = meta.content.iter().map(|b| b.name.as_str()).collect();
        assert!(
            names.contains(&"rootfs.ext4")
                && names.contains(&"memory.bin")
                && names.contains(&"machine-id")
                // The launch config is now captured so restore can rebuild the
                // reaped state dir.
                && names.contains(&"supervisor-config.json")
        );
        verify_content(&store, &meta).unwrap();
    }

    #[test]
    fn capture_refuses_unverified_runtime_metadata_and_resumes_without_saving() {
        use mvm_core::protocol::runtime_release::{RuntimeLaunchBinding, RuntimeReleaseProof};
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let rootfs = tmp.path().join("live-rootfs.ext4");
        std::fs::write(&rootfs, b"disk").unwrap();
        let ctl = MockControl {
            rootfs,
            identity: None,
            events: RefCell::new(vec![]),
        };
        let runtime = RuntimeLaunchBinding::CliAssembly(
            mvm_core::protocol::runtime_release::CliRuntimeLaunchBinding {
                provenance:
                    mvm_core::protocol::runtime_release::RuntimeBindingProvenance::Release {
                        proof: RuntimeReleaseProof {
                            archive: "/release/archive".into(),
                            checksum: "/release/checksum".into(),
                            signature_bundle: "/release/signature".into(),
                            archive_sha256: "ab".repeat(32),
                            version: "1.2.3".into(),
                            arch: mvm_core::arch::GuestArch::host(),
                        },
                    },
                overlay_path: "/retained/runtime-one/overlay.ext4".into(),
                overlay_verity_path: "/retained/runtime-one/overlay.verity".into(),
                initramfs_path: "/retained/runtime-one/initramfs".into(),
                overlay_roothash: "cd".repeat(32),
            },
        );
        let params = CaptureVmFullParams::builder()
            .id(CheckpointId::new("runtime-handoff"))
            .vm_name("vm".into())
            .supervisor_config_digest("config".into())
            .runtime_overlay_version("1.2.3".to_string())
            .runtime_launch_binding(Some(runtime.clone()))
            .created_unix(1)
            .retain_paused(false)
            .build()
            .unwrap();
        assert!(capture_vm_full(&store, params, &ctl).is_err());
        assert_eq!(*ctl.events.borrow(), vec!["pause", "resume"]);
        assert!(
            store
                .read_meta(&CheckpointId::new("runtime-handoff"))
                .is_err()
        );
    }

    #[test]
    fn capture_vm_full_includes_sidecar_blob_when_present() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        // Place the rootfs and the sidecar in the same directory so that the
        // parent-dir lookup finds the sidecar alongside the rootfs.
        let rootfs_dir = tmp.path().join("vm-state");
        std::fs::create_dir_all(&rootfs_dir).unwrap();
        let rootfs = rootfs_dir.join("rootfs.ext4");
        std::fs::write(&rootfs, b"disk").unwrap();
        std::fs::write(
            rootfs_dir.join(mvm_build::builder_vm::SIDECAR_FILENAME),
            br#"{"accessible":true,"overlay_aware":false}"#,
        )
        .unwrap();
        std::fs::write(rootfs_dir.join("rootfs.verity"), b"verity").unwrap();
        let identity = rootfs_dir.join("flowmux-identity.ext4");
        std::fs::write(&identity, b"identity").unwrap();
        std::fs::write(
            rootfs_dir.join(mvm_vmm::host::flowmux_identity::PUBLIC_IDENTITY_FILE),
            b"{}",
        )
        .unwrap();
        let ctl = MockControl {
            rootfs,
            identity: Some(identity),
            events: RefCell::new(vec![]),
        };
        let config = tmp.path().join("supervisor-config.json");
        std::fs::write(&config, br#"{"initramfs":null,"disks":[],"cmdline":null}"#).unwrap();
        let meta = capture_vm_full(
            &store,
            CaptureVmFullParams {
                id: CheckpointId::new("v2"),
                vm_name: "vm".into(),
                supervisor_config_digest: "d".into(),
                runtime_overlay_version: None,
                runtime_launch_binding: None,
                supervisor_config_src: Some(config),
                tag: None,
                created_unix: 10,
                retain_paused: false,
                grants: None,
                parent: None,
                session: None,
                workspace_volumes: Vec::new(),
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
            &ctl,
        )
        .unwrap();
        let names: Vec<&str> = meta.content.iter().map(|b| b.name.as_str()).collect();
        assert!(
            names.contains(&mvm_build::builder_vm::SIDECAR_FILENAME),
            "expected sidecar blob in vm_full content; got {names:?}"
        );
        assert!(
            names.contains(&"flowmux-identity.ext4"),
            "expected identity anchor in vm_full content; got {names:?}"
        );
        assert!(
            names.contains(&mvm_vmm::host::flowmux_identity::PUBLIC_IDENTITY_FILE),
            "a warm claim needs the parent's public identity from the checkpoint; got {names:?}"
        );
        assert_eq!(
            names
                .iter()
                .filter(|name| **name == "rootfs.verity")
                .count(),
            1,
            "a shared verity sidecar/anchor must appear once: {names:?}"
        );
        let sidecar_blob = meta
            .content
            .iter()
            .find(|b| b.name == mvm_build::builder_vm::SIDECAR_FILENAME)
            .unwrap();
        assert!(
            !sidecar_blob.sha256.is_empty(),
            "sidecar sha256 must be non-empty"
        );
        // integrity check must pass (blob is on disk at the right hash)
        verify_content(&store, &meta).unwrap();
        // The sidecar file must actually be present in the content dir.
        assert!(
            store
                .content_dir(&meta.id)
                .join(mvm_build::builder_vm::SIDECAR_FILENAME)
                .exists(),
            "sidecar must be on disk in the checkpoint content dir"
        );
    }

    #[test]
    fn capture_vm_full_no_sidecar_blob_without_sidecar() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let rootfs = tmp.path().join("live-rootfs.ext4");
        std::fs::write(&rootfs, b"disk").unwrap();
        // No sidecar in tmp.path() — the rootfs parent dir is clean.
        let ctl = MockControl {
            rootfs,
            identity: None,
            events: RefCell::new(vec![]),
        };
        let config = tmp.path().join("supervisor-config.json");
        std::fs::write(&config, br#"{"initramfs":null,"disks":[],"cmdline":null}"#).unwrap();
        let meta = capture_vm_full(
            &store,
            CaptureVmFullParams {
                id: CheckpointId::new("v3"),
                vm_name: "vm".into(),
                supervisor_config_digest: "d".into(),
                runtime_overlay_version: None,
                runtime_launch_binding: None,
                supervisor_config_src: Some(config),
                tag: None,
                created_unix: 11,
                retain_paused: false,
                grants: None,
                parent: None,
                session: None,
                workspace_volumes: Vec::new(),
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
            &ctl,
        )
        .unwrap();
        let names: Vec<&str> = meta.content.iter().map(|b| b.name.as_str()).collect();
        assert!(
            !names.contains(&mvm_build::builder_vm::SIDECAR_FILENAME),
            "no sidecar expected when source dir has none; got {names:?}"
        );
    }

    struct MockRestore {
        seen: RefCell<Option<(String, PathBuf, PathBuf, PathBuf)>>,
        payloads_seen: RefCell<Option<(Vec<u8>, Vec<u8>)>>,
        config_seen: RefCell<Option<PathBuf>>,
    }
    impl VmFullRestore for MockRestore {
        fn restore(
            &self,
            target_vm: &str,
            rootfs_src: &Path,
            memory: &Path,
            machine_id: &Path,
            config_src: Option<&Path>,
            _content: &[ContentBlob],
        ) -> Result<()> {
            *self.seen.borrow_mut() = Some((
                target_vm.to_string(),
                rootfs_src.to_path_buf(),
                memory.to_path_buf(),
                machine_id.to_path_buf(),
            ));
            *self.config_seen.borrow_mut() = config_src.map(Path::to_path_buf);
            *self.payloads_seen.borrow_mut() =
                Some((std::fs::read(rootfs_src)?, std::fs::read(memory)?));
            Ok(())
        }
    }

    fn seed_vm_full_checkpoint(store: &CheckpointStore, tmp: &Path, id: &str) -> CheckpointMeta {
        let rootfs = tmp.join("live.ext4");
        std::fs::write(&rootfs, b"disk").unwrap();
        let config = tmp.join(format!("{id}-supervisor-config.json"));
        std::fs::write(&config, br#"{"initramfs":null,"disks":[],"cmdline":null}"#).unwrap();
        let ctl = MockControl {
            rootfs,
            identity: None,
            events: RefCell::new(vec![]),
        };
        capture_vm_full(
            store,
            CaptureVmFullParams {
                id: CheckpointId::new(id),
                vm_name: "origin".into(),
                supervisor_config_digest: "d".into(),
                runtime_overlay_version: None,
                runtime_launch_binding: None,
                supervisor_config_src: Some(config),
                tag: None,
                created_unix: 1,
                retain_paused: false,
                grants: None,
                parent: None,
                session: None,
                workspace_volumes: Vec::new(),
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
            &ctl,
        )
        .unwrap()
    }

    #[test]
    fn restore_checkpoint_verifies_then_hands_blobs_to_restore_seam() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let ckpt = seed_vm_full_checkpoint(&store, tmp.path(), "v1");
        let restore = MockRestore {
            seen: RefCell::new(None),
            payloads_seen: RefCell::new(None),
            config_seen: RefCell::new(None),
        };
        restore_checkpoint(
            &store,
            RestoreParams {
                checkpoint: ckpt.id.clone(),
                target_vm: "origin".into(),
                tenant: "local".into(),
            },
            &restore,
            &AgreeingAnchor,
        )
        .unwrap();
        let (vm, r, m, mid) = restore.seen.borrow().clone().unwrap();
        let cdir = store.content_dir(&ckpt.id);
        assert_eq!(vm, "origin");
        assert_eq!(r.file_name().unwrap(), "rootfs.ext4");
        assert_eq!(m.file_name().unwrap(), "memory.bin");
        assert_ne!(r, cdir.join("rootfs.ext4"));
        assert_ne!(m, cdir.join("memory.bin"));
        assert_eq!(restore.payloads_seen.borrow().as_ref().unwrap().0, b"disk");
        assert_eq!(restore.payloads_seen.borrow().as_ref().unwrap().1, b"mem");
        assert!(!r.exists(), "temporary materialization must be removed");
        assert!(!m.exists(), "temporary materialization must be removed");
        assert_eq!(mid, cdir.join("machine-id"));
        // The stored launch config is handed to the seam so the backend can
        // rebuild the reaped state dir.
        assert_eq!(
            restore.config_seen.borrow().clone(),
            Some(cdir.join("supervisor-config.json"))
        );
    }

    #[test]
    fn restore_checkpoint_refuses_a_target_other_than_authenticated_identity_before_effects() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let ckpt = seed_vm_full_checkpoint(&store, tmp.path(), "target-binding");
        let restore = MockRestore {
            seen: RefCell::new(None),
            payloads_seen: RefCell::new(None),
            config_seen: RefCell::new(None),
        };
        let error = restore_checkpoint(
            &store,
            RestoreParams {
                checkpoint: ckpt.id,
                target_vm: "other-vm".into(),
                tenant: "local".into(),
            },
            &restore,
            &AgreeingAnchor,
        )
        .expect_err("caller-selected target must refuse");
        assert!(
            error
                .to_string()
                .contains("authenticated checkpoint identity"),
            "{error:#}"
        );
        assert!(restore.seen.borrow().is_none());
    }

    #[test]
    fn same_identity_transaction_refuses_a_different_locked_target_before_effects() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let ckpt = seed_vm_full_checkpoint(&store, tmp.path(), "locked-target-binding");

        let error = restore_same_identity_checkpoint(
            &store,
            ckpt.id,
            "other-vm",
            "local".into(),
            &AgreeingAnchor,
        )
        .expect_err("the authenticated target must match the caller's lifecycle lock");
        assert!(
            error
                .to_string()
                .contains("authenticated checkpoint identity"),
            "{error:#}"
        );
        assert_eq!(
            staging::abandoned_restores(store.root()),
            0,
            "target mismatch must refuse before creating restore staging"
        );
    }

    struct SwappingAnchor<'a> {
        store: &'a CheckpointStore,
        replacement: RefCell<Option<CheckpointMeta>>,
    }

    impl CheckpointChainAnchor for SwappingAnchor<'_> {
        fn recorded_creation_digest(
            &self,
            meta: &CheckpointMeta,
        ) -> Result<Option<CheckpointDigest>> {
            if let Some(replacement) = self.replacement.borrow_mut().take() {
                self.store.write_meta(&replacement)?;
            }
            Ok(Some(meta.meta_digest.clone()))
        }

        fn recorded_creation_tenant(&self, _meta: &CheckpointMeta) -> Result<Option<String>> {
            Ok(Some("local".into()))
        }
    }

    #[test]
    fn restore_transaction_keeps_target_bound_when_catalog_metadata_is_swapped() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let ckpt = seed_vm_full_checkpoint(&store, tmp.path(), "metadata-swap");
        let mut replacement = ckpt.clone();
        replacement.vm_name = "swapped-target".into();
        replacement.meta_digest = replacement.compute_meta_digest();
        let anchor = SwappingAnchor {
            store: &store,
            replacement: RefCell::new(Some(replacement)),
        };
        let restore = MockRestore {
            seen: RefCell::new(None),
            payloads_seen: RefCell::new(None),
            config_seen: RefCell::new(None),
        };

        restore_checkpoint(
            &store,
            RestoreParams {
                checkpoint: ckpt.id.clone(),
                target_vm: ckpt.vm_name.clone(),
                tenant: "local".into(),
            },
            &restore,
            &anchor,
        )
        .expect("owned authenticated metadata remains the transaction source");

        assert_eq!(
            restore.seen.borrow().as_ref().expect("restore invoked").0,
            "origin"
        );
        assert_eq!(store.read_meta(&ckpt.id).unwrap().vm_name, "swapped-target");
    }

    #[test]
    fn restore_checkpoint_refuses_a_tenant_that_did_not_create_it() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let ckpt = seed_vm_full_checkpoint(&store, tmp.path(), "v-tenant");
        let restore = MockRestore {
            seen: RefCell::new(None),
            payloads_seen: RefCell::new(None),
            config_seen: RefCell::new(None),
        };
        let error = restore_checkpoint(
            &store,
            RestoreParams {
                checkpoint: ckpt.id,
                target_vm: "origin".into(),
                tenant: "local".into(),
            },
            &restore,
            &TenantAnchor(Some("acme")),
        )
        .expect_err("another tenant's saved memory must not be restored");
        assert!(
            error.to_string().contains("belongs to tenant 'acme'"),
            "{error}"
        );
        assert!(
            restore.seen.borrow().is_none(),
            "the restore seam never ran"
        );
    }

    #[test]
    fn restore_checkpoint_refuses_fs_quick() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let fsq = seed_fs_quick_checkpoint(&store, tmp.path(), "p1");
        let restore = MockRestore {
            seen: RefCell::new(None),
            payloads_seen: RefCell::new(None),
            config_seen: RefCell::new(None),
        };
        let err = restore_checkpoint(
            &store,
            RestoreParams {
                checkpoint: fsq.id,
                target_vm: "origin".into(),
                tenant: "local".into(),
            },
            &restore,
            &AgreeingAnchor,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("vm_full") || err.to_string().contains("fs_quick"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn restore_checkpoint_refuses_tampered_content() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let ckpt = seed_vm_full_checkpoint(&store, tmp.path(), "v2");
        // Tamper a blob after capture.
        tamper_first_stored_chunk(&store, &ckpt, "memory.bin");
        let restore = MockRestore {
            seen: RefCell::new(None),
            payloads_seen: RefCell::new(None),
            config_seen: RefCell::new(None),
        };
        let err = restore_checkpoint(
            &store,
            RestoreParams {
                checkpoint: ckpt.id,
                target_vm: "origin".into(),
                tenant: "local".into(),
            },
            &restore,
            &AgreeingAnchor,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("integrity") || err.to_string().contains("sha256"),
            "unexpected error: {err}"
        );
        // Restore seam must NOT have been called on a tampered checkpoint.
        assert!(restore.seen.borrow().is_none());
    }

    #[test]
    fn capture_clones_hashes_and_writes_meta() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let rootfs = write_fake_rootfs(tmp.path());
        let params = CaptureFsQuickParams {
            id: CheckpointId::new("c1"),
            vm_name: "vm".into(),
            rootfs,
            supervisor_config_digest: "d".into(),
            runtime_overlay_version: Some("0.17.0".to_string()),
            tag: Some("gold".into()),
            created_unix: 7,
            quiesced: true,
            grants: None,
            key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
        };
        let meta = capture_fs_quick(&store, params).unwrap();
        let content_dir = store.content_dir(&meta.id);
        assert!(!content_dir.join("rootfs.ext4").exists());
        let materialized = tmp.path().join("materialized-rootfs.ext4");
        chunks::materialize_blob(
            &content_dir,
            blob_named(&meta, "rootfs.ext4"),
            &materialized,
        )
        .unwrap();
        assert_eq!(std::fs::read(materialized).unwrap(), b"fake-ext4-bytes");
        assert_eq!(meta.content.len(), 1);
        assert_eq!(meta.content[0].name, "rootfs.ext4");
        assert_eq!(meta.content[0].sha256.len(), 64);
        assert_eq!(meta.tag.as_deref(), Some("gold"));
        assert_eq!(meta.runtime_overlay_version.as_deref(), Some("0.17.0"));
        assert_eq!(store.read_meta(&meta.id).unwrap(), meta);
    }

    // ── capture_vm_full: no machine-id sidecar + extra_content ────────────────

    /// A backend that does NOT write a machine-id sidecar (e.g. Firecracker)
    /// should produce a vm_full checkpoint WITHOUT a machine-id blob but WITH
    /// any blobs returned by `extra_content`.
    struct NoMachineIdControl {
        rootfs: PathBuf,
        /// Files the backend writes beside the memory image, as Firecracker
        /// writes `vmstate.bin`, and reports through `extra_content`.
        extra: Vec<(&'static str, &'static [u8])>,
    }
    impl VmFullControl for NoMachineIdControl {
        fn runtime_artifacts(&self) -> Result<mvm_vmm::runtime_artifacts::RuntimeArtifacts> {
            Ok(mvm_vmm::runtime_artifacts::RuntimeArtifacts {
                kernel: None,
                firecracker_drives: Some(vec![mvm_vmm::runtime_artifacts::FirecrackerDrive {
                    drive_id: "blk0".into(),
                    path: self.rootfs.clone(),
                    is_root_device: true,
                    is_read_only: true,
                }]),
                initramfs: None,
                disks: vec![mvm_vmm::runtime_artifacts::RuntimeArtifact {
                    path: self.rootfs.clone(),
                    sha256: sha256_file_hex(&self.rootfs)?,
                }],
                kernel_cmdline: String::new(),
            })
        }

        fn pause(&self) -> Result<()> {
            Ok(())
        }
        fn resume(&self) -> Result<()> {
            Ok(())
        }
        fn save_memory(&self, memory_path: &Path) -> Result<()> {
            std::fs::write(memory_path, b"mem").unwrap();
            // Intentionally does NOT write a .machine-id sidecar.
            for (name, bytes) in &self.extra {
                std::fs::write(memory_path.with_file_name(name), bytes).unwrap();
            }
            Ok(())
        }
        fn rootfs_path(&self) -> Result<PathBuf> {
            Ok(self.rootfs.clone())
        }
        fn device_anchors(&self) -> Result<DeviceAnchors> {
            let dir = self.rootfs.parent().unwrap_or(Path::new("."));
            Ok(DeviceAnchors {
                rootfs: self.rootfs.clone(),
                rootfs_verity: None,
                config: None,
                secrets: None,
                identity: None,
                vsock: dir.join("v.sock"),
            })
        }
        fn extra_content(&self, content_dir: &Path) -> Result<Vec<ContentBlob>> {
            self.extra
                .iter()
                .map(|(name, _)| {
                    Ok(ContentBlob {
                        name: (*name).into(),
                        sha256: sha256_file_hex(&content_dir.join(name))?,
                    })
                })
                .collect()
        }
    }

    #[test]
    fn capture_vm_full_no_machine_id_blob_when_no_sidecar() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let rootfs = tmp.path().join("live.ext4");
        std::fs::write(&rootfs, b"disk").unwrap();
        let ctl = NoMachineIdControl {
            rootfs,
            extra: vec![],
        };
        let meta = capture_vm_full(
            &store,
            CaptureVmFullParams {
                id: CheckpointId::new("fc1"),
                vm_name: "fc-vm".into(),
                supervisor_config_digest: "d".into(),
                runtime_overlay_version: None,
                runtime_launch_binding: None,
                supervisor_config_src: None,
                tag: None,
                created_unix: 1,
                retain_paused: false,
                grants: None,
                parent: None,
                session: None,
                workspace_volumes: Vec::new(),
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
            &ctl,
        )
        .unwrap();
        let names: Vec<&str> = meta.content.iter().map(|b| b.name.as_str()).collect();
        assert!(
            !names.contains(&"machine-id"),
            "no machine-id blob expected when backend writes no sidecar: {names:?}"
        );
        assert!(
            names.contains(&"rootfs.ext4"),
            "rootfs.ext4 must be present: {names:?}"
        );
        assert!(
            names.contains(&"memory.bin"),
            "memory.bin must be present: {names:?}"
        );
        // No supervisor-config.json when src is None.
        assert!(
            !names.contains(&SUPERVISOR_CONFIG_FILE_NAME),
            "no supervisor-config.json expected when src is None: {names:?}"
        );
        verify_content(&store, &meta).unwrap();
    }

    #[test]
    fn capture_vm_full_includes_extra_content_blobs() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let rootfs = tmp.path().join("live.ext4");
        std::fs::write(&rootfs, b"disk").unwrap();
        // The expected digest of the vmstate.bin the backend writes.
        let vmstate = tmp.path().join("vmstate.bin");
        std::fs::write(&vmstate, b"fake-vmstate").unwrap();
        let sha256 = mvm_core::crypto::image_verify::sha256_file(&vmstate).unwrap();
        let ctl = NoMachineIdControl {
            rootfs,
            extra: vec![("vmstate.bin", b"fake-vmstate")],
        };
        let id = CheckpointId::new("fc2");

        let meta = capture_vm_full(
            &store,
            CaptureVmFullParams {
                id: id.clone(),
                vm_name: "fc-vm".into(),
                supervisor_config_digest: "d".into(),
                runtime_overlay_version: None,
                runtime_launch_binding: None,
                supervisor_config_src: None,
                tag: None,
                created_unix: 2,
                retain_paused: false,
                grants: None,
                parent: None,
                session: None,
                workspace_volumes: Vec::new(),
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
            &ctl,
        )
        .unwrap();
        let names: Vec<&str> = meta.content.iter().map(|b| b.name.as_str()).collect();
        assert!(
            names.contains(&"vmstate.bin"),
            "vmstate.bin extra blob must be in manifest: {names:?}"
        );
        let vmstate_blob = meta
            .content
            .iter()
            .find(|b| b.name == "vmstate.bin")
            .unwrap();
        assert_eq!(
            vmstate_blob.sha256, sha256,
            "vmstate.bin sha256 must match the extra_content blob"
        );
    }

    // ── vm_full_origin ──────────────────────────────────────────────────────

    use mvm_core::checkpoint::{VmFullOrigin, vm_full_origin};

    /// A supervisor-config checkpoint with no recognizable machine-state blob
    /// was captured by a backend that has since been removed: nothing on this
    /// host can load it, so every consumer must refuse rather than guess.
    #[test]
    fn vm_full_origin_reports_retired_for_a_supervisor_config_only_checkpoint() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let mut meta = seed_vm_full_checkpoint(&store, tmp.path(), "supcfg-only");
        meta.content
            .retain(|blob| blob.name != mvm_core::checkpoint::HVF_FRAME_BLOB);
        assert_eq!(vm_full_origin(&meta), Some(VmFullOrigin::Retired));
        assert!(verify_checkpoint_runtime(&store, &meta).is_err());
    }

    #[test]
    fn vm_full_origin_reports_firecracker_for_a_vmstate_checkpoint() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let meta = seed_fc_vm_full_checkpoint(&store, tmp.path(), "fc1");
        assert_eq!(vm_full_origin(&meta), Some(VmFullOrigin::Firecracker));
    }

    /// The HVF frame wins over a supervisor-config blob: an HVF checkpoint
    /// carries both, and the machine-state blob is what decides who can load it.
    #[test]
    fn vm_full_origin_reports_hvf_when_the_frame_blob_is_present() {
        let mut meta =
            CheckpointMeta::builder(CheckpointId::new("hvf1"), CheckpointClass::VmFull, "hvf-vm")
                .content(vec![
                    ContentBlob {
                        name: mvm_core::checkpoint::MEMORY_BLOB.into(),
                        sha256: "a".into(),
                    },
                    ContentBlob {
                        name: mvm_core::checkpoint::SUPERVISOR_CONFIG_BLOB.into(),
                        sha256: "b".into(),
                    },
                    ContentBlob {
                        name: mvm_core::checkpoint::HVF_FRAME_BLOB.into(),
                        sha256: "c".into(),
                    },
                ])
                .build();
        assert_eq!(vm_full_origin(&meta), Some(VmFullOrigin::Hvf));
        // Strip the frame and the same record reads as the retired backend's.
        meta.content
            .retain(|b| b.name != mvm_core::checkpoint::HVF_FRAME_BLOB);
        assert_eq!(vm_full_origin(&meta), Some(VmFullOrigin::Retired));
    }

    /// An fs_quick manifest names no machine state at all.
    #[test]
    fn vm_full_origin_is_none_without_any_machine_state_blob() {
        let meta =
            CheckpointMeta::builder(CheckpointId::new("fsq"), CheckpointClass::FsQuick, "vm")
                .content(vec![ContentBlob {
                    name: mvm_core::checkpoint::ROOTFS_BLOB.into(),
                    sha256: "a".into(),
                }])
                .build();
        assert_eq!(vm_full_origin(&meta), None);
    }

    #[test]
    fn fork_vm_full_rejects_parent_identity_collisions() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fc_vm_full_checkpoint(&store, tmp.path(), "fc-identity-parent");

        let same_checkpoint = fork_vm_full(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id: parent.id.clone(),
                child_vm_name: "new-child".into(),
                dest_dir: tmp.path().join("same-checkpoint"),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: None,
                child_tenant_id: None,
            },
            &|_: &RestoredChild<'_>| Ok(()),
            &AgreeingAnchor,
        )
        .unwrap_err();
        assert!(same_checkpoint.to_string().contains("child checkpoint id"));

        let same_vm = fork_vm_full(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id: CheckpointId::new("new-child-checkpoint"),
                child_vm_name: parent.vm_name.clone(),
                dest_dir: tmp.path().join("same-vm"),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: None,
                child_tenant_id: None,
            },
            &|_: &RestoredChild<'_>| Ok(()),
            &AgreeingAnchor,
        )
        .unwrap_err();
        assert!(same_vm.to_string().contains("child VM name"));
    }

    /// Every registered backend's marker counts, not a hand-kept subset. The
    /// probe reads one shared marker list, so this test drives it from the
    /// backend catalog instead: a backend that grows a pid file but never
    /// reaches that list goes red here rather than silently reading as stopped.
    /// That matters because this probe gates the refuse-to-fork-a-live-parent
    /// rule — an unrecognised marker lets a fork proceed against a running VM.
    /// A marker no registered backend owns is, conversely, not liveness.
    #[test]
    fn vm_is_running_covers_every_catalog_pid_marker() {
        let tmp = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.set("MVM_HOME", tmp.path());
        let state = mvm_core::config::vm_state_dir("pid-check");
        std::fs::create_dir_all(&state).unwrap();

        let markers: Vec<&str> = crate::catalog::started_vm_probe_descriptors()
            .into_iter()
            .filter_map(|descriptor| descriptor.marker_file)
            .collect();
        assert!(
            markers.contains(&"hvf.pid") && markers.contains(&"fc.pid"),
            "the catalog must expose the HVF and Firecracker markers: {markers:?}"
        );
        for marker in &markers {
            std::fs::write(state.join(marker), std::process::id().to_string()).unwrap();
            assert!(vm_is_running("pid-check"), "{marker} must read as live");
            std::fs::remove_file(state.join(marker)).unwrap();
        }

        std::fs::write(state.join("retired.pid"), std::process::id().to_string()).unwrap();
        assert!(
            !vm_is_running("pid-check"),
            "a marker no registered backend owns is not liveness"
        );
    }

    #[test]
    fn live_parent_fork_requires_an_explicit_backend_coexistence_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.set("MVM_HOME", tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fc_vm_full_checkpoint(&store, tmp.path(), "live-parent-policy");
        let state = mvm_core::config::vm_state_dir(&parent.vm_name);
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("hvf.pid"), std::process::id().to_string()).unwrap();

        let (child_plan_json, child_tenant_id) = admitted_child_plan();
        let stopped_only = RecordedRestore::default();
        let error = fork_vm_full(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id: CheckpointId::new("stopped-only-child"),
                child_vm_name: "stopped-only-child-vm".into(),
                dest_dir: tmp.path().join("stopped-only-child"),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: Some(child_plan_json),
                child_tenant_id: Some(child_tenant_id),
            },
            &stopped_only.restore(),
            &AgreeingAnchor,
        )
        .expect_err("the default policy must refuse a live parent");
        assert!(
            error
                .to_string()
                .contains("parent VM 'fc-origin' is still running")
        );
        assert!(stopped_only.seen.borrow().is_none());

        let (child_plan_json, child_tenant_id) = admitted_child_plan();
        let coexistence_safe = RecordedRestore::default();
        fork_vm_full(
            &store,
            ForkParams {
                checkpoint: parent.id,
                child_id: CheckpointId::new("coexisting-child"),
                child_vm_name: "coexisting-child-vm".into(),
                dest_dir: tmp.path().join("coexisting-child"),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MayBeRunning,
                child_plan_json: Some(child_plan_json),
                child_tenant_id: Some(child_tenant_id),
            },
            &coexistence_safe.restore(),
            &AgreeingAnchor,
        )
        .expect("an explicitly coexistence-safe backend may fork a live parent");
        assert!(coexistence_safe.seen.borrow().is_some());
    }

    #[test]
    fn a_blob_length_is_read_from_its_authenticated_index() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fc_vm_full_checkpoint(&store, tmp.path(), "blob-length");
        let scratch = tempfile::tempdir().unwrap();
        let memory = materialized_source(
            &store,
            &parent,
            mvm_core::checkpoint::MEMORY_BLOB,
            scratch.path(),
        )
        .unwrap();
        assert_eq!(
            materialized_blob_len(&store, &parent, mvm_core::checkpoint::MEMORY_BLOB).unwrap(),
            std::fs::metadata(memory).unwrap().len()
        );
        let missing = materialized_blob_len(&store, &parent, "absent.bin").unwrap_err();
        assert!(
            format!("{missing:#}").contains("has no absent.bin blob"),
            "{missing:#}"
        );
    }

    #[test]
    fn verified_fork_stops_a_child_when_post_spawn_checkpoint_commit_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.set("MVM_HOME", tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fc_vm_full_checkpoint(&store, tmp.path(), "failed-child-commit");
        let runtime = verify_checkpoint_runtime(&store, &parent).unwrap();
        let admitted_image =
            materialized_blob_sha256(&store, &parent, mvm_core::checkpoint::ROOTFS_BLOB).unwrap();
        let child_id = CheckpointId::new("meta-fail-child");
        std::fs::create_dir_all(store.meta_path(&child_id)).unwrap();
        let (child_plan_json, child_tenant_id) = admitted_child_plan();
        let restored = RecordedRestore::default();
        let stopped = std::cell::Cell::new(false);
        let error = fork_vm_full_verified_with_rollback(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id,
                child_vm_name: "fc-childvm".into(),
                dest_dir: tmp.path().join("staged-child"),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MayBeRunning,
                child_plan_json: Some(child_plan_json),
                child_tenant_id: Some(child_tenant_id),
            },
            &restored.restore(),
            &AgreeingAnchor,
            &runtime,
            &admitted_image,
            &|_| {
                stopped.set(true);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(
            restored.seen.borrow().is_some(),
            "restorer actually spawned"
        );
        assert!(
            stopped.get(),
            "post-spawn commit failure must stop the child"
        );
        assert!(
            error.to_string().contains("stopped fork child"),
            "{error:#}"
        );

        let child_id = CheckpointId::new("unresolved-child");
        std::fs::create_dir_all(store.meta_path(&child_id)).unwrap();
        let (child_plan_json, child_tenant_id) = admitted_child_plan();
        let uncertain = fork_vm_full_verified_with_rollback(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id,
                child_vm_name: "fc-childvm".into(),
                dest_dir: tmp.path().join("unresolved-child"),
                created_unix: 3,
                parent_liveness: ForkParentLiveness::MayBeRunning,
                child_plan_json: Some(child_plan_json),
                child_tenant_id: Some(child_tenant_id),
            },
            &restored.restore(),
            &AgreeingAnchor,
            &runtime,
            &admitted_image,
            &|_| anyhow::bail!("stop not confirmed"),
        )
        .unwrap_err();
        assert!(
            uncertain.downcast_ref::<ForkStopUncertain>().is_some(),
            "unconfirmed stop must remain typed: {uncertain:#}"
        );

        let wrong_restorer = RecordedRestore::default();
        let mismatch = fork_vm_full_verified_with_rollback(
            &store,
            ForkParams {
                checkpoint: parent.id,
                child_id: CheckpointId::new("wrong-image-child"),
                child_vm_name: "fc-childvm".into(),
                dest_dir: tmp.path().join("wrong-image-child"),
                created_unix: 4,
                parent_liveness: ForkParentLiveness::MayBeRunning,
                child_plan_json: Some(admitted_child_plan().0),
                child_tenant_id: Some("local".into()),
            },
            &wrong_restorer.restore(),
            &AgreeingAnchor,
            &runtime,
            &"0".repeat(64),
            &|_| panic!("the child must not start before image binding"),
        )
        .unwrap_err();
        assert!(
            mismatch.to_string().contains("restored rootfs"),
            "{mismatch:#}"
        );
        assert!(wrong_restorer.seen.borrow().is_none());
    }

    #[test]
    fn fork_verity_binding_requires_sidecars_and_anchor() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let mut parent = seed_fc_vm_full_checkpoint(&store, tmp.path(), "fc-verity");
        parent.content.push(ContentBlob {
            name: "rootfs.verity".into(),
            sha256: "a".repeat(64),
        });
        parent.content.push(ContentBlob {
            name: "rootfs.roothash".into(),
            sha256: "b".repeat(64),
        });

        let child_dir = tmp.path().join("child");
        std::fs::create_dir_all(&child_dir).unwrap();
        let anchors = DeviceAnchors {
            rootfs: child_dir.join("rootfs.ext4"),
            rootfs_verity: Some(child_dir.join("rootfs.verity")),
            config: None,
            secrets: None,
            identity: None,
            vsock: child_dir.join("runtime/v.sock"),
        };
        std::fs::write(
            child_dir.join("device-anchors.json"),
            serde_json::to_vec(&anchors).unwrap(),
        )
        .unwrap();

        let err = validate_fork_verity_binding(&parent, &child_dir).unwrap_err();
        assert!(err.to_string().contains("drop its dm-verity binding"));

        std::fs::write(child_dir.join("rootfs.verity"), b"verity").unwrap();
        std::fs::write(child_dir.join("rootfs.roothash"), b"roothash").unwrap();
        validate_fork_verity_binding(&parent, &child_dir).unwrap();
    }

    // ── fork_vm_full_fc ─────────────────────────────────────────────────────

    /// Seeds an FC-shaped vm_full checkpoint: {rootfs.ext4, memory.bin,
    /// vmstate.bin}, no supervisor-config.json, no machine-id.
    pub(super) fn seed_fc_vm_full_checkpoint(
        store: &CheckpointStore,
        tmp: &Path,
        id: &str,
    ) -> CheckpointMeta {
        seed_fc_vm_full_checkpoint_with_grants(store, tmp, id, None)
    }

    fn seed_fc_vm_full_checkpoint_with_grants(
        store: &CheckpointStore,
        tmp: &Path,
        id: &str,
        grants: Option<mvm_contract::grants::Grants>,
    ) -> CheckpointMeta {
        let rootfs = tmp.join(format!("{id}-live.ext4"));
        std::fs::write(&rootfs, b"disk").unwrap();
        let checkpoint_id = CheckpointId::new(id);
        let ctl = NoMachineIdControl {
            rootfs,
            extra: vec![("vmstate.bin", b"fake-vmstate")],
        };
        capture_vm_full(
            store,
            CaptureVmFullParams {
                id: checkpoint_id,
                vm_name: "fc-origin".into(),
                supervisor_config_digest: "d".into(),
                runtime_overlay_version: None,
                runtime_launch_binding: None,
                supervisor_config_src: None,
                tag: None,
                created_unix: 1,
                retain_paused: false,
                grants,
                parent: None,
                session: None,
                workspace_volumes: Vec::new(),
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
            &ctl,
        )
        .unwrap()
    }

    fn admitted_child_plan() -> (String, String) {
        admitted_child_plan_with_grants(None)
    }

    fn admitted_child_plan_with_grants(
        grants: Option<mvm_contract::grants::Grants>,
    ) -> (String, String) {
        let plan = mvm_core::plan::test_support::PlanFixture::new()
            .tenant("local")
            .workload("fc-childvm")
            .grants(grants)
            .build();
        let signer = ed25519_dalek::SigningKey::from_bytes(&[91u8; 32]);
        let signed = mvm_core::plan::sign_plan(&plan, &signer, "test-signer");
        (
            serde_json::to_string(&signed).unwrap(),
            plan.tenant.0.to_string(),
        )
    }

    /// Records what the fork restore callback was handed, so a test can assert
    /// the child's identity and staged dir without a live hypervisor.
    #[derive(Default)]
    struct RecordedRestore {
        seen: RefCell<Option<(String, PathBuf)>>,
        cpu_grant: RefCell<Option<mvm_contract::grants::CpuGrant>>,
    }
    impl RecordedRestore {
        fn restore(&self) -> impl Fn(&RestoredChild<'_>) -> Result<()> + '_ {
            |child: &RestoredChild<'_>| {
                *self.seen.borrow_mut() =
                    Some((child.vm_name.to_string(), child.state_dir.to_path_buf()));
                *self.cpu_grant.borrow_mut() = child.cpu_grant;
                Ok(())
            }
        }
    }

    /// Saved guest memory is the creating tenant's data. A fork for any other
    /// tenant is refused before a byte is cloned or a VMM started, so two
    /// tenants never map one checkpoint's memory.
    #[test]
    fn fork_vm_full_refuses_a_child_of_another_tenant() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fc_vm_full_checkpoint(&store, tmp.path(), "fcv-tenant");
        let dest = tmp.path().join("other-tenant-child");

        for (anchor, expected) in [
            (TenantAnchor(Some("acme")), "belongs to tenant 'acme'"),
            (
                TenantAnchor(None),
                "no signed creation entry naming its tenant",
            ),
        ] {
            let (child_plan_json, child_tenant_id) = admitted_child_plan();
            let restorer = RecordedRestore::default();
            let error = fork_vm_full(
                &store,
                ForkParams {
                    checkpoint: parent.id.clone(),
                    child_id: CheckpointId::new("fcf-tenant"),
                    child_vm_name: "fc-childvm-tenant".into(),
                    dest_dir: dest.clone(),
                    created_unix: 2,
                    parent_liveness: ForkParentLiveness::MustBeStopped,
                    child_plan_json: Some(child_plan_json),
                    child_tenant_id: Some(child_tenant_id),
                },
                &restorer.restore(),
                &anchor,
            )
            .expect_err("a fork for another tenant must be refused");
            assert!(error.to_string().contains(expected), "{error}");
            assert!(restorer.seen.borrow().is_none(), "no VMM was started");
            assert!(!dest.exists(), "no saved state was cloned");
        }
    }

    #[test]
    fn fork_vm_full_does_not_inherit_the_parent_session() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fc_vm_full_checkpoint(&store, tmp.path(), "fcv-session");
        let parent = bind_to_session(&store, &parent);
        assert!(parent.session.is_some());
        let (child_plan_json, child_tenant_id) = admitted_child_plan();

        let dest = tmp.path().join("childvm-state");
        let restorer = RecordedRestore::default();
        let child = fork_vm_full(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id: CheckpointId::new("fcf-session"),
                child_vm_name: "fc-childvm-session".into(),
                dest_dir: dest,
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: Some(child_plan_json),
                child_tenant_id: Some(child_tenant_id),
            },
            &restorer.restore(),
            &AgreeingAnchor,
        )
        .unwrap();

        // Same reasoning as fork_checkpoint: a fork is a new lineage, not a
        // continuation of the parent's session at generation+1, so the child
        // must not carry the parent's binding forward.
        assert!(
            child.session.is_none(),
            "forked child must not inherit the parent's session binding"
        );
    }

    /// A fork branches a new VM identity, so it must never boot on the parent's
    /// captured FlowMux signing key. The identity drive is cloned into the child
    /// with the rest of the content and then replaced with a freshly minted one.
    #[test]
    fn fork_vm_full_mints_a_fresh_identity_drive_for_the_child() {
        use mvm_vmm::host::flowmux_identity::IDENTITY_DRIVE_FILE;
        let tmp = tempfile::tempdir().unwrap();
        // The mint pins the child to the host signer, so an isolated home needs
        // that key on disk.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let keys = mvm_core::config::mvm_keys_dir();
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::write(
            keys.join(mvm_vmm::host::broker_services_spawn::HOST_SIGNER_KEY),
            [7u8; 32],
        )
        .unwrap();

        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent_state = tmp.path().join("parent-state");
        std::fs::create_dir_all(&parent_state).unwrap();
        let rootfs = parent_state.join("rootfs.ext4");
        std::fs::write(&rootfs, b"disk").unwrap();
        let parent_identity_bytes = b"parent-identity-drive-bytes";
        let identity = parent_state.join(IDENTITY_DRIVE_FILE);
        std::fs::write(&identity, parent_identity_bytes).unwrap();
        let ctl = MockControl {
            rootfs,
            identity: Some(identity),
            events: RefCell::new(vec![]),
        };
        let parent = capture_vm_full(
            &store,
            CaptureVmFullParams {
                id: CheckpointId::new("idp"),
                vm_name: "identity-parent".into(),
                supervisor_config_digest: "d".into(),
                runtime_overlay_version: None,
                runtime_launch_binding: None,
                supervisor_config_src: None,
                tag: None,
                created_unix: 1,
                retain_paused: false,
                grants: None,
                parent: None,
                session: None,
                workspace_volumes: Vec::new(),
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
            &ctl,
        )
        .unwrap();
        assert!(
            parent.content.iter().any(|b| b.name == IDENTITY_DRIVE_FILE),
            "the parent checkpoint must carry the identity drive"
        );

        let dest = tmp.path().join("child-state");
        let (child_plan_json, child_tenant_id) = admitted_child_plan();
        let restorer = RecordedRestore::default();
        fork_vm_full(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id: CheckpointId::new("idf"),
                child_vm_name: "identity-child".into(),
                dest_dir: dest.clone(),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: Some(child_plan_json),
                child_tenant_id: Some(child_tenant_id),
            },
            &restorer.restore(),
            &AgreeingAnchor,
        )
        .unwrap();

        let child_drive = dest.join(IDENTITY_DRIVE_FILE);
        assert!(child_drive.is_file(), "the child keeps an identity drive");
        assert_ne!(
            std::fs::read(&child_drive).unwrap().as_slice(),
            parent_identity_bytes.as_slice(),
            "a fork must mint its own identity, never boot on the parent's captured drive"
        );
    }

    /// A chunked memory blob records its chunk-index content-address in the
    /// manifest, not the digest of the reassembled bytes. A backend verifies
    /// the saved RAM on load by hashing the materialized file, so the restore
    /// must hand it the whole-file digest of the verified material. Before this
    /// fix a same-identity HVF restore compared the loaded bytes against the
    /// index address and failed every time it reached memory verification.
    #[test]
    fn restore_content_carries_the_memory_whole_file_digest_not_the_index_address() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let meta = seed_fc_vm_full_checkpoint(&store, tmp.path(), "mem-digest");
        let scratch = tmp.path().join("scratch");
        std::fs::create_dir_all(&scratch).unwrap();
        let memory = materialized_source(&store, &meta, "memory.bin", &scratch).unwrap();

        let recorded = meta
            .content
            .iter()
            .find(|b| b.name == "memory.bin")
            .unwrap()
            .sha256
            .clone();
        let whole_file = sha256_file_hex(&memory).unwrap();
        assert_ne!(
            recorded, whole_file,
            "the recorded content-address is the chunk index address, not the bytes"
        );

        let corrected = content_with_load_memory_digest(&meta.content, &memory).unwrap();
        let corrected_mem = corrected.iter().find(|b| b.name == "memory.bin").unwrap();
        assert_eq!(
            corrected_mem.sha256, whole_file,
            "restore must hand the backend the whole-file digest of the materialized RAM"
        );
        for blob in &corrected {
            if blob.name != "memory.bin" {
                let original = meta.content.iter().find(|b| b.name == blob.name).unwrap();
                assert_eq!(
                    blob.sha256, original.sha256,
                    "only the memory blob's digest is substituted"
                );
            }
        }
    }

    #[test]
    fn fork_vm_full_clones_triple_and_records_lineage() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fc_vm_full_checkpoint(&store, tmp.path(), "fcv1");
        let (child_plan_json, child_tenant_id) = admitted_child_plan();

        let dest = tmp.path().join("childvm-state");
        let restorer = RecordedRestore::default();
        let child = fork_vm_full(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id: CheckpointId::new("fcf1"),
                child_vm_name: "fc-childvm".into(),
                dest_dir: dest.clone(),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: Some(child_plan_json),
                child_tenant_id: Some(child_tenant_id),
            },
            &restorer.restore(),
            &AgreeingAnchor,
        )
        .unwrap();

        // The FC triple is cloned into the child's state dir; no supervisor
        // config or machine-id ever existed for this checkpoint.
        for name in ["rootfs.ext4", "memory.bin", "vmstate.bin"] {
            assert!(dest.join(name).exists(), "{name} not cloned");
        }
        assert!(!dest.join(SUPERVISOR_CONFIG_FILE_NAME).exists());
        assert!(!dest.join("machine-id").exists());

        assert_eq!(child.class, CheckpointClass::VmFull);
        assert_eq!(child.parent.as_ref().unwrap(), &parent.meta_digest);
        assert_eq!(child.vm_name, "fc-childvm");
        assert_eq!(child.content, parent.content);

        // The restorer was invoked with the child's name and staged dir.
        let (seen_name, seen_dir) = restorer.seen.borrow().clone().unwrap();
        assert_eq!(seen_name, "fc-childvm");
        assert_eq!(seen_dir, dest);
    }

    #[test]
    fn fork_vm_full_refuses_missing_child_admission() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fc_vm_full_checkpoint(&store, tmp.path(), "fcv-missing-plan");
        let restorer = RecordedRestore::default();
        let err = fork_vm_full(
            &store,
            ForkParams {
                checkpoint: parent.id,
                child_id: CheckpointId::new("fc-missing-plan-child"),
                child_vm_name: "fc-missing-plan-child".into(),
                dest_dir: tmp.path().join("missing-plan-child-state"),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: None,
                child_tenant_id: None,
            },
            &restorer.restore(),
            &AgreeingAnchor,
        )
        .unwrap_err();
        assert!(err.to_string().contains("requires an admitted child plan"));
        assert!(restorer.seen.borrow().is_none());
    }

    #[test]
    fn child_admission_rejects_malformed_tenant_mismatch_and_expiry() {
        let params = |child_plan_json, child_tenant_id| ForkParams {
            checkpoint: CheckpointId::new("parent"),
            child_id: CheckpointId::new("child"),
            child_vm_name: "child-vm".into(),
            dest_dir: PathBuf::from("/tmp/child-state"),
            created_unix: 2,
            parent_liveness: ForkParentLiveness::MustBeStopped,
            child_plan_json,
            child_tenant_id,
        };

        let err = validate_child_fork_plan(
            &params(Some("not-json".to_string()), Some("local".to_string())),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("decoding the admitted child"));

        let (valid_json, _) = admitted_child_plan();
        let err = validate_child_fork_plan(
            &params(Some(valid_json), Some("wrong-tenant".to_string())),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("does not match"));

        let now = mvm_core::util::time::utc_timestamp_now();
        let expired = mvm_core::plan::test_support::PlanFixture::new()
            .tenant("local")
            .workload("expired-child")
            .validity(
                now.checked_add_secs(-120).unwrap(),
                now.checked_add_secs(-60).unwrap(),
            )
            .build();
        let signer = ed25519_dalek::SigningKey::from_bytes(&[92u8; 32]);
        let signed = mvm_core::plan::sign_plan(&expired, &signer, "test-signer");
        let err = validate_child_fork_plan(
            &params(
                Some(serde_json::to_string(&signed).unwrap()),
                Some("local".to_string()),
            ),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("outside its validity window"));
    }

    // ── restore may not launder a permission set ────────────────────────────

    fn share(millicores: u32) -> Option<mvm_contract::grants::CpuGrant> {
        Some(mvm_contract::grants::CpuGrant::Share { millicores })
    }

    fn destinations(hosts: &[(&str, u16)]) -> Option<mvm_contract::grants::EgressGrant> {
        Some(mvm_contract::grants::EgressGrant {
            allow: hosts
                .iter()
                .map(|(h, p)| mvm_core::network_policy::HostPort::new(*h, *p))
                .collect(),
        })
    }

    /// Fork a child carrying `child_grants` out of a parent captured under
    /// `parent_grants`. The whole restore path runs, so a refusal here is a
    /// refusal before any VMM starts.
    fn fork_child_under(
        tmp: &Path,
        id: &str,
        parent_grants: Option<mvm_contract::grants::Grants>,
        child_grants: Option<mvm_contract::grants::Grants>,
    ) -> Result<CheckpointMeta> {
        // Forks take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.join(format!("{id}-home")));
        let store = CheckpointStore::at(tmp.join(format!("{id}-store")));
        let parent = seed_fc_vm_full_checkpoint_with_grants(&store, tmp, id, parent_grants);
        let (child_plan_json, child_tenant_id) = admitted_child_plan_with_grants(child_grants);
        let restorer = RecordedRestore::default();
        fork_vm_full(
            &store,
            ForkParams {
                checkpoint: parent.id,
                child_id: CheckpointId::new(format!("{id}-child")),
                child_vm_name: "fc-childvm".into(),
                dest_dir: tmp.join(format!("{id}-child-state")),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: Some(child_plan_json),
                child_tenant_id: Some(child_tenant_id),
            },
            &restorer.restore(),
            &AgreeingAnchor,
        )
    }

    /// The subset check decides what a child may be *admitted* to; this decides
    /// what it actually runs under. Without the hand-off the check would govern
    /// only the lineage record, and a child admitted to 1 core would restore
    /// with no quota at all.
    #[test]
    fn fork_vm_full_hands_the_admitted_child_grant_to_the_restore() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fc_vm_full_checkpoint_with_grants(
            &store,
            tmp.path(),
            "bound",
            Some(mvm_contract::grants::Grants {
                cpu: share(4000),
                ..Default::default()
            }),
        );
        let (child_plan_json, child_tenant_id) =
            admitted_child_plan_with_grants(Some(mvm_contract::grants::Grants {
                cpu: share(1000),
                ..Default::default()
            }));
        let restorer = RecordedRestore::default();
        fork_vm_full(
            &store,
            ForkParams {
                checkpoint: parent.id,
                child_id: CheckpointId::new("bound-child"),
                child_vm_name: "fc-childvm".into(),
                dest_dir: tmp.path().join("bound-child-state"),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: Some(child_plan_json),
                child_tenant_id: Some(child_tenant_id),
            },
            &restorer.restore(),
            &AgreeingAnchor,
        )
        .expect("a narrowing child forks");

        // The child's own grant, not the parent's wider one: handing down the
        // parent's would bind every child to the widest set in its ancestry.
        assert_eq!(*restorer.cpu_grant.borrow(), share(1000));
    }

    /// A child whose plan grants nothing restores unbounded rather than
    /// inheriting a number nobody signed for it.
    #[test]
    fn fork_vm_full_hands_down_no_grant_when_the_child_plan_carries_none() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fc_vm_full_checkpoint_with_grants(
            &store,
            tmp.path(),
            "ungranted",
            // The parent grants no CPU bound either: an absent grant is
            // unbounded, so a child dropping a parent's bound would be a
            // widening and is refused a step earlier.
            None,
        );
        let (child_plan_json, child_tenant_id) = admitted_child_plan_with_grants(None);
        let restorer = RecordedRestore::default();
        fork_vm_full(
            &store,
            ForkParams {
                checkpoint: parent.id,
                child_id: CheckpointId::new("ungranted-child"),
                child_vm_name: "fc-childvm".into(),
                dest_dir: tmp.path().join("ungranted-child-state"),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: Some(child_plan_json),
                child_tenant_id: Some(child_tenant_id),
            },
            &restorer.restore(),
            &AgreeingAnchor,
        )
        .expect("a child asking for nothing forks");

        assert_eq!(*restorer.cpu_grant.borrow(), None);
    }

    #[test]
    fn a_restored_child_may_narrow_every_dimension_of_its_parents_grants() {
        let tmp = tempfile::tempdir().unwrap();
        let child = fork_child_under(
            tmp.path(),
            "narrow",
            Some(mvm_contract::grants::Grants {
                cpu: share(4000),
                wall_clock: Some(mvm_contract::grants::WallClockGrant::Secs {
                    secs: std::num::NonZeroU32::new(600).unwrap(),
                }),
                egress: destinations(&[("api.example.com", 443), ("pypi.org", 443)]),
                drive: None,
                display_input: None,
                application_terminal: None,
            }),
            Some(mvm_contract::grants::Grants {
                cpu: share(1000),
                wall_clock: Some(mvm_contract::grants::WallClockGrant::Secs {
                    secs: std::num::NonZeroU32::new(60).unwrap(),
                }),
                egress: destinations(&[("api.example.com", 443)]),
                drive: None,
                display_input: None,
                application_terminal: None,
            }),
        )
        .expect("a narrowing child is admitted");
        // The child records its OWN narrower set, so a grandchild is bounded by
        // what this restore actually got rather than by the grandparent's.
        assert_eq!(child.grants.as_ref().and_then(|g| g.cpu), share(1000));
    }

    #[test]
    fn a_restored_child_may_not_widen_its_parents_cpu_share() {
        let tmp = tempfile::tempdir().unwrap();
        let err = fork_child_under(
            tmp.path(),
            "widen-cpu",
            Some(mvm_contract::grants::Grants {
                cpu: share(1000),
                ..Default::default()
            }),
            Some(mvm_contract::grants::Grants {
                cpu: share(4000),
                ..Default::default()
            }),
        )
        .expect_err("a widening child must be refused");
        assert!(
            err.to_string().contains("exceeds the parent's 1000"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn a_restored_child_may_not_widen_its_parents_wall_clock() {
        let tmp = tempfile::tempdir().unwrap();
        let err = fork_child_under(
            tmp.path(),
            "widen-clock",
            Some(mvm_contract::grants::Grants {
                wall_clock: Some(mvm_contract::grants::WallClockGrant::Secs {
                    secs: std::num::NonZeroU32::new(60).unwrap(),
                }),
                ..Default::default()
            }),
            Some(mvm_contract::grants::Grants {
                wall_clock: Some(mvm_contract::grants::WallClockGrant::Unbounded),
                ..Default::default()
            }),
        )
        .expect_err("an unbounded child clock must be refused");
        assert!(
            err.to_string().contains("unbounded wall clock"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn a_restored_child_may_not_drop_a_cpu_bound_its_parent_carried() {
        // The laundering shape that looks most innocent: the child simply
        // declares nothing. Absent means unbounded, so this is the widest ask.
        let tmp = tempfile::tempdir().unwrap();
        let err = fork_child_under(
            tmp.path(),
            "drop-cpu",
            Some(mvm_contract::grants::Grants {
                cpu: share(1000),
                ..Default::default()
            }),
            None,
        )
        .expect_err("dropping the parent's bound must be refused");
        assert!(
            err.to_string().contains("drops the parent's CPU bound"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn a_restored_child_may_not_swap_the_unit_of_its_parents_cpu_bound() {
        let tmp = tempfile::tempdir().unwrap();
        let err = fork_child_under(
            tmp.path(),
            "unit-swap",
            Some(mvm_contract::grants::Grants {
                cpu: Some(mvm_contract::grants::CpuGrant::Fuel { instructions: 10 }),
                ..Default::default()
            }),
            Some(mvm_contract::grants::Grants {
                cpu: share(1),
                ..Default::default()
            }),
        )
        .expect_err("mismatched CPU units must be refused");
        assert!(
            err.to_string().contains("different units"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn a_restored_child_may_not_reach_a_destination_its_parent_could_not() {
        let tmp = tempfile::tempdir().unwrap();
        let err = fork_child_under(
            tmp.path(),
            "widen-egress",
            Some(mvm_contract::grants::Grants {
                egress: destinations(&[("api.example.com", 443)]),
                ..Default::default()
            }),
            Some(mvm_contract::grants::Grants {
                egress: destinations(&[("api.example.com", 443), ("evil.example.com", 443)]),
                ..Default::default()
            }),
        )
        .expect_err("an unadmitted destination must be refused");
        assert!(
            err.to_string().contains("evil.example.com:443"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn a_tampered_parent_grant_record_cannot_justify_a_wider_child() {
        // Widening the parent's sealed record on disk is the way around a
        // subset check that trusts it. The grant is inside the record's
        // content-address, so the edit is caught before the comparison runs.
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fc_vm_full_checkpoint_with_grants(
            &store,
            tmp.path(),
            "tampered",
            Some(mvm_contract::grants::Grants {
                cpu: share(1000),
                ..Default::default()
            }),
        );

        let meta_path = store.dir_for(&parent.id).join("meta.json");
        let mut raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
        raw["grants"]["cpu"]["millicores"] = serde_json::json!(64_000);
        std::fs::write(&meta_path, serde_json::to_vec(&raw).unwrap()).unwrap();
        // The stored content-address is untouched — only the grant moved.
        let reread = store.read_meta(&parent.id).unwrap();
        assert_eq!(reread.meta_digest, parent.meta_digest);
        assert_eq!(reread.grants.and_then(|g| g.cpu), share(64_000));

        let (child_plan_json, child_tenant_id) =
            admitted_child_plan_with_grants(Some(mvm_contract::grants::Grants {
                cpu: share(64_000),
                ..Default::default()
            }));
        let restorer = RecordedRestore::default();
        let err = fork_vm_full(
            &store,
            ForkParams {
                checkpoint: parent.id,
                child_id: CheckpointId::new("tampered-child"),
                child_vm_name: "fc-childvm".into(),
                dest_dir: tmp.path().join("tampered-child-state"),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: Some(child_plan_json),
                child_tenant_id: Some(child_tenant_id),
            },
            &restorer.restore(),
            &AgreeingAnchor,
        )
        .expect_err("a post-seal edit of the parent's grant must be refused");
        assert!(
            err.to_string().contains("meta_digest drift"),
            "unexpected error: {err}"
        );
        assert!(restorer.seen.borrow().is_none(), "no VMM may have started");
    }

    #[test]
    fn fork_vm_full_refuses_fs_quick() {
        let tmp = tempfile::tempdir().unwrap();
        // Forks and restores take the activation barrier under MVM_HOME.
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path().join("home"));
        let store = CheckpointStore::at(tmp.path().join("store"));
        let fsq = seed_fs_quick_checkpoint(&store, tmp.path(), "fcp1");
        let restorer = RecordedRestore::default();
        let err = fork_vm_full(
            &store,
            ForkParams {
                checkpoint: fsq.id.clone(),
                child_id: CheckpointId::new("fcf2"),
                child_vm_name: "fc-childvm2".into(),
                dest_dir: tmp.path().join("childvm2-state"),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: None,
                child_tenant_id: None,
            },
            &restorer.restore(),
            &AgreeingAnchor,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("fs_quick"),
            "unexpected error: {err}"
        );
        assert!(restorer.seen.borrow().is_none());
    }

    #[test]
    fn fork_records_parent_meta_digest_as_hashlink() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fs_quick_checkpoint(&store, tmp.path(), "p1");
        let child = fork_checkpoint(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id: CheckpointId::new("c1"),
                child_vm_name: "childvm".into(),
                dest_dir: tmp.path().join("childvm-state"),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: None,
                child_tenant_id: None,
            },
            &AgreeingAnchor,
        )
        .unwrap();
        assert_eq!(child.parent.as_ref().unwrap(), &parent.meta_digest);
    }

    #[test]
    fn fork_fails_closed_when_parent_disagrees_with_chain() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fs_quick_checkpoint(&store, tmp.path(), "p1");
        let dest = tmp.path().join("childvm-state");
        // Parent bytes and stored digest agree, but the signed chain recorded a
        // different digest at creation → refuse to fork, before cloning a byte.
        let err = fork_checkpoint(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id: CheckpointId::new("c1"),
                child_vm_name: "childvm".into(),
                dest_dir: dest.clone(),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: None,
                child_tenant_id: None,
            },
            &DisagreeingAnchor(unrelated_digest()),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("does not match the signed audit chain"),
            "expected a chain-mismatch error, got: {err}"
        );
        assert!(
            !dest.join("rootfs.ext4").exists(),
            "fork must fail closed before cloning a chain-inconsistent parent"
        );
        assert!(
            store.read_meta(&CheckpointId::new("c1")).is_err(),
            "no child checkpoint record must be written"
        );
    }

    #[test]
    fn fork_fails_closed_when_parent_has_no_signed_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::at(tmp.path().join("store"));
        let parent = seed_fs_quick_checkpoint(&store, tmp.path(), "p1");
        let dest = tmp.path().join("childvm-state");
        let err = fork_checkpoint(
            &store,
            ForkParams {
                checkpoint: parent.id.clone(),
                child_id: CheckpointId::new("c1"),
                child_vm_name: "childvm".into(),
                dest_dir: dest.clone(),
                created_unix: 2,
                parent_liveness: ForkParentLiveness::MustBeStopped,
                child_plan_json: None,
                child_tenant_id: None,
            },
            &UnauditedAnchor,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("no signed audit entry"),
            "expected an un-audited-parent error, got: {err}"
        );
        assert!(!dest.join("rootfs.ext4").exists());
    }
}

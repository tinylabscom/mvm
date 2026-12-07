//! Retained-source admission and one-use dispatch for a full-VM checkpoint child.
//!
//! A restore resumes a retained runtime, not a fresh kernel boot. The
//! checkpoint layer owns lineage/content verification and the backend's
//! paused-load/no-NIC/resume sequence; this boundary binds that operation to
//! the child's *new* signed admission before it can execute, and hands the
//! child back only once its guest has acknowledged the post-restore renewal.

use anyhow::{Context, Result, ensure};
use mvm_core::checkpoint::{CheckpointDigest, CheckpointId, CheckpointMeta, VmFullOrigin};
use mvm_core::util::cancel;
use mvm_runtime::checkpoint::{
    CheckpointChainAnchor, CheckpointStore, ForkParams, ForkRestorer, VerifiedRetainedRuntime,
};

use super::AdmittedPlan;

/// An authenticated full-VM checkpoint source before child admission.
///
/// This capability owns the retained-runtime proof for the exact metadata
/// object authenticated against the lineage anchor. It is deliberately
/// non-serializable and has no constructor outside this module.
pub struct VerifiedVmFullForkSource {
    checkpoint: CheckpointId,
    parent_digest: CheckpointDigest,
    parent: CheckpointMeta,
    restored_rootfs_sha256: String,
    runtime: VerifiedRetainedRuntime,
    parent_plan: Option<mvm_core::plan::ExecutionPlan>,
}

impl VerifiedVmFullForkSource {
    /// The child runs the parent's saved memory, so the parent must still be
    /// admitted: neither quarantined nor replaced since its plan.
    fn authorize_parent(&self) -> Result<()> {
        crate::containment::authorize_continuation(&self.parent.vm_name, self.parent_plan.as_ref())
            .context("the fork parent is no longer admitted")
    }

    /// Digest of the root filesystem the child admission must name.
    #[must_use]
    pub fn restored_rootfs_sha256(&self) -> &str {
        &self.restored_rootfs_sha256
    }

    /// Verified retained runtime to bind into the child's signed admission.
    #[must_use]
    pub fn runtime(&self) -> &VerifiedRetainedRuntime {
        &self.runtime
    }

    /// The plan on record for the parent when its source was verified, the one
    /// every later containment check is made against.
    #[must_use]
    pub fn parent_plan(&self) -> Option<&mvm_core::plan::ExecutionPlan> {
        self.parent_plan.as_ref()
    }

    /// Authenticated parent metadata used for source projections.
    #[must_use]
    pub fn parent(&self) -> &CheckpointMeta {
        &self.parent
    }

    /// Authenticated backend origin carried by this checkpoint.
    #[must_use]
    pub fn origin(&self) -> Option<VmFullOrigin> {
        mvm_core::checkpoint::vm_full_origin(&self.parent)
    }

    /// Bind a fresh child admission to this exact retained source.
    ///
    /// Caller-supplied plan JSON and tenant projections are discarded later at
    /// dispatch. The opaque admitted owner is the sole authority.
    pub fn bind_child(self, admitted: AdmittedPlan, params: ForkParams) -> RetainedVmFullFork {
        RetainedVmFullFork {
            source: self,
            admitted,
            params,
        }
    }
}

/// Verify lineage, metadata, content identity, and retained runtime as one source.
pub fn verify_vm_full_fork_source(
    store: &CheckpointStore,
    checkpoint: &CheckpointId,
    expected_parent: &CheckpointMeta,
    anchor: &dyn CheckpointChainAnchor,
) -> Result<VerifiedVmFullForkSource> {
    mvm_runtime::checkpoint::verify_lineage(store, checkpoint, anchor)
        .context("authenticating the fork parent lineage")?;
    let parent = store.read_meta(checkpoint)?;
    ensure!(
        parent == *expected_parent && parent.compute_meta_digest() == parent.meta_digest,
        "fork runtime metadata differs from the authenticated checkpoint"
    );
    let runtime = mvm_runtime::checkpoint::verify_checkpoint_runtime(store, &parent)?;
    let restored_rootfs_sha256 = mvm_runtime::checkpoint::materialized_blob_sha256(
        store,
        &parent,
        mvm_core::checkpoint::ROOTFS_BLOB,
    )?;
    let source = VerifiedVmFullForkSource {
        checkpoint: checkpoint.clone(),
        parent_digest: parent.meta_digest.clone(),
        parent_plan: crate::containment::persisted_plan(&parent.vm_name)
            .context("reading the fork parent's admitted plan")?,
        parent,
        restored_rootfs_sha256,
        runtime,
    };
    source.authorize_parent()?;
    Ok(source)
}

/// Typed backend alternatives for a retained full-VM fork.
enum VmFullForkRestorer<'a> {
    /// Firecracker snapshot load with Firecracker runtime/device evidence.
    Firecracker(&'a mvm_runtime::firecracker::FcForkRestorer),
    /// Native HVF restore with private RAM/frame ownership.
    Hvf(&'a mvm_runtime::hvf_restore::HvfForkRestorer),
    /// Injected HVF restorer for cross-crate containment tests only.
    #[cfg(feature = "test-support")]
    TestHvf {
        restorer: &'a dyn ForkRestorer,
        acknowledge: &'a dyn Fn(&str) -> Result<()>,
    },
}

impl VmFullForkRestorer<'_> {
    fn matches(&self, origin: Option<VmFullOrigin>) -> bool {
        match (self, origin) {
            (Self::Firecracker(_), Some(VmFullOrigin::Firecracker))
            | (Self::Hvf(_), Some(VmFullOrigin::Hvf)) => true,
            #[cfg(feature = "test-support")]
            (Self::TestHvf { .. }, Some(VmFullOrigin::Hvf)) => true,
            _ => false,
        }
    }

    /// Complete the post-restore exchange with the restored `child`.
    fn acknowledge(&self, child: &str, parent: &CheckpointMeta) -> Result<()> {
        match self {
            Self::Firecracker(_) => {
                super::fork_post_restore::acknowledge_firecracker(child, parent)
            }
            Self::Hvf(_) => super::fork_post_restore::acknowledge_hvf(child, parent),
            #[cfg(feature = "test-support")]
            Self::TestHvf { acknowledge, .. } => acknowledge(child),
        }
    }
}

impl ForkRestorer for VmFullForkRestorer<'_> {
    fn verifies_on_load(&self) -> &'static [&'static str] {
        match self {
            Self::Firecracker(restorer) => restorer.verifies_on_load(),
            Self::Hvf(restorer) => restorer.verifies_on_load(),
            #[cfg(feature = "test-support")]
            Self::TestHvf { restorer, .. } => restorer.verifies_on_load(),
        }
    }

    fn restore(&self, child: &mvm_runtime::checkpoint::RestoredChild<'_>) -> Result<()> {
        match self {
            Self::Firecracker(restorer) => restorer.restore(child),
            Self::Hvf(restorer) => restorer.restore(child),
            #[cfg(feature = "test-support")]
            Self::TestHvf { restorer, .. } => restorer.restore(child),
        }
    }
}

/// Spend the child's host hold at the effect boundary, immediately before the
/// backend restore can start a VMM, so every earlier refusal holds nothing.
/// The restorer a retained fork hands the checkpoint transaction. It returns
/// only for a child that is charged, still admitted and renewed, so the
/// transaction records no other.
struct AdmittedRestorer<'a> {
    inner: VmFullForkRestorer<'a>,
    source: &'a VerifiedVmFullForkSource,
    admitted: &'a AdmittedPlan,
    stop_child: &'a dyn Fn(&str) -> Result<()>,
    /// Set once this restorer has taken over saying what an interrupt left.
    started: &'a std::cell::Cell<bool>,
}

impl AdmittedRestorer<'_> {
    /// Charge, check and renew the child the inner restorer started, stopping
    /// it on any refusal.
    fn admit_restored(&self, child: &str) -> Result<()> {
        let failed =
            |error| super::containment_recheck::stop_failed_fork(child, error, self.stop_child);
        let wanted = || cancel::check().map_err(|cancelled| failed(cancelled.into()));
        let recheck = || {
            super::containment_recheck::recheck_live_fork(
                self.admitted,
                &|| self.source.authorize_parent(),
                child,
                self.stop_child,
            )
        };
        // The child is live after restore. Share the original fork path's
        // containment/uncertain-stop boundary before going on.
        wanted()?;
        recheck()?;
        self.admitted
            .host_budget
            .record_started(child)
            .context("recording the fork child's host charge")
            .map_err(failed)?;
        wanted()?;
        self.inner
            .acknowledge(child, &self.source.parent)
            .context(super::ForkPostRestoreRefused)
            .map_err(failed)?;
        recheck()?;
        // The last point it is asked: past here the mark is cleared and the
        // child's records are completed.
        wanted()
    }

    /// Restore the child and admit it. An interrupt is observed here, before
    /// anything starts and again until the child is confirmed.
    fn restore_admitted(&self, child: &mvm_runtime::checkpoint::RestoredChild<'_>) -> Result<()> {
        use mvm_runtime::vm::admission::{
            clear_unacknowledged_fork, record_returned_fork_restore, record_unacknowledged_fork,
        };
        cancel::check()?;
        self.started.set(true);
        self.admitted
            .mark_host_budget_dispatching(child.vm_name)
            .context(super::HostBudgetRefused)?;
        // Asked at the last point before the parent's memory can run.
        self.source
            .authorize_parent()
            .context(super::containment_recheck::AuditedReason::new(
                super::containment_recheck::CONTAINMENT_REASON,
            ))?;
        // On disk before a VMM can exist, so one this process leaves behind
        // is found and stopped. Reconcile looks in the child's machine state
        // dir.
        let state_dir = mvm_core::config::vm_state_dir(child.vm_name);
        record_unacknowledged_fork(&state_dir)?;
        if let Err(error) = self.inner.restore(child) {
            // A restore that fails owns what it spawned; the mark stays for
            // whatever it could not reap.
            let returned = || {
                if let Err(error) = record_returned_fork_restore(&state_dir) {
                    tracing::warn!(%error, "a failed fork's mark stays as if still restoring");
                }
            };
            let running = mvm_vmm::host::process_liveness::state_dir_has_live_process(&state_dir);
            // A teardown that could not confirm its launch is answered only by
            // having seen the child and then stopped it: a stop that finds
            // nothing says nothing about a launcher yet to publish its pid.
            let unconfirmed_launch = error
                .downcast_ref::<mvm_vmm::snapshot::StopUnconfirmed>()
                .is_some();
            let unconfirmed = !running && unconfirmed_launch;
            let stop = |name: &str| {
                (self.stop_child)(name)?;
                ensure!(
                    !unconfirmed,
                    "no process has published itself to confirm it"
                );
                Ok(())
            };
            if cancel::requested().is_none() {
                // Not interrupted: the restore owns its failure, except that an
                // unconfirmed launch keeps its young mark and charge.
                if !unconfirmed_launch {
                    returned();
                }
                return Err(error);
            }
            let error = super::containment_recheck::stop_failed_fork(child.vm_name, error, &stop);
            // An unconfirmed child keeps its young mark, which holds the name
            // and the charge.
            if !error.is::<mvm_runtime::checkpoint::ForkStopUncertain>() {
                returned();
            }
            audit_stopped_fork(
                child.vm_name,
                &error,
                if running {
                    "the child was stopped"
                } else {
                    "no running child was found after the restore was cut short; one still \
                     starting is left to reconcile"
                },
            );
            return Err(error);
        }
        let admitted = self.admit_restored(child.vm_name);
        match &admitted {
            Ok(()) => clear_unacknowledged_fork(&state_dir).map_err(|error| {
                super::containment_recheck::stop_failed_fork(child.vm_name, error, self.stop_child)
            }),
            Err(error) => {
                let unconfirmed_stop = error
                    .downcast_ref::<mvm_runtime::checkpoint::ForkStopUncertain>()
                    .is_some();
                if !unconfirmed_stop && let Err(error) = clear_unacknowledged_fork(&state_dir) {
                    tracing::warn!(%error, "a stopped fork child keeps its unconfirmed mark");
                }
                if cancel::requested().is_some() {
                    audit_stopped_fork(child.vm_name, error, "the child was stopped");
                }
                admitted
            }
        }
    }
}

/// Record that an interrupted fork never handed its child back.
fn audit_interrupted_fork(child: &str, outcome: &str) {
    mvm_core::audit_emit!(
        ResumeRefused,
        vm: child,
        "a fork was interrupted before its child confirmed a reseed; {outcome}"
    );
}

/// [`audit_interrupted_fork`] for a child that was sent a stop: `stopped` only
/// when the stop that failed with `error` was confirmed.
fn audit_stopped_fork(child: &str, error: &anyhow::Error, stopped: &str) {
    match error.downcast_ref::<mvm_runtime::checkpoint::ForkStopUncertain>() {
        Some(uncertain) => audit_interrupted_fork(
            child,
            &format!(
                "stopping the child failed ({:#}); it stays marked for reconcile",
                uncertain.stop
            ),
        ),
        None => audit_interrupted_fork(child, stopped),
    }
}

impl ForkRestorer for AdmittedRestorer<'_> {
    fn verifies_on_load(&self) -> &'static [&'static str] {
        self.inner.verifies_on_load()
    }

    fn restore(&self, child: &mvm_runtime::checkpoint::RestoredChild<'_>) -> Result<()> {
        self.restore_admitted(child)
    }
}

/// Abort an HVF fork child without asking its guest anything.
fn abort_hvf_child(name: &str) -> Result<()> {
    mvm_runtime::vm::reconcile::abort_fork_child(name, "hvf")
}

/// The Firecracker form of [`abort_hvf_child`].
fn abort_firecracker_child(name: &str) -> Result<()> {
    mvm_runtime::vm::reconcile::abort_fork_child(name, "firecracker")
}

/// The doubles a test drives a retained HVF fork with.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub struct TestForkHooks<'a> {
    pub restorer: &'a dyn ForkRestorer,
    pub acknowledge: &'a dyn Fn(&str) -> Result<()>,
    pub stop_child: &'a dyn Fn(&str) -> Result<()>,
}

pub struct RetainedVmFullFork {
    source: VerifiedVmFullForkSource,
    admitted: AdmittedPlan,
    params: ForkParams,
}

/// Result plus the spent admission retained for source-compatible auditing.
pub struct VmFullForkDispatch {
    pub result: Result<CheckpointMeta>,
    pub admitted: AdmittedPlan,
}

impl RetainedVmFullFork {
    /// Spend admission on the authenticated Firecracker restore implementation.
    pub fn dispatch_firecracker(
        self,
        store: &CheckpointStore,
        restorer: &mvm_runtime::firecracker::FcForkRestorer,
        anchor: &dyn CheckpointChainAnchor,
    ) -> VmFullForkDispatch {
        self.dispatch(
            store,
            VmFullForkRestorer::Firecracker(restorer),
            anchor,
            abort_firecracker_child,
        )
    }

    pub fn dispatch_hvf(
        self,
        store: &CheckpointStore,
        restorer: &mvm_runtime::hvf_restore::HvfForkRestorer,
        anchor: &dyn CheckpointChainAnchor,
    ) -> VmFullForkDispatch {
        self.dispatch(
            store,
            VmFullForkRestorer::Hvf(restorer),
            anchor,
            abort_hvf_child,
        )
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn dispatch_test_hvf(
        self,
        store: &CheckpointStore,
        restorer: &dyn ForkRestorer,
        anchor: &dyn CheckpointChainAnchor,
        stop_child: &dyn Fn(&str) -> Result<()>,
    ) -> VmFullForkDispatch {
        let hooks = TestForkHooks {
            restorer,
            acknowledge: &|_| Ok(()),
            stop_child,
        };
        self.dispatch_test_hvf_with(store, anchor, hooks)
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn dispatch_test_hvf_with(
        self,
        store: &CheckpointStore,
        anchor: &dyn CheckpointChainAnchor,
        hooks: TestForkHooks<'_>,
    ) -> VmFullForkDispatch {
        self.dispatch_with(
            store,
            VmFullForkRestorer::TestHvf {
                restorer: hooks.restorer,
                acknowledge: hooks.acknowledge,
            },
            anchor,
            hooks.stop_child,
        )
    }

    fn dispatch(
        self,
        store: &CheckpointStore,
        restorer: VmFullForkRestorer<'_>,
        anchor: &dyn CheckpointChainAnchor,
        stop: fn(&str) -> Result<()>,
    ) -> VmFullForkDispatch {
        self.dispatch_with(store, restorer, anchor, &stop)
    }

    fn dispatch_with(
        mut self,
        store: &CheckpointStore,
        restorer: VmFullForkRestorer<'_>,
        anchor: &dyn CheckpointChainAnchor,
        stop_child: &dyn Fn(&str) -> Result<()>,
    ) -> VmFullForkDispatch {
        let child_name = self.params.child_vm_name.clone();
        let started = std::cell::Cell::new(false);
        let result = (|| {
            bind_fork_dispatch(
                &mut self.admitted,
                &mut self.params,
                self.source.runtime.identity(),
            )?;
            ensure!(
                self.params.checkpoint == self.source.checkpoint,
                "fork request names a different checkpoint than the verified source"
            );
            ensure!(
                self.admitted.plan().workload.0 == self.params.child_vm_name,
                "admitted child plan names a different VM"
            );
            ensure!(
                self.admitted.plan().image.sha256 == self.source.restored_rootfs_sha256,
                "admitted child image differs from the authenticated restored rootfs"
            );
            match (
                self.admitted.plan().runtime_identity.as_ref(),
                self.source.runtime.identity(),
            ) {
                (Some(_), Some(identity)) => self
                    .admitted
                    .plan()
                    .require_runtime_identity(identity)
                    .context("retained fork runtime differs from the admitted child")?,
                (None, None) => {}
                _ => {
                    anyhow::bail!(
                        "admitted child and retained fork runtime disagree on runtime identity"
                    )
                }
            }
            ensure!(
                self.source.parent.meta_digest == self.source.parent_digest,
                "verified fork source metadata identity changed"
            );
            let expected_backend = match self.source.origin() {
                Some(VmFullOrigin::Firecracker) => mvm_core::vm_backend::BackendKind::Firecracker,
                Some(VmFullOrigin::Hvf) => mvm_core::vm_backend::BackendKind::Hvf,
                Some(VmFullOrigin::Retired) | None => {
                    anyhow::bail!("checkpoint has no supported authenticated runtime backend")
                }
            };
            ensure!(
                self.admitted.backend_kind() == Some(expected_backend),
                "admitted child backend differs from the authenticated checkpoint origin"
            );
            ensure!(
                restorer.matches(self.source.origin()),
                "full-VM fork selected a restorer for the wrong backend"
            );
            let restorer = AdmittedRestorer {
                inner: restorer,
                source: &self.source,
                admitted: &self.admitted,
                stop_child,
                started: &started,
            };
            // Held until the child is confirmed or stopped: reconcile leaves
            // a marked child alone for exactly as long.
            let _child = mvm_runtime::vm::instance_snapshot::lock_resume(&child_name)?;
            // An interrupt that arrived during the wait retires and writes
            // nothing under the name.
            cancel::check()?;
            // Preparation asked too; under the lock the answer cannot change,
            // and no stop below may reach a machine that is not this child.
            let state_dir = mvm_core::config::vm_state_dir(&child_name);
            mvm_runtime::vm::admission::refuse_running_machine(&state_dir)?;
            // A dead fork's mark under this name is retired, or refuses while
            // it may cover a VMM that is still starting.
            mvm_runtime::vm::admission::retire_stale_fork_mark(&state_dir)?;
            let forked = mvm_runtime::checkpoint::fork_vm_full_verified_with_rollback(
                store,
                self.params,
                &restorer,
                anchor,
                &self.source.runtime,
                &self.source.restored_rootfs_sha256,
                stop_child,
            );
            // The record of the child is written after the mark is cleared.
            if forked
                .as_ref()
                .is_err_and(|error| error.is::<mvm_runtime::checkpoint::ForkStopUncertain>())
                && let Err(error) = mvm_runtime::vm::admission::record_unacknowledged_fork(
                    &mvm_core::config::vm_state_dir(&child_name),
                )
            {
                tracing::warn!(vm = %child_name, %error,
                    "a fork child that could not be stopped is not marked for reconcile");
            }
            forked
        })();
        if result.is_err() && !started.get() && cancel::requested().is_some() {
            audit_interrupted_fork(&child_name, "no child was started");
        }
        if result.is_err()
            && let Err(error) = self.admitted.settle_failed_host_budget_launch(&child_name)
        {
            tracing::warn!(%error, "fork host hold not settled; retaining its capacity");
        }
        VmFullForkDispatch {
            result,
            admitted: self.admitted,
        }
    }
}

fn bind_fork_dispatch(
    admitted: &mut AdmittedPlan,
    params: &mut ForkParams,
    runtime_identity: Option<&mvm_core::plan::RuntimeIdentity>,
) -> Result<()> {
    ensure!(
        !admitted.dispatched,
        "original admitted plan was already dispatched"
    );
    // Dispatch is an attempt, not a successful clone. Spend before every
    // binding check so a mismatched request cannot probe and then retry the
    // same one-use admission with different projections.
    admitted.dispatched = true;
    ensure!(
        admitted.plan().workload.0 == params.child_vm_name,
        "admitted child plan names a different VM"
    );
    match (admitted.plan().runtime_identity.as_ref(), runtime_identity) {
        (Some(_), Some(identity)) => admitted
            .plan()
            .require_runtime_identity(identity)
            .context("retained fork runtime differs from the admitted child")?,
        (None, None) => {}
        _ => anyhow::bail!("admitted child and retained fork runtime disagree on runtime identity"),
    }
    params.child_plan_json = Some(
        serde_json::to_string(admitted.signed())
            .context("serializing the admitted fork child envelope")?,
    );
    params.child_tenant_id = Some(admitted.plan().tenant.0.clone());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admitted_child() -> AdmittedPlan {
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        plan.workload.0 = "fork-child".into();
        plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
        let signer = "host:test".to_string();
        let signed = mvm_core::plan::sign_plan(
            &plan,
            &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
            &signer,
        );
        AdmittedPlan::for_test(plan, signer, signed)
    }

    fn params(name: &str) -> ForkParams {
        ForkParams {
            checkpoint: mvm_core::checkpoint::CheckpointId::new("parent"),
            child_id: mvm_core::checkpoint::CheckpointId::new("child"),
            child_vm_name: name.into(),
            dest_dir: std::path::PathBuf::new(),
            created_unix: 1,
            parent_liveness: mvm_runtime::checkpoint::ForkParentLiveness::MayBeRunning,
            // Caller projections must never become the dispatch authority.
            child_plan_json: Some("untrusted".into()),
            child_tenant_id: Some("other-tenant".into()),
        }
    }

    #[test]
    fn fork_dispatch_projects_its_own_plan_and_spends_it_once() {
        let mut admitted = admitted_child();
        let mut launch = params("fork-child");
        bind_fork_dispatch(&mut admitted, &mut launch, None).unwrap();
        let projected = mvm_core::plan::plan_from_admitted_json(
            launch.child_plan_json.as_deref().expect("signed envelope"),
        )
        .unwrap();
        assert_eq!(projected.plan_id, admitted.plan_id().clone());
        assert_eq!(
            launch.child_tenant_id.as_deref(),
            Some(admitted.plan().tenant.0.as_str())
        );
        let error = bind_fork_dispatch(&mut admitted, &mut launch, None).unwrap_err();
        assert!(
            error.to_string().contains("already dispatched"),
            "{error:#}"
        );
    }

    #[test]
    fn fork_dispatch_refuses_a_different_child_and_spends_the_attempt() {
        let mut admitted = admitted_child();
        let mut wrong = params("other-child");
        let error = bind_fork_dispatch(&mut admitted, &mut wrong, None).unwrap_err();
        assert!(error.to_string().contains("different VM"), "{error:#}");
        let mut correct = params("fork-child");
        let retry = bind_fork_dispatch(&mut admitted, &mut correct, None).unwrap_err();
        assert!(
            retry.to_string().contains("already dispatched"),
            "{retry:#}"
        );
    }

    #[test]
    fn backend_restorer_variants_match_only_their_authenticated_origin() {
        let firecracker =
            VmFullForkRestorer::Firecracker(&mvm_runtime::firecracker::FcForkRestorer);
        assert!(firecracker.matches(Some(VmFullOrigin::Firecracker)));
        assert!(!firecracker.matches(Some(VmFullOrigin::Hvf)));

        let hvf = VmFullForkRestorer::Hvf(&mvm_runtime::hvf_restore::HvfForkRestorer);
        assert!(hvf.matches(Some(VmFullOrigin::Hvf)));
        assert!(!hvf.matches(Some(VmFullOrigin::Firecracker)));
        assert!(!hvf.matches(None));
    }

    /// The production Firecracker restorer's own acknowledgement observes an
    /// interrupt even with the child's agent answering.
    #[test]
    fn an_interrupted_firecracker_fork_sends_its_child_no_post_restore() {
        use mvm_runtime::mock_guest_agent::{MockGuestAgent, MockRenewal};

        let mut env = mvm_core::util::test_env::TestEnv::new();
        let home = tempfile::tempdir().unwrap();
        env.isolate_mvm_home(home.path());
        let parent = CheckpointMeta::builder(
            CheckpointId::new("parent"),
            mvm_core::checkpoint::CheckpointClass::VmFull,
            "parent-vm",
        )
        .created_unix(1)
        .build();
        let state = mvm_core::config::vm_state_dir("fc-cut");
        let _agent = MockGuestAgent::start_restored(
            std::path::Path::new(&mvm_runtime::microvm::firecracker_vsock_uds_path(
                &state.to_string_lossy(),
            )),
            MockRenewal::MultiplexedSocket { reseeds: true },
        )
        .unwrap();
        let _owner = mvm_core::util::cancel::own();
        mvm_core::util::cancel::requester()(2);
        let error = VmFullForkRestorer::Firecracker(&mvm_runtime::firecracker::FcForkRestorer)
            .acknowledge("fc-cut", &parent)
            .expect_err("interrupted");
        assert!(error.is::<mvm_core::util::cancel::Cancelled>(), "{error:#}");
    }

    /// Drives each backend's own acknowledgement, as a real fork does, against
    /// a guest agent listening where that backend's host side dials.
    #[test]
    fn each_backends_restorer_asks_its_childs_guest_to_renew() {
        use mvm_runtime::mock_guest_agent::{MockGuestAgent, MockRenewal};

        let mut env = mvm_core::util::test_env::TestEnv::new();
        let home = tempfile::tempdir().unwrap();
        env.isolate_mvm_home(home.path());
        let parent = CheckpointMeta::builder(
            CheckpointId::new("parent"),
            mvm_core::checkpoint::CheckpointClass::VmFull,
            "parent-vm",
        )
        .created_unix(1)
        .build();
        let firecracker =
            VmFullForkRestorer::Firecracker(&mvm_runtime::firecracker::FcForkRestorer);
        let hvf = VmFullForkRestorer::Hvf(&mvm_runtime::hvf_restore::HvfForkRestorer);
        for (reseeds, child) in [(true, "ok"), (false, "no")] {
            let fc_child = format!("fc-{child}");
            let state = mvm_core::config::vm_state_dir(&fc_child);
            let _fc_agent = MockGuestAgent::start_restored(
                std::path::Path::new(&mvm_runtime::microvm::firecracker_vsock_uds_path(
                    &state.to_string_lossy(),
                )),
                MockRenewal::MultiplexedSocket { reseeds },
            )
            .unwrap();
            let hvf_child = format!("hvf-{child}");
            let _hvf_agent = MockGuestAgent::start_restored(
                &mvm_core::config::vm_hvf_agent_socket(&hvf_child),
                MockRenewal::PortSocket { reseeds },
            )
            .unwrap();
            for (restorer, name) in [(&firecracker, &fc_child), (&hvf, &hvf_child)] {
                let outcome = restorer.acknowledge(name, &parent);
                assert_eq!(outcome.is_ok(), reseeds, "{name}: {outcome:?}");
                if let Err(error) = outcome {
                    assert!(
                        format!("{error:#}").contains("refusing the fork"),
                        "{error:#}"
                    );
                }
            }
        }
    }

    #[test]
    fn each_backends_production_abort_reaches_its_own_teardown() {
        let mut env = mvm_core::util::test_env::TestEnv::new();
        let home = tempfile::tempdir().unwrap();
        env.isolate_mvm_home(home.path());
        abort_hvf_child("never-started").expect("nothing to stop");
        abort_firecracker_child("never-started").expect("nothing to stop");
        // A live process neither teardown can confirm as stopped is an error.
        #[cfg(target_os = "macos")]
        {
            let dir = mvm_core::config::vm_state_dir("unreachable");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("hvf.pid"), std::process::id().to_string()).unwrap();
            abort_hvf_child("unreachable").expect_err("a stop that confirms nothing");
        }
    }
}

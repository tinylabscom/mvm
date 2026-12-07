//! Backend-specific warm and sealed resume paths.

use std::cell::Cell;

use mvm_core::client::Result;
use mvm_core::client::dto::ResumeOutcome;
use mvm_core::config::vm_state_dir;
use mvm_core::plan::ExecutionPlan;
use mvm_core::vm_backend::{SnapshotCapability, VmId, VmStartConfig, WarmStartError};
use mvm_hostd::containment::authorize_continuation;
use mvm_runtime::AnyBackend;
use mvm_runtime::vm::instance_snapshot::verify_and_resume;

use super::{
    LocalBackend, RESUME_ADMISSION, backend_err, mark_resumed_after_restore, post_restore_signal,
    refuse_resume, require_registry_paused, resume_sealed, warm_resume_reseed_verdict,
};

/// The plan machine `name` was admitted under, when one is on record.
pub(super) fn persisted_plan(name: &str) -> Result<Option<ExecutionPlan>> {
    mvm_hostd::containment::persisted_plan(name).map_err(backend_err)
}

/// Run `start` only while the workload ledger admits machine `name`, and ask
/// again once it has returned: a quarantine or replacement committed while the
/// vCPUs were starting stops the VM with `stop`. `start` sets its flag once it
/// may have reached the guest; a resume that failed before that leaves the
/// machine as it was. The caller holds the machine's lifecycle lock across both
/// reads.
pub(super) fn resume_under_ledger(
    name: &str,
    plan: Option<&ExecutionPlan>,
    start: impl FnOnce(&Cell<bool>) -> Result<ResumeOutcome>,
    stop: impl FnOnce() -> anyhow::Result<()>,
) -> Result<ResumeOutcome> {
    if let Err(error) = authorize_continuation(name, plan) {
        let refusal = format!("refusing to resume VM {name:?}: {error:#}");
        mvm_core::audit_emit!(ResumeRefused, vm: name, "{refusal}");
        return Err(backend_err(refusal));
    }
    if mvm_core::util::cancel::requested().is_some() {
        let refusal = format!("refusing to resume VM {name:?}: interrupted before it started");
        mvm_core::audit_emit!(ResumeRefused, vm: name, "{refusal}");
        return Err(backend_err(refusal));
    }
    let touched = Cell::new(false);
    let outcome = start(&touched);
    // A failed resume that reached the guest can leave it running.
    if (outcome.is_ok() || touched.get())
        && let Err(error) = authorize_continuation(name, plan)
    {
        return Err(refuse_resume(name, &format!("{error:#}"), stop));
    }
    outcome
}

impl LocalBackend {
    /// Warm-resume through the backend's live-memory `warm_start` path: mint a
    /// fresh VMGenID, load + resume live memory, reseed. Fails closed with the
    /// typed `WarmStartError::Unsupported` recovery hint on a disk-only backend
    /// rather than silently cold-booting.
    pub(super) fn warm_resume(
        &self,
        backend: &AnyBackend,
        name: &str,
        touched: &Cell<bool>,
    ) -> Result<ResumeOutcome> {
        require_registry_paused(name)?;
        let config = VmStartConfig {
            name: name.to_string(),
            ..Default::default()
        };
        let started = backend.warm_start(&config, SnapshotCapability::LiveMemory);
        // An unsupported tier is refused before the backend does anything.
        touched.set(!matches!(started, Err(WarmStartError::Unsupported { .. })));
        match started {
            Ok(outcome) => {
                let reseed = match warm_resume_reseed_verdict(outcome.reseed) {
                    Ok(summary) => summary,
                    Err(why) => {
                        return Err(refuse_resume(name, &why, || {
                            backend.stop(&VmId(name.to_string())).map(|_timing| ())
                        }));
                    }
                };
                // A warm start resumes the paused process itself, so the pause
                // marker still names it and would keep reporting it paused.
                if let Err(error) = mvm_runtime::vm::admission::clear_paused(&vm_state_dir(name)) {
                    tracing::warn!(vm = %name, error = %format!("{error:#}"), "could not clear the pause marker");
                }
                mark_resumed_after_restore(name, "")?;
                // A warm resume restores live memory, not a sealed snapshot, so it
                // carries no epoch/lengths — only the reseed summary.
                Ok(ResumeOutcome {
                    reseed: Some(reseed),
                    ..Default::default()
                })
            }
            // Name the tier mismatch + recovery hint verbatim (its `Display` is
            // the actionable message); other failures keep a locating context.
            Err(e @ WarmStartError::Unsupported { .. }) => Err(backend_err(format!("{e}"))),
            Err(e) => Err(backend_err(format!("warm-starting VM {name:?}: {e}"))),
        }
    }

    /// Plain resume: verify the sealed snapshot envelope — **refusing a replayed
    /// older-epoch snapshot** — load it back and resume vCPUs, then finish
    /// bringing the guest back with a fresh-VMGenID PostRestore (skipped for the
    /// mock, which has no guest agent).
    pub(super) fn plain_resume(
        &self,
        backend: &AnyBackend,
        name: &str,
        touched: &Cell<bool>,
    ) -> Result<ResumeOutcome> {
        require_registry_paused(name)?;
        if !Self::uses_sealed_snapshot(backend) {
            touched.set(true);
            backend
                .resume(&VmId(name.to_string()))
                .map_err(|e| backend_err(format!("resuming VM {name:?}: {e:#}")))?;
            mark_resumed_after_restore(name, "")?;
            return Ok(ResumeOutcome::default());
        }

        let io = self.snapshot_io_for(backend, name)?;
        if !Self::is_mock_backend(backend) {
            let (sidecar, reseed) = resume_sealed(
                name,
                &*io,
                post_restore_signal(name),
                RESUME_ADMISSION,
                touched,
            )?;
            // Report the verified snapshot's epoch + artifact lengths so the
            // caller's WorkloadWake audit entry carries the same detail the
            // pause did.
            return Ok(ResumeOutcome {
                epoch: sidecar.epoch,
                vmstate_len: sidecar.vmstate_len,
                mem_len: sidecar.mem_len,
                reseed: Some(reseed),
            });
        }
        // The mock has no guest agent to reseed, so its restore is the whole
        // resume.
        touched.set(true);
        let sidecar = verify_and_resume(name, &*io)
            .map_err(|e| backend_err(format!("resuming VM {name:?}: {e:#}")))?;
        let reseed = None;
        mark_resumed_after_restore(name, "")?;
        // Report the verified snapshot's epoch + artifact lengths so the caller's
        // WorkloadWake audit entry carries the same detail the pause did.
        Ok(ResumeOutcome {
            epoch: sidecar.epoch,
            vmstate_len: sidecar.vmstate_len,
            mem_len: sidecar.mem_len,
            reseed,
        })
    }
}

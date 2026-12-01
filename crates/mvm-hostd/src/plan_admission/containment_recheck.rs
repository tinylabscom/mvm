//! Second read of the workload ledger, and of the tenant's admitted topology,
//! once a launch has a live VM.
//!
//! Admission reads both before the VM exists, so a quarantine, a replacement,
//! or a first topology admission committed after that read would otherwise let
//! the launch finish. Reading again after the VM's live marker is on disk
//! closes the gap: either the operator's stop (or the topology admission's
//! probe) sees the VM, or this read sees the commit.

use anyhow::{Context, Result};
use mvm_core::plan::ExecutionPlan;

/// The fixed reason audited for a launch [`still_admitted`] refused.
pub const CONTAINMENT_REASON: &str = "the workload ledger or the tenant's topology stopped \
                                      admitting the launch while it was in flight";

/// A refusal whose audited reason is fixed: the error chain beneath it (record
/// paths, lock and binding text) reaches the operator, never the audit chain.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("{0}")]
pub struct AuditedReason(pub &'static str);

/// What a failure audit records for `err`: its fixed reason when it carries
/// one, else its whole chain.
#[must_use]
pub fn audited_reason(err: &anyhow::Error) -> String {
    use super::start::CliStartFailure;
    let fixed = match err.downcast_ref::<CliStartFailure>() {
        Some(CliStartFailure::Contained { reason, .. }) => Some(*reason),
        Some(CliStartFailure::UncertainStop(inner)) => fixed_reason(inner),
        _ => fixed_reason(err),
    };
    fixed.map_or_else(|| format!("{err:#}"), str::to_string)
}

fn fixed_reason(err: &anyhow::Error) -> Option<&'static str> {
    err.downcast_ref::<super::rollback::UndoLaunchFailure>()
        .and_then(super::rollback::UndoLaunchFailure::reason)
        .or_else(|| err.downcast_ref::<AuditedReason>().map(|reason| reason.0))
}

/// Fail closed unless the workload is still admitted at the plan's epoch and
/// the plan is still bound as the tenant's admitted topology requires. Any
/// failure, including an unreadable ledger or topology record, refuses.
pub(crate) fn still_admitted(
    plan: &ExecutionPlan,
    allowed_cpus: Option<&mvm_contract::protocol::cpu_set::CpuSet>,
) -> Result<()> {
    let home = super::host_gates::mvm_home_path();
    super::host_gates::load_gate_and_admit(plan, &home)
        .map(|_| ())
        .context("the workload ledger no longer admits this launch")
        .and_then(|()| {
            crate::topology_admission::recheck_admission(
                &home,
                plan,
                allowed_cpus,
                crate::topology_admission::RECHECK_LOCK_WAIT,
            )
            .context("the topologies admitted on this host no longer admit this launch")
        })
        .context(AuditedReason(CONTAINMENT_REASON))
}

/// A restored fork is live; stop it if contained, retaining custody on uncertain stop.
pub(super) fn recheck_live_fork(
    admitted: &super::AdmittedPlan,
    child_name: &str,
    stop_child: &dyn Fn(&str) -> Result<()>,
) -> Result<()> {
    if let Err(error) = still_admitted(admitted.plan(), admitted.allowed_cpus()) {
        return Err(match stop_child(child_name) {
            Ok(()) => error,
            Err(stop) => mvm_runtime::checkpoint::ForkStopUncertain {
                name: child_name.to_string(),
                primary: error,
                stop,
            }
            .into(),
        });
    }
    Ok(())
}

/// The rollback of a launch refused by [`still_admitted`]: the VM is live, so
/// it is stopped and the launch is recorded as failed, never as launched.
pub(super) fn undo<'a>(
    backend: &'a mvm_runtime::AnyBackend,
    vm_id: &'a mvm_core::vm_backend::VmId,
    admitted: &'a super::AdmittedPlan,
    emitter: Option<&'a crate::audit::emitter::AuditEmitter>,
    err: anyhow::Error,
) -> super::rollback::UndoLaunch<'a> {
    super::rollback::UndoLaunch {
        backend,
        vm_id,
        admitted,
        emitter,
        stage: "workload-contained",
        reason: CONTAINMENT_REASON,
        err,
    }
}

/// Stop a warm child claimed under an admission the ledger no longer honours,
/// before the caller can take custody of it.
pub(super) fn stop_claimed(
    backend: &mvm_runtime::AnyBackend,
    owned: mvm_runtime::backend::OwnedWarmClaim,
    error: anyhow::Error,
) -> anyhow::Error {
    let (id, _lifecycle) = owned.into_parts();
    match backend.stop(&id) {
        Ok(_) => error,
        Err(stop) => super::start::CliStartFailure::UncertainStop(anyhow::Error::new(
            super::rollback::UndoLaunchFailure::undone(
                error,
                stop.context("stopping the contained warm child failed"),
                CONTAINMENT_REASON,
            ),
        ))
        .into(),
    }
}

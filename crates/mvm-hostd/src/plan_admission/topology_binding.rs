//! The admission check that holds a plan to the topology admitted for its
//! tenant.
//!
//! It runs once, on the shared tail of admission, after the signature, the
//! content address and the validity window, and before the nonce is spent, so
//! a refused plan keeps its replay allowance and can be presented again. Every
//! refusal is written to the tenant's chain as `plan.admission_refused` with
//! the stage below.

use std::path::Path;

use anyhow::{Context, Result};
use mvm_contract::plan::topology::{TopologyBinding, Unit, check_topology_binding};
use mvm_core::plan::ExecutionPlan;

use crate::audit::emitter::AuditEmitter;

/// The `stage` label a refusal carries.
pub const TOPOLOGY_BINDING_STAGE: &str = "topology_binding";

/// Bind a plan this host synthesized, and has not yet signed, to the topology
/// admitted for its tenant, naming the plan's own workload as its unit.
///
/// With no topology admitted the plan is left exactly as synthesis built it.
/// Whether the plan fits the unit it names is not decided here: the admission
/// check after signing does that, and audits a refusal. Never call this on a
/// plan that arrived signed.
pub(super) fn bind_synthesized_plan(plan: &mut ExecutionPlan, host_signer_keys_dir: Option<&Path>) {
    // An unresolvable home or an unreadable record leaves the plan unbound;
    // the admission check reads the same state and refuses on the same error.
    let Ok(home) = mvm_core::config::mvm_home_strict() else {
        return;
    };
    bind_synthesized_plan_at(&home, plan, host_signer_keys_dir);
}

/// [`bind_synthesized_plan`] under an explicit `home`.
pub(crate) fn bind_synthesized_plan_at(
    home: &Path,
    plan: &mut ExecutionPlan,
    host_signer_keys_dir: Option<&Path>,
) {
    let Ok(Some(admitted)) =
        crate::topology_admission::last_admitted_topology(home, &plan.tenant, host_signer_keys_dir)
    else {
        return;
    };
    plan.topology = Some(TopologyBinding {
        topology: admitted.digest(),
        unit: plan.workload.clone(),
    });
    plan.plan_id = mvm_core::plan::compute_plan_id(plan);
}

/// Check `plan` against the topology admitted for its tenant under the
/// resolved mvm home, and return the unit it boots, if it is bound.
pub(super) fn admit_topology_binding(
    plan: &ExecutionPlan,
    host_signer_keys_dir: Option<&Path>,
) -> Result<Option<Unit>> {
    let home = mvm_core::config::mvm_home_strict()?;
    admit_topology_binding_at(&home, plan, host_signer_keys_dir)
}

/// [`admit_topology_binding`] under an explicit `home`.
///
/// # Errors
///
/// A [`mvm_contract::plan::topology::TopologyBindingRefusal`] as the root
/// cause for a mismatch, or the error that kept the admitted topology from
/// being read. Both are audited; if the audit write fails too, the refusal
/// stands and the error says so.
pub(crate) fn admit_topology_binding_at(
    home: &Path,
    plan: &ExecutionPlan,
    host_signer_keys_dir: Option<&Path>,
) -> Result<Option<Unit>> {
    match decide(home, plan, host_signer_keys_dir) {
        Ok(unit) => Ok(unit),
        Err(refusal) => Err(audit_refusal(
            home,
            plan,
            host_signer_keys_dir,
            AuditedRefusal::TOPOLOGY_BINDING,
            refusal,
        )),
    }
}

fn decide(
    home: &Path,
    plan: &ExecutionPlan,
    host_signer_keys_dir: Option<&Path>,
) -> Result<Option<Unit>> {
    let admitted =
        crate::topology_admission::last_admitted_topology(home, &plan.tenant, host_signer_keys_dir)
            .context("reading the topology admitted for the plan's tenant")?;
    Ok(check_topology_binding(plan, admitted.as_ref())?.cloned())
}

/// The fixed text of a refusal by the topology checks, a topology admission's
/// or a launch's, for a record outside the plan's chain: its stage and fixed
/// reason, never the detail. `None` for any other error.
#[must_use]
pub fn topology_refusal_reason(err: &anyhow::Error) -> Option<String> {
    if let Some(refused) = err.downcast_ref::<crate::topology_admission::TopologyRefused>() {
        return Some(format!(
            "topology admission refused at {}: {}",
            refused.stage.as_str(),
            refused.reason
        ));
    }
    if let Some(audited) = err.downcast_ref::<TopologyRefusalAudited>() {
        return Some(audited.0.to_string());
    }
    super::containment_recheck::reason_in(err).map(str::to_string)
}

/// Context on a refusal this check, or the core placement check after it, has
/// already written to the chain. A caller that audits admission failures
/// itself skips an error carrying it, so each refusal is recorded once. A
/// refusal whose entry could not be written does not carry it, and is left for
/// that caller to record.
#[derive(Debug)]
pub(crate) struct TopologyRefusalAudited(&'static str);

impl std::fmt::Display for TopologyRefusalAudited {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// Which check refused, as its chain stage and its headline.
#[derive(Debug, Clone, Copy)]
pub(super) struct AuditedRefusal {
    stage: &'static str,
    headline: &'static str,
}

impl AuditedRefusal {
    pub(super) const TOPOLOGY_BINDING: Self = Self {
        stage: TOPOLOGY_BINDING_STAGE,
        headline: "plan refused: it does not match the admitted topology",
    };
    pub(super) const CORE_PLACEMENT: Self = Self {
        stage: CORE_PLACEMENT_STAGE,
        headline: "plan refused: it cannot be placed on this host's cores",
    };
    pub(super) const LIVENESS_OWNER: Self = Self {
        stage: LIVENESS_OWNER_STAGE,
        headline: "plan refused: nothing on this launch holds its unit's liveness deadline",
    };
}

/// The `stage` label a core placement refusal carries.
pub const CORE_PLACEMENT_STAGE: &str = "core_placement";

/// The `stage` label a liveness owner refusal carries.
pub const LIVENESS_OWNER_STAGE: &str = "liveness_owner";

use super::containment_recheck::AuditedReason;

pub(super) fn audit_refusal(
    home: &Path,
    plan: &ExecutionPlan,
    host_signer_keys_dir: Option<&Path>,
    check: AuditedRefusal,
    refusal: anyhow::Error,
) -> anyhow::Error {
    // The chain gets the fixed headline, and the fixed reason the refusal
    // carries if any; the refusal itself, which can carry record paths and
    // verification text, goes to the caller only.
    let reason = super::containment_recheck::reason_in(&refusal).map_or_else(
        || check.headline.to_string(),
        |reason| format!("{}: {reason}", check.headline),
    );
    match emit(home, plan, host_signer_keys_dir, check.stage, &reason) {
        Ok(()) => refusal.context(TopologyRefusalAudited(check.headline)),
        Err(e) => refusal
            .context(AuditedReason::new(check.headline))
            .context(format!(
                "the refusal could not be written to the audit chain: {e:#}"
            )),
    }
}

fn emit(
    home: &Path,
    plan: &ExecutionPlan,
    host_signer_keys_dir: Option<&Path>,
    stage: &str,
    reason: &str,
) -> Result<()> {
    let signer = match host_signer_keys_dir {
        Some(dir) => crate::audit::host_keypair::load_or_init_at(dir)?,
        None => crate::audit::host_keypair::load_or_init()?,
    };
    AuditEmitter::with_dir(signer.signing, &home.join("audit"))?.emit_refused(plan, stage, reason)
}

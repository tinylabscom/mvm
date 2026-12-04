//! Journal readiness when no serving native endpoint will probe the journal.

use anyhow::{Context, Result};
use mvm_contract::protocol::vm_backend::BackendKind;
use mvm_core::vm_backend::VmStartConfig;

use super::super::AdmittedPlan;

/// Only a native runner's endpoint decision guarantees a serving audit probe.
fn endpoint_probes_journal(
    backend: BackendKind,
    plan: &mvm_core::plan::ExecutionPlan,
    config: &VmStartConfig,
) -> bool {
    match backend {
        BackendKind::Wasm | BackendKind::WebLinux | BackendKind::Mock => false,
        BackendKind::Firecracker
        | BackendKind::Libkrun
        | BackendKind::Qemu
        | BackendKind::Hvf
        | BackendKind::AppleContainer => mvm_runtime::workload_runner::claim::needs_endpoint(
            &plan.secrets,
            &config.network_policy,
            &plan.ingress,
        ),
    }
}

/// Append a plan-bound journal readiness witness only when the serving endpoint
/// will not probe the same journal itself.
pub(super) fn require_no_endpoint_journal(
    admitted: &AdmittedPlan,
    config: &VmStartConfig,
    backend: BackendKind,
    emitter: Option<&crate::audit::emitter::AuditEmitter>,
) -> Result<()> {
    if (admitted.variant != mvm_core::plan::Variant::Prod
        && admitted.plan().runtime_identity.is_none())
        || endpoint_probes_journal(backend, admitted.plan(), config)
    {
        return Ok(());
    }
    let emitter = emitter.context("required no-endpoint journal readiness has no audit emitter")?;
    emitter
        .emit_required_durable(
            admitted.plan(),
            "audit.journal.ready",
            [(
                "execution_epoch".to_string(),
                admitted.plan().execution_epoch.to_string(),
            )],
        )
        .context("required no-endpoint journal readiness append failed")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_backend_cannot_borrow_the_native_endpoint_audit_probe() {
        let plan = mvm_core::plan::test_support::PlanFixture::new().build();
        let config = VmStartConfig {
            network_policy: mvm_core::policy::network_policy::NetworkPolicy::allow_list(vec![
                mvm_core::policy::network_policy::HostPort::new("example.com", 443),
            ]),
            ..Default::default()
        };
        assert!(endpoint_probes_journal(BackendKind::Hvf, &plan, &config));
        assert!(!endpoint_probes_journal(BackendKind::Mock, &plan, &config));
        assert!(!endpoint_probes_journal(BackendKind::Wasm, &plan, &config));
        assert!(!endpoint_probes_journal(
            BackendKind::WebLinux,
            &plan,
            &config
        ));
    }
}

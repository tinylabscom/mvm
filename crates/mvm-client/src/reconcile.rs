//! Registry/runtime convergence pass behind `mvmctl reconcile`.

pub use mvm_runtime::vm::reconcile::ConvergeReport;
use mvm_runtime::vm::reconcile::{self, ConvergeOpts};

/// Heal registry/runtime drift and seal the sessions of dead machines, or with
/// `dry_run` only report the drift.
pub fn converge(dry_run: bool) -> ConvergeReport {
    reconcile::converge(&ConvergeOpts {
        dry_run,
        on_vmm_gone: Some(crate::launch::seal_exited_vmm_session),
    })
}

/// The pass a command that may boot runs: a persistent machine whose VMM died
/// keeps its state, so no launch reads the audit chain for it.
pub fn converge_before_launch() -> ConvergeReport {
    reconcile::converge(&ConvergeOpts {
        dry_run: false,
        on_vmm_gone: Some(crate::launch::defer_exited_vmm_session),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mvm_core::util::test_env::TestEnv;

    #[test]
    fn an_empty_registry_converges_clean() {
        let temp = tempfile::tempdir().unwrap();
        let mut env = TestEnv::new();
        env.isolate_mvm_home(temp.path());
        assert!(converge(true).is_clean());
    }
}

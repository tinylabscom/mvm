#![cfg(test)]

use super::containment_recheck::still_admitted;
use super::test_support::*;
use mvm_contract::protocol::mailbox::ExecutionEpoch;
use mvm_core::host_interface::workload::WorkloadChange;

fn plan(name: &str) -> mvm_core::plan::ExecutionPlan {
    mvm_core::plan::test_support::PlanFixture::new()
        .workload(name)
        .build()
}

fn commit(home: &std::path::Path, change: &WorkloadChange) {
    let store = crate::policy_generation::workload_store::OwnedWorkloadStore::open(home).unwrap();
    store.commit(change).unwrap();
}

#[test]
fn a_current_workload_is_still_admitted() {
    let (_env, _home) = host_with_ceiling(Default::default());
    still_admitted(&plan("recheck-current"), None).unwrap();
}

#[test]
fn a_quarantined_workload_is_refused() {
    let (_env, home) = host_with_ceiling(Default::default());
    let p = plan("recheck-quarantined");
    commit(
        home.path(),
        &WorkloadChange::Quarantine {
            workload: p.workload.0.clone(),
        },
    );
    let err = still_admitted(&p, None).unwrap_err();
    // Audited as the fixed reason, however much context is added above it.
    let err = err.context("backend start after signed-plan admission");
    assert_eq!(
        super::containment_recheck::audited_reason(&err),
        super::containment_recheck::CONTAINMENT_REASON
    );
    assert!(format!("{err:#}").contains("no longer admits"), "{err:#}");
}

#[test]
fn a_stale_epoch_is_refused() {
    let (_env, home) = host_with_ceiling(Default::default());
    let p = plan("recheck-stale");
    commit(
        home.path(),
        &WorkloadChange::Replace {
            workload: p.workload.0.clone(),
            from_epoch: ExecutionEpoch::new(p.execution_epoch).unwrap(),
        },
    );
    assert!(still_admitted(&p, None).is_err());
}

/// Every failure type on the launch, recheck, fork, warm-claim and
/// CLI-transient paths audits a fixed reason, and one that names none audits
/// the generic constant: never the chain, whatever wraps it.
#[test]
fn every_launch_failure_audits_a_fixed_reason_or_the_generic_constant() {
    use super::containment_recheck::{AuditedReason, LAUNCH_FAILED, audited_reason};
    use super::rollback::UndoLaunchFailure;
    use super::start::CliStartFailure;
    use mvm_runtime::checkpoint::ForkStopUncertain;
    const R: &str = "a fixed reason";
    let secret = || anyhow::anyhow!("reading /secret/path failed");
    let fixed = || secret().context(AuditedReason(R));
    /// A wrapper added later that names no reason and hides its source.
    #[derive(Debug, thiserror::Error)]
    #[error("new wrapper: {0:#}")]
    struct NewWrapper(anyhow::Error);
    let cases: Vec<(&str, anyhow::Error, &str)> = vec![
        ("plain", secret(), LAUNCH_FAILED),
        ("context", fixed(), R),
        ("context under context", fixed().context("outer"), R),
        (
            "contained",
            CliStartFailure::Contained {
                reason: R,
                error: secret(),
            }
            .into(),
            R,
        ),
        ("unrecorded", CliStartFailure::Unrecorded(fixed()).into(), R),
        (
            "unrecorded, none",
            CliStartFailure::Unrecorded(secret()).into(),
            LAUNCH_FAILED,
        ),
        (
            "recorded, none",
            CliStartFailure::Recorded(secret()).into(),
            LAUNCH_FAILED,
        ),
        (
            "state not owned",
            CliStartFailure::StateNotOwned(fixed()).into(),
            R,
        ),
        (
            "uncertain stop",
            CliStartFailure::UncertainStop(anyhow::Error::new(UndoLaunchFailure::undone(
                secret(),
                secret(),
                R,
            )))
            .into(),
            R,
        ),
        (
            "undo, reason from its primary",
            anyhow::Error::new(UndoLaunchFailure::unconfirmed(fixed(), secret())),
            R,
        ),
        (
            "undo, none",
            anyhow::Error::new(UndoLaunchFailure::unconfirmed(secret(), secret())),
            LAUNCH_FAILED,
        ),
        (
            "fork stop",
            anyhow::Error::new(ForkStopUncertain {
                name: "child".into(),
                primary: secret(),
                stop: secret(),
                reason: Some(R),
            }),
            R,
        ),
        (
            "fork stop, none",
            anyhow::Error::new(ForkStopUncertain {
                name: "child".into(),
                primary: fixed(),
                stop: secret(),
                reason: None,
            }),
            LAUNCH_FAILED,
        ),
        (
            "a new wrapper",
            anyhow::Error::new(NewWrapper(fixed())),
            LAUNCH_FAILED,
        ),
    ];
    for (what, error, want) in cases {
        let audited = audited_reason(&error);
        assert_eq!(audited, want, "{what}");
        assert!(!audited.contains("/secret"), "{what}");
    }
}

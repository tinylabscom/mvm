//! A paused machine runs again only while the workload ledger admits it.

use mvm_contract::protocol::mailbox::ExecutionEpoch;
use mvm_core::host_interface::workload::WorkloadChange;
use mvm_hostd::policy_generation::workload_store::OwnedWorkloadStore;

use super::resume::resume_under_ledger;
use super::seal_gate_tests::{Host, is_paused, machine};
use super::*;

fn commit(change: WorkloadChange) {
    OwnedWorkloadStore::open(std::path::Path::new(&mvm_core::config::mvm_home()))
        .unwrap()
        .commit(&change)
        .unwrap();
}

fn quarantine(name: &str) {
    commit(WorkloadChange::Quarantine {
        workload: name.into(),
    });
}

async fn paused(be: &LocalBackend, name: &str) -> MachineId {
    let id = machine(name, None);
    be.pause_machine(&id, PauseOpts::default())
        .await
        .expect("pause");
    id
}

#[tokio::test]
async fn a_quarantined_machine_is_not_resumed() {
    let _host = Host::new();
    let be = LocalBackend::with_hypervisor("mock");
    let id = paused(&be, "contained").await;
    quarantine("contained");
    for warm in [false, true] {
        let opts = ResumeOpts { warm };
        let err = be.resume_machine(&id, opts).await.expect_err("refused");
        assert!(err.to_string().contains("quarantined"), "{err}");
    }
    assert!(is_paused("contained"));
}

#[tokio::test]
async fn a_machine_replaced_since_it_paused_is_not_resumed() {
    let _host = Host::new();
    let be = LocalBackend::with_hypervisor("mock");
    let id = paused(&be, "replaced").await;
    let plan = mvm_core::plan::test_support::PlanFixture::new()
        .workload("replaced")
        .build();
    mvm_hostd::audit::plan_persist::write_plan("replaced", &plan).unwrap();
    commit(WorkloadChange::Replace {
        workload: "replaced".into(),
        from_epoch: ExecutionEpoch::FIRST,
    });
    let err = be
        .resume_machine(&id, ResumeOpts::default())
        .await
        .expect_err("the paused epoch is dead");
    assert!(err.to_string().contains("epoch"), "{err}");
    assert!(is_paused("replaced"));
}

#[test]
fn a_machine_quarantined_while_it_resumes_is_stopped() {
    let _host = Host::new();
    machine("raced", None);
    let stopped = std::cell::Cell::new(false);
    let err = resume_under_ledger(
        "raced",
        None,
        |touched| {
            touched.set(true);
            quarantine("raced");
            Ok(ResumeOutcome::default())
        },
        || {
            stopped.set(true);
            Ok(())
        },
    )
    .expect_err("the recheck refuses");
    assert!(err.to_string().contains("quarantined"), "{err}");
    assert!(stopped.get() && is_paused("raced"));
}

#[test]
fn a_resume_that_failed_before_reaching_the_guest_stops_nothing() {
    let _host = Host::new();
    machine("untouched", None);
    let stopped = std::cell::Cell::new(false);
    let err = resume_under_ledger(
        "untouched",
        None,
        |_touched| {
            quarantine("untouched");
            Err(backend_err("nothing was restored"))
        },
        || {
            stopped.set(true);
            Ok(())
        },
    )
    .expect_err("the resume failed");
    assert!(err.to_string().contains("nothing was restored"), "{err}");
    assert!(
        !stopped.get(),
        "a machine the resume never reached is left alone"
    );
}

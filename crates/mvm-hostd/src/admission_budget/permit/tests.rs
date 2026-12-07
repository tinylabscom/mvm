use super::*;

fn budget() -> HostBudget {
    HostBudget {
        max_total_memory_mib: Some(512),
        max_total_cpu_millicores: None,
    }
}

fn charge() -> MachineCharge {
    MachineCharge {
        memory_mib: 512,
        cpu_millicores: 0,
    }
}

#[test]
fn concurrent_final_slot_is_reserved_once() {
    let home = tempfile::tempdir().unwrap();
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let attempts: Vec<_> = ["first", "second"]
            .into_iter()
            .map(|name| {
                let barrier = &barrier;
                let home = home.path();
                scope.spawn(move || {
                    barrier.wait();
                    HostBudgetPermit::reserve_at(home, &budget(), name, charge())
                })
            })
            .collect();
        let results: Vec<_> = attempts.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    });
}

#[test]
fn a_pre_effect_failure_releases_but_coordinator_crash_retains() {
    let home = tempfile::tempdir().unwrap();
    drop(HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap());
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).unwrap();
    permit.bind_coordinator(&"a".repeat(64)).unwrap();
    drop(permit);
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "third", charge()).is_err());
}

#[test]
fn dispatch_without_charge_survives_owner_drop() {
    let home = tempfile::tempdir().unwrap();
    let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
    plan.image.name = "first".into();
    plan.resources.mem_mib = 512;
    plan.grants = None;
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    permit.bind_plan(&plan).unwrap();
    permit.mark_dispatching(&plan).unwrap();
    assert!(permit.mark_dispatching(&plan).is_err());
    drop(permit);
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_err());
}

#[test]
fn invalid_ledger_refuses_instead_of_resetting_capacity() {
    let home = tempfile::tempdir().unwrap();
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    permit.bind_coordinator(&"a".repeat(64)).unwrap();
    let path = home.path().join("admission-budget/reservations.json");
    std::fs::write(path, b"bad").unwrap();
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_err());
}

#[test]
fn wrong_plan_or_coordinator_cannot_rebind_a_hold() {
    let home = tempfile::tempdir().unwrap();
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    permit.bind_coordinator(&"a".repeat(64)).unwrap();
    assert!(permit.bind_coordinator(&"b".repeat(64)).is_err());
    let plan = mvm_core::plan::test_support::PlanFixture::new().build();
    assert!(permit.bind_plan(&plan).is_err());
}

fn plan(name: &str) -> ExecutionPlan {
    let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
    plan.workload.0 = name.into();
    plan.resources.mem_mib = 512;
    plan.grants = None;
    plan
}

#[test]
fn legacy_live_charge_and_pending_hold_share_one_total() {
    let home = tempfile::tempdir().unwrap();
    super::super::record_charge_at(home.path(), "legacy", charge()).unwrap();
    let directory = mvm_core::config::vm_state_dir_at(home.path(), "legacy");
    atomic_io::write_private(
        &directory.join("hvf.pid"),
        platform::current_owner().unwrap().as_bytes(),
    )
    .unwrap();
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "new", charge()).is_err());
}

/// What a neighbour machine leaves in its state dir for these tests.
struct Neighbour<'a> {
    record: Option<&'a [u8]>,
    marker: Option<&'a [u8]>,
    plan: bool,
}

fn neighbour(home: &Path, name: &str, evidence: Neighbour<'_>) {
    let directory = mvm_core::config::vm_state_dir_at(home, name);
    mvm_core::config::create_private_dir(&directory).unwrap();
    if let Some(record) = evidence.record {
        atomic_io::write_private(&directory.join(super::super::CHARGE_FILE), record).unwrap();
    }
    if let Some(marker) = evidence.marker {
        atomic_io::write_private(&directory.join("hvf.pid"), marker).unwrap();
    }
    if evidence.plan {
        atomic_io::write_private(
            &directory.join(super::super::PLAN_FILE),
            signed_plan_json(name).as_bytes(),
        )
        .unwrap();
    }
}

/// `plan.json` as the launch path stashes it: the signed envelope.
fn signed_plan_json(name: &str) -> String {
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    serde_json::to_string(&mvm_core::plan::sign_plan(&plan(name), &key, "test-host")).unwrap()
}

fn live_marker() -> Vec<u8> {
    platform::current_owner().unwrap().into_bytes()
}

/// A start-time marker naming a process that has exited.
fn dead_marker() -> Vec<u8> {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let identity =
        mvm_vmm::host::network_endpoint_spawn::EndpointPid::of_child(child.id()).render();
    child.kill().unwrap();
    child.wait().unwrap();
    identity.into_bytes()
}

/// A live handoff: the claimed child's `hvf.pid` is a link to the marker of
/// the standby parent whose VMM it took over. The parent's dir keeps that
/// marker and no charge evidence; the child carries the record and plan.
///
/// The names are the caller's: warnings are once per process, so a test that
/// asserts silence must not share a machine name with any other test.
fn handed_off(home: &Path, parent_marker: &[u8], parent: &str, child: &str) {
    neighbour(
        home,
        parent,
        Neighbour {
            record: None,
            marker: Some(parent_marker),
            plan: false,
        },
    );
    linked_child(
        home,
        child,
        &mvm_core::config::vm_state_dir_at(home, parent).join("hvf.pid"),
    );
}

/// A charged child whose `hvf.pid` is a link to `target`.
fn linked_child(home: &Path, child: &str, target: &Path) {
    let record = serde_json::to_vec(&charge()).unwrap();
    neighbour(
        home,
        child,
        Neighbour {
            record: Some(&record),
            marker: None,
            plan: true,
        },
    );
    std::os::unix::fs::symlink(
        target,
        mvm_core::config::vm_state_dir_at(home, child).join("hvf.pid"),
    )
    .unwrap();
}

#[test]
fn a_live_handoff_child_is_counted_once_through_its_linked_marker() {
    let home = tempfile::tempdir().unwrap();
    handed_off(
        home.path(),
        &live_marker(),
        "standby-parent",
        "claimed-child",
    );
    assert!(neighbour_is_counted(home.path()));
}

#[test]
fn a_dead_handoff_child_is_not_counted() {
    let home = tempfile::tempdir().unwrap();
    handed_off(
        home.path(),
        &dead_marker(),
        "standby-parent",
        "claimed-child",
    );
    assert!(!neighbour_is_counted(home.path()));
}

/// A spent hold for "first" and an empty state dir for the child that takes over.
fn spent_hold_and_child(home: &Path, child: &str) -> HostBudgetPermit {
    let permit = HostBudgetPermit::reserve_at(home, &budget(), "first", charge()).unwrap();
    let plan = plan("first");
    permit.bind_plan(&plan).unwrap();
    permit.mark_dispatching(&plan).unwrap();
    neighbour(
        home,
        child,
        Neighbour {
            record: None,
            marker: None,
            plan: false,
        },
    );
    permit
}

fn link_marker(home: &Path, child: &str, target: &Path) {
    std::os::unix::fs::symlink(
        target,
        mvm_core::config::vm_state_dir_at(home, child).join("hvf.pid"),
    )
    .unwrap();
}

#[test]
fn a_claimed_childs_start_is_recorded_through_its_linked_marker() {
    let home = tempfile::tempdir().unwrap();
    let mut parent = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let identity =
        mvm_vmm::host::network_endpoint_spawn::EndpointPid::of_child(parent.id()).render();
    neighbour(
        home.path(),
        "standby-parent",
        Neighbour {
            record: None,
            marker: Some(identity.as_bytes()),
            plan: false,
        },
    );
    let permit = spent_hold_and_child(home.path(), "claimed-child");
    link_marker(
        home.path(),
        "claimed-child",
        &mvm_core::config::vm_state_dir_at(home.path(), "standby-parent").join("hvf.pid"),
    );

    let recorded = permit.record_started("claimed-child");
    drop(permit);
    let while_running = HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge());
    parent.kill().unwrap();
    parent.wait().unwrap();

    recorded.expect("the claimed child's start is recorded");
    assert!(while_running.is_err(), "the running VMM stays counted");
    HostBudgetPermit::reserve_at(home.path(), &budget(), "third", charge())
        .expect("the hold is retired once that VMM exits");
}

type LinkTarget = fn(&Path) -> std::path::PathBuf;

/// Only a handoff's own shape is followed: the same marker name in a sibling
/// state dir, itself a regular file.
#[test]
fn a_marker_link_of_any_other_shape_is_not_taken_as_identity() {
    let cases: [(&str, LinkTarget); 4] = [
        ("outside the machines dir", |home| home.join("hvf.pid")),
        ("another marker name", |home| {
            mvm_core::config::vm_state_dir_at(home, "other").join("qemu.pid")
        }),
        ("through a parent component", |home| {
            mvm_core::config::vm_state_dir_at(home, "other").join("../other/hvf.pid")
        }),
        ("a second link", |home| {
            let hop = mvm_core::config::vm_state_dir_at(home, "hop");
            mvm_core::config::create_private_dir(&hop).unwrap();
            std::os::unix::fs::symlink(
                mvm_core::config::vm_state_dir_at(home, "other").join("hvf.pid"),
                hop.join("hvf.pid"),
            )
            .unwrap();
            hop.join("hvf.pid")
        }),
    ];
    for (how, target) in cases {
        let home = tempfile::tempdir().unwrap();
        let permit = spent_hold_and_child(home.path(), "claimed-child");
        let other = mvm_core::config::vm_state_dir_at(home.path(), "other");
        mvm_core::config::create_private_dir(&other).unwrap();
        for path in [
            other.join("hvf.pid"),
            other.join("qemu.pid"),
            home.path().join("hvf.pid"),
        ] {
            atomic_io::write_private(&path, &live_marker()).unwrap();
        }
        let target = target(home.path());
        link_marker(home.path(), "claimed-child", &target);

        assert!(permit.record_started("claimed-child").is_err(), "{how}");
        drop(permit);
        assert!(
            HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_err(),
            "{how}: the hold stays counted"
        );
    }
}

/// Admission runs under the ledger lock, so evaluating it must never block.
fn neighbour_is_counted_promptly(home: &Path) -> bool {
    let home = home.to_owned();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(neighbour_is_counted(&home)));
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("a linked marker must never block admission")
}

#[test]
fn a_marker_linked_to_a_fifo_neither_blocks_admission_nor_frees_its_capacity() {
    let home = tempfile::tempdir().unwrap();
    let fifo = home.path().join("fifo");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid NUL-terminated path and a plain mode.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    linked_child(home.path(), "linked-to-a-fifo", &fifo);
    assert!(neighbour_is_counted_promptly(home.path()));
}

#[test]
fn a_marker_linked_to_an_oversize_file_keeps_its_machine_counted() {
    let home = tempfile::tempdir().unwrap();
    let huge = home.path().join("huge");
    std::fs::write(&huge, vec![b' '; 1 << 20]).unwrap();
    linked_child(home.path(), "linked-to-a-huge-file", &huge);
    assert!(neighbour_is_counted_promptly(home.path()));
}

#[test]
fn a_stray_file_beside_the_machine_dirs_does_not_refuse_a_boot() {
    let home = tempfile::tempdir().unwrap();
    let vms = mvm_core::config::vms_dir_at(home.path());
    mvm_core::config::create_private_dir(&vms).unwrap();
    std::fs::write(vms.join(".DS_Store"), b"finder").unwrap();
    assert!(!neighbour_is_counted(home.path()));
}

#[test]
fn an_absurd_charge_is_refused_by_headroom_not_by_overflow() {
    let home = tempfile::tempdir().unwrap();
    let held = HostBudgetPermit::reserve_at(home.path(), &budget(), "held", charge()).unwrap();
    let plan = plan("held");
    held.bind_plan(&plan).unwrap();
    held.mark_dispatching(&plan).unwrap();
    let record = serde_json::to_vec(&MachineCharge {
        memory_mib: u64::MAX,
        cpu_millicores: u32::MAX,
    })
    .unwrap();
    let marker = live_marker();
    neighbour(
        home.path(),
        "absurd",
        Neighbour {
            record: Some(&record),
            marker: Some(&marker),
            plan: false,
        },
    );
    let error = HostBudgetPermit::reserve_at(home.path(), &wider(), "next", charge())
        .expect_err("a live machine claiming the whole host leaves no headroom");
    assert!(
        format!("{error:#}").contains("budget"),
        "the refusal is the headroom, not an accounting failure: {error:#}"
    );
}

fn wider() -> HostBudget {
    HostBudget {
        max_total_memory_mib: Some(1024),
        ..budget()
    }
}

/// Whether the neighbour is counted: a 512 MiB boot fits a 1024 MiB host
/// either way, and fits a 512 MiB host only when the neighbour is not counted.
/// Neither answer may be a refusal that has nothing to do with headroom.
fn neighbour_is_counted(home: &Path) -> bool {
    HostBudgetPermit::reserve_at(home, &wider(), "unrelated", charge())
        .expect("one neighbour's evidence must never refuse an unrelated boot that fits");
    match HostBudgetPermit::reserve_at(home, &budget(), "second", charge()) {
        Ok(_) => false,
        Err(error) => {
            assert!(
                format!("{error:#}").contains("budget"),
                "only the headroom may refuse: {error:#}"
            );
            true
        }
    }
}

#[test]
fn an_unreadable_charge_record_falls_back_to_the_machines_plan() {
    for record in [&b"bad"[..], b""] {
        let home = tempfile::tempdir().unwrap();
        let marker = live_marker();
        neighbour(
            home.path(),
            "torn",
            Neighbour {
                record: Some(record),
                marker: Some(&marker),
                plan: true,
            },
        );
        assert!(
            neighbour_is_counted(home.path()),
            "a live machine whose plan names its charge stays counted"
        );
    }
}

#[test]
fn an_unreadable_charge_record_with_no_plan_hides_only_that_machine() {
    for record in [&b"bad"[..], b""] {
        let home = tempfile::tempdir().unwrap();
        let marker = live_marker();
        neighbour(
            home.path(),
            "torn",
            Neighbour {
                record: Some(record),
                marker: Some(&marker),
                plan: false,
            },
        );
        assert!(!neighbour_is_counted(home.path()));
    }
}

#[test]
fn a_live_machine_with_no_charge_record_is_counted_from_its_plan() {
    let home = tempfile::tempdir().unwrap();
    let marker = live_marker();
    neighbour(
        home.path(),
        "booting",
        Neighbour {
            record: None,
            marker: Some(&marker),
            plan: true,
        },
    );
    assert!(neighbour_is_counted(home.path()));
}

#[test]
fn a_live_machine_with_no_charge_evidence_hides_only_that_machine() {
    let home = tempfile::tempdir().unwrap();
    let marker = live_marker();
    neighbour(
        home.path(),
        "unknown",
        Neighbour {
            record: None,
            marker: Some(&marker),
            plan: false,
        },
    );
    assert!(!neighbour_is_counted(home.path()));
}

#[test]
fn a_charge_record_with_no_pid_marker_is_not_a_live_machine() {
    let home = tempfile::tempdir().unwrap();
    let record = serde_json::to_vec(&charge()).unwrap();
    neighbour(
        home.path(),
        "stopped",
        Neighbour {
            record: Some(&record),
            marker: None,
            plan: true,
        },
    );
    assert!(!neighbour_is_counted(home.path()));
}

#[test]
fn unreadable_pid_evidence_keeps_the_machine_counted() {
    let home = tempfile::tempdir().unwrap();
    let record = serde_json::to_vec(&charge()).unwrap();
    neighbour(
        home.path(),
        "unprovable",
        Neighbour {
            record: Some(&record),
            marker: Some(b"2147483647 corrupt"),
            plan: false,
        },
    );
    assert!(neighbour_is_counted(home.path()));
}

#[test]
fn a_held_machine_with_a_torn_charge_record_is_counted_once_through_its_hold() {
    let home = tempfile::tempdir().unwrap();
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "held", charge()).unwrap();
    let plan = plan("held");
    permit.bind_plan(&plan).unwrap();
    permit.mark_dispatching(&plan).unwrap();
    let marker = live_marker();
    neighbour(
        home.path(),
        "held",
        Neighbour {
            record: Some(b"bad"),
            marker: Some(&marker),
            plan: true,
        },
    );
    assert!(neighbour_is_counted(home.path()));
    let roomier = HostBudget {
        max_total_memory_mib: Some(1536),
        ..budget()
    };
    let _unrelated =
        HostBudgetPermit::reserve_at(home.path(), &wider(), "unrelated", charge()).unwrap();
    assert!(
        HostBudgetPermit::reserve_at(home.path(), &roomier, "third", charge()).is_ok(),
        "the hold and its torn record are one machine, not two"
    );
}

/// A launcher that stops the VMM it spawned settles the hold while that child
/// is still its own to reap: exited, but answering signal zero.
#[test]
fn a_failed_launch_settled_before_its_own_exited_child_is_reaped_releases_the_hold() {
    for recorded_start in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let running = mvm_vmm::host::network_endpoint_spawn::EndpointPid::of_child(child.id());
        let marker = if recorded_start {
            running.render()
        } else {
            child.id().to_string()
        };
        let permit =
            HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
        let plan = plan("first");
        permit.bind_plan(&plan).unwrap();
        permit.mark_dispatching(&plan).unwrap();
        let directory = mvm_core::config::vm_state_dir_at(home.path(), "first");
        mvm_core::config::create_private_dir(&directory).unwrap();
        atomic_io::write_private(&directory.join("hvf.pid"), marker.as_bytes()).unwrap();

        child.kill().unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while mvm_vmm::host::process_liveness::pid_is_alive(pid) {
            assert!(
                std::time::Instant::now() < deadline,
                "the child never exited"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        permit.settle_failed_launch("first").unwrap();
        drop(permit);

        let next = HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge());
        child
            .wait()
            .expect("the settle leaves the exit status to the owner");
        next.unwrap_or_else(|error| panic!("start recorded {recorded_start}: {error:#}"));
    }
}

#[test]
fn a_failed_launch_settled_while_its_child_runs_keeps_the_hold() {
    let home = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    let plan = plan("first");
    permit.bind_plan(&plan).unwrap();
    permit.mark_dispatching(&plan).unwrap();
    let directory = mvm_core::config::vm_state_dir_at(home.path(), "first");
    mvm_core::config::create_private_dir(&directory).unwrap();
    atomic_io::write_private(
        &directory.join("hvf.pid"),
        child.id().to_string().as_bytes(),
    )
    .unwrap();
    permit.settle_failed_launch("first").unwrap();
    drop(permit);
    let next = HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge());
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(next.is_err(), "a running child stays counted");
}

#[test]
fn retiring_a_dead_machine_with_a_torn_charge_record_does_not_refuse_the_next_boot() {
    let home = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let identity =
        mvm_vmm::host::network_endpoint_spawn::EndpointPid::of_child(child.id()).render();
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    let plan = plan("first");
    permit.bind_plan(&plan).unwrap();
    permit.mark_dispatching(&plan).unwrap();
    let directory = mvm_core::config::vm_state_dir_at(home.path(), "first");
    mvm_core::config::create_private_dir(&directory).unwrap();
    atomic_io::write_private(&directory.join("hvf.pid"), identity.as_bytes()).unwrap();
    permit.record_started("first").unwrap();
    drop(permit);
    child.kill().unwrap();
    child.wait().unwrap();
    std::fs::write(directory.join(super::super::CHARGE_FILE), b"").unwrap();
    assert!(
        HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_ok(),
        "a dead machine's unreadable record must not stand between the host and its next boot"
    );
}

#[test]
fn committed_charge_is_counted_once_and_exact_death_releases_ordinary_capacity() {
    let home = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let identity =
        mvm_vmm::host::network_endpoint_spawn::EndpointPid::of_child(child.id()).render();
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    let plan = plan("first");
    permit.bind_plan(&plan).unwrap();
    permit.mark_dispatching(&plan).unwrap();
    let directory = mvm_core::config::vm_state_dir_at(home.path(), "first");
    mvm_core::config::create_private_dir(&directory).unwrap();
    atomic_io::write_private(&directory.join("hvf.pid"), identity.as_bytes()).unwrap();
    permit.record_started("first").unwrap();
    let wider = HostBudget {
        max_total_memory_mib: Some(1024),
        ..budget()
    };
    let second = HostBudgetPermit::reserve_at(home.path(), &wider, "second", charge());
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(
        second.is_ok(),
        "legacy charge must not count the live hold twice"
    );
    drop(second);
    drop(permit);
    std::fs::remove_file(directory.join("hvf.pid")).unwrap();
    assert!(
        HostBudgetPermit::reserve_at(home.path(), &budget(), "third", charge()).is_ok(),
        "stored original process identity proves death even after marker removal"
    );
}

#[test]
fn a_dead_launcher_reclaims_only_an_ordinary_prepared_hold() {
    let home = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let owner = mvm_vmm::host::network_endpoint_spawn::EndpointPid::of_child(child.id()).render();
    let mut permit =
        HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    permit
        .mutate(|record| {
            record.owner = owner;
            Ok(())
        })
        .unwrap();
    permit.drop_policy = DropPolicy::Retain;
    child.kill().unwrap();
    child.wait().unwrap();
    drop(permit);
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_ok());
}

#[test]
fn failed_or_stale_reopen_cannot_release_someone_elses_hold() {
    let home = tempfile::tempdir().unwrap();
    let mut env = mvm_core::util::test_env::TestEnv::new();
    env.isolate_mvm_home(home.path());
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    assert!(HostBudgetPermit::reopen(permit.id(), &"a".repeat(64)).is_err());
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_err());
    permit.bind_coordinator(&"a".repeat(64)).unwrap();
    assert!(HostBudgetPermit::reopen(permit.id(), &"b".repeat(64)).is_err());
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_err());
}

#[test]
fn symlinked_ledger_or_lock_never_resets_a_hold() {
    use std::os::unix::fs::symlink;
    for name in ["reservations.json", "reservations.lock"] {
        let home = tempfile::tempdir().unwrap();
        let permit =
            HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
        permit.bind_coordinator(&"a".repeat(64)).unwrap();
        let path = home.path().join("admission-budget").join(name);
        let held = path.with_extension("saved");
        std::fs::rename(&path, &held).unwrap();
        symlink(&held, &path).unwrap();
        assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_err());
        assert!(held.is_file());
    }
}

#[test]
fn coordinator_terminal_reconciliation_is_digest_bound_and_durable() {
    let home = tempfile::tempdir().unwrap();
    let mut env = mvm_core::util::test_env::TestEnv::new();
    env.isolate_mvm_home(home.path());
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    permit.bind_coordinator(&"a".repeat(64)).unwrap();
    let plan = plan("first");
    permit.bind_plan(&plan).unwrap();
    permit.mark_dispatching(&plan).unwrap();
    let id = permit.id().to_owned();
    drop(permit);
    let reopened = HostBudgetPermit::reopen(&id, &"a".repeat(64)).unwrap();
    assert!(reopened.mark_dispatching(&plan).is_err());
    reopened.reconcile_terminal(&"b".repeat(64)).unwrap();
    reopened.reconcile_terminal(&"b".repeat(64)).unwrap();
    assert!(reopened.reconcile_terminal(&"c".repeat(64)).is_err());
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_ok());
}

#[test]
fn ordinary_without_pid_evidence_refunds_only_after_owned_cleanup_succeeds() {
    let home = tempfile::tempdir().unwrap();
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    let plan = plan("first");
    permit.bind_plan(&plan).unwrap();
    permit.mark_dispatching(&plan).unwrap();
    permit.record_started("first").unwrap();
    assert!(
        permit
            .reconcile_ordinary_stopped(|| anyhow::bail!("original stop unconfirmed"))
            .is_err()
    );
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_err());
    permit
        .reconcile_ordinary_stopped(|| {
            assert!(
                HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_err(),
                "capacity cannot be refunded before the owned cleanup callback finishes"
            );
            Ok(())
        })
        .unwrap();
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_ok());
}

#[test]
fn coordinator_cannot_use_the_ordinary_owned_refund() {
    let home = tempfile::tempdir().unwrap();
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    permit.bind_coordinator(&"a".repeat(64)).unwrap();
    permit.bind_plan(&plan("first")).unwrap();
    let called = std::cell::Cell::new(false);
    assert_eq!(
        permit
            .reconcile_ordinary_stopped(|| {
                called.set(true);
                Ok(())
            })
            .unwrap(),
        HostBudgetRelease::CoordinatorRetained
    );
    assert!(
        called.get(),
        "accounting must not prevent original-owner cleanup"
    );
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_err());
}

#[test]
fn dispatch_rereads_the_same_hosts_budget_and_refuses_corrupt_config() {
    let home = tempfile::tempdir().unwrap();
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    let plan = plan("first");
    permit.bind_plan(&plan).unwrap();
    let directory = home.path().join("config");
    std::fs::create_dir(&directory).unwrap();
    atomic_io::write_private(
        &directory.join("config.toml"),
        b"host_budget_memory_mib = 1",
    )
    .unwrap();
    assert!(permit.mark_dispatching(&plan).is_err());
    atomic_io::write_private(&directory.join("config.toml"), b"not valid toml").unwrap();
    assert!(permit.mark_dispatching(&plan).is_err());
    atomic_io::write_private(
        &directory.join("config.toml"),
        b"host_budget_memory_mib = 512",
    )
    .unwrap();
    permit.mark_dispatching(&plan).unwrap();
}

#[test]
fn legacy_bare_pid_keeps_started_capacity_unknown_instead_of_failing_start() {
    let home = tempfile::tempdir().unwrap();
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    let plan = plan("first");
    permit.bind_plan(&plan).unwrap();
    permit.mark_dispatching(&plan).unwrap();
    let directory = mvm_core::config::vm_state_dir_at(home.path(), "first");
    mvm_core::config::create_private_dir(&directory).unwrap();
    atomic_io::write_private(
        &directory.join("fc.pid"),
        std::process::id().to_string().as_bytes(),
    )
    .unwrap();
    permit
        .record_started("first")
        .expect("legacy marker is unknown, not a post-start refusal");
    drop(permit);
    std::fs::remove_file(directory.join("fc.pid")).unwrap();
    assert!(
        HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).is_err(),
        "missing or bare PID evidence must not refund a possibly executed hold"
    );
}

#[test]
fn unconfigured_ordinary_admission_has_no_pending_journal_but_actor_hold_is_tracked() {
    let home = tempfile::tempdir().unwrap();
    let mut env = mvm_core::util::test_env::TestEnv::new();
    env.isolate_mvm_home(home.path());
    let ordinary = HostBudgetPermit::reserve_ordinary("ordinary", charge()).unwrap();
    let plan = plan("ordinary");
    ordinary.bind_plan(&plan).unwrap();
    ordinary.mark_dispatching(&plan).unwrap();
    assert!(ordinary.bind_coordinator(&"a".repeat(64)).is_err());
    drop(ordinary);
    assert!(!home.path().join("admission-budget").exists());
    let actor = HostBudgetPermit::reserve("actor", charge()).unwrap();
    actor.bind_coordinator(&"a".repeat(64)).unwrap();
    assert!(
        home.path()
            .join("admission-budget/reservations.json")
            .is_file()
    );
}

#[test]
fn firecracker_identity_sidecar_must_match_the_bare_pid_marker() {
    let directory = tempfile::tempdir().unwrap();
    let original = mvm_vmm::host::network_endpoint_spawn::EndpointPid::of_child(std::process::id());
    atomic_io::write_private(
        &directory.path().join("fc.pid"),
        original.pid.to_string().as_bytes(),
    )
    .unwrap();
    atomic_io::write_private(
        &directory.path().join("fc.identity"),
        original.render().as_bytes(),
    )
    .unwrap();
    assert_eq!(
        platform::machine_identity(directory.path()).unwrap(),
        Some(original.render())
    );
    atomic_io::write_private(&directory.path().join("fc.pid"), b"2147483647").unwrap();
    assert!(platform::machine_identity(directory.path()).is_err());
}

#[test]
fn never_dispatched_reconciliation_is_durable_without_a_plan_and_replay_bound() {
    let home = tempfile::tempdir().unwrap();
    let mut env = mvm_core::util::test_env::TestEnv::new();
    env.isolate_mvm_home(home.path());
    let permit =
        HostBudgetPermit::reserve_at(home.path(), &budget(), "cancelled", charge()).unwrap();
    permit.bind_coordinator(&"a".repeat(64)).unwrap();
    let id = permit.id().to_owned();
    permit.reconcile_never_dispatched(&"b".repeat(64)).unwrap();
    drop(permit);
    let reopened = HostBudgetPermit::reopen(&id, &"a".repeat(64)).unwrap();
    reopened
        .reconcile_never_dispatched(&"b".repeat(64))
        .unwrap();
    let path = home.path().join("admission-budget/reservations.json");
    let before = std::fs::read(&path).unwrap();
    assert!(
        reopened
            .reconcile_never_dispatched(&"c".repeat(64))
            .is_err()
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(reopened.bind_plan(&plan("cancelled")).is_err());
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "next", charge()).is_ok());
}

#[test]
fn never_dispatched_reconciliation_refuses_ordinary_dispatched_and_running_holds() {
    for phase in [
        Phase::Prepared,
        Phase::Dispatching,
        Phase::Running {
            process: platform::current_owner().unwrap(),
        },
    ] {
        let home = tempfile::tempdir().unwrap();
        let permit =
            HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
        if phase != Phase::Prepared {
            permit.bind_coordinator(&"a".repeat(64)).unwrap();
        }
        permit.bind_plan(&plan("first")).unwrap();
        permit
            .mutate(|record| {
                record.phase = phase;
                Ok(())
            })
            .unwrap();
        let path = home.path().join("admission-budget/reservations.json");
        let before = std::fs::read(&path).unwrap();
        assert!(permit.reconcile_never_dispatched(&"b".repeat(64)).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "next", charge()).is_err());
    }
}

#[cfg(target_os = "macos")]
#[test]
fn runtime_preboot_proof_keeps_coordinator_charged_until_durable_cancellation() {
    let _guard = mvm_runtime::base::runtime_meta::HOME_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let home = tempfile::tempdir().unwrap();
    let mut env = mvm_core::util::test_env::TestEnv::new();
    env.isolate_mvm_home(home.path());
    let mut plan = plan("refused");
    plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
    let signed = mvm_core::plan::sign_plan(
        &plan,
        &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        "host:test",
    );
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "refused".into(),
        rootfs_path: home
            .path()
            .join("missing-rootfs.ext4")
            .display()
            .to_string(),
        plan_json: Some(serde_json::to_string(&signed).unwrap()),
        ..Default::default()
    };
    let error = mvm_runtime::AnyBackend::from_hypervisor("hvf")
        .start_owned_actor(&config, None)
        .unwrap_err();
    let failure = error
        .downcast_ref::<mvm_runtime::actor_teardown::ActorStartFailure>()
        .expect("original runtime failure");
    let proof = failure.no_dispatch_proof().expect("no process dispatched");
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "refused", charge()).unwrap();
    permit.bind_coordinator(&"a".repeat(64)).unwrap();
    permit.bind_plan(&plan).unwrap();
    permit.mark_dispatching_for(&plan, "refused").unwrap();
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        &home.path().join("audit"),
    )
    .unwrap();
    assert!(
        permit
            .record_runtime_no_dispatch(proof, "another", &plan, &emitter)
            .is_err()
    );
    assert!(permit.reconcile_never_dispatched(&"b".repeat(64)).is_err());
    let audit_file =
        crate::audit::emitter::audit_path_for_tenant(&home.path().join("audit"), &plan.tenant.0);
    std::fs::create_dir(&audit_file).unwrap();
    assert!(
        permit
            .record_runtime_no_dispatch(proof, "refused", &plan, &emitter)
            .is_err()
    );
    assert!(permit.reconcile_never_dispatched(&"b".repeat(64)).is_err());
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "next", charge()).is_err());
    std::fs::remove_dir(&audit_file).unwrap();
    permit
        .record_runtime_no_dispatch(proof, "refused", &plan, &emitter)
        .unwrap();
    assert!(permit.mark_dispatching(&plan).is_err());
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "next", charge()).is_err());
    permit.reconcile_never_dispatched(&"b".repeat(64)).unwrap();
    assert!(HostBudgetPermit::reserve_at(home.path(), &budget(), "next", charge()).is_ok());
}

#[cfg(unix)]
#[test]
fn a_config_saved_under_a_group_writable_umask_is_private_and_admitted() {
    use std::os::unix::fs::PermissionsExt as _;

    const CHILD: &str = "MVM_HOSTD_CONFIG_UMASK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // The umask is process-wide, so the save runs in a fresh single-test
        // process rather than in the shared test runner.
        let status = std::process::Command::new("sh")
            .args(["-c", "umask 002; exec \"$@\"", "config-umask"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "admission_budget::permit::tests::a_config_saved_under_a_group_writable_umask_is_private_and_admitted",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    let home = tempfile::tempdir().unwrap();
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    std::fs::create_dir(home.path().join("probe")).unwrap();
    assert_eq!(mode(&home.path().join("probe")), 0o775, "child umask");

    let config_dir = home.path().join("config");
    let config = mvm_core::user_config::MvmConfig {
        host_budget_memory_mib: Some(4096),
        ..Default::default()
    };
    mvm_core::user_config::save(&config, Some(&config_dir)).unwrap();
    assert_eq!(mode(&config_dir), 0o700);
    assert_eq!(mode(&config_dir.join("config.toml")), 0o600);
    assert_eq!(
        budget_at(home.path()).unwrap().max_total_memory_mib,
        Some(4096)
    );
}

#[cfg(unix)]
#[test]
fn a_group_writable_config_is_refused_with_its_path_and_the_fix() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = tempfile::tempdir().unwrap();
    let config_dir = home.path().join("config");
    mvm_core::user_config::save(&Default::default(), Some(&config_dir)).unwrap();
    let path = config_dir.join("config.toml");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();

    let message = budget_at(home.path()).unwrap_err().to_string();
    assert!(message.contains(&path.display().to_string()), "{message}");
    assert!(message.contains("0664"), "{message}");
    assert!(
        message.contains(&format!("chmod 600 {}", path.display())),
        "{message}"
    );

    // Saving again replaces the file at its private mode.
    mvm_core::user_config::save(&Default::default(), Some(&config_dir)).unwrap();
    assert!(budget_at(home.path()).is_ok());
}

#[test]
fn a_standby_and_a_handoff_child_are_normal_states_and_log_no_warning() {
    let home = tempfile::tempdir().unwrap();
    handed_off(
        home.path(),
        &live_marker(),
        "quiet-standby-parent",
        "quiet-claimed-child",
    );
    let (_, logged) = crate::test_fixtures::capturing_warnings(|| {
        neighbour_is_counted(home.path());
        super::super::committed_at(home.path())
    });
    assert!(logged.is_empty(), "{logged}");
}

#[test]
fn a_persistently_unreadable_record_is_warned_about_once() {
    let home = tempfile::tempdir().unwrap();
    let marker = live_marker();
    neighbour(
        home.path(),
        "torn-and-repeated",
        Neighbour {
            record: Some(b"bad"),
            marker: Some(&marker),
            plan: false,
        },
    );
    let (_, logged) = crate::test_fixtures::capturing_warnings(|| {
        neighbour_is_counted(home.path());
        neighbour_is_counted(home.path());
    });
    assert_eq!(
        logged.matches("torn-and-repeated").count(),
        1,
        "one warning for one bad machine, however often it is evaluated: {logged}"
    );
}

fn dispatched(home: &Path, name: &str) -> HostBudgetPermit {
    let permit = HostBudgetPermit::reserve_at(home, &budget(), name, charge()).unwrap();
    let plan = plan(name);
    permit.bind_plan(&plan).unwrap();
    permit.mark_dispatching(&plan).unwrap();
    permit
}

#[test]
fn a_failed_launch_with_no_process_marker_releases_its_hold() {
    let home = tempfile::tempdir().unwrap();
    let permit = dispatched(home.path(), "first");
    permit.settle_failed_launch("first").unwrap();
    permit.settle_failed_launch("first").unwrap();
    drop(permit);
    HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge()).unwrap();
}

#[test]
fn a_failed_launch_whose_process_lives_stays_charged() {
    let home = tempfile::tempdir().unwrap();
    let permit = dispatched(home.path(), "first");
    let directory = mvm_core::config::vm_state_dir_at(home.path(), "first");
    std::fs::create_dir_all(&directory).unwrap();
    atomic_io::write_private(
        &directory.join("hvf.pid"),
        platform::current_owner().unwrap().as_bytes(),
    )
    .unwrap();
    permit.settle_failed_launch("first").unwrap();
    drop(permit);
    assert_refused_for_the_budget(home.path());
}

/// The hold is still counted: a second full-size machine is refused because it
/// exceeds the budget, not because some machine locked the host out.
fn assert_refused_for_the_budget(home: &Path) {
    let error = HostBudgetPermit::reserve_at(home, &budget(), "second", charge()).unwrap_err();
    assert!(
        format!("{error:#}").contains("exceed this host's budget"),
        "{error:#}"
    );
}

#[test]
fn a_failed_launch_with_an_unprovable_marker_stays_charged() {
    let home = tempfile::tempdir().unwrap();
    let permit = dispatched(home.path(), "first");
    let directory = mvm_core::config::vm_state_dir_at(home.path(), "first");
    std::fs::create_dir_all(&directory).unwrap();
    // A bare PID with no start time cannot prove which process it named.
    atomic_io::write_private(
        &directory.join("hvf.pid"),
        std::process::id().to_string().as_bytes(),
    )
    .unwrap();
    permit.settle_failed_launch("first").unwrap();
    drop(permit);
    assert_refused_for_the_budget(home.path());
}

#[test]
fn a_coordinated_hold_is_never_settled_as_an_ordinary_failure() {
    let home = tempfile::tempdir().unwrap();
    let permit = HostBudgetPermit::reserve_at(home.path(), &budget(), "first", charge()).unwrap();
    permit.bind_coordinator(&"a".repeat(64)).unwrap();
    assert!(permit.settle_failed_launch("first").is_err());
    drop(permit);
    assert_refused_for_the_budget(home.path());
}

#[test]
fn a_launcher_that_dies_after_the_spend_leaves_its_hold_charged() {
    let home = tempfile::tempdir().unwrap();
    // The launcher is killed between the spend and the settle: nothing settles.
    std::mem::forget(dispatched(home.path(), "first"));
    assert_refused_for_the_budget(home.path());
}

/// Where a host crash can stop `record_charge_at`, by what it leaves on disk.
///
/// The record's data is synced before it is renamed into place, so no point
/// leaves a torn record. With no directory sync after the rename, a crash may
/// lose the new name even after the call returned, which is `BeforeRename`'s
/// or `BeforeWrite`'s state reached later.
#[derive(Clone, Copy, Debug)]
enum CrashPoint {
    BeforeWrite,
    BeforeRename,
    AfterRename,
}

const CRASH_POINTS: [CrashPoint; 3] = [
    CrashPoint::BeforeWrite,
    CrashPoint::BeforeRename,
    CrashPoint::AfterRename,
];

/// A machine dir as the host finds it after rebooting from a crash at `point`.
fn crashed_at(home: &Path, name: &str, point: CrashPoint, marker: Option<&[u8]>, plan: bool) {
    neighbour(
        home,
        name,
        Neighbour {
            record: None,
            marker,
            plan,
        },
    );
    let directory = mvm_core::config::vm_state_dir_at(home, name);
    let record = serde_json::to_vec(&charge()).unwrap();
    match point {
        CrashPoint::BeforeWrite => {}
        // The synced temp file the rename never moved.
        CrashPoint::BeforeRename => {
            atomic_io::write_private(&directory.join(".tmpcrash1"), &record).unwrap();
        }
        CrashPoint::AfterRename => {
            atomic_io::write_private(&directory.join(super::super::CHARGE_FILE), &record).unwrap();
        }
    }
}

fn counted_after_crash(point: CrashPoint, marker: Option<&[u8]>, plan: bool) -> (bool, u64) {
    let home = tempfile::tempdir().unwrap();
    crashed_at(home.path(), "crashed", point, marker, plan);
    (
        neighbour_is_counted(home.path()),
        super::super::committed_at(home.path()).memory_mib,
    )
}

#[test]
fn a_charge_record_lost_to_a_host_crash_frees_nothing_a_surviving_one_holds() {
    // A host crash ends every VMM, so each machine's marker is dead or gone.
    let dead = dead_marker();
    for marker in [Some(&dead[..]), None] {
        for plan in [true, false] {
            for point in CRASH_POINTS {
                assert_eq!(
                    counted_after_crash(point, marker, plan),
                    (false, 0),
                    "{point:?}, marker {:?}, plan {plan}",
                    marker.is_some()
                );
            }
        }
    }
}

#[test]
fn a_charge_record_lost_to_a_host_crash_never_counts_more_than_one_that_survived() {
    // A live marker stands for a reused bare pid after the reboot: the one
    // way a dead machine's dir still reads as possibly running.
    let live = live_marker();
    for plan in [true, false] {
        let survived = counted_after_crash(CrashPoint::AfterRename, Some(&live), plan);
        assert_eq!(survived, (true, 512));
        for point in [CrashPoint::BeforeWrite, CrashPoint::BeforeRename] {
            let lost = counted_after_crash(point, Some(&live), plan);
            assert_eq!(lost, if plan { survived } else { (false, 0) }, "{point:?}");
        }
    }
}

#[test]
fn a_held_machine_counts_once_whatever_a_crash_left_of_its_record() {
    for point in CRASH_POINTS {
        let home = tempfile::tempdir().unwrap();
        let permit =
            HostBudgetPermit::reserve_at(home.path(), &budget(), "held", charge()).unwrap();
        let plan = plan("held");
        permit.bind_plan(&plan).unwrap();
        permit.mark_dispatching(&plan).unwrap();
        crashed_at(home.path(), "held", point, Some(&dead_marker()), true);
        // Exactly one 512 MiB charge: on a 1024 MiB host one more fits, two do not.
        let _one_more =
            HostBudgetPermit::reserve_at(home.path(), &wider(), "one-more", charge()).unwrap();
        let error = HostBudgetPermit::reserve_at(home.path(), &wider(), "two-more", charge())
            .expect_err("the hold and the new boot fill the host");
        assert!(
            format!("{error:#}").contains("exceed this host's budget"),
            "{point:?}: {error:#}"
        );
    }
}

#[test]
fn a_charge_record_that_cannot_be_renamed_into_place_fails_the_start() {
    let home = tempfile::tempdir().unwrap();
    let directory = mvm_core::config::vm_state_dir_at(home.path(), "blocked");
    // A non-empty directory where the record goes: the temp file writes and
    // syncs, and the rename is what fails.
    let target = directory.join(super::super::CHARGE_FILE);
    std::fs::create_dir_all(target.join("occupied")).unwrap();
    assert!(
        super::super::record_charge_at(home.path(), "blocked", charge()).is_err(),
        "a record that did not land must fail the start"
    );
    assert!(target.is_dir());
    let leftovers: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name != super::super::CHARGE_FILE)
        .collect();
    assert!(leftovers.is_empty(), "no temp file is left: {leftovers:?}");
}

/// A `sleep` standing in for a VMM this process spawned, and its marker text.
fn own_vmm() -> (std::process::Child, String) {
    let child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let identity =
        mvm_vmm::host::network_endpoint_spawn::EndpointPid::of_child(child.id()).render();
    (child, identity)
}

/// Kill `child` and wait for it to exit without reaping it.
fn leave_unreaped(child: &mut std::process::Child) {
    child.kill().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while mvm_vmm::host::process_liveness::pid_is_alive(child.id() as i32) {
        assert!(
            std::time::Instant::now() < deadline,
            "the child never exited"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn write_marker(home: &Path, name: &str, file: &str, text: &str) {
    let directory = mvm_core::config::vm_state_dir_at(home, name);
    mvm_core::config::create_private_dir(&directory).unwrap();
    atomic_io::write_private(&directory.join(file), text.as_bytes()).unwrap();
}

#[test]
fn a_failed_launch_whose_vmm_is_an_unreaped_child_releases_its_hold() {
    let home = tempfile::tempdir().unwrap();
    let permit = dispatched(home.path(), "first");
    let (mut vmm, identity) = own_vmm();
    write_marker(home.path(), "first", "hvf.pid", &identity);
    leave_unreaped(&mut vmm);
    let settled = permit.settle_failed_launch("first");
    drop(permit);
    let next = HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge());
    vmm.wait().unwrap();
    settled.unwrap();
    next.unwrap();
}

#[test]
fn a_running_hold_whose_vmm_exited_unreaped_is_retired() {
    let home = tempfile::tempdir().unwrap();
    let permit = dispatched(home.path(), "first");
    let (mut vmm, identity) = own_vmm();
    write_marker(home.path(), "first", "hvf.pid", &identity);
    permit.record_started("first").unwrap();
    drop(permit);
    leave_unreaped(&mut vmm);
    let next = HostBudgetPermit::reserve_at(home.path(), &budget(), "second", charge());
    vmm.wait().unwrap();
    next.unwrap();
}

/// A home whose config sets a budget, and the path of that config.
fn budgeted_config() -> (tempfile::TempDir, std::path::PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let directory = home.path().join("config");
    mvm_core::config::create_private_dir(&directory).unwrap();
    let config = directory.join("config.toml");
    atomic_io::write_private(&config, b"host_budget_memory_mib = 512\n").unwrap();
    (home, config)
}

/// Saving the config replaces the file by rename. A reader that opened the old
/// one just before holds a file with no link left, which is a replacement to
/// follow rather than evidence to refuse.
#[test]
fn a_config_replaced_while_it_is_read_never_refuses_the_read() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let (home, config) = budgeted_config();
    let done = AtomicBool::new(false);
    let reads = AtomicUsize::new(0);
    let replaced = AtomicUsize::new(0);
    let outcome = std::thread::scope(|scope| {
        scope.spawn(|| {
            // At most one replacement per finished read: it still races the next
            // one, but cannot outrun the bounded reopen however slow the host is.
            let mut seen = 0;
            while !done.load(Ordering::Relaxed) {
                let now = reads.load(Ordering::Relaxed);
                if now == seen {
                    std::thread::yield_now();
                    continue;
                }
                seen = now;
                atomic_io::write_private_ephemeral(&config, b"host_budget_memory_mib = 512\n")
                    .unwrap();
                replaced.fetch_add(1, Ordering::Relaxed);
            }
        });
        let outcome = (0..20_000).try_for_each(|_| {
            reads.fetch_add(1, Ordering::Relaxed);
            budget_at(home.path()).map(drop)
        });
        done.store(true, Ordering::Relaxed);
        outcome
    });
    assert!(
        replaced.load(Ordering::Relaxed) > 100,
        "the reads were never raced"
    );
    outcome.expect("every read sees one whole config");
}

#[test]
fn a_config_with_a_second_link_is_still_refused() {
    let (home, config) = budgeted_config();
    std::fs::hard_link(&config, home.path().join("second")).unwrap();
    let error = budget_at(home.path()).expect_err("a second name can rewrite it");
    assert!(format!("{error:#}").contains("single link"), "{error:#}");
}

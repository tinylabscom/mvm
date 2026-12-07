//! What `create_machine` and `run_machine` refuse, and what `machine_logs`
//! returns.

use super::seal_gate_tests::Host;
use super::*;

fn spec(name: &str) -> MachineSpec {
    MachineSpec {
        name: name.into(),
        image: "/nonexistent/rootfs.ext4".parse().expect("a path parses"),
        cpus: 1,
        memory_mib: 128,
        env: vec![],
        grants: None,
        assurance_campaign: None,
    }
}

#[tokio::test]
async fn create_and_run_refuse_a_spec_they_cannot_honor_and_leave_nothing_behind() {
    let _host = Host::new();
    let be = LocalBackend::with_hypervisor("mock");
    let cases = [
        (
            MachineSpec {
                env: vec![("A".into(), "b".into())],
                ..spec("with-env")
            },
            "environment variables",
        ),
        (spec("../escape"), "invalid machine name"),
        (
            MachineSpec {
                cpus: 0,
                ..spec("no-cpus")
            },
            "cpus must be >= 1",
        ),
        (
            MachineSpec {
                memory_mib: 0,
                ..spec("no-memory")
            },
            "memory",
        ),
    ];
    for (bad, expected) in cases {
        for (operation, result) in [
            ("create", be.create_machine(bad.clone()).await),
            ("run", be.run_machine(bad.clone()).await),
        ] {
            let error = result.expect_err("the spec must be refused");
            let MvmError::InvalidSpec { reason } = &error else {
                panic!("{operation} {expected}: expected InvalidSpec, got {error:?}");
            };
            assert!(reason.contains(expected), "{operation}: {reason}");
        }
    }
    assert!(
        be.list_machines(MachineFilter::all())
            .await
            .expect("list")
            .is_empty()
    );
}

#[tokio::test]
async fn machine_logs_returns_the_console_of_the_named_machine() {
    let _host = Host::new();
    let be = LocalBackend::with_hypervisor("firecracker");
    let state_dir = mvm_core::config::vm_state_dir("logged");
    std::fs::create_dir_all(&state_dir).expect("state directory");
    std::fs::write(state_dir.join("console.log"), b"boot\nready\n").expect("console log");

    let bytes = be
        .machine_logs(&MachineId("logged".into()), LogOpts::default())
        .await
        .expect("logs");
    assert_eq!(bytes, b"boot\nready\n");
}

#[tokio::test]
async fn machine_logs_for_a_machine_with_no_console_is_a_backend_error() {
    let _host = Host::new();
    let be = LocalBackend::with_hypervisor("firecracker");
    let error = be
        .machine_logs(&MachineId("never-booted".into()), LogOpts::default())
        .await
        .expect_err("no console log");
    assert!(
        matches!(&error, MvmError::Backend { reason } if reason.contains("console.log")),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_id_that_names_anything_but_a_machine_is_refused_before_any_path_is_touched() {
    let _host = Host::new();
    let outside = tempfile::tempdir().expect("tempdir");
    std::fs::write(outside.path().join("console.log"), "OUTSIDE").expect("write");
    let be = LocalBackend::with_hypervisor("firecracker");
    for id in [
        outside.path().to_str().expect("utf-8 path").to_owned(),
        "../../escape".to_owned(),
    ] {
        let id = MachineId(id);
        let refusals = [
            be.machine_logs(&id, LogOpts::default()).await.map(drop),
            be.telemetry_status(&id).await.map(drop),
            be.telemetry_records(&id, TelemetryReadRequest::default())
                .await
                .map(drop),
            be.pause_machine(&id, PauseOpts::default()).await.map(drop),
            be.resume_machine(&id, ResumeOpts::default())
                .await
                .map(drop),
        ];
        for refusal in refusals {
            assert!(
                matches!(refusal, Err(MvmError::InvalidSpec { .. })),
                "{id:?}: {refusal:?}"
            );
        }
    }
    assert_eq!(
        std::fs::read_dir(outside.path()).expect("read dir").count(),
        1,
        "a refused call wrote outside the mvm home"
    );
}

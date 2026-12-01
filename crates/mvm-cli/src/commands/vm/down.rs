//! `mvmctl down` — stop one or more running VMs.

use anyhow::{Context, Result};
use clap::Args as ClapArgs;

use mvm_client::{LocalBackend, MachineId, MvmClient};
use mvm_core::domain::instance::InstanceReadiness;
use mvm_core::user_config::MvmConfig;

use super::Cli;
use super::readiness::record_vm_readiness;

#[derive(ClapArgs, Debug, Clone)]
pub(in crate::commands) struct Args {
    /// VM name to stop (or all VMs if omitted)
    pub name: Option<String>,
}

pub(in crate::commands) fn run(_cli: &Cli, args: Args, _cfg: &MvmConfig) -> Result<()> {
    // The facade owns the lifecycle op: it resolves the VMM that started each
    // VM (so a QEMU/libkrun VM is stopped by its own hypervisor, not the
    // platform default) and deregisters the machine from the name registry on
    // success. The CLI keeps the cross-cutting observability around that call —
    // the `Stopping` readiness milestone before it and the `VmStop` audit entry
    // after.
    let client = LocalBackend::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("build runtime for stopping machines")?;
    match args.name.as_deref() {
        Some(n) => stop_one(&client, &runtime, n),
        None => stop_all(&client, &runtime),
    }
}

/// Stop a single named VM: record the `Stopping` milestone, hand the stop to
/// the facade, then emit the `VmStop` audit entry with the ok/fail outcome.
fn stop_one(client: &LocalBackend, runtime: &tokio::runtime::Runtime, name: &str) -> Result<()> {
    // Persist the `Stopping` readiness milestone BEFORE the stop so a concurrent
    // `mvmctl ls --json` running during the stop window sees the in-flight
    // state. On success the facade deregisters the entry and the milestone goes
    // away with it; if the stop fails the milestone stays at `Stopping`, which
    // is the right signal for "stop attempted, did not complete — retry or
    // investigate".
    // A refused stop records no `Stopping` milestone but is audited like any
    // other failed stop.
    let id = MachineId(name.to_string());
    let result = client
        .ensure_stoppable(&id)
        .and_then(|()| {
            record_vm_readiness(name, InstanceReadiness::Stopping);
            runtime.block_on(client.stop_machine(&id))
        })
        .map_err(|error| anyhow::anyhow!(error));
    // A state-changing CLI verb emits an audit entry regardless of outcome; the
    // matching `VmStart` lives in `vm/up.rs`.
    let outcome = if result.is_ok() { "ok" } else { "stop_failed" };
    mvm_core::audit_emit!(VmStop, vm: name, "{outcome}");
    result
}

/// Stop `name` without asking its guest to cooperate: no resume of a paused
/// guest and no filesystem flush. For a workload under quarantine, which is no
/// longer trusted to run even briefly; writes it had not flushed are lost.
pub(in crate::commands) fn stop_without_guest(name: &str) -> Result<()> {
    let client = LocalBackend::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("build runtime for stopping a machine")?;
    let id = MachineId(name.to_string());
    let result = client
        .ensure_stoppable(&id)
        .and_then(|()| {
            record_vm_readiness(name, InstanceReadiness::Stopping);
            runtime.block_on(client.stop_machine_without_guest(&id))
        })
        .map_err(|error| anyhow::anyhow!(error));
    let outcome = if result.is_ok() {
        "ok_without_guest"
    } else {
        "stop_failed"
    };
    mvm_core::audit_emit!(VmStop, vm: name, "{outcome}");
    result
}

/// Stop every running VM. Fleet/multi-VM is mvmd's job; this is the local
/// "stop them all" convenience. Each VM is stopped by its owning VMM (resolved
/// inside the facade), so QEMU/libkrun VMs are stopped too — not just whichever
/// backend the CLI defaulted to. Unclaimed standbys and idle Firecracker
/// processes are drained with them.
fn stop_all(client: &LocalBackend, runtime: &tokio::runtime::Runtime) -> Result<()> {
    // The backend-observed set (not the registry-folded `list_machines`): it
    // includes a crashed VM that still holds a pid marker so its stop reaps the
    // orphaned per-VM subprocesses, and it leaves registry-only rows untouched.
    // Every listed VM is an unconditional stop target, exactly as the old
    // `AnyBackend::list_all()` scan was. Infallible, so the audit always emits.
    // Standbys and idle Firecracker processes first: a live standby is then
    // stopped by the same teardown below rather than left to outlive `--all`.
    // A VM the drain kept is the only trace of a live VMM; it is reported
    // below, and stopping it here would remove that trace.
    let (kept, mut last_err) = match mvm_client::standby::drain(client) {
        Ok(report) => (report.kept_vms.clone(), report.into_result().err()),
        Err(error) => (Vec::new(), Some(error)),
    };
    for m in client
        .list_stop_targets()
        .into_iter()
        .filter(|m| !kept.contains(&m.name))
    {
        let stopped = client.ensure_stoppable(&m.id).and_then(|()| {
            record_vm_readiness(&m.name, InstanceReadiness::Stopping);
            runtime.block_on(client.stop_machine(&m.id))
        });
        let stopped = stopped.map_err(|error| anyhow::anyhow!(error));
        if let Err(error) = stopped {
            // Keep the drain's report: it names what to do about a kept standby.
            last_err = Some(match last_err.take() {
                Some(earlier) => anyhow::anyhow!("{earlier:#}; {error:#}"),
                None => error,
            });
        }
    }
    let outcome = if last_err.is_none() {
        "stop_all_ok"
    } else {
        "stop_all_failed"
    };
    mvm_core::audit_emit!(VmStop, "{outcome}");
    last_err.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "test-support")]
    use super::*;

    /// A stop refused because an unnamed VMM serves the machine's socket is
    /// audited as a failed stop, and records no `Stopping` milestone.
    #[cfg(feature = "test-support")]
    #[test]
    fn a_refused_stop_is_audited_and_records_no_stopping_milestone() {
        let tmp = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path());
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let client = LocalBackend::with_hypervisor("mock");
        let rootfs = tmp.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"hashable-rootfs-bytes\n").unwrap();
        runtime
            .block_on(
                client.launch(
                    mvm_client::launch::LaunchRequest::builder(
                        mvm_client::launch::LifecycleMode::Persistent,
                        rootfs.to_string_lossy().parse().expect("test image parses"),
                    )
                    .name("served")
                    .build()
                    .expect("request"),
                ),
            )
            .expect("launch");
        let before = mvm_client::readiness_of("served");
        let state = mvm_core::config::vm_state_dir("served");
        let _still_served =
            std::os::unix::net::UnixListener::bind(state.join("fc.socket")).unwrap();

        let refused = stop_one(&client, &runtime, "served");

        assert!(refused.is_err(), "the stop was not refused");
        assert_ne!(
            mvm_client::readiness_of("served"),
            Some(InstanceReadiness::Stopping)
        );
        assert_eq!(mvm_client::readiness_of("served"), before);
        let audit =
            std::fs::read_to_string(tmp.path().join("state/log/audit.jsonl")).unwrap_or_default();
        assert!(
            audit
                .lines()
                .any(|line| line.contains("served") && line.contains("stop_failed")),
            "no failed-stop audit entry: {audit}"
        );
    }

    /// `stop --all` over a preloaded child whose `fc.pid` is gone while
    /// something still answers on its socket: the drain keeps and reports it,
    /// and the per-VM loop leaves it too, so its dir, socket and memory image
    /// survive and the command fails.
    #[cfg(feature = "test-support")]
    #[test]
    fn stop_all_leaves_a_child_the_drain_kept_and_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path());
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let client = LocalBackend::with_hypervisor("mock");
        let rootfs = tmp.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"hashable-rootfs-bytes\n").unwrap();
        runtime
            .block_on(
                client.launch(
                    mvm_client::launch::LaunchRequest::builder(
                        mvm_client::launch::LifecycleMode::Persistent,
                        rootfs.to_string_lossy().parse().expect("test image parses"),
                    )
                    .name("pre-child")
                    .build()
                    .expect("request"),
                ),
            )
            .expect("launch");
        let standby = mvm_core::config::mvm_pool_dir()
            .unwrap()
            .join("standby-pre");
        std::fs::create_dir_all(&standby).unwrap();
        let record = serde_json::json!({
            "id": "standby-pre",
            "control_socket": "",
            "pid": 0,
            "kernel_sha256": "aa",
            "vcpus": 1,
            "mem_mib": 256,
            "binding_nonce": "ab".repeat(32),
            "spawned_unix_secs": 1,
            "state": "idle",
            "preloaded_child_vm_name": "pre-child",
        });
        std::fs::write(standby.join("standby.json"), record.to_string()).unwrap();
        let child = mvm_core::config::vm_state_dir("pre-child");
        std::fs::write(child.join("mem.bin"), b"plaintext").unwrap();
        let _still_served =
            std::os::unix::net::UnixListener::bind(child.join("fc.socket")).unwrap();

        let stopped = stop_all(&client, &runtime);

        let error = format!(
            "{:#}",
            stopped.expect_err("the kept child fails the command")
        );
        assert!(
            error.contains("preloaded child pre-child not released"),
            "{error}"
        );
        assert!(
            !error.contains("machine \"pre-child\""),
            "the loop tried the kept child again: {error}"
        );
        let still_running = runtime
            .block_on(client.list_machines(mvm_core::client::dto::MachineFilter::all()))
            .expect("list")
            .into_iter()
            .any(|m| {
                m.name == "pre-child" && m.status == mvm_core::client::dto::MachineStatus::Running
            });
        assert!(still_running, "the per-VM loop stopped the kept child");
        assert!(
            child.join("mem.bin").is_file(),
            "the child's memory image was removed"
        );
        assert!(
            child.join("fc.socket").exists(),
            "the child's socket was removed"
        );
    }
}

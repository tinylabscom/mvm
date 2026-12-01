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
    record_vm_readiness(name, InstanceReadiness::Stopping);
    let result = runtime
        .block_on(client.stop_machine(&MachineId(name.to_string())))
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
    record_vm_readiness(name, InstanceReadiness::Stopping);
    let result = runtime
        .block_on(client.stop_machine_without_guest(&MachineId(name.to_string())))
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
    let mut last_err = mvm_client::standby::drain(client).err();
    for m in client.list_stop_targets() {
        record_vm_readiness(&m.name, InstanceReadiness::Stopping);
        let stopped = runtime
            .block_on(client.stop_machine(&m.id))
            .map_err(|error| anyhow::anyhow!(error));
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

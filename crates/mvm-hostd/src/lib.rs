//! mvm-hostd — host-side daemon roles.
//!
//! Consolidates five former crates into one, each a module; the
//! broker / host-signer / audit-signer additionally ship as separate
//! `[[bin]]`s so each key subprocess stays its own process (the
//! process moat).
//!
//! - [`supervisor`] — the trusted host-side supervisor library (egress
//!   proxy, tool gate, key release, audit signing, plan execution state
//!   machine). Run in-process by this crate's per-VM supervisor bins
//!   (`mvm-libkrun-supervisor`, `mvm-hvf-supervisor`), not as a
//!   standalone process.
//! - [`broker`] — host services broker subprocess (vsock dispatch).
//! - [`host_signer`] — Ed25519 host-key signer subprocess.
//! - [`audit_signer`] — chain-signing audit subprocess.
//! - [`jailer`] — the `mvm-jailer-lite` seccomp + landlock confinement
//!   helper, applied in-process by each role before it touches keys or
//!   untrusted input.
//! - [`stream`] — the per-VM workload output broker: one redaction seam, one
//!   hash chain, one durable transcript, N followers.
//! - [`bridge`] / [`firecracker_bridge`] / [`prelaunch`] —
//!   the shared per-VM supervisor host-process substrate: bridge-sidecar
//!   config parsing, the prelaunched-standby attach-verify, and the
//!   workload-exit control listener (`mvm_core::exit_capture`).

#![deny(unreachable_pub)]

// Tracing tools in the operating environment invalidate the FIPS module's
// validation, so the FIPS profile must not carry the eBPF telemetry probe.
#[cfg(all(feature = "fips", feature = "ebpf-telemetry"))]
compile_error!(
    "features `fips` and `ebpf-telemetry` are mutually exclusive: eBPF tracing in the \
     operating environment invalidates the FIPS module's validation; fix: build the FIPS \
     profile without `ebpf-telemetry`"
);

pub mod actor_authority;
pub mod actor_bootstrap;
pub mod actor_controller;
pub mod actor_holder;
pub mod actor_lifecycle;
pub mod actor_process;
pub mod actor_reservations;
pub mod admission_budget;
pub mod admitted_campaign_runner;
pub mod assurance_agent_adapter;
pub mod assurance_provider;
pub mod assurance_session;
pub mod audit;
pub mod audit_signer;
/// Sync-to-async bridge that is safe to call from inside a tokio runtime.
pub mod blocking;
pub mod broker;
pub mod caller_identity;
pub mod containment;
/// Attended display input on a running machine, rebuilt from the host's own record of the run.
pub mod display;
pub mod drive;
/// Host egress-broker decision logic (closed-by-default allow/deny per request).
pub mod egress_broker;
pub mod extension_admission;
pub mod extension_controller;
/// How a thread following a file blocks until it may have changed.
pub mod file_wait;
#[cfg(target_os = "linux")]
pub mod linux_control_credential;
/// Shared length-prefixed framing for same-UID host control channels.
pub use mvm_core::framing;
/// Host->guest healthcheck probe: run a workload's healthcheck command via
/// the guest agent's exec protocol and decide pass/fail.
pub mod health_probe;
/// Idle-registration self-termination logic for the `mvm-host-agent` worker.
pub mod host_agent_idle;
/// Session idle-timeout enforcement by the host agent, for the backends with
/// no per-VM supervisor.
pub mod host_agent_sessions;
pub mod host_signer;
pub mod jailer;
/// Secret keyholder — the `SecretRef` → credential boundary: the
/// [`keyholder::SecretResolver`] trait + the single-host
/// [`keyholder::LocalResolver`].
pub mod keyholder;
/// Host-held liveness deadlines of topology units.
pub mod liveness;
mod mailbox_commit;
mod mailbox_custody;
pub mod mailbox_launch;
pub mod mailbox_process;
pub mod mailbox_service;
pub mod operator_admitted_trial_booter;
/// Redacting panic hook for the daemon bins. A panic payload is the one
/// string the no-`Display`-on-secret-types gate cannot reach.
pub mod panic_hook;
/// Child-side parent-death watchdog: each subprocess-moat bin exits the
/// instant its supervisor dies, closing the macOS / abnormal-death gap the
/// spawn-side `PR_SET_PDEATHSIG` attach leaves open.
pub mod parent_death;
pub mod plan_admission;
/// Candidate and committed local project-policy generation validation.
pub mod policy_generation;
/// The prelaunched-supervisor attach verify+merge. Pure (no VM, no
/// `start_enter`) so the rejection ladder is unit-testable.
pub mod prelaunch;
pub mod rate_limit;
pub mod run;
/// Resume orchestration for durable agent sessions: turn a parked session
/// record back into an admitted `ExecutionPlan`.
/// The one check every post-admission change to a running unit passes.
pub mod seal_gate;
pub mod session_resume;
/// Host-held single-writer state cells declared by an admitted topology.
pub mod state_cells;
pub mod stream;
pub mod supervisor;
/// The per-VM host telemetry collector worker: resolve → assert-current →
/// authenticated receive, with bounded ingest and capped-backoff recovery.
pub mod telemetry_collector;
#[cfg(test)]
mod test_fixtures;
/// Host admission of a signed critical-systems topology generation.
pub mod topology_admission;
/// Keeps a per-VM endpoint alive for exactly as long as its VM, for machines
/// that outlive the `mvmctl` that started them.
pub mod vm_lifetime;
pub mod workload_env;

/// Read a daemon bin's launch config: the supervisor writes it to stdin and
/// closes it, so this blocks until EOF.
pub fn read_launch_config(bin: &str) -> anyhow::Result<Vec<u8>> {
    use anyhow::Context;
    use std::io::Read;
    let mut buf = Vec::with_capacity(4096);
    std::io::stdin()
        .lock()
        .read_to_end(&mut buf)
        .with_context(|| format!("{bin} stdin read failed"))?;
    Ok(buf)
}

//! `FcDriver` — the `VmmDriver` for Firecracker (Linux KVM). It reports its own
//! identity and capabilities: the NIC-less profile, where the converged
//! Firecracker path carries no routable guest NIC and routes egress solely
//! over vsock, exactly like libkrun and hvf.
//!
//! `boot` assembles a NIC-less Firecracker launch from a policy-free `VmmSpec`
//! using the shared `microvm` primitives — the FC-loadable kernel prep, the
//! process spawn, and the raw API client — never the entangled production TAP
//! path. It drives the guest's egress port to the host-side endpoint the runner
//! bound to the spec's `EGRESS_PORT` socket; the claim-10 gate and secret
//! substitution live in that endpoint, not here. The driver carries no policy
//! and never sees a `NetworkPolicy`.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
#[cfg(test)]
use mvm_agentd::vsock::GuestResponse;
use mvm_agentd::vsock::{
    CONSOLE_PORT_BASE, GUEST_AGENT_PORT, GUEST_CID, WORKLOAD_EXIT_PORT, connect_to_port,
    connect_to_port_once,
};
use mvm_core::config::vm_state_dir;
use mvm_core::launch_trace::LaunchTraceRecorder;
use mvm_core::net::channel::GuestService;
use mvm_core::vm_backend::{
    BackendKind, BackendSecurityProfile, GuestChannelInfo, HostDialRoute, ResourceControls,
    SnapshotCapability, StandbyError, StandbyHandle, StandbyState, VmCapabilities, VmExitStatus,
    VmId, VmStatus,
};

#[cfg(test)]
use crate::driver::spec::{BlockDev, KernelImage};
use crate::driver::spec::{VmmSpec, VsockDirection, VsockPort};
use crate::driver::traits::{
    ChildForkRequest, DuplexStream, PreloadChildRequest, PreloadedChild, PreloadedResumeError,
    RunningVm, StandbyParentSpawn, VmmDriver,
};
use crate::fc::{
    FcCapabilities, FirecrackerGuard, api_put_session, api_session, fc_pid_path,
    firecracker_vsock_uds_path, read_firecracker_pid, start_vm_firecracker_bounded,
};
use crate::host::boot_config::{
    balloon_body, boot_source_body, logger_body, machine_config_body, vsock_body,
};

mod config;
mod dial;
mod kernel;
mod stop;
pub use config::FcApiPut;
use config::fc_drive_puts;
use dial::fc_guest_dial_socket;
#[cfg(all(test, unix))]
use kernel::fc_descriptor_recipe;
use kernel::resolve_fc_kernel_path;
pub use stop::SEALED_PAUSE_MARKER;
use stop::{
    bind_process_to_socket, instance_paused, paused_by_sealed_pause, prepare_firecracker_stop,
    prepare_guest_filesystems_for_stop,
};
#[cfg(test)]
use stop::{require_guest_filesystem_flush, stop_after_guest_flush, stop_firecracker_guest};

/// Host→guest dial timeout (seconds) for `vsock_connect`. The underlying
/// `connect_to_port` retries the CONNECT handshake internally within this bound.
const VSOCK_CONNECT_TIMEOUT_SECS: u64 = 30;

/// Overall deadline for the guest agent to answer its first CONNECT after
/// `InstanceStart` — the boot-confirmation signal that the guest is up.
const AGENT_READY_TIMEOUT: Duration = Duration::from_secs(60);

/// Per-attempt bound inside the outer boot-readiness deadline.
const AGENT_READY_PROBE_TIMEOUT_SECS: u64 = 1;

/// Readiness is the hard-budget boundary, so its observation error must stay
/// materially smaller than the budget. This is intentionally tighter than the
/// shared recovery backoff used for slow, externally owned state.
fn guest_ready_poll_delay(attempt: u32) -> Duration {
    mvm_core::poll_backoff::poll_delay(attempt).min(Duration::from_millis(5))
}

/// Bound the guest's stop-time filesystem drain. A clean stop refuses to tear
/// down Firecracker until the guest confirms its filesystems are durable.
const GUEST_STOP_DRAIN_TIMEOUT_SECS: u64 = 10;

/// The most vCPUs Firecracker will boot a guest on.
///
/// A limit of the VMM, not of the wire format. This was `u8::MAX` on the
/// reasoning that `vcpu_count` is a byte, which is true and irrelevant:
/// `/machine-config` validates the value as well as deserializing it, and
/// answers anything above 32 with *"The number of vCPUs must be greater than 0,
/// less than 32 and must be 1 or an even number if SMT is enabled"*. So a
/// request clamped to the protocol ceiling still failed to boot — the same
/// launch, refused a step later with a second message instead of the first.
/// Declaring the real ceiling is what makes the clamp above the backend produce
/// a count that boots.
///
/// Probed against the API rather than read out of Firecracker's source: 32 is
/// accepted (204) and 64 refused, on v1.14.1.
const MAX_VCPUS: u32 = 32;

/// The Firecracker VMM driver: pure VMM mechanics, no policy and no admission.
/// It boots what a `VmmSpec` describes and relays the guest's egress port to the
/// host-side bridge; the claim-10 gate and substitution live in that bridge,
/// not here.
#[derive(Clone)]
pub struct FcDriver {}

impl FcDriver {
    pub fn new() -> Self {
        Self {}
    }
}

impl Default for FcDriver {
    fn default() -> Self {
        Self::new()
    }
}

/// The default base kernel cmdline for a Firecracker workload boot. Firecracker
/// guests use the `ttyS0` serial console (not virtio-console `hvc0` or the pl011
/// UART), and carry NO `mvm.ip=` / `mvm.gw=` tokens — the converged path has no
/// guest NIC. The root/init selection follows the boot shape; the shared cmdline
/// assembler layers verity/grants/egress/uvols tokens on top of this.
/// Set to `1`/`true` to restore full kernel console output on a Firecracker
/// guest, at the cost documented on [`fc_console_verbosity`].
pub const GUEST_CONSOLE_VERBOSE_ENV: &str = "MVM_GUEST_CONSOLE_VERBOSE";

/// The console-verbosity tokens for a Firecracker boot, `" quiet loglevel=3"`
/// by default.
///
/// Firecracker's `ttyS0` is an emulated 16550A: the guest takes a VM exit per
/// byte written to it. Measured on a Linux/KVM host with speculative-execution
/// mitigations active, a workload boot emits ~19 KB of kernel log that way and
/// pays 148-176 ms for it — a third of the launch, spent narrating a boot
/// nobody is reading. The other backends do not share the cost: libkrun and the
/// mock boot `console=hvc0`, a virtio-console whose output rides a ring.
///
/// `quiet` raises the console loglevel to 4 (`KERN_WARNING`), so only
/// `KERN_ERR` and above cross the serial port. The boot args also carry
/// `pci=off`, which tells the kernel not to probe for a PCI bus Firecracker
/// does not provide — without it the kernel spent cycles probing for PCI
/// config space and printed `KERN_ERR` lines when it found none.
///
/// `loglevel=3` (parsed after `quiet`, so it wins) further holds back
/// `KERN_ERR` during early boot. On x86 Firecracker describes its
/// virtio-mmio devices in ACPI *and* appends `virtio_mmio.device=`
/// parameters to the kernel command line. When the workload kernel has
/// both `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES` and ACPI enabled, every
/// device is registered twice and the second registration fails with
/// `-EBUSY` at `KERN_ERR` — about 25 ms of serial-port VM exits on a
/// healthy boot. The `loglevel=3` suppresses those until Firecracker
/// stops passing cmdline devices where ACPI tables describe the same
/// hardware.
///
/// The guest agent, as PID 1, raises the level back to the `quiet` value
/// as soon as it has `/proc` (`mvm_agentd::console_loglevel`), so an
/// error raised once the guest is running — the OOM killer's report,
/// which diagnostics scan `console.log` for — still reaches the
/// console. Early-boot errors stay in the kernel ring buffer (`dmesg`).
/// The agent's own messages are userspace writes rather than printk and
/// are unaffected either way.
///
/// The escape hatch matters: kernel boot output is how a hung guest gets
/// diagnosed. [`GUEST_CONSOLE_VERBOSE_ENV`] restores it in full.
fn fc_console_verbosity() -> &'static str {
    verbosity_token_for(std::env::var(GUEST_CONSOLE_VERBOSE_ENV).ok().as_deref())
}

/// The verbosity decision, pure over the raw env value so it is testable
/// without mutating process state.
fn verbosity_token_for(requested: Option<&str>) -> &'static str {
    match requested {
        Some(v) if v == "1" || v.eq_ignore_ascii_case("true") => "",
        _ => " quiet loglevel=3",
    }
}

fn fc_base_bootargs(has_disk: bool) -> String {
    // Serial console + reboot/panic behavior + stable interface naming + no PCI
    // probe. The NIC fields the raw Firecracker TAP path appends here are
    // deliberately absent. `pci=off` tells the kernel not to look for a PCI bus
    // Firecracker does not provide; without it the probe emits KERN_ERR lines
    // about missing PCI config space that cost serial-port VM exits.
    let console = format!(
        "console=ttyS0{} reboot=k panic=1 pci=off net.ifnames=0",
        fc_console_verbosity()
    );
    let console = console.as_str();
    if has_disk {
        // No `root=` declaration here: Firecracker itself appends the
        // authoritative `root=/dev/vda ro|rw` to the boot args from the root
        // drive's `is_root_device`/`is_read_only` flags, so emitting our own
        // would put two contradictory root declarations on the cmdline and
        // leave the winner to kernel parsing order.
        format!("{console} rootwait init=/init")
    } else {
        // Verity / initramfs boot: the initramfs PID 1 owns root/init selection,
        // so only the serial-console base is emitted here.
        console.to_string()
    }
}

/// Assemble the full NIC-less Firecracker API config sequence for a spec:
/// logger, boot-source (kernel + initramfs + **`spec.cmdline` verbatim**),
/// machine-config, an unthrottled entropy device, slot-ordered drives, the
/// vsock device, and — only when the spec opts into balloon elasticity — the
/// virtio-balloon device. There is deliberately no `/network-interfaces` PUT:
/// the converged Firecracker path attaches no guest NIC.
pub fn fc_config_api_puts(
    spec: &VmmSpec,
    kernel_for_boot: &str,
    vsock_uds: &str,
    log_dir: &str,
    caps: FcCapabilities,
) -> Vec<FcApiPut> {
    let mut puts = Vec::new();

    puts.push(FcApiPut {
        path: "/logger".to_string(),
        body: logger_body(log_dir),
    });

    // An empty spec cmdline means "the driver supplies its own default base";
    // a non-empty one already carries the console + root/init base plus every
    // layered token, so it is threaded verbatim.
    let has_disk = spec.initramfs.is_none() && !spec.blocks.is_empty();
    let trimmed = spec.cmdline.trim();
    let cmdline = if trimmed.is_empty() {
        fc_base_bootargs(has_disk)
    } else {
        trimmed.to_string()
    };
    let initrd = spec
        .initramfs
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    puts.push(FcApiPut {
        path: "/boot-source".to_string(),
        body: boot_source_body(kernel_for_boot, &cmdline, initrd.as_deref()),
    });

    // Hold the count to what the VMM accepts at the point it is serialized, the
    // way the libkrun and qemu drivers do. The clamp that *reports* itself to
    // the user lives above the backend, where the request is still the user's;
    // this one is the floor under callers that never passed through it, and it
    // keeps the declared ceiling and the emitted body from drifting apart.
    puts.push(FcApiPut {
        path: "/machine-config".to_string(),
        body: machine_config_body(spec.vcpus.clamp(1, MAX_VCPUS), spec.memory_mib),
    });

    // The guest creates a fresh signing identity before accepting its first
    // control connection. Feed the kernel CSPRNG from Firecracker's host-backed
    // virtio-rng device so early userspace never waits for an unseeded pool.
    // An empty device config means no rate limiter, which keeps boot entropy
    // off the latency-critical path.
    puts.push(FcApiPut {
        path: "/entropy".to_string(),
        body: "{}".to_string(),
    });

    puts.extend(fc_drive_puts(&spec.blocks, caps));

    puts.push(FcApiPut {
        path: "/vsock".to_string(),
        body: vsock_body(GUEST_CID, vsock_uds),
    });

    // Balloon only when the workload opted into elasticity: the device boots
    // pre-inflated to `memory - mem_initial` MiB so the host commits only
    // `mem_initial` MiB until the reclaim controller deflates it.
    if let Some(initial) = spec.mem_initial_mib {
        let amount_mib = spec.memory_mib.saturating_sub(initial);
        puts.push(FcApiPut {
            path: "/balloon".to_string(),
            body: balloon_body(amount_mib),
        });
    }

    puts
}

/// What the Firecracker serving `socket` supports. A failed probe boots
/// without the optional features rather than failing: each is an optimisation
/// the guest reports missing, and sending one an older Firecracker rejects
/// would fail the boot outright.
fn running_fc_capabilities(socket: &str) -> FcCapabilities {
    match FcCapabilities::probe(Path::new(socket)) {
        Ok(caps) => {
            if !caps.block_discard {
                tracing::debug!(
                    "this Firecracker predates block discard; guest trims will not return host disk"
                );
            }
            caps
        }
        Err(e) => {
            tracing::warn!("could not read the Firecracker version ({e:#}); offering no discard");
            FcCapabilities::default()
        }
    }
}

/// Classify a failed fork restore. A snapshot this Firecracker cannot decode is
/// permanent for this parent, and saying so lets the pool drop it; anything
/// else is an ordinary failed claim.
fn fork_restore_error(e: anyhow::Error) -> StandbyError {
    match e.downcast_ref::<crate::fc::UndecodableSnapshot>() {
        Some(undecodable) => StandbyError::Unrestorable(undecodable.to_string()),
        None => StandbyError::ClaimFailed(format!("restore forked child: {e}")),
    }
}

/// Stop an unusable preloaded child through the teardown that signals only a
/// process it confirms is the Firecracker serving this child's socket, then
/// report it. A recorded pid that now names another process is never reached.
/// A stop that cannot be confirmed is reported as such, so the claim keeps the
/// child's reservation.
fn unusable_preloaded_child(
    child_vm_name: &str,
    child_dir: &Path,
    detail: String,
) -> PreloadedResumeError {
    use crate::snapshot::SnapshotIO as _;
    let detail = format!("preloaded child '{child_vm_name}': {detail}");
    match crate::fc::io::FirecrackerIO::new(child_dir.join("fc.socket")).teardown_paused() {
        Ok(()) => PreloadedResumeError::BeforeActivation(StandbyError::ClaimFailed(detail)),
        Err(stop) => PreloadedResumeError::Refused(StandbyError::StopUnconfirmed(format!(
            "{detail}; stopping it failed: {stop:#}"
        ))),
    }
}

/// How long a preloaded child's paused Firecracker gets to answer before a
/// claim gives up on it. It has been running since refill and answers in well
/// under a millisecond, so a stopped or wedged one fails the claim at once,
/// before anything about the child is checked or resumed.
const PRELOADED_CHILD_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Preserve every context frame from a failed standby preload at the driver
/// boundary. The pool command can only report the `StandbyError` string, so a
/// display that stops at the outermost `anyhow` frame makes a live restore
/// failure unactionable and hides Firecracker's API response or launch log.
fn preload_spawn_error(action: &str, error: anyhow::Error) -> StandbyError {
    StandbyError::SpawnFailed(format!("{action}: {error:#}"))
}

/// Wire every guest-dialed vsock port (except the workload-exit port, which the
/// driver binds and captures itself) to the runner-owned host socket it relays
/// to. Firecracker connects out to `<runtime_dir>/v.sock_<port>`, so a symlink
/// from that path to the entry's `host_uds` makes the guest's dial follow
/// straight through to the endpoint the runner already bound — the egress
/// endpoint (the claim-critical one), and the host-services broker.
/// `HostDials` ports (agent, dev-console) are not bridged here: the host
/// dials those inbound through the CONNECT handshake on the mux socket.
///
/// Takes the channel list rather than a whole `VmmSpec` because both start
/// paths need it and only one of them has a spec: a cold boot passes the spec it
/// is about to boot, and a warm claim passes the channels the role layer
/// resolved for a child whose device model comes from restored memory.
fn wire_guest_dial_bridges(
    channels: &[VsockPort],
    runtime_dir: &Path,
) -> Result<Vec<(PathBuf, PathBuf)>> {
    let mut created = Vec::new();
    for port in channels {
        if port.direction != VsockDirection::GuestDials {
            continue;
        }
        // The workload-exit port has no runner-bound listener — its `host_uds`
        // is the captured-code output file, not a socket. The driver binds and
        // captures it directly (see `spawn_workload_exit_capture`).
        if port.service == GuestService::WorkloadExit {
            continue;
        }
        let link = fc_guest_dial_socket(runtime_dir, port.port());
        // Clear any stale link/socket from a prior run so the symlink lands.
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&port.host_uds, &link).with_context(|| {
            format!(
                "link guest-dial vsock bridge {} -> {}",
                link.display(),
                port.host_uds.display()
            )
        })?;
        created.push((link, port.host_uds.clone()));
    }
    Ok(created)
}

/// Bind the workload-exit control socket and capture the guest's exit code on a
/// background thread. Firecracker has no supervisor subprocess to write
/// `workload.exit`, so the driver owns it: the guest dials `WORKLOAD_EXIT_PORT`,
/// Firecracker connects out to `<runtime_dir>/v.sock_<port>`, and the bound
/// listener there reads the 4-byte exit code and persists it under the state
/// dir where `wait_for_workload_exit` reads it. Best-effort — a bind failure
/// leaves `workload.exit` absent, which readers treat as UNKNOWN.
fn spawn_workload_exit_capture(runtime_dir: &Path, state_dir: &Path) {
    let sock = fc_guest_dial_socket(runtime_dir, WORKLOAD_EXIT_PORT);
    let _ = std::fs::remove_file(&sock);
    match std::os::unix::net::UnixListener::bind(&sock) {
        Ok(listener) => {
            let state_dir = state_dir.to_path_buf();
            std::thread::spawn(move || {
                if let Err(e) = mvm_core::exit_capture::capture_once(&listener, &state_dir) {
                    tracing::warn!("Firecracker workload exit capture failed: {e}");
                }
            });
        }
        Err(e) => tracing::warn!(
            "Firecracker driver could not bind the workload-exit socket {}: {e}",
            sock.display()
        ),
    }
}

/// Put the host end of every channel the guest dials in place, then arm the
/// workload-exit capture — the whole host-side channel set a Firecracker guest
/// needs before it is able to dial anything.
///
/// Both start paths run this, and both run it before the guest's vCPUs do
/// anything: a cold boot before `InstanceStart`, a warm claim before the restore
/// resumes the child. The claim's window is the tighter of the two, because a
/// restored guest is already past its own boot — it can dial its egress
/// endpoint, its broker, and its exit reporter the instant it resumes, whereas a
/// cold-booted guest spends a kernel boot getting there.
///
/// A prior run's captured exit code and usage record are cleared first, so a
/// reader observes this launch's exit status and this launch's consumption,
/// never a stale one.
fn arm_host_channels(channels: &[VsockPort], state_dir: &Path, runtime_dir: &Path) -> Result<()> {
    crate::run_sidecars::clear_prior_run(state_dir);
    wire_guest_dial_bridges(channels, runtime_dir)?;
    spawn_workload_exit_capture(runtime_dir, state_dir);
    Ok(())
}

/// The stop signal to deliver to the Firecracker process during teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FcStopSignal {
    /// Graceful termination — gives Firecracker a chance to close its
    /// virtio-blk file descriptors.
    Terminate,
    /// Force kill after the grace window lapses.
    ForceKill,
}

/// Where the kill escalation ended up, so the caller can fail closed rather
/// than report a stop that never happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KillOutcome {
    /// The process was already gone before we signalled.
    AlreadyStopped,
    /// The process exited after SIGTERM or SIGKILL.
    Stopped,
    /// The process was still alive after both signals — the signal could not be
    /// delivered.
    StillRunning,
}

#[cfg(target_os = "linux")]
fn fc_linux_pid(pid: u32) -> Option<libc::pid_t> {
    let pid = libc::pid_t::try_from(pid).ok()?;
    (pid > 0).then_some(pid)
}

/// `kill(2)` the captured PID. Firecracker runs as the invoking user, so a
/// direct signal reaches it. Delivery failure is warn-only; the caller's
/// liveness probe is the authority on the outcome.
#[cfg(target_os = "linux")]
fn fc_direct_kill(pid: u32, signal: FcStopSignal) {
    let sig = match signal {
        FcStopSignal::Terminate => libc::SIGTERM,
        FcStopSignal::ForceKill => libc::SIGKILL,
    };
    let Some(pid_t) = fc_linux_pid(pid) else {
        tracing::warn!(
            "Firecracker stop signal {signal:?} was NOT delivered: pid {pid} is outside the \
             positive pid_t range"
        );
        return;
    };
    // SAFETY: `pid_t` is positive, so `kill` targets exactly that process
    // rather than the caller's process group or a group selected by a negative PID.
    let rc = unsafe { libc::kill(pid_t, sig) };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        tracing::warn!(
            "Firecracker stop signal {signal:?} to pid {pid} was NOT delivered: {error} \
             (the process may have already exited)"
        );
    }
}

/// Deliver `signal` to an already-captured, identity-checked Firecracker PID.
/// Firecracker runs as the invoking user, so the signal is a plain `kill`; no
/// elevation is involved. Best-effort: a delivery failure is logged, and the
/// caller's liveness probe is the authority on whether the process actually
/// stopped (so a lost race with a self-exiting process is not mistaken for a
/// failure).
fn fc_signal(pid: u32, signal: FcStopSignal) {
    #[cfg(target_os = "linux")]
    fc_direct_kill(pid, signal);

    #[cfg(not(target_os = "linux"))]
    let flag = match signal {
        FcStopSignal::Terminate => "",
        FcStopSignal::ForceKill => " -9",
    };
    #[cfg(not(target_os = "linux"))]
    let script = format!(
        r#"[ -f "/proc/{pid}/comm" ] && [ "$(cat /proc/{pid}/comm)" = "firecracker" ] && kill{flag} {pid}"#
    );
    #[cfg(not(target_os = "linux"))]
    match crate::host::shell::run_in_vm(&script) {
        Ok(out) if out.status.success() => {}
        Ok(_) | Err(_) => tracing::warn!(
            "Firecracker stop signal {signal:?} to pid {pid} did not report success \
             (the process may have already exited)"
        ),
    }
}

/// Read the pid `boot` recorded for the VM whose state dir is `vm_state_dir`.
/// `boot` only returns once the guest agent has answered, so the pid file is
/// already on disk by the time a caller reaches for it.
fn read_fc_pid(vm_state_dir: &str) -> Option<u32> {
    read_firecracker_pid(vm_state_dir).ok()
}

/// Resolve the pid a just-completed `boot` recorded, via the injected
/// `read_pid` closure, failing closed rather than defaulting to 0 on a read
/// miss. `boot` only returns once the guest agent has answered, so by this
/// point the pid file is on disk and a read failure is a real defect, not
/// "no live process" — `StandbyHandle::pid == 0` is the sentinel
/// `is_saved_state()` keys off, and both the pool's eviction (which only
/// SIGTERMs a non-saved-state handle) and its stale reaper (which routes
/// saved-state handles through TTL/park logic instead of a liveness probe)
/// would silently skip a live Firecracker process wearing that sentinel.
/// The closure is injected so this is unit-testable without booting anything.
fn resolve_standby_parent_pid(
    vm_id: &str,
    read_pid: impl FnOnce() -> Option<u32>,
) -> std::result::Result<u32, StandbyError> {
    read_pid().ok_or_else(|| {
        StandbyError::SpawnFailed(format!(
            "standby parent '{vm_id}' booted but its Firecracker pid could not be read"
        ))
    })
}

/// Refuse a live marker; retain stale bytes until launch/adoption replaces them.
fn validate_pid_marker_for_start(
    pid_file: &Path,
    is_running: impl FnOnce() -> Result<bool>,
) -> Result<()> {
    if !pid_file.exists() {
        return Ok(());
    }
    if is_running()? {
        bail!(
            "Firecracker recorded by {} is already running; refusing to replace its pid marker",
            pid_file.display()
        );
    }
    Ok(())
}

fn start_or_claim_firecracker(
    spec: &VmmSpec,
    state_dir: &Path,
    socket: &str,
    idle_shape: Option<crate::fc::idle_pool::IdleShape>,
    handoff: Option<&crate::driver::prepared_disks::LaunchWritableHandoff>,
) -> Result<(FirecrackerGuard, bool)> {
    let mut guard = FirecrackerGuard::pending();
    let claimed = match idle_shape {
        Some(shape) => {
            crate::fc::idle_pool::claim(shape, state_dir, Path::new(socket), &mut guard)?
        }
        None => false,
    };
    if !claimed {
        start_vm_firecracker_bounded(
            &state_dir.to_string_lossy(),
            socket,
            &spec.name,
            &mvm_core::spawn_scope::SpawnBounds::for_guest_memory(spec.memory_mib)
                .with_cpu_grant(spec.cpu_grant)
                .with_allowed_cpus(spec.allowed_cpus.clone()),
            &mut guard,
            handoff,
        )?;
    }
    Ok((guard, claimed))
}

/// SIGTERM → grace → SIGKILL escalation against a Firecracker process, mirroring
/// the raw stop path's shutdown escalation. The liveness probe, signal
/// delivery, clock, and sleep are injected so the decision — "did the process
/// stop, and if not did the signal even land?" — is unit-testable without a live
/// VM or wall-clock waits.
fn escalate_kill(
    grace: Duration,
    mut poll: impl FnMut(u32) -> Duration,
    mut is_running: impl FnMut() -> Result<bool>,
    mut signal: impl FnMut(FcStopSignal),
    mut now: impl FnMut() -> Instant,
    mut sleep: impl FnMut(Duration),
) -> Result<KillOutcome> {
    if !is_running()? {
        return Ok(KillOutcome::AlreadyStopped);
    }
    signal(FcStopSignal::Terminate);
    let deadline = now() + grace;
    let mut attempt = 0;
    while now() < deadline {
        if !is_running()? {
            return Ok(KillOutcome::Stopped);
        }
        sleep(poll(attempt));
        attempt = attempt.saturating_add(1);
    }
    // Grace lapsed; force-kill and re-probe to decide whether the signal landed.
    signal(FcStopSignal::ForceKill);
    if is_running()? {
        Ok(KillOutcome::StillRunning)
    } else {
        Ok(KillOutcome::Stopped)
    }
}

fn remove_pid_marker_if_matches(pid_file: &Path, pid: u32) {
    let marker_matches = std::fs::read_to_string(pid_file)
        .map(|recorded| recorded.trim() == pid.to_string())
        .unwrap_or(false);
    if marker_matches {
        let _ = std::fs::remove_file(pid_file);
    }
}

/// Terminate one already-captured Firecracker process and remove its marker
/// only after that exact PID is proven gone. The caller must capture `pid`
/// while `pid_file` is still trusted; this function never rereads the marker
/// for liveness or signal delivery.
pub(crate) fn terminate_firecracker_pid(name: &str, pid: u32, pid_file: &Path) -> Result<()> {
    let outcome = if let Ok(observer) =
        crate::host::process_exit::ProcessExitObserver::arm(pid as libc::pid_t)
    {
        fc_signal(pid, FcStopSignal::Terminate);
        let exited = crate::host::process_exit::wait_for_pid_exit(
            pid as libc::pid_t,
            Instant::now() + crate::driver::libkrun_process::STOP_TIMEOUT,
            Some(&observer),
        );
        if exited {
            KillOutcome::Stopped
        } else {
            fc_signal(pid, FcStopSignal::ForceKill);
            if crate::host::process_exit::wait_for_pid_exit(
                pid as libc::pid_t,
                Instant::now() + Duration::from_millis(500),
                Some(&observer),
            ) {
                KillOutcome::Stopped
            } else {
                KillOutcome::StillRunning
            }
        }
    } else {
        escalate_kill(
            crate::driver::libkrun_process::STOP_TIMEOUT,
            mvm_core::poll_backoff::poll_delay,
            || crate::fc::is_firecracker_pid_running(pid),
            |signal| fc_signal(pid, signal),
            Instant::now,
            std::thread::sleep,
        )?
    };
    finish_firecracker_kill(name, pid, pid_file, outcome)
}

fn finish_firecracker_kill(
    name: &str,
    pid: u32,
    pid_file: &Path,
    outcome: KillOutcome,
) -> Result<()> {
    match outcome {
        KillOutcome::AlreadyStopped | KillOutcome::Stopped => {
            remove_pid_marker_if_matches(pid_file, pid);
            Ok(())
        }
        KillOutcome::StillRunning => bail!(
            "Firecracker VM '{name}' is still running after SIGTERM and SIGKILL; \
             the stop signal could not be delivered"
        ),
    }
}

/// Resolve the externally visible state from a captured Firecracker PID and
/// an ownership-independent liveness probe. Keeping the probe injectable makes
/// the root-owned-process behavior deterministic on hosts without Firecracker.
fn firecracker_status_with(
    pid: Option<u32>,
    is_running: impl FnOnce(u32) -> Result<bool>,
) -> Result<VmStatus> {
    if let Some(pid) = pid
        && is_running(pid)?
    {
        Ok(VmStatus::Running)
    } else {
        Ok(VmStatus::Stopped)
    }
}

impl FcDriver {
    #[tracing::instrument(
        name = "fc.boot",
        skip_all,
        fields(vm = %spec.name, vcpus = spec.vcpus, memory_mib = spec.memory_mib)
    )]
    fn boot_with_handoff(
        &self,
        spec: &VmmSpec,
        handoff: Option<crate::driver::prepared_disks::LaunchWritableHandoff>,
    ) -> Result<Box<dyn RunningVm>> {
        if !spec.shares.is_empty() {
            bail!(
                "Firecracker does not support virtio-fs shares ({} requested);                  use the HVF or libkrun backend",
                spec.shares.len()
            );
        }
        anyhow::ensure!(
            handoff.is_some() || spec.trusted_builder || !spec.has_persistent_writable(),
            "persistent writable Firecracker disks require prepared descriptor custody"
        );
        let bounds = mvm_core::spawn_scope::SpawnBounds::for_guest_memory(spec.memory_mib)
            .with_cpu_grant(spec.cpu_grant)
            .with_allowed_cpus(spec.allowed_cpus.clone());
        crate::fc::validate_required_scope(&spec.name, &bounds)?;
        let kernel_path = resolve_fc_kernel_path(spec)?;

        let state_dir = vm_state_dir(&spec.name);
        std::fs::create_dir_all(&state_dir)
            .map_err(|e| anyhow!("create state dir {}: {e}", state_dir.display()))?;
        let mut trace = LaunchTraceRecorder::new("fc");
        let pid_file = fc_pid_path(&spec.name)
            .ok_or_else(|| anyhow!("resolve Firecracker pid path for '{}'", spec.name))?;
        // Keep even stale marker bytes until this attempt has passed all
        // preparation and actually starts replacing the old state.
        let pid_file_str = pid_file.to_string_lossy().into_owned();
        for marker in [&pid_file, &state_dir.join(".fc-pid")] {
            validate_pid_marker_for_start(marker, || {
                crate::fc::is_vm_running(&marker.to_string_lossy())
            })?;
        }

        let abs_dir = state_dir.to_string_lossy().into_owned();
        // Under the state dir unless that is too deep for a Unix socket, in
        // which case the API socket, the vsock mux and every guest-dialed
        // socket move together to the short fallback namespace.
        let runtime_dir = crate::fc::fc_vsock_runtime_dir(&abs_dir);
        std::fs::create_dir_all(&runtime_dir)
            .map_err(|e| anyhow!("create runtime dir {}: {e}", runtime_dir.display()))?;

        // Convert the workload kernel to an FC-loadable image (x86_64 bzImage →
        // extracted ELF; aarch64 Image passthrough), reusing the same helper the
        // raw path calls so the driver never diverges from host kernel-prep.
        let kernel_for_boot = crate::host::fc_kernel::ensure_fc_loadable_kernel(&kernel_path)
            .with_context(|| {
                format!(
                    "preparing FC-loadable kernel from {}",
                    kernel_path.display()
                )
            })?;

        // Four spans inside this boot, emitted at debug. `driver_boot` is one
        // opaque number to the launch sample, and on this backend it covers
        // both VMM start and guest boot — the two things a cold-start budget
        // most needs told apart. A trace-level split is not the sidecar the
        // launch sample uses; it is the cheapest thing that makes the residual
        // attributable without widening the driver trait for a diagnostic.
        let boot_started = Instant::now();

        // Spawn the Firecracker daemon (writes fc.pid, waits for its API socket).
        let socket = crate::fc::fc_api_socket_path(&abs_dir);
        // A workload whose scope limits an idle process already carries takes
        // that process instead of starting one; anything else starts its own.
        let idle_shape = crate::fc::idle_pool::IdleShape::for_launch(spec)
            .filter(|_| handoff.is_none() && crate::fc::idle_pool::enabled());
        let (mut firecracker_guard, claimed) =
            start_or_claim_firecracker(spec, &state_dir, &socket, idle_shape, handoff.as_ref())?;
        let spawned_at = Instant::now();
        tracing::debug!(
            vm = %spec.name,
            ms = boot_started.elapsed().as_secs_f64() * 1000.0,
            claimed,
            "fc boot: process spawn + API socket"
        );

        // Firecracker runs as the invoking user and created the socket, so the
        // config sequence below speaks to it in-process.

        // Drive the NIC-less API config sequence, asking only for what the
        // Firecracker behind this socket supports. All PUTs share one
        // connection: Firecracker answers keep-alive, so reusing it saves
        // ~10 connect round trips.
        let caps = running_fc_capabilities(&socket);
        let vsock_uds = firecracker_vsock_uds_path(&abs_dir);
        let puts = fc_config_api_puts(
            spec,
            &kernel_for_boot.to_string_lossy(),
            &vsock_uds,
            &abs_dir,
            caps,
        );
        let mut session =
            api_session(&socket).context("opening Firecracker API session for boot config")?;
        for put in &puts {
            api_put_session(&mut session, &put.path, &put.body)
                .with_context(|| format!("Firecracker API PUT {}", put.path))?;
        }
        if let Some(handoff) = handoff.as_ref() {
            crate::fc::io::FirecrackerIO::new(PathBuf::from(&socket))
                .verify_writable_writer(handoff)?;
        }
        crate::fc::secure_vsock_socket_for_caller(&vsock_uds)
            .context("restrict Firecracker vsock socket to the invoking user")?;

        trace.mark("vmm_start");

        // Wire the guest-dial egress/broker bridges and bind the workload-exit
        // capture — the whole host channel set must be in place before the guest
        // boots and dials out.
        arm_host_channels(&spec.vsock, &state_dir, &runtime_dir)?;

        let configured_at = Instant::now();
        tracing::debug!(
            vm = %spec.name,
            ms = (configured_at - spawned_at).as_secs_f64() * 1000.0,
            "fc boot: API config sequence"
        );

        // Boot the configured instance (same session).
        api_put_session(
            &mut session,
            "/actions",
            r#"{"action_type": "InstanceStart"}"#,
        )
        .context("Firecracker API PUT /actions InstanceStart")?;
        drop(session);
        let started_at = Instant::now();
        tracing::debug!(
            vm = %spec.name,
            ms = (started_at - configured_at).as_secs_f64() * 1000.0,
            "fc boot: InstanceStart"
        );

        // Confirm the guest is up: a successful agent CONNECT over the vsock mux
        // means userspace booted and the agent is listening. Bounded so a guest
        // that never comes up fails closed rather than hanging forever.
        // Backoff, not a tick. This was a flat 200 ms sleep, which put a 200 ms
        // floor under every Firecracker launch: the driver confirms boot before
        // returning, so this wait sits inside the span the cold-launch budget
        // is measured against, and a guest that answered in 20 ms was reported
        // as taking a full tick to do it.
        // ...when there is an agent to confirm. A Stage 0 guest is the Nix
        // seed's `stage0-init`, which serves no agent port, so waiting for one
        // would burn the whole deadline and then report a guest-agent timeout
        // for a guest that was never going to have an agent. Its liveness is
        // the console + the run-to-completion poll the builder runner owns.
        // `while` rather than `loop`, and the condition is loop-invariant: it
        // is a skip-the-whole-wait guard, not a per-iteration test.
        let deadline = Instant::now() + AGENT_READY_TIMEOUT;
        let mut attempt = 0u32;
        while spec.serves_guest_agent() {
            // Fail fast if Firecracker itself died on boot (kernel panic,
            // rejected config) rather than waiting out the full agent deadline.
            // The console log carries the actionable detail. Probed ownership-
            // independently of who owns the process.
            if !crate::fc::is_vm_running(&pid_file_str)? {
                bail!(
                    "Firecracker process for '{}' exited before its guest agent came up; see {}/console.log",
                    spec.name,
                    abs_dir
                );
            }
            // This loop already owns the deadline and backoff. A normal RPC
            // connection retries transient races internally, starting with a
            // 100 ms delay; nesting that cadence here charged every fast boot
            // whose first probe was early an extra 100 ms. Firecracker exposes
            // no stable host event for "the guest bound this vsock port", so
            // retain this bounded compatibility poll with one CONNECT attempt
            // per probe and verify VMM identity on every pass above.
            if connect_to_port_once(&vsock_uds, GUEST_AGENT_PORT, AGENT_READY_PROBE_TIMEOUT_SECS)
                .is_ok()
            {
                break;
            }
            if Instant::now() >= deadline {
                bail!(
                    "Firecracker guest agent did not answer within {AGENT_READY_TIMEOUT:?}; see {}/console.log",
                    abs_dir
                );
            }
            std::thread::sleep(guest_ready_poll_delay(attempt));
            attempt = attempt.saturating_add(1);
        }

        tracing::debug!(
            vm = %spec.name,
            ms = started_at.elapsed().as_secs_f64() * 1000.0,
            "fc boot: guest boot to serving agent"
        );

        trace.mark("guest_boot");
        trace.write_driver_to(&state_dir);
        // The guest is up; prepare the next launch's process while this one
        // runs its workload.
        if let Some(shape) = idle_shape {
            crate::fc::idle_pool::refill_in_background(shape);
        }

        let vm = Box::new(FcRunningVm {
            id: VmId(spec.name.clone()),
            state_dir,
            pid_file,
            pid: Some(read_firecracker_pid(&abs_dir).with_context(|| {
                format!("capture Firecracker pid for '{}' after boot", spec.name)
            })?),
            vsock_uds,
            flush_via_agent: spec.serves_guest_agent(),
        });
        firecracker_guard.defuse();
        Ok(vm)
    }
}

impl VmmDriver for FcDriver {
    fn name(&self) -> &str {
        "firecracker"
    }

    fn kind(&self) -> BackendKind {
        BackendKind::Firecracker
    }

    fn is_available(&self) -> Result<bool> {
        crate::fc::host::is_launchable()
    }

    fn capabilities(&self) -> VmCapabilities {
        // The runner-backed, NIC-less profile — unlike the retired raw
        // Firecracker configuration, which advertised a routable TAP. The
        // converged driver carries no guest NIC and routes egress solely over
        // the vsock proxy, matching libkrun and hvf. Pause/resume and balloon
        // stay true (both are wired through this driver's boot + running-VM
        // handle).
        //
        // Live-memory snapshots are wired: `machine fork` of a running machine
        // pauses the parent, captures the full memory + vmstate triple, and
        // resumes it, and a forked child restores that state into a fresh VMM
        // whose device paths were remapped into the child's own state dir. A
        // guest has no NIC, so a forked child has no host network identity to
        // collide with its parent — the vsock UDS the snapshot records is the
        // per-child resource, remapped per child before its VMM starts. The
        // no-NIC device-model guard still runs between a child's load and
        // resume, so a NIC-carrying snapshot can never execute. The wired
        // restore surface is the fork path (`vm checkpoint fork`, `machine
        // fork`/`restore`); the trait-level `warm_start` seam stays on the
        // trait default, same posture as the HVF runner's save-restore tier.
        //
        // `standby_pool` is the saved-state/preloaded-child path, not arbitrary
        // named-VM snapshot support. Refill captures a clean factory parent,
        // materializes one child, loads Firecracker paused, and runs the
        // no-NIC guard before publishing the pool record. Claims then wire
        // their own channels and resume that already-loaded child. The
        // authenticated identity handshake still gates admission after
        // resume, so preloading changes placement of VMM work, not authority.
        VmCapabilities {
            // What Firecracker will actually boot, so a portable oversized
            // request is clamped to a count that runs rather than to one the
            // API refuses a step later. See `MAX_VCPUS`.
            max_vcpus: Some(MAX_VCPUS),
            pause_resume: true,
            snapshots: false,
            snapshot_capability: SnapshotCapability::LiveMemory,
            standby_pool: true,
            vsock: true,
            // GPU remoting rides the multiplexed vsock device; the
            // guest-dial bridge lands the GPU port on its host UDS.
            gpu: true,
            // The host reaches any guest port through the vsock mux's
            // `CONNECT` handshake.
            guest_mailbox: true,
            tap_networking: false,
            no_routable_guest_nic: true,
            host_vsock_proxy: true,
            balloon: true,
            fs_quick_checkpoint: false,
            // Named explicitly, not left at the all-`None` struct-update
            // default: on Linux a cgroup can bound any process, and
            // Firecracker runs as a direct child of this driver — no
            // mvm-*-supervisor binary in front of it — so the cgroup goes
            // on that child process directly. Placement is probed: the scope
            // carries a CPU set only where cpuset is delegated to it.
            resource_controls: ResourceControls::on_host(
                BackendKind::Firecracker,
                mvm_core::spawn_scope::cpuset_gap().is_none(),
            ),
            ..VmCapabilities::default()
        }
    }

    fn security_profile(&self) -> BackendSecurityProfile {
        // Tier 1, full posture: all seven CI-enforced claims hold, hardware
        // isolation via KVM, verified boot via dm-verity. The canonical
        // table entry lives in mvm-contract so this profile cannot drift
        // from the matrix `mvmctl doctor` renders.
        BackendSecurityProfile::for_kind(BackendKind::Firecracker).clone()
    }

    fn workload_base_bootargs(&self, has_disk: bool) -> String {
        fc_base_bootargs(has_disk)
    }

    fn spawn_standby_parent(
        &self,
        req: &StandbyParentSpawn<'_>,
    ) -> std::result::Result<StandbyHandle, StandbyError> {
        let spec = req.spec;

        // The boot inputs arrive fully assembled from the role layer, which
        // derives them from the launch this parent will serve using the same
        // mappers a workload boot uses. The driver adds nothing: a parent that
        // boots a shape of this driver's own invention would hand that shape to
        // every child restored from it.
        //
        // `boot` returns only once the guest agent answered over vsock, so the
        // memory captured next is of a fully-booted, ready guest — that is what
        // lets a restored child skip boot entirely.
        let vm = self
            .boot(req.boot)
            .map_err(|e| StandbyError::SpawnFailed(format!("boot standby parent: {e}")))?;

        // Deliberately left running: the caller captures its live memory, and
        // Firecracker outlives this handle. A pid we can't read is a real
        // failure at this point (see `resolve_standby_parent_pid`), so the
        // just-booted process is killed rather than handed back as an
        // untracked "saved state" standby.
        let pid = match resolve_standby_parent_pid(&spec.id, || read_fc_pid(&spec.vm_state_dir)) {
            Ok(pid) => pid,
            Err(e) => {
                let _ = vm.kill();
                return Err(e);
            }
        };
        drop(vm);

        Ok(StandbyHandle {
            id: spec.id.clone(),
            // Propagate the template identity: a parent bound to one template
            // must never be claimable by a launch of another.
            template_id: spec.template_id.clone(),
            control_socket: spec.control_socket.clone(),
            pid,
            kernel_sha256: spec.kernel_sha256.clone(),
            vcpus: spec.vcpus,
            mem_mib: spec.mem_mib,
            binding_nonce: spec.binding_nonce.clone(),
            spawned_unix_secs: mvm_core::time::now_unix_secs(),
            state: StandbyState::Idle,
            image_sha256: spec.image_sha256.clone(),
            root_strategy: spec.root_strategy,
            vsock_egress: spec.vsock_egress,
            // The caller captures the parent and stamps this.
            parent_checkpoint: None,
            preloaded_child_vm_name: None,
        })
    }

    fn vm_full_control(&self, vm_name: &str) -> Option<Box<dyn crate::checkpoint::VmFullControl>> {
        Some(Box::new(crate::fc::FcVmFullControl::new(vm_name)))
    }

    fn supports_preloaded_standby(&self) -> bool {
        true
    }

    fn late_volume_slots(&self) -> u8 {
        mvm_agentd::late_volumes::MAX_SLOTS
    }

    fn preload_standby_child(
        &self,
        req: &PreloadChildRequest<'_>,
    ) -> std::result::Result<PreloadedChild, StandbyError> {
        if !req.child_dir.is_dir() {
            return Err(StandbyError::SpawnFailed(format!(
                "preload child '{}': state dir {} is missing",
                req.child_vm_name,
                req.child_dir.display()
            )));
        }
        if !req.child_dir.join("memory.bin").exists() && !req.child_dir.join("mem.bin").exists() {
            return Err(StandbyError::SpawnFailed(format!(
                "preload child '{}': materialized state has no saved memory image",
                req.child_vm_name
            )));
        }
        crate::host::late_volumes::ensure_placeholders(req.child_dir, self.late_volume_slots())
            .map_err(|error| preload_spawn_error("create late-volume placeholders", error))?;
        crate::fc::FcForkRestorer
            .restore_fork_paused(
                req.child_vm_name,
                req.child_dir,
                &crate::fc::ForkRuntimeEvidence {
                    observation_sha256: req.runtime_artifacts_sha256.ok_or_else(|| {
                        StandbyError::SpawnFailed(
                            "Firecracker preload requires authenticated runtime evidence".into(),
                        )
                    })?,
                    anchors_sha256: req.device_anchors_sha256.ok_or_else(|| {
                        StandbyError::SpawnFailed(
                            "Firecracker preload requires authenticated device anchors".into(),
                        )
                    })?,
                    reseeded_identity_sha256: None,
                },
            )
            .map_err(|error| preload_spawn_error("load paused child", error))?;
        let pid = read_firecracker_pid(&req.child_dir.to_string_lossy())
            .map_err(|e| StandbyError::SpawnFailed(format!("read paused child pid: {e}")))?;
        Ok(PreloadedChild {
            pid,
            control_socket: req.child_dir.join("fc.socket").display().to_string(),
        })
    }

    fn check_preloaded_child(
        &self,
        child_vm_name: &str,
        child_dir: &Path,
    ) -> std::result::Result<(), PreloadedResumeError> {
        if !child_dir.is_dir() {
            return Err(unusable_preloaded_child(
                child_vm_name,
                child_dir,
                format!("state dir {} is missing", child_dir.display()),
            ));
        }
        crate::fc::fc_api::answers_within(
            &child_dir.join("fc.socket"),
            PRELOADED_CHILD_PROBE_TIMEOUT,
        )
        .map_err(|error| {
            unusable_preloaded_child(
                child_vm_name,
                child_dir,
                format!("its Firecracker does not answer: {error:#}"),
            )
        })
    }

    fn resume_preloaded_child(
        &self,
        req: &ChildForkRequest<'_>,
    ) -> std::result::Result<(), PreloadedResumeError> {
        let started = std::time::Instant::now();
        let runtime_dir = req.child_dir.join("runtime");
        std::fs::create_dir_all(&runtime_dir)
            .map_err(anyhow::Error::from)
            .and_then(|()| arm_host_channels(req.channels, req.child_dir, &runtime_dir))
            .map_err(|error| {
                unusable_preloaded_child(
                    req.child_vm_name,
                    req.child_dir,
                    format!("setting up host channels: {error:#}"),
                )
            })?;
        crate::agent_debug::phase("fc-resume", started, "phase=channels_armed");
        // From here the child's evidence is read and checked, and then it is
        // resumed: every failure is refused, never an unusable child.
        (|| {
            let devices = crate::fc::host::fork_devices_for(req.child_vm_name, req.child_dir)?;
            let io = crate::fc::io::FirecrackerIO::new(req.child_dir.join("fc.socket"))
                .forking_onto(devices);
            crate::agent_debug::phase("fc-resume", started, "phase=devices_built");
            crate::fc::host::resume_preloaded_fork_child(
                &io,
                req.child_dir,
                req.runtime_artifacts_sha256,
                req.device_anchors_sha256,
                req.late_volumes,
            )
        })()
        .map_err(|error| {
            PreloadedResumeError::Refused(StandbyError::ClaimFailed(format!("{error:#}")))
        })
    }

    fn fork_standby_child(
        &self,
        req: &ChildForkRequest<'_>,
    ) -> std::result::Result<(), StandbyError> {
        if !req.child_dir.exists() {
            return Err(StandbyError::ClaimFailed(format!(
                "fork child '{}': child dir {} was never materialized",
                req.child_vm_name,
                req.child_dir.display()
            )));
        }
        // The restorer renames `memory.bin` to Firecracker's canonical load
        // name, so accept either — but require one. Without saved memory this
        // would quietly become a cold boot, losing the whole point of the pool.
        if !req.child_dir.join("memory.bin").exists() && !req.child_dir.join("mem.bin").exists() {
            return Err(StandbyError::ClaimFailed(format!(
                "fork child '{}': clone at {} carries no saved memory image",
                req.child_vm_name,
                req.child_dir.display()
            )));
        }

        // Arm the child's host channel set before anything resumes it. The
        // restore below brings the guest back already booted, so the moment its
        // vCPUs run it can dial its egress endpoint, its broker and its exit
        // reporter; a cold boot gets the same wiring, just with a whole kernel
        // boot of slack. Wiring after the restore would leave a live guest
        // dialing sockets that do not exist — egress dark, host services
        // silently unavailable, and no exit code recorded.
        let runtime_dir = req.child_dir.join("runtime");
        std::fs::create_dir_all(&runtime_dir).map_err(|e| {
            StandbyError::ClaimFailed(format!(
                "fork child '{}': create runtime dir {}: {e}",
                req.child_vm_name,
                runtime_dir.display()
            ))
        })?;
        arm_host_channels(req.channels, req.child_dir, &runtime_dir).map_err(|e| {
            StandbyError::ClaimFailed(format!(
                "fork child '{}': wiring its host channels: {e}",
                req.child_vm_name
            ))
        })?;

        // Restore the parent's saved memory into a fresh VMM under the child's
        // own identity, born inside the CPU scope its admitted plan grants. The
        // device-model guard between load and resume refuses any snapshot
        // carrying a network interface, so a restored child cannot reintroduce a
        // path off the box that bypasses vsock.
        crate::host::late_volumes::ensure_placeholders(req.child_dir, self.late_volume_slots())
            .map_err(|e| {
                StandbyError::ClaimFailed(format!(
                    "fork child '{}': creating late-volume placeholders: {e:#}",
                    req.child_vm_name
                ))
            })?;
        crate::fc::FcForkRestorer
            .restore_fork_attaching(
                req.child_vm_name,
                req.child_dir,
                req.cpu_grant,
                req.late_volumes,
                &crate::fc::ForkRuntimeEvidence {
                    observation_sha256: req.runtime_artifacts_sha256.ok_or_else(|| {
                        StandbyError::ClaimFailed(
                            "Firecracker restore requires authenticated runtime evidence".into(),
                        )
                    })?,
                    anchors_sha256: req.device_anchors_sha256.ok_or_else(|| {
                        StandbyError::ClaimFailed(
                            "Firecracker restore requires authenticated device anchors".into(),
                        )
                    })?,
                    reseeded_identity_sha256: None,
                },
            )
            .map_err(fork_restore_error)?;
        Ok(())
    }

    fn boot(&self, spec: &VmmSpec) -> Result<Box<dyn RunningVm>> {
        self.boot_with_handoff(spec, None)
    }

    #[cfg(unix)]
    fn boot_verified_kernel(
        &self,
        spec: &VmmSpec,
        kernel: &crate::host::restore_image::VerifiedRestoreFile,
    ) -> Result<Box<dyn RunningVm>> {
        kernel::boot_descriptor(self, spec, kernel)
    }

    #[cfg(unix)]
    fn boot_custodied(
        &self,
        spec: &VmmSpec,
        files: crate::driver::prepared_disks::PreparedBootFiles<'_>,
    ) -> Result<Box<dyn RunningVm>> {
        files.require_no_data()?;
        let crate::driver::prepared_disks::PreparedBootFiles {
            kernel,
            writable: disks,
            ..
        } = files;
        disks.validate_spec(spec)?;
        if disks.is_empty() {
            return match kernel {
                Some(kernel) => kernel::boot_descriptor(self, spec, kernel),
                None => self.boot_with_handoff(spec, None),
            };
        }
        let handoff = disks.into_launch_handoff(spec)?;
        let projected = handoff.projected().clone();
        match kernel {
            Some(kernel) => kernel::boot_descriptor_custodied(self, &projected, kernel, handoff),
            None => self.boot_with_handoff(&projected, Some(handoff)),
        }
    }

    fn attach(&self, id: &VmId) -> Result<Box<dyn RunningVm>> {
        // The handle is entirely disk-backed (the fc.pid marker + the persisted
        // workload-exit code under the VM's state dir), so reattaching is just
        // re-deriving those paths — no live boot state to recover.
        let state_dir = vm_state_dir(&id.0);
        let vsock_uds = firecracker_vsock_uds_path(&state_dir.to_string_lossy());
        let pid_file = fc_pid_path(&id.0)
            .ok_or_else(|| anyhow!("resolve Firecracker pid path for '{}'", id.0))?;
        let pid = if pid_file.exists() {
            Some(
                read_firecracker_pid(&state_dir.to_string_lossy()).with_context(|| {
                    format!("capture Firecracker pid for '{}' while attaching", id.0)
                })?,
            )
        } else {
            None
        };
        Ok(Box::new(FcRunningVm {
            pid_file,
            pid,
            state_dir,
            vsock_uds,
            id: id.clone(),
            // A reattached handle cannot see the boot spec; keep the flush,
            // which is what every workload guest needs.
            flush_via_agent: true,
        }))
    }

    fn guest_channel_info(&self, _id: &VmId) -> Result<GuestChannelInfo> {
        anyhow::bail!("firecracker does not provide guest channel info")
    }

    fn host_dial_route(&self, state_dir: &Path, _port: u32) -> Option<HostDialRoute> {
        Some(dial::mux_route(state_dir))
    }
}

/// A live Firecracker VM: the detached `firecracker` daemon tracked by its PID
/// file, with the workload's exit code persisted under its state dir and the
/// vsock mux UDS for host→guest dials.
struct FcRunningVm {
    id: VmId,
    state_dir: PathBuf,
    pid_file: PathBuf,
    /// Process identity captured while attaching, before any sidecar teardown
    /// can remove the recovery marker. `None` represents an already-stopped VM.
    pid: Option<u32>,
    /// The single host-side vsock mux UDS (`<state_dir>/runtime/v.sock`); the
    /// host dials guest ports through the CONNECT handshake on this socket.
    vsock_uds: String,
    /// Whether stopping asks the guest agent to flush filesystems first. False
    /// for a guest booted without an agent port (a builder or Stage 0 guest),
    /// which has no agent to ask and flushes its own disks before halting.
    flush_via_agent: bool,
}

impl RunningVm for FcRunningVm {
    fn id(&self) -> &VmId {
        &self.id
    }

    fn host_process_id(&self) -> Option<u32> {
        self.pid
    }

    fn wait(&self) -> Result<VmExitStatus> {
        Ok(crate::host::workload_wait::wait_for_workload_exit(
            &self.state_dir,
        ))
    }

    fn prepare_stop(&self) -> Result<()> {
        if !self.flush_via_agent {
            return Ok(());
        }
        let Some(pid) = self.pid else {
            return Ok(());
        };
        if !crate::fc::is_firecracker_pid_running(pid)? {
            return Ok(());
        }
        let started = Instant::now();
        let api_socket = crate::fc::fc_api_socket_path(&self.state_dir.to_string_lossy());
        let api_socket = Path::new(&api_socket);
        let result = prepare_firecracker_stop(
            instance_paused(api_socket),
            || paused_by_sealed_pause(&self.state_dir, pid),
            || {
                crate::fc::call(api_socket, "PATCH", "/vm", Some(r#"{"state":"Resumed"}"#))
                    .map(drop)
            },
            || prepare_guest_filesystems_for_stop(&self.vsock_uds),
        );
        tracing::debug!(
            ms = started.elapsed().as_secs_f64() * 1000.0,
            ok = result.is_ok(),
            "fc stop: guest filesystem flush"
        );
        result
    }

    fn kill(&self) -> Result<()> {
        // Firecracker runs as the invoking user, so the signal is a plain
        // kill, sent only to the Firecracker serving this VM's socket. The escalation is SIGTERM → grace →
        // SIGKILL, mirroring the raw stop path.
        let Some(pid) = self.pid else {
            return Ok(());
        };
        // A pid that is a Firecracker serving another socket belongs to
        // another VM now, and is never signalled.
        let socket = crate::fc::fc_api_socket_path(&self.state_dir.to_string_lossy());
        if !crate::fc::is_firecracker_for_socket(pid, Path::new(&socket))? {
            remove_pid_marker_if_matches(&self.pid_file, pid);
            return Ok(());
        }
        terminate_firecracker_pid(&self.id.0, pid, &self.pid_file)
    }

    fn process_identity(&self) -> Result<Option<crate::host::process_identity::ProcessIdentity>> {
        let Some(pid) = self.pid else {
            return Ok(None);
        };
        let socket = crate::fc::fc_api_socket_path(&self.state_dir.to_string_lossy());
        bind_process_to_socket(
            &self.id.0,
            pid,
            |pid| crate::fc::is_firecracker_for_socket(pid, Path::new(&socket)),
            crate::host::process_identity::ProcessIdentity::capture,
        )
    }

    fn pause(&self) -> Result<()> {
        // Firecracker exposes vCPU pause via the control API; reuse the existing
        // FC control helper (PATCH /vm InstanceState) keyed by the VM name.
        crate::fc::pause_vm(&self.id.0)
    }

    fn resume(&self) -> Result<()> {
        crate::fc::resume_vm(&self.id.0)
    }

    fn status(&self) -> Result<VmStatus> {
        // Probe via /proc/<pid>/comm, reusing FC's own liveness helper, so a
        // recycled pid is not mistaken for the VMM.
        firecracker_status_with(self.pid, crate::fc::is_firecracker_pid_running)
    }

    fn vsock_connect(&self, guest_port: u32) -> Result<Box<dyn DuplexStream>> {
        // Firecracker multiplexes every host→guest connection over the single
        // vsock UDS, selecting the destination port via the `CONNECT <port>\n`
        // handshake. Restricted to agent, telemetry and dev-only console data
        // ports (a sealed prod boot registers no console listeners), mirroring
        // the other drivers' allow-list.
        if !super::host_dialable_port(guest_port) {
            bail!(
                "Firecracker driver vsock_connect supports only the agent port \
                 ({GUEST_AGENT_PORT}), telemetry and dev console data ports ({}..={}); got {guest_port}",
                CONSOLE_PORT_BASE + 1,
                CONSOLE_PORT_BASE + 128,
            );
        }
        let stream = connect_to_port(&self.vsock_uds, guest_port, VSOCK_CONNECT_TIMEOUT_SECS)
            .with_context(|| {
                format!(
                    "connect to Firecracker vsock port {guest_port} via {}",
                    self.vsock_uds
                )
            })?;
        Ok(Box::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::spec::{ConsoleCapture, VirtioFsShare};
    use mvm_agentd::vsock::{BROKER_PORT, EGRESS_PORT};

    fn host_dials(service: GuestService, uds: &str) -> VsockPort {
        VsockPort {
            service,
            host_uds: uds.into(),
            direction: VsockDirection::HostDials,
        }
    }

    fn guest_dials(service: GuestService, uds: &str) -> VsockPort {
        VsockPort {
            service,
            host_uds: uds.into(),
            direction: VsockDirection::GuestDials,
        }
    }

    /// The four standing channels a workload VM carries: the agent RPC the host
    /// dials, and the egress, broker and exit ports the guest dials.
    fn workload_channels() -> Vec<VsockPort> {
        vec![
            host_dials(GuestService::MachineControl, "/run/agent.sock"),
            guest_dials(GuestService::NetworkFlow, "/run/egress.sock"),
            guest_dials(GuestService::Broker, "/run/broker.sock"),
            guest_dials(GuestService::WorkloadExit, "/state/w/workload.exit"),
        ]
    }

    #[test]
    fn workload_channels_carry_exactly_one_network_flow_and_no_l3() {
        let ports = workload_channels();
        let mut services: Vec<_> = ports.iter().map(|p| p.service).collect();
        services.sort();
        let expected = [
            GuestService::MachineControl,
            GuestService::WorkloadExit,
            GuestService::Broker,
            GuestService::NetworkFlow,
        ];
        assert_eq!(
            services, expected,
            "workload channels must contain exactly one NetworkFlow and no retired L3 services"
        );
    }

    fn spec_with(kernel: KernelImage, vsock: Vec<VsockPort>, blocks: Vec<BlockDev>) -> VmmSpec {
        VmmSpec {
            name: "w".into(),
            kernel,
            initramfs: None,
            cmdline: String::new(),
            vcpus: 2,
            cpu_grant: None,
            allowed_cpus: None,
            memory_mib: 512,
            mem_initial_mib: None,
            blocks,
            shares: vec![],
            vsock,
            console: ConsoleCapture {
                log_path: "/tmp/console.log".into(),
            },
            trusted_builder: false,
            // Not a persistent builder: nothing here outlives its launcher.
            builder_egress_endpoint: None,
            plan_binding: None,
        }
    }

    #[test]
    fn direct_boot_refuses_unprepared_persistent_writable_disks() {
        let spec = spec_with(
            KernelImage::Bundled,
            vec![],
            vec![BlockDev {
                source: "/proc/1/fd/3".into(),
                read_only: false,
                ephemeral: false,
                slot: 0,
            }],
        );
        let error = FcDriver::new().boot(&spec).err().expect("custody refusal");
        assert!(error.to_string().contains("prepared descriptor custody"));
    }

    fn ro_block(source: &str, slot: u8) -> BlockDev {
        BlockDev {
            source: source.into(),
            read_only: true,
            ephemeral: false,
            slot,
        }
    }

    #[test]
    fn cold_driver_bounds_refusal_preserves_existing_state_without_shell_cleanup() {
        let scratch = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.set("MVM_HOME", scratch.path());
        let empty = scratch.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        env.set("PATH", &empty);
        env.remove("XDG_RUNTIME_DIR");
        env.remove("DBUS_SESSION_BUS_ADDRESS");
        let mut spec = spec_with(KernelImage::Path("/unused".into()), vec![], vec![]);
        let state = vm_state_dir(&spec.name);
        std::fs::create_dir_all(&state).unwrap();
        for name in ["fc.pid", ".fc-pid", "spawn-scope", "fc.socket"] {
            std::fs::write(state.join(name), name.as_bytes()).unwrap();
        }
        let _handler = crate::host::shell::mock::install_handler(|_| {
            panic!("child-free driver refusal must not launch or clean up");
        });
        for memory in [512, 0] {
            spec.memory_mib = memory;
            let error = FcDriver::new().boot(&spec).err().expect("bounds refusal");
            assert!(format!("{error:#}").contains("scope"), "{error:#}");
            for name in ["fc.pid", ".fc-pid", "spawn-scope", "fc.socket"] {
                assert_eq!(std::fs::read(state.join(name)).unwrap(), name.as_bytes());
            }
        }
    }

    #[test]
    fn lost_mechanism_after_preflight_does_not_arm_driver_cleanup() {
        let scratch = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path()).unwrap();
        let spec = spec_with(KernelImage::Path("/unused".into()), vec![], vec![]);
        crate::fc::validate_required_scope(
            &spec.name,
            &mvm_core::spawn_scope::SpawnBounds::for_guest_memory(spec.memory_mib),
        )
        .unwrap();
        std::fs::remove_file(scratch.path().join("bin/systemd-run")).unwrap();
        env.set("PATH", scratch.path().join("bin"));
        for name in ["fc.pid", ".fc-pid", "spawn-scope", "fc.socket"] {
            std::fs::write(scratch.path().join(name), name.as_bytes()).unwrap();
        }
        let _handler = crate::host::shell::mock::install_handler(|_| {
            panic!("lost mechanism must not run launch or cleanup");
        });
        let socket = scratch.path().join("fc.socket");
        assert!(
            start_or_claim_firecracker(&spec, scratch.path(), socket.to_str().unwrap(), None, None)
                .is_err()
        );
        for name in ["fc.pid", ".fc-pid", "spawn-scope", "fc.socket"] {
            assert_eq!(
                std::fs::read(scratch.path().join(name)).unwrap(),
                name.as_bytes()
            );
        }
    }

    #[test]
    fn marker_retirement_failure_never_launches_or_arms_cleanup() {
        let scratch = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path()).unwrap();
        // A Firecracker that resolves, so the launch reaches the retirement it
        // is testing instead of refusing earlier for want of a binary.
        env.set(
            crate::fc::binary::OVERRIDE_ENV,
            std::env::current_exe().unwrap(),
        );
        std::fs::write(scratch.path().join("fc.pid"), b"11111").unwrap();
        std::fs::create_dir(scratch.path().join(".fc-pid")).unwrap();
        let _handler = crate::host::shell::mock::install_handler(|_| {
            panic!("retirement failure must not launch or clean up");
        });
        let spec = spec_with(KernelImage::Path("/unused".into()), vec![], vec![]);
        let error = start_or_claim_firecracker(
            &spec,
            scratch.path(),
            scratch.path().join("fc.socket").to_str().unwrap(),
            None,
            None,
        )
        .err()
        .expect("retirement refuses a directory");
        assert!(format!("{error:#}").contains("retiring prior Firecracker"));
        // The commit-to-effects phase may have retired one marker before failing.
        assert!(!scratch.path().join("fc.pid").exists());
        assert!(scratch.path().join(".fc-pid").is_dir());
    }

    #[test]
    fn failed_launch_attempt_keeps_driver_cleanup_armed() {
        use std::sync::{Arc, Mutex};
        let scratch = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path()).unwrap();
        let named = std::env::current_exe().unwrap();
        env.set(crate::fc::binary::OVERRIDE_ENV, &named);
        for publish_new_marker in [false, true] {
            std::fs::write(scratch.path().join("fc.pid"), b"11111").unwrap();
            std::fs::write(scratch.path().join(".fc-pid"), b"22222").unwrap();
            let scripts = Arc::new(Mutex::new(Vec::new()));
            let capture = Arc::clone(&scripts);
            let state = scratch.path().to_path_buf();
            let _handler = crate::host::shell::mock::install_handler(move |script| {
                let mut scripts = capture.lock().unwrap();
                assert!(!state.join(".fc-pid").exists());
                if scripts.is_empty() {
                    assert!(
                        !state.join("fc.pid").exists(),
                        "old PID retired before launch"
                    );
                    if publish_new_marker {
                        std::fs::write(state.join("fc.pid"), b"33333").unwrap();
                    }
                } else if publish_new_marker {
                    assert_eq!(std::fs::read(state.join("fc.pid")).unwrap(), b"33333");
                } else {
                    assert!(
                        !state.join("fc.pid").exists(),
                        "cleanup cannot select old PID"
                    );
                }
                scripts.push(script.to_string());
                crate::host::shell::mock::MockResponse {
                    exit_code: 1,
                    stdout: String::new(),
                }
            });
            let spec = spec_with(KernelImage::Path("/unused".into()), vec![], vec![]);
            assert!(
                start_or_claim_firecracker(
                    &spec,
                    scratch.path(),
                    scratch.path().join("fc.socket").to_str().unwrap(),
                    None,
                    None,
                )
                .is_err()
            );
            let scripts = scripts.lock().unwrap();
            assert_eq!(scripts.len(), 2, "launch followed by cleanup");
            assert!(
                scripts[0].contains(&format!(
                    "exec {}",
                    crate::host::shell::shell_quote(named.to_str().unwrap())
                )),
                "the launch must exec the Firecracker it resolved: {}",
                scripts[0]
            );
            assert!(scripts[1].contains("kill "));
            assert!(!scripts[1].contains("sudo"));
        }
    }

    fn config_puts(spec: &VmmSpec) -> Vec<FcApiPut> {
        fc_config_api_puts(
            spec,
            "/img/vmlinux",
            "/state/w/runtime/v.sock",
            "/state/w",
            FcCapabilities::default(),
        )
    }

    fn body_for<'a>(puts: &'a [FcApiPut], path: &str) -> &'a str {
        puts.iter()
            .find(|p| p.path == path)
            .map(|p| p.body.as_str())
            .unwrap_or_else(|| panic!("no PUT for {path}"))
    }

    #[test]
    fn guest_filesystem_flush_requires_a_positive_sleep_prep_ack() {
        assert!(
            require_guest_filesystem_flush(GuestResponse::SleepPrepAck {
                success: true,
                detail: Some("synced".into()),
            })
            .is_ok()
        );

        let refused = require_guest_filesystem_flush(GuestResponse::SleepPrepAck {
            success: false,
            detail: Some("sync failed".into()),
        })
        .unwrap_err()
        .to_string();
        assert!(refused.contains("sync failed"), "got: {refused}");

        let unexpected = require_guest_filesystem_flush(GuestResponse::Pong)
            .unwrap_err()
            .to_string();
        assert!(unexpected.contains("unexpected"), "got: {unexpected}");
    }

    #[test]
    fn firecracker_stop_is_ordered_after_a_successful_guest_flush() {
        use std::cell::RefCell;

        let events = RefCell::new(Vec::new());
        stop_after_guest_flush(
            || {
                events.borrow_mut().push("flush");
                Ok(())
            },
            || {
                events.borrow_mut().push("terminate");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(events.into_inner(), ["flush", "terminate"]);
    }

    #[test]
    fn firecracker_stop_refuses_termination_when_guest_flush_fails() {
        use std::cell::Cell;

        let terminated = Cell::new(false);
        let err = stop_after_guest_flush(
            || anyhow::bail!("guest flush unavailable"),
            || {
                terminated.set(true);
                Ok(())
            },
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("guest flush unavailable"), "got: {err}");
        assert!(!terminated.get());
    }

    #[test]
    fn boot_rejects_virtio_fs_shares() {
        let mut spec = spec_with(
            KernelImage::Path("/img/Image".into()),
            workload_channels(),
            vec![],
        );
        spec.shares.push(VirtioFsShare {
            tag: "mvmroot".into(),
            host_path: "/host/root".into(),
            read_only: true,
            dax: true,
        });
        let result = FcDriver::new().boot(&spec);
        let err = match result {
            Err(e) => e.to_string(),
            Ok(_) => panic!("expected boot to fail for a spec with virtio-fs shares"),
        };
        assert!(
            err.contains("does not support virtio-fs shares"),
            "expected share-rejection error, got: {err}"
        );
    }

    #[test]
    fn identity_and_capabilities_report_the_flipped_nic_less_profile() {
        let d = FcDriver::new();
        assert_eq!(d.name(), "firecracker");
        assert_eq!(d.kind(), BackendKind::Firecracker);
        let caps = d.capabilities();
        assert!(caps.vsock);
        // No routable NIC + host vsock proxy, TAP off.
        assert!(caps.no_routable_guest_nic);
        assert!(caps.host_vsock_proxy);
        assert!(!caps.tap_networking);
        assert_eq!(caps.max_vcpus, Some(MAX_VCPUS));
        // The live-memory tier the fork path wires: `machine fork` of a
        // running parent captures and resumes it, and a forked child restores
        // into a fresh VMM with its device paths remapped into its own state
        // dir. No guest NIC exists, so nothing collides with the parent.
        assert_eq!(d.snapshot_capability(), SnapshotCapability::LiveMemory);
        // The driver reports the claim-bearing tier itself now, rather than
        // asking a legacy shell for it.
        assert_eq!(d.security_profile().tier, "Tier 1");
    }

    #[test]
    fn workload_base_bootargs_uses_ttys0_and_carries_no_nic_or_other_console() {
        let d = FcDriver::new();
        let disk = d.workload_base_bootargs(true);
        assert!(disk.contains("console=ttyS0"), "got: {disk}");
        // The disk base carries rootwait+init but NO `root=` declaration:
        // Firecracker appends the authoritative `root=/dev/vda ro|rw` from the
        // root drive's flags, and a second declaration here would contradict
        // it (exactly one root declaration reaches the guest).
        assert!(disk.contains("rootwait init=/init"), "got: {disk}");
        assert!(!disk.contains("root="), "got: {disk}");
        // No NIC tokens, and not another VMM's console.
        assert!(!disk.contains("mvm.ip="), "got: {disk}");
        assert!(!disk.contains("mvm.gw="), "got: {disk}");
        assert!(!disk.contains("hvc0"), "got: {disk}");
        assert!(!disk.contains("ttyAMA0"), "got: {disk}");

        // Verity / initramfs base: serial console only, no root/init token.
        let verity = d.workload_base_bootargs(false);
        assert_eq!(
            verity,
            "console=ttyS0 quiet loglevel=3 reboot=k panic=1 pci=off net.ifnames=0"
        );
        assert!(!verity.contains("root="), "got: {verity}");

        // There is no third shape: Firecracker never served a virtiofs root
        // and no driver does now, so neither base can name one.
        assert!(!disk.contains("virtiofs") && !verity.contains("virtiofs"));
    }

    #[test]
    fn guest_channel_info_is_unsupported_for_firecracker() {
        // Firecracker exposes no guest channel; the driver says so directly
        // instead of routing the question through a legacy shell.
        let d = FcDriver::new();
        let id = VmId("fc-guest-channel-info-test-vm".into());
        let err = d.guest_channel_info(&id).expect_err("no guest channel");
        assert!(
            err.to_string().contains("guest channel info"),
            "expected the no-guest-channel refusal, got: {err}"
        );
    }

    #[test]
    fn resolve_kernel_rejects_a_bundled_kernel() {
        // Firecracker has no bundled kernel; a bundled-kernel spec must not reach
        // the API.
        let spec = spec_with(KernelImage::Bundled, vec![], vec![]);
        assert!(resolve_fc_kernel_path(&spec).is_err());
        assert!(
            resolve_fc_kernel_path(&spec_with(
                KernelImage::Path("/img/vmlinux".into()),
                vec![],
                vec![]
            ))
            .is_ok()
        );
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_recipe_requires_loadable_bytes_without_extracting_siblings() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("held");
        std::fs::create_dir(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
        let source = root.path().join("slot-kernel");
        let spec = spec_with(KernelImage::Path(source.clone()), vec![], vec![]);
        for bytes in [
            b"\x7fELF synthetic format fixture".to_vec(),
            {
                let mut image = vec![0_u8; 64];
                image[56..60].copy_from_slice(b"ARM\x64");
                image
            },
            b"compressed or otherwise unsupported kernel".to_vec(),
        ] {
            std::fs::write(&source, &bytes).unwrap();
            let held = crate::host::restore_image::VerifiedRestoreFile::prepare(
                &source,
                &private,
                &mvm_core::plan::bundle::sha256_hex(&bytes),
            )
            .unwrap();
            assert_eq!(
                fc_descriptor_recipe(&spec, &held).is_ok(),
                crate::host::fc_kernel::is_elf(&bytes)
                    || crate::host::fc_kernel::is_arm64_image(&bytes)
            );
            assert!(
                fc_descriptor_recipe(&spec_with(KernelImage::Bundled, vec![], vec![]), &held)
                    .is_err()
            );
            assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 2);
            assert_eq!(std::fs::read_dir(&private).unwrap().count(), 0);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn descriptor_boot_source_reads_held_bytes_after_slot_replacement() {
        use std::os::unix::fs::FileExt;
        use std::os::unix::fs::PermissionsExt;

        // This is a real cross-process procfs read of the boot-source recipe,
        // not a Firecracker/KVM boot or a publisher signature witness.
        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("held");
        std::fs::create_dir(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
        let source = root.path().join("slot-kernel");
        let original = b"\x7fELF immutable producer continuity fixture";
        std::fs::write(&source, original).unwrap();
        let spec = spec_with(KernelImage::Path(source.clone()), vec![], vec![]);
        let held = crate::host::restore_image::VerifiedRestoreFile::prepare(
            &source,
            &private,
            &mvm_core::plan::bundle::sha256_hex(original),
        )
        .unwrap();
        let recipe = fc_descriptor_recipe(&spec, &held).unwrap();
        let path = resolve_fc_kernel_path(&recipe).unwrap();
        std::fs::remove_file(&source).unwrap();
        std::fs::write(&source, b"replacement after final verification").unwrap();
        assert_eq!(
            crate::host::fc_kernel::ensure_fc_loadable_kernel(&path).unwrap(),
            path,
            "descriptor mode must not extract, materialize, or consult a sibling cache"
        );
        let puts = fc_config_api_puts(
            &recipe,
            path.to_str().unwrap(),
            "/unused/vsock",
            "/unused/log",
            FcCapabilities::default(),
        );
        let boot: serde_json::Value =
            serde_json::from_str(body_for(&puts, "/boot-source")).unwrap();
        assert_eq!(boot["kernel_image_path"], path.to_str().unwrap());
        let read = mvm_core::env_hygiene::helper_command("/bin/cat")
            .arg(boot["kernel_image_path"].as_str().unwrap())
            .output()
            .unwrap();
        assert!(read.status.success());
        assert_eq!(read.stdout, original);
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 2);
        assert_eq!(std::fs::read_dir(&private).unwrap().count(), 0);
        // Match BootConfig::new's synchronous open while the borrow is
        // alive. The native-open file, not the saved procfs name, owns the
        // bytes after this handoff. FD numbers can be reused after Drop.
        let native = std::fs::File::open(&path).unwrap();
        drop(held);
        let mut consumed = vec![0; original.len()];
        native.read_exact_at(&mut consumed, 0).unwrap();
        assert_eq!(consumed, original);
        // Never reopen `path` here: its validity ended with the borrow.
    }

    #[test]
    fn a_firecracker_with_discard_offers_it_on_writable_drives_only() {
        let mut store = ro_block("/cache/nix-store-stage0-x86_64.img", 1);
        store.read_only = false;
        let blocks = vec![ro_block("/img/rootfs.ext4", 0), store];
        let caps = FcCapabilities {
            block_discard: true,
        };

        let puts = fc_drive_puts(&blocks, caps);

        assert!(!puts[0].body.contains("discard"), "{}", puts[0].body);
        assert!(
            puts[1]
                .body
                .ends_with(r#""is_read_only": false, "discard": true}"#),
            "{}",
            puts[1].body
        );
    }

    #[test]
    fn a_firecracker_without_discard_is_sent_no_discard_field() {
        // Firecracker before 1.17 rejects unknown drive fields, so the body a
        // writable store gets there must not mention discard at all.
        let mut store = ro_block("/cache/nix-store-x86_64.img", 0);
        store.read_only = false;

        let puts = fc_drive_puts(&[store], FcCapabilities::default());

        assert!(!puts[0].body.contains("discard"), "{}", puts[0].body);
    }

    #[test]
    fn drives_map_slot_ordered_blocks_to_vda_vdb_vdc_in_order() {
        // Out of slot order to prove sorting: the PUT order (== FC device-letter
        // order) must follow slot order, so slot 0 → first PUT (/dev/vda).
        let blocks = vec![
            ro_block("/img/overlay.ext4", 2),
            ro_block("/img/rootfs.verity", 1),
            ro_block("/img/rootfs.ext4", 0),
        ];
        let puts = fc_drive_puts(&blocks, FcCapabilities::default());
        let paths: Vec<&str> = puts.iter().map(|p| p.path.as_str()).collect();
        assert_eq!(paths, vec!["/drives/blk0", "/drives/blk1", "/drives/blk2"]);
        // The device-letter order the guest sees lines up with BlockDev::device_node.
        assert_eq!(blocks[2].device_node(), "/dev/vda");
        assert_eq!(blocks[1].device_node(), "/dev/vdb");
        assert_eq!(blocks[0].device_node(), "/dev/vdc");
        // Only the first PUT (slot 0) is the root device; all read-only.
        assert!(puts[0].body.contains("\"is_root_device\": true"));
        assert!(puts[1].body.contains("\"is_root_device\": false"));
        assert!(puts[0].body.contains("/img/rootfs.ext4"));
        assert!(puts[1].body.contains("/img/rootfs.verity"));
        assert!(puts[2].body.contains("/img/overlay.ext4"));
        assert!(
            puts.iter()
                .all(|p| p.body.contains("\"is_read_only\": true"))
        );
    }

    #[test]
    fn config_threads_cmdline_verbatim_and_configures_no_nic() {
        let mut spec = spec_with(
            KernelImage::Path("/img/vmlinux".into()),
            vec![guest_dials(GuestService::NetworkFlow, "/run/egress.sock")],
            vec![ro_block("/img/rootfs.ext4", 0)],
        );
        spec.cmdline = "  console=ttyS0 root=/dev/vda mvm.roothash=abc mvm.vsock_egress=1  ".into();
        let puts = config_puts(&spec);

        // The already-assembled cmdline is threaded verbatim (trimmed) — no
        // re-derivation of verity/egress tokens.
        let boot = body_for(&puts, "/boot-source");
        assert!(
            boot.contains(
                r#""boot_args": "console=ttyS0 root=/dev/vda mvm.roothash=abc mvm.vsock_egress=1""#
            ),
            "boot-source did not thread the cmdline verbatim: {boot}"
        );
        assert!(
            boot.contains(r#""kernel_image_path": "/img/vmlinux""#),
            "{boot}"
        );

        // Machine config carries the resources.
        let machine = body_for(&puts, "/machine-config");
        assert!(machine.contains("\"vcpu_count\": 2"), "{machine}");
        assert!(machine.contains("\"mem_size_mib\": 512"), "{machine}");

        // Fresh guest entropy is available before userspace creates its
        // per-boot signing identity.
        assert_eq!(body_for(&puts, "/entropy"), "{}");

        // vsock device carries the guest CID + the mux uds.
        let vsock = body_for(&puts, "/vsock");
        assert!(
            vsock.contains(&format!("\"guest_cid\": {GUEST_CID}")),
            "{vsock}"
        );
        assert!(vsock.contains("/state/w/runtime/v.sock"), "{vsock}");

        assert_eq!(
            puts.iter().map(|p| p.path.as_str()).collect::<Vec<_>>(),
            vec![
                "/logger",
                "/boot-source",
                "/machine-config",
                "/entropy",
                "/drives/blk0",
                "/vsock"
            ]
        );
    }

    /// The declared ceiling is the one the emitted body is held to.
    ///
    /// Both halves matter and neither is enough alone. `capabilities()` is what
    /// the clamp above the backend measures the user's `--cpus` against, and
    /// this body is what Firecracker parses — a ceiling naming a number the API
    /// refuses is how `--cpus 9999` reached `/machine-config` verbatim and died
    /// there, so the two are asserted against the same constant.
    #[test]
    fn an_oversized_vcpu_request_is_held_to_the_ceiling_the_driver_declares() {
        let ceiling = FcDriver::new()
            .capabilities()
            .max_vcpus
            .expect("the driver declares a vCPU ceiling");

        for (requested, expected) in [(9999, ceiling), (ceiling + 1, ceiling), (0, 1)] {
            let mut spec = spec_with(
                KernelImage::Path("/img/vmlinux".into()),
                vec![guest_dials(GuestService::NetworkFlow, "/run/egress.sock")],
                vec![ro_block("/img/rootfs.ext4", 0)],
            );
            spec.vcpus = requested;

            let puts = config_puts(&spec);
            let machine = body_for(&puts, "/machine-config");
            assert!(
                machine.contains(&format!("\"vcpu_count\": {expected}")),
                "{requested} vCPUs requested; expected {expected} on the wire, got {machine}"
            );
        }
    }

    /// A count at or under the ceiling reaches the API untouched — the bound
    /// bounds the request rather than rewriting it.
    #[test]
    fn a_vcpu_request_within_the_ceiling_reaches_the_api_unchanged() {
        for requested in [1u32, 2, MAX_VCPUS] {
            let mut spec = spec_with(
                KernelImage::Path("/img/vmlinux".into()),
                vec![guest_dials(GuestService::NetworkFlow, "/run/egress.sock")],
                vec![ro_block("/img/rootfs.ext4", 0)],
            );
            spec.vcpus = requested;

            let puts = config_puts(&spec);
            let machine = body_for(&puts, "/machine-config");
            assert!(
                machine.contains(&format!("\"vcpu_count\": {requested}")),
                "{requested} vCPUs is within the ceiling and must not be rewritten: {machine}"
            );
        }
    }

    #[test]
    fn config_defaults_an_empty_cmdline_and_threads_the_initramfs() {
        let mut spec = spec_with(
            KernelImage::Path("/img/vmlinux".into()),
            vec![],
            vec![ro_block("/img/rootfs.ext4", 0)],
        );
        // Empty + a disk ⇒ the driver's default disk base.
        let puts = config_puts(&spec);
        let boot = body_for(&puts, "/boot-source");
        assert!(
            boot.contains(&fc_base_bootargs(true)),
            "empty cmdline should default to the disk base: {boot}"
        );
        assert!(
            !boot.contains("initrd_path"),
            "no initramfs ⇒ no initrd_path"
        );

        // An initramfs boot threads the initrd path and defaults to the
        // console-only base (initramfs PID 1 owns root/init).
        spec.initramfs = Some("/img/initrd.cpio".into());
        spec.blocks.clear();
        let puts = config_puts(&spec);
        let boot = body_for(&puts, "/boot-source");
        assert!(
            boot.contains(r#""initrd_path": "/img/initrd.cpio""#),
            "{boot}"
        );
        assert!(
            boot.contains(
                r#""boot_args": "console=ttyS0 quiet loglevel=3 reboot=k panic=1 pci=off net.ifnames=0""#
            ),
            "{boot}"
        );
    }

    #[test]
    fn balloon_is_configured_only_when_mem_initial_is_set() {
        let mut spec = spec_with(
            KernelImage::Path("/img/vmlinux".into()),
            vec![],
            vec![ro_block("/img/rootfs.ext4", 0)],
        );
        assert!(
            config_puts(&spec).iter().all(|p| p.path != "/balloon"),
            "no balloon without mem_initial"
        );
        spec.mem_initial_mib = Some(128);
        let puts = config_puts(&spec);
        let balloon = body_for(&puts, "/balloon");
        // memory 512 - initial 128 = 384 MiB pre-inflated.
        assert!(balloon.contains("\"amount_mib\": 384"), "{balloon}");
        assert!(balloon.contains("\"deflate_on_oom\": true"), "{balloon}");
    }

    #[test]
    fn wire_guest_dial_bridges_links_egress_and_broker_but_not_exit_or_agent() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path();
        let created = wire_guest_dial_bridges(&workload_channels(), runtime).unwrap();
        assert_eq!(created.len(), 2, "only egress + broker are bridged");

        // Egress: v.sock_5253 → the runner's endpoint socket.
        let egress_link = fc_guest_dial_socket(runtime, EGRESS_PORT);
        assert_eq!(
            std::fs::read_link(&egress_link).unwrap(),
            PathBuf::from("/run/egress.sock")
        );
        // Broker similarly.
        let broker_link = fc_guest_dial_socket(runtime, BROKER_PORT);
        assert_eq!(
            std::fs::read_link(&broker_link).unwrap(),
            PathBuf::from("/run/broker.sock")
        );
        // The exit port is driver-bound, not bridged — no symlink for it.
        assert!(
            !fc_guest_dial_socket(runtime, WORKLOAD_EXIT_PORT).exists(),
            "the workload-exit port must not be symlinked; the driver binds it"
        );
        // The host-dialed agent port is never bridged here.
        assert!(!fc_guest_dial_socket(runtime, GUEST_AGENT_PORT).exists());
    }

    #[test]
    fn workload_exit_capture_binds_and_persists_the_guest_exit_code() {
        use std::io::{Read, Write};

        let state_dir = crate::driver::socket_tempdir();
        let runtime = state_dir.path().join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();

        // The driver binds the exit socket synchronously before returning, so a
        // guest dial (here: a plain UnixStream, as Firecracker forwards it) lands.
        spawn_workload_exit_capture(&runtime, state_dir.path());

        let sock = fc_guest_dial_socket(&runtime, WORKLOAD_EXIT_PORT);
        let mut client = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        client.write_all(&3i32.to_le_bytes()).unwrap();
        // capture acks after the file is durably written.
        let mut ack = [0u8; 1];
        let _ = client.read_exact(&mut ack);

        // wait_for_workload_exit reads the persisted code from the state dir.
        let status = crate::host::workload_wait::wait_for_workload_exit(state_dir.path());
        assert_eq!(status.code, Some(3));
        assert!(!status.success);
    }

    #[test]
    fn arming_the_host_channels_drops_the_previous_runs_exit_and_usage() {
        // A state directory is reused across starts, and both sidecars are
        // written best-effort — so a reader that finds one takes it at face
        // value. Leaving the previous run's usage record here would let a run
        // stopped by a signal, which writes nothing of its own, sign the
        // previous run's CPU into its receipt as a measurement.
        let state_dir = crate::driver::socket_tempdir();
        let runtime = state_dir.path().join("runtime");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::write(
            mvm_core::exit_capture::exit_file_path(state_dir.path()),
            b"0\n",
        )
        .unwrap();
        mvm_core::usage_capture::write_captured(
            state_dir.path(),
            &mvm_core::usage_capture::UsageCapture {
                cpu_ms: mvm_core::usage_capture::Metric::measured(
                    4210,
                    mvm_core::usage_capture::Mechanism::HostProcessCpu,
                ),
                ..mvm_core::usage_capture::UsageCapture::default()
            },
        )
        .unwrap();

        arm_host_channels(&[], state_dir.path(), &runtime).unwrap();

        assert_eq!(
            mvm_core::usage_capture::read_captured(state_dir.path()),
            mvm_core::usage_capture::UsageCapture::default(),
            "a prior run's usage must not survive into this launch"
        );
        assert_eq!(
            mvm_core::exit_capture::read_captured(state_dir.path()),
            None,
            "a prior run's exit code must not survive into this launch"
        );
    }

    #[test]
    fn attach_builds_a_disk_backed_handle_that_reports_stopped_for_a_missing_vm() {
        // status probes /proc/<pid>/comm through the Linux shell env; mock it so
        // the probe is deterministic on every host (a missing VM ⇒ "no").
        let _guard = crate::host::shell::mock::install_handler(|_| {
            crate::host::shell::mock::MockResponse::ok("no")
        });
        let vm = FcDriver::new()
            .attach(&VmId("fc-nonexistent-attach-test-vm".into()))
            .unwrap();
        assert_eq!(vm.id().0, "fc-nonexistent-attach-test-vm");
        assert_eq!(vm.status().unwrap(), VmStatus::Stopped);
    }

    #[test]
    fn status_uses_the_ownership_independent_probe_not_libc_kill() {
        // A pid that has been recycled by an unrelated process still answers
        // kill(pid, 0); status must honour the /proc/<pid>/comm probe instead:
        // "yes" ⇒ Running.
        assert_eq!(
            firecracker_status_with(Some(4242), |pid| {
                assert_eq!(pid, 4242);
                Ok(true)
            })
            .unwrap(),
            VmStatus::Running
        );
        assert_eq!(
            firecracker_status_with(Some(4242), |_| Ok(false)).unwrap(),
            VmStatus::Stopped
        );
        assert_eq!(
            firecracker_status_with(None, |_| unreachable!("no PID must skip the probe")).unwrap(),
            VmStatus::Stopped
        );

        let err = firecracker_status_with(Some(4242), |_| anyhow::bail!("probe failed"))
            .expect_err("probe failures must remain visible");
        assert!(err.to_string().contains("probe failed"));
    }

    #[test]
    fn an_agentless_guest_is_terminated_without_asking_an_agent_to_flush() {
        use std::cell::Cell;
        let asked = Cell::new(false);
        let terminated = Cell::new(false);

        stop_firecracker_guest(
            false,
            || {
                asked.set(true);
                anyhow::bail!("no agent is listening")
            },
            || {
                terminated.set(true);
                Ok(())
            },
        )
        .expect("an agentless guest stops");

        assert!(!asked.get(), "there is no agent to ask");
        assert!(terminated.get());
    }

    #[test]
    fn a_guest_with_an_agent_is_flushed_before_it_is_terminated() {
        use std::cell::Cell;
        let terminated = Cell::new(false);

        let err = stop_firecracker_guest(
            true,
            || anyhow::bail!("flush refused"),
            || {
                terminated.set(true);
                Ok(())
            },
        )
        .expect_err("a failed flush is reported");

        assert!(err.to_string().contains("flush refused"));
        assert!(!terminated.get(), "no terminate after a failed flush");
    }

    #[test]
    fn kill_removes_the_pid_file_when_the_vm_is_already_gone() {
        // A "no" liveness probe short-circuits the escalation: no signals sent,
        // the pid marker cleaned up, Ok returned.
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("fc.pid");
        std::fs::write(&pid_file, "4242").unwrap();
        let vm = FcRunningVm {
            id: VmId("gone-vm".into()),
            state_dir: dir.path().to_path_buf(),
            pid_file: pid_file.clone(),
            pid: Some(4242),
            vsock_uds: "/state/gone-vm/runtime/v.sock".into(),
            flush_via_agent: true,
        };
        let _guard = crate::host::shell::mock::install_handler(|script| {
            if script.starts_with("cat ") {
                crate::host::shell::mock::MockResponse::ok("4242")
            } else if script.contains("echo firecracker") {
                // The socket-identity probe `kill` runs before it signals.
                crate::host::shell::mock::MockResponse::ok("gone")
            } else {
                crate::host::shell::mock::MockResponse::ok("no")
            }
        });
        vm.prepare_stop().expect("stopped guest needs no flush");
        vm.kill().unwrap();
        assert!(!pid_file.exists(), "pid marker must be removed on kill");
    }

    #[test]
    fn stop_preparation_skips_guest_flush_without_a_host_process() {
        let dir = tempfile::tempdir().unwrap();
        let vm = FcRunningVm {
            id: VmId("never-started-vm".into()),
            state_dir: dir.path().to_path_buf(),
            pid_file: dir.path().join("fc.pid"),
            pid: None,
            vsock_uds: "/state/never-started-vm/runtime/v.sock".into(),
            flush_via_agent: true,
        };
        vm.prepare_stop().expect("there is no guest to flush");
    }

    #[test]
    fn running_vm_exposes_the_captured_host_process() {
        let vm = FcRunningVm {
            id: VmId("measured-vm".into()),
            state_dir: PathBuf::from("/state/measured-vm"),
            pid_file: PathBuf::from("/state/measured-vm/fc.pid"),
            pid: Some(4242),
            vsock_uds: "/state/measured-vm/runtime/v.sock".into(),
            flush_via_agent: true,
        };
        assert_eq!(vm.host_process_id(), Some(4242));
    }

    #[test]
    fn kill_tracks_the_captured_pid_after_the_marker_disappears() {
        use std::cell::{Cell, RefCell};

        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("fc.pid");
        std::fs::write(&pid_file, "4242").unwrap();
        let captured_pid = 4242;
        let probes = Cell::new(0usize);
        let signals = RefCell::new(Vec::new());
        let base = Instant::now();
        let outcome = escalate_kill(
            Duration::from_secs(10),
            |_| Duration::from_millis(10),
            || {
                assert_eq!(captured_pid, 4242);
                let probe = probes.get();
                probes.set(probe + 1);
                Ok(probe == 0)
            },
            |signal| {
                assert_eq!(captured_pid, 4242);
                std::fs::remove_file(&pid_file).unwrap();
                signals.borrow_mut().push(signal);
            },
            || base,
            |_| {},
        )
        .unwrap();
        finish_firecracker_kill("marker-race-vm", captured_pid, &pid_file, outcome)
            .expect("marker loss must not lose the captured process identity");

        assert_eq!(probes.get(), 2);
        assert_eq!(*signals.borrow(), vec![FcStopSignal::Terminate]);
        assert!(!pid_file.exists());
    }

    #[test]
    fn start_refuses_to_replace_the_pid_marker_of_a_live_firecracker() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("fc.pid");
        std::fs::write(&pid_file, "4242").unwrap();

        let err = validate_pid_marker_for_start(&pid_file, || Ok(true))
            .expect_err("a second start must refuse a live Firecracker");

        assert!(
            err.to_string().contains("already running"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            std::fs::read_to_string(&pid_file).unwrap(),
            "4242",
            "the only handle to the live process must remain intact"
        );
    }

    #[test]
    fn start_preserves_a_stale_pid_marker_until_replacement_has_effects() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("fc.pid");
        std::fs::write(&pid_file, "4242").unwrap();

        validate_pid_marker_for_start(&pid_file, || Ok(false))
            .expect("a dead process permits a later replacement");

        assert_eq!(std::fs::read(&pid_file).unwrap(), b"4242");
    }

    #[test]
    fn boot_agent_poll_stays_fine_through_the_fast_boot_window() {
        let delays = (0..80)
            .map(guest_ready_poll_delay)
            .collect::<Vec<Duration>>();
        assert_eq!(delays[0], Duration::from_millis(1));
        assert_eq!(delays[1], Duration::from_millis(2));
        assert!(
            delays
                .iter()
                .all(|delay| *delay <= Duration::from_millis(5)),
            "a readiness poll coarser than 5ms can consume the hard boot budget"
        );
    }

    #[test]
    fn escalate_kill_returns_already_stopped_without_signalling() {
        let mut signals = Vec::new();
        let outcome = escalate_kill(
            Duration::from_secs(2),
            |_| Duration::from_millis(10),
            || Ok(false),
            |s| signals.push(s),
            Instant::now,
            |_| {},
        )
        .unwrap();
        assert_eq!(outcome, KillOutcome::AlreadyStopped);
        assert!(signals.is_empty(), "a dead process must not be signalled");
    }

    #[test]
    fn escalate_kill_stops_after_sigterm_within_the_grace_window() {
        use std::cell::Cell;
        // Alive on the pre-check, gone on the first grace-loop probe.
        let probes = Cell::new(0u32);
        let is_running = || {
            let n = probes.get();
            probes.set(n + 1);
            Ok(n < 1)
        };
        let mut signals = Vec::new();
        // A large grace + fixed clock so the loop runs (and sees the exit) rather
        // than the deadline being the reason it ends.
        let base = Instant::now();
        let outcome = escalate_kill(
            Duration::from_secs(10),
            |_| Duration::from_millis(10),
            is_running,
            |s| signals.push(s),
            || base,
            |_| {},
        )
        .unwrap();
        assert_eq!(outcome, KillOutcome::Stopped);
        assert_eq!(
            signals,
            vec![FcStopSignal::Terminate],
            "a graceful exit must not escalate to SIGKILL"
        );
    }

    #[test]
    fn escalate_kill_fails_closed_when_the_signal_never_lands() {
        // The process ignores both signals (a non-root kill of a root process
        // that never reaches it): SIGTERM, then SIGKILL, then StillRunning.
        let mut signals = Vec::new();
        let base = Instant::now();
        let tick = std::cell::Cell::new(0u64);
        let now = || {
            let n = tick.get();
            tick.set(n + 1);
            base + Duration::from_millis(n)
        };
        let outcome = escalate_kill(
            Duration::from_millis(1),
            |_| Duration::from_millis(10),
            || Ok(true),
            |s| signals.push(s),
            now,
            |_| {},
        )
        .unwrap();
        assert_eq!(outcome, KillOutcome::StillRunning);
        assert_eq!(
            signals,
            vec![FcStopSignal::Terminate, FcStopSignal::ForceKill],
            "an unresponsive process must be escalated to SIGKILL"
        );
    }

    #[test]
    fn kill_fails_closed_and_keeps_the_pid_file_when_the_signal_cannot_land() {
        // A liveness probe that always reports alive models a root VM a non-root
        // mvmctl can't signal. kill_with (the injectable seam kill delegates to)
        // must surface the failure and NOT remove the pid file — removing it
        // would orphan a live root VM silently. Injected clock so no 2s wait.
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("fc.pid");
        std::fs::write(&pid_file, "4242").unwrap();
        let err = finish_firecracker_kill("wedged-vm", 4242, &pid_file, KillOutcome::StillRunning)
            .expect_err("kill must fail closed when the signal can't land");
        assert!(
            err.to_string().contains("still running"),
            "unexpected error: {err}"
        );
        assert!(
            pid_file.exists(),
            "pid marker must survive a failed kill so the live VM isn't orphaned silently"
        );
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn fc_signal_distinguishes_terminate_from_forcekill_without_elevation() {
        use std::sync::{Arc, Mutex};
        let scripts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = scripts.clone();
        let _guard = crate::host::shell::mock::install_handler(move |s: &str| {
            sink.lock().unwrap().push(s.to_string());
            crate::host::shell::mock::MockResponse::empty()
        });
        fc_signal(4242, FcStopSignal::Terminate);
        fc_signal(4242, FcStopSignal::ForceKill);
        let captured = scripts.lock().unwrap();
        assert!(captured[0].contains("/proc/4242/comm"));
        assert!(captured[0].ends_with("kill 4242"), "{}", captured[0]);
        assert!(!captured[0].contains("kill -9"), "{}", captured[0]);
        assert!(captured[1].ends_with("kill -9 4242"), "{}", captured[1]);
        for script in captured.iter() {
            assert!(!script.contains("sudo"), "no elevation: {script}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_signal_reaches_a_live_same_user_child_directly() {
        let max_pid = u32::try_from(libc::pid_t::MAX).expect("positive pid_t max fits u32");
        assert_eq!(fc_linux_pid(0), None, "pid zero targets a process group");
        assert_eq!(fc_linux_pid(max_pid), Some(libc::pid_t::MAX));
        assert_eq!(
            fc_linux_pid(max_pid.checked_add(1).expect("pid_t max is below u32 max")),
            None,
            "a wrapped negative pid_t could target an unrelated process group"
        );

        // Another test may have emptied the process-wide PATH; taking the env lock keeps
        // this spawn out of that window.
        let _env = mvm_core::util::test_env::TestEnv::new();
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("spawn sleep");
        fc_signal(child.id(), FcStopSignal::Terminate);
        use std::os::unix::process::ExitStatusExt;
        let status = child.wait().expect("reap signalled sleep");
        assert_eq!(status.signal(), Some(libc::SIGTERM));
    }

    #[test]
    fn vsock_connect_allows_a_dev_console_data_port() {
        // The allow-list admits the dev console data range; one past the top is
        // rejected. Proven at the boundary without a live socket, since the
        // reject path returns before connecting.
        let vm = FcRunningVm {
            id: VmId("console-vm".into()),
            state_dir: PathBuf::from("/state/console-vm"),
            pid_file: PathBuf::from("/state/console-vm/fc.pid"),
            pid: None,
            vsock_uds: "/nonexistent/runtime/v.sock".into(),
            flush_via_agent: true,
        };
        // In range but no listener ⇒ a connect error (not an allow-list refusal).
        let in_range = vm
            .vsock_connect(CONSOLE_PORT_BASE + 1)
            .err()
            .unwrap()
            .to_string();
        assert!(
            in_range.contains("connect to Firecracker vsock port"),
            "an in-range port must pass the allow-list and fail at connect: {in_range}"
        );
        // One past the top of the range is refused by the allow-list itself.
        let refused = vm
            .vsock_connect(CONSOLE_PORT_BASE + 129)
            .err()
            .unwrap()
            .to_string();
        assert!(
            refused.contains("supports only the agent port"),
            "an out-of-range port must be refused by the allow-list: {refused}"
        );
    }

    /// Capturing a parent's memory needs a backend-specific control; Firecracker
    /// has one, so it must offer it rather than falling through to the default.
    #[test]
    fn fc_offers_a_vm_full_capture_control() {
        assert!(FcDriver::new().vm_full_control("any-vm").is_some());
    }

    /// A pid that can't be read after a successful boot is a real failure, not
    /// "no live process" — silently defaulting to 0 would leave a live
    /// Firecracker process wearing the sentinel that pool eviction and the
    /// stale reaper both treat as an already-quiesced saved state.
    #[test]
    fn resolve_standby_parent_pid_fails_closed_when_the_pid_read_fails() {
        let err = resolve_standby_parent_pid("standby-x", || None).unwrap_err();
        assert!(
            matches!(err, StandbyError::SpawnFailed(ref m) if m.contains("pid")),
            "expected a SpawnFailed naming the unreadable pid, got: {err:?}"
        );
    }

    /// The success path: a readable pid passes straight through.
    #[test]
    fn resolve_standby_parent_pid_returns_the_read_pid() {
        assert_eq!(
            resolve_standby_parent_pid("standby-x", || Some(4242)).unwrap(),
            4242
        );
    }

    fn sample_generation_token() -> mvm_core::crypto::vmgenid::GenerationToken {
        mvm_core::crypto::vmgenid::GenerationToken {
            token: [0u8; mvm_core::crypto::vmgenid::GENID_BYTES],
            content_hash: "test-content-hash".into(),
        }
    }

    /// The runner materializes the CoW clone before forking. An absent dir means
    /// the clone never landed, so restoring would load something other than the
    /// verified parent's content — refuse instead.
    #[test]
    fn a_snapshot_this_firecracker_cannot_decode_makes_the_parent_unrestorable() {
        // Wrapped the way the restore path wraps it: the load's own context,
        // then the guarded-load helper's, then the fork restorer's.
        let undecodable = crate::fc::UndecodableSnapshot {
            state_file: "/vms/child/vmstate.bin".into(),
            firecracker: Some("1.17.0".into()),
        };
        let error = anyhow!("PUT /snapshot/load failed: HTTP 400")
            .context(undecodable)
            .context("load_snapshot_for_fork_paused(/vms/child)")
            .context("FC warm-restore for forked child 'child' failed");

        match fork_restore_error(error) {
            StandbyError::Unrestorable(reason) => {
                assert!(reason.contains("cannot decode"), "{reason}")
            }
            other => panic!("expected Unrestorable, got {other:?}"),
        }
    }

    #[test]
    fn any_other_failed_fork_is_an_ordinary_failed_claim() {
        let error = anyhow!("PUT /snapshot/load failed: HTTP 400").context("restore");
        assert!(matches!(
            fork_restore_error(error),
            StandbyError::ClaimFailed(_)
        ));
    }

    #[test]
    fn standby_preload_failure_keeps_the_complete_restore_chain() {
        let error = anyhow!("HTTP 400: missing block device").context("PUT /snapshot/load");
        match preload_spawn_error("load paused child", error) {
            StandbyError::SpawnFailed(message) => assert_eq!(
                message,
                "load paused child: PUT /snapshot/load: HTTP 400: missing block device"
            ),
            other => panic!("expected SpawnFailed, got {other:?}"),
        }
    }

    /// The real driver's wiring of the liveness probe: a paused child whose
    /// Firecracker accepts the connection and never answers is refused as
    /// unusable, before anything about it is checked or resumed, and within
    /// the probe's timeout rather than the 30-second API budget.
    #[test]
    fn a_silent_paused_child_is_unusable_before_activation() {
        let tmp = tempfile::tempdir().unwrap();
        let child_dir = tmp.path().join("c");
        std::fs::create_dir_all(&child_dir).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(child_dir.join("fc.socket")).unwrap();
        let held = std::thread::spawn(move || listener.accept().map(|(stream, _)| stream));
        let started = std::time::Instant::now();

        let error = FcDriver::new()
            .check_preloaded_child("child-vm-1", &child_dir)
            .unwrap_err();

        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        match error {
            PreloadedResumeError::BeforeActivation(StandbyError::ClaimFailed(message)) => {
                assert!(message.contains("does not answer"), "{message}");
            }
            other => panic!("expected an unusable child, got {other:?}"),
        }
        drop(held.join());
    }

    /// A process named `firecracker` serving another socket, as another VM's
    /// Firecracker that took over a dead child's pid would be.
    #[cfg(all(test, target_os = "linux"))]
    fn another_vms_firecracker(dir: &Path) -> std::process::Child {
        let impostor = dir.join("firecracker");
        std::fs::copy("/bin/sh", &impostor).unwrap();
        // Its own `sleep` outlives a kill of the shell; with no inherited
        // output it holds nothing of the test runner's open.
        let child = std::process::Command::new(&impostor)
            .args(["-c", "sleep 60; :", "firecracker", "--api-sock"])
            .arg(dir.join("other").join("fc.socket"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        child
    }

    /// The child's Firecracker died and its recorded pid now belongs to
    /// another VM's Firecracker. The failed probe stops the child only
    /// through the teardown that confirms the pid serves this child's socket,
    /// so the other VM is never signalled.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_probe_never_signals_another_vms_firecracker() {
        let tmp = tempfile::tempdir().unwrap();
        let child_dir = tmp.path().join("c");
        std::fs::create_dir_all(&child_dir).unwrap();
        let mut other = another_vms_firecracker(tmp.path());
        std::fs::write(child_dir.join("fc.pid"), other.id().to_string()).unwrap();

        let error = FcDriver::new()
            .check_preloaded_child("child-vm-1", &child_dir)
            .unwrap_err();

        assert!(
            other.try_wait().unwrap().is_none(),
            "another VM's Firecracker is not signalled: {error:?}"
        );
        assert!(
            matches!(error, PreloadedResumeError::BeforeActivation(_)),
            "{error:?}"
        );
        assert!(
            !child_dir.join("fc.pid").exists(),
            "the stale marker is removed"
        );
        let _ = other.kill();
        let _ = other.wait();
    }

    /// A recorded pid that now belongs to another VM's Firecracker, serving
    /// another socket, is never signalled by a stop of this VM: the process
    /// is named `firecracker`, so only the socket check protects it.
    #[cfg(target_os = "linux")]
    #[test]
    fn kill_never_signals_a_firecracker_serving_another_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let mut other = another_vms_firecracker(tmp.path());
        let state_dir = tmp.path().join("child");
        std::fs::create_dir_all(&state_dir).unwrap();
        let pid_file = state_dir.join("fc.pid");
        std::fs::write(&pid_file, other.id().to_string()).unwrap();
        let vm = FcRunningVm {
            id: VmId("child".into()),
            state_dir: state_dir.clone(),
            pid_file,
            pid: Some(other.id()),
            vsock_uds: state_dir.join("runtime/v.sock").display().to_string(),
            flush_via_agent: false,
        };

        vm.kill()
            .expect("a pid serving another socket is already gone for this VM");

        assert!(
            other.try_wait().unwrap().is_none(),
            "another VM's Firecracker is not signalled"
        );
        let _ = other.kill();
        let _ = other.wait();
    }

    /// Everything after the probe and the host channels belongs to the
    /// refused class: the device anchors are read here, and the capture and
    /// layout are checked after, so a failure is evidence, not an unusable
    /// child, and the launch's admission stays spent.
    #[test]
    fn a_child_whose_devices_cannot_be_built_is_refused_not_unusable() {
        let tmp = tempfile::tempdir().unwrap();
        let child_dir = tmp.path().join("c");
        std::fs::create_dir_all(&child_dir).unwrap();
        let req = ChildForkRequest {
            child_vm_name: "child-vm-1",
            child_dir: &child_dir,
            runtime_artifacts_sha256: None,
            device_anchors_sha256: None,
            parent_vm_name: None,
            genid: sample_generation_token(),
            channels: &[],
            cpu_grant: None,
            admitted_plan: None,
            late_volumes: &[],
        };

        let error = FcDriver::new().resume_preloaded_child(&req).unwrap_err();

        assert!(
            matches!(error, PreloadedResumeError::Refused(_)),
            "{error:?}"
        );
    }

    #[test]
    fn fork_standby_child_refuses_an_unmaterialized_child_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("never-materialized");
        let req = ChildForkRequest {
            child_vm_name: "child-vm-1",
            child_dir: &missing,
            runtime_artifacts_sha256: None,
            device_anchors_sha256: None,
            parent_vm_name: None,
            genid: sample_generation_token(),
            channels: &workload_channels(),
            cpu_grant: None,
            admitted_plan: None,
            late_volumes: &[],
        };

        let err = FcDriver::new().fork_standby_child(&req).unwrap_err();

        assert!(
            matches!(err, StandbyError::ClaimFailed(ref m) if m.contains("child-vm-1")),
            "expected a ClaimFailed naming the child, got: {err:?}"
        );
    }

    /// A memory restore needs the parent's saved memory. A clone carrying only a
    /// rootfs would silently cold-boot instead of restoring, so it is refused.
    #[test]
    fn fork_standby_child_refuses_a_clone_without_saved_memory() {
        let tmp = tempfile::tempdir().unwrap();
        let child_dir = tmp.path().join("child");
        std::fs::create_dir_all(&child_dir).unwrap();
        std::fs::write(child_dir.join("rootfs.ext4"), b"rootfs").unwrap();
        let req = ChildForkRequest {
            child_vm_name: "child-vm-2",
            child_dir: &child_dir,
            runtime_artifacts_sha256: None,
            device_anchors_sha256: None,
            parent_vm_name: None,
            genid: sample_generation_token(),
            channels: &workload_channels(),
            cpu_grant: None,
            admitted_plan: None,
            late_volumes: &[],
        };

        let err = FcDriver::new().fork_standby_child(&req).unwrap_err();

        assert!(
            matches!(err, StandbyError::ClaimFailed(ref m) if m.contains("memory")),
            "expected a ClaimFailed naming the missing memory image, got: {err:?}"
        );
    }

    /// A restore resumes a guest that is already booted, so the host end of
    /// every channel it dials has to exist before `restore_fork` runs — there is
    /// no kernel boot to cover the gap the way a cold boot's does.
    ///
    /// Driven by letting the restore itself fail (no hypervisor here, and the
    /// clone carries no device anchors): the bridges and the exit listener are
    /// still on disk afterwards, which they could not be if the wiring ran after
    /// the restore. The equality against the cold-boot wiring is asserted
    /// alongside, so a claim cannot come to wire a different set.
    #[test]
    fn fork_standby_child_wires_the_childs_host_channels_before_it_attempts_the_restore() {
        let tmp = crate::driver::socket_tempdir();
        let child_dir = tmp.path().join("child");
        std::fs::create_dir_all(&child_dir).unwrap();
        std::fs::write(child_dir.join("rootfs.ext4"), b"rootfs").unwrap();
        std::fs::write(child_dir.join("memory.bin"), b"saved-memory").unwrap();

        let channels = workload_channels();
        let req = ChildForkRequest {
            child_vm_name: "child-vm-3",
            child_dir: &child_dir,
            runtime_artifacts_sha256: None,
            device_anchors_sha256: None,
            parent_vm_name: None,
            genid: sample_generation_token(),
            channels: &channels,
            cpu_grant: None,
            admitted_plan: None,
            late_volumes: &[],
        };

        // The restore has no Firecracker to talk to and no device anchors to
        // read, so it fails — the point is what survives on disk regardless.
        FcDriver::new()
            .fork_standby_child(&req)
            .expect_err("no hypervisor here: the restore itself must fail");

        let runtime = child_dir.join("runtime");
        // Exactly the bridge set a cold boot of the same channels produces.
        let cold = tempfile::tempdir().unwrap();
        for (cold_link, _) in wire_guest_dial_bridges(&channels, cold.path()).unwrap() {
            let name = cold_link.file_name().unwrap();
            assert_eq!(
                std::fs::read_link(runtime.join(name)).ok(),
                std::fs::read_link(&cold_link).ok(),
                "the fork must wire {} exactly as a cold boot does",
                name.to_string_lossy()
            );
        }
        // Named concretely too, so a failure says which channel went dark.
        assert_eq!(
            std::fs::read_link(fc_guest_dial_socket(&runtime, EGRESS_PORT)).unwrap(),
            PathBuf::from("/run/egress.sock"),
            "the child's egress endpoint must be reachable before it resumes"
        );
        assert_eq!(
            std::fs::read_link(fc_guest_dial_socket(&runtime, BROKER_PORT)).unwrap(),
            PathBuf::from("/run/broker.sock"),
            "admitted host services must be reachable before it resumes"
        );
        // The exit port is bound by the driver, not symlinked: a real socket.
        let exit_sock = fc_guest_dial_socket(&runtime, WORKLOAD_EXIT_PORT);
        assert!(
            std::os::unix::net::UnixStream::connect(&exit_sock).is_ok(),
            "the workload-exit listener must be bound before the child resumes, \
             or the run reports UNKNOWN instead of the guest's exit code"
        );
    }

    /// A factory parent carries no channel at all — it has no gating endpoint
    /// and no broker to reach — so the same wiring call produces no bridge. The
    /// parent/workload namespace split is what this preserves: the driver does
    /// not invent a channel for a spec that names none.
    #[test]
    fn wiring_a_channel_less_boot_creates_no_bridge() {
        let dir = tempfile::tempdir().unwrap();
        assert!(wire_guest_dial_bridges(&[], dir.path()).unwrap().is_empty());
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "a parent with no channels must leave the runtime dir empty"
        );
    }
    #[test]
    fn vsock_connect_reaches_agent_and_telemetry_over_the_connect_handshake() {
        use crate::test_support::bind_unix_listener;
        use std::io::{BufRead, BufReader, Read, Write};

        for port in [GUEST_AGENT_PORT, GuestService::Telemetry.port()] {
            let dir = crate::driver::socket_tempdir();
            let runtime = dir.path().join("runtime");
            std::fs::create_dir_all(&runtime).unwrap();
            let vsock = runtime.join("v.sock");
            let Some(listener) = bind_unix_listener(&vsock) else {
                return;
            };
            // Firecracker's mux: read `CONNECT <port>`, reply `OK <port>`, then echo.
            let server = std::thread::spawn(move || {
                if let Ok((stream, _)) = listener.accept() {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_ok() {
                        assert_eq!(line, format!("CONNECT {port}\n"));
                        let mut w = stream;
                        let port = line.trim().trim_start_matches("CONNECT ").trim();
                        let _ = writeln!(w, "OK {port}");
                        let _ = w.flush();
                        let mut b = [0u8; 1];
                        if reader.read_exact(&mut b).is_ok() {
                            let _ = w.write_all(&b);
                        }
                    }
                }
            });

            let vm = FcRunningVm {
                id: VmId("agent-vm".into()),
                state_dir: dir.path().to_path_buf(),
                pid_file: dir.path().join("fc.pid"),
                pid: None,
                vsock_uds: vsock.to_string_lossy().into_owned(),
                flush_via_agent: true,
            };

            let mut s = vm.vsock_connect(port).unwrap();
            s.write_all(b"x").unwrap();
            let mut got = [0u8; 1];
            s.read_exact(&mut got).unwrap();
            assert_eq!(&got, b"x");
            server.join().unwrap();

            // Ports outside the agent + console data range are not host-dialable
            // (rejected before any connect attempt).
            assert!(vm.vsock_connect(GUEST_AGENT_PORT + 1).is_err());
            assert!(vm.vsock_connect(9999).is_err());
        }
    }
}

#[cfg(test)]
mod console_verbosity_tests {
    use super::*;

    /// Firecracker's ttyS0 costs a VM exit per byte, so the default boot must
    /// not narrate itself across it.
    #[test]
    fn the_default_firecracker_cmdline_is_quiet() {
        for has_disk in [false, true] {
            let args = fc_base_bootargs(has_disk);
            assert!(
                args.contains("console=ttyS0 quiet loglevel=3 "),
                "boot shape (has_disk={has_disk}) lost the quiet token: {args}"
            );
        }
    }

    /// `quiet` raises the console loglevel; it must not disturb the rest of the
    /// cmdline, whose tokens other code and the guest init both parse.
    #[test]
    fn quiet_is_additive_and_leaves_the_boot_shape_tokens_alone() {
        assert_eq!(
            fc_base_bootargs(true),
            "console=ttyS0 quiet loglevel=3 reboot=k panic=1 pci=off net.ifnames=0 rootwait init=/init"
        );
        // The other shape is the verity/initramfs boot, where the initramfs
        // PID 1 owns root/init selection; there is no virtiofs-root shape.
        assert_eq!(
            fc_base_bootargs(false),
            "console=ttyS0 quiet loglevel=3 reboot=k panic=1 pci=off net.ifnames=0"
        );
    }

    /// `quiet` and `loglevel=` both set the console loglevel and the kernel
    /// applies them in cmdline order, so `loglevel=3` only holds back the
    /// early-boot `KERN_ERR` lines if it comes after `quiet`.
    #[test]
    fn the_boot_loglevel_follows_quiet_so_it_takes_effect() {
        let token = verbosity_token_for(None);
        let quiet = token.find("quiet").expect("quiet token");
        let loglevel = token.find("loglevel=3").expect("loglevel token");
        assert!(quiet < loglevel, "{token:?}");
        // The guest agent restores exactly the level `quiet` selects, so the
        // two halves of this have to agree on it.
        assert_eq!(mvm_agentd::console_loglevel::QUIET_CONSOLE_LOGLEVEL, 4);
    }

    /// Firecracker has no PCI bus; probing for one emits KERN_ERR lines about
    /// missing config space and wastes serial-port VM exits.
    #[test]
    fn pci_probe_is_disabled() {
        for has_disk in [false, true] {
            let args = fc_base_bootargs(has_disk);
            assert!(
                args.contains("pci=off"),
                "boot shape (has_disk={has_disk}) lost pci=off: {args}"
            );
        }
    }

    /// A hung guest is diagnosed from kernel boot output, so the suppression
    /// has to be reversible without a rebuild.
    #[test]
    fn the_verbose_escape_hatch_restores_full_kernel_output() {
        // Pure over the env read so the test does not mutate process state.
        assert_eq!(verbosity_token_for(None), " quiet loglevel=3");
        assert_eq!(verbosity_token_for(Some("0")), " quiet loglevel=3");
        assert_eq!(verbosity_token_for(Some("no")), " quiet loglevel=3");
        assert_eq!(verbosity_token_for(Some("1")), "");
        assert_eq!(verbosity_token_for(Some("true")), "");
        assert_eq!(verbosity_token_for(Some("TRUE")), "");
    }
}

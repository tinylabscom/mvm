//! Minimal virtio-vsock (virtio-mmio v2) device — the host↔guest transport.
//!
//! Enough of the device for a guest to detect `virtio_vsock`, get `AF_VSOCK`,
//! connect to the host (CID 2), and exchange stream bytes. The host acts as a
//! listener that accepts any connection and captures what the guest sends (the
//! shape `mvm-init` lifecycle markers + the agent will use). Three queues:
//! rx (host→guest), tx (guest→host), event. Requests are serviced synchronously
//! in the guest's `QueueNotify` MMIO exit and completed by the backend raising
//! the device's SPI line.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::hvf_handoff::HvfHandoffRequest;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use super::device_state::{
    DeviceKind, DeviceStateError, SnapshotDeviceState, StateReader, StateWriter,
};
use super::vsock_handlers::{
    HostPortCursor, VsockHandlerContext, VsockHandlerRegistry, VsockLifecycleState,
};
#[cfg(test)]
use super::vsock_transport::{
    GUEST_CID, HOST_BUF_ALLOC, HOST_CID, OP_SHUTDOWN, TYPE_STREAM, VIRTIO_ID_VSOCK, VIRTIO_MAGIC,
    VIRTIO_VERSION,
};
use super::vsock_transport::{
    NUM_QUEUES, OP_CREDIT_UPDATE, OP_REQUEST, OP_RESPONSE, OP_RST, OP_RW, Queue, RegisterWrite,
    VsockHdr, VsockTransportCore,
};

/// A guest interrupt line the host-I/O thread can assert on its own — the seam
/// that lets host→guest vsock delivery raise the device's IRQ **off** the vCPU
/// exit path (the fix for the poll-starvation reachability bug). The backend
/// injects an impl wrapping its interrupt primitive (HVF's process-global GIC SPI
/// today). `Send + Sync` because the I/O thread holds it.
pub trait IrqLine: Send + Sync {
    /// Assert the device's SPI to the guest (level-high; the guest acks via
    /// `INTERRUPT_ACK`). Called after the I/O thread delivers an rx packet.
    fn signal(&self, spi: u32);
}

mod bindings;
pub use bindings::VsockHostBindings;
use bindings::VsockHostRuntimeConfig;

const HANDOFF_AGENT: u8 = 1 << 0;
const HANDOFF_EGRESS: u8 = 1 << 1;
const HANDOFF_BROKER: u8 = 1 << 2;
const HANDOFF_CONSOLE: u8 = 1 << 3;

fn valid_handoff_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
}

fn canonical_child_bindings(
    name: &str,
    state_dir: &Path,
    mask: u8,
) -> std::io::Result<VsockHostBindings> {
    let agent_socket =
        (mask & HANDOFF_AGENT != 0).then(|| mvm_core::config::vm_hvf_agent_socket_at(state_dir));
    let network_endpoint =
        (mask & HANDOFF_EGRESS != 0).then(|| mvm_core::config::vm_network_endpoint_socket(name));
    let broker_path =
        mvm_core::config::vm_vsock_port_socket_at(state_dir, mvm_agentd::vsock::BROKER_PORT);
    let broker_endpoint = (mask & HANDOFF_BROKER != 0).then_some(broker_path);
    let display_path =
        mvm_core::config::vm_vsock_port_socket_at(state_dir, mvm_agentd::vsock::DISPLAY_PORT);
    let display_endpoint =
        (mask & crate::hvf_handoff::HANDOFF_DISPLAY != 0).then_some(display_path);
    let gpu_path =
        mvm_core::config::vm_vsock_port_socket_at(state_dir, mvm_agentd::vsock::GPU_PORT);
    let gpu_endpoint = (mask & crate::hvf_handoff::HANDOFF_GPU != 0).then_some(gpu_path);
    let mut console_sockets = if mask & HANDOFF_CONSOLE != 0 {
        mvm_agentd::vsock::dev_console_data_ports()
            .map(|port| {
                (
                    port,
                    mvm_core::config::vm_hvf_vsock_port_socket_at(state_dir, port),
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    if mask & crate::hvf_handoff::HANDOFF_TELEMETRY != 0 {
        let port = mvm_core::protocol::telemetry::TELEMETRY_PORT;
        console_sockets.push((
            port,
            mvm_core::config::vm_hvf_vsock_port_socket_at(state_dir, port),
        ));
    }
    Ok(VsockHostBindings {
        agent_socket,
        network_endpoint,
        broker_endpoint,
        display_endpoint,
        gpu_endpoint,
        console_sockets,
    })
}

fn validate_handoff_endpoint(path: &Path, root: &Path, socket_dir: &Path) -> std::io::Result<()> {
    let socket_dir = std::fs::canonicalize(socket_dir)?;
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "endpoint has no parent")
    })?;
    let parent = std::fs::canonicalize(parent)?;
    if !parent.starts_with(root) && !parent.starts_with(&socket_dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "handoff endpoint is outside the trusted VM root",
        ));
    }
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.file_type().is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "handoff endpoint is a directory",
            ));
        }
        if metadata.file_type().is_symlink() {
            let target = std::fs::read_link(path)?;
            let target = if target.is_absolute() {
                target
            } else {
                parent.join(target)
            };
            let target = std::fs::canonicalize(target)?;
            if !target.starts_with(root) && !target.starts_with(&socket_dir) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "handoff endpoint symlink escapes the trusted VM root",
                ));
            }
        } else if !metadata.file_type().is_socket() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "handoff endpoint is not an owned socket",
            ));
        }
    }
    Ok(())
}

/// Check that every endpoint a claimed child will bind stays inside the
/// trusted roots.
///
/// Each endpoint's directory is canonicalized here, before anything is bound,
/// while the binders create their directories only on bind. The per-port
/// console and telemetry sockets sit in the `vsock/` subdirectory, which
/// nothing had created yet, so every claim that carried them was refused with
/// `ENOENT`. Create the child's socket directories first; a planted symlink in
/// their place is still caught by the confinement check.
fn validate_child_endpoints(
    child_dir: &Path,
    bindings: &VsockHostBindings,
    root: &Path,
) -> std::io::Result<()> {
    let socket_dir = mvm_core::config::vm_socket_dir_at(child_dir);
    std::fs::create_dir_all(mvm_core::config::vm_hvf_vsock_dir_at(child_dir))?;
    for path in bindings.paths() {
        if let Err(error) = validate_handoff_endpoint(path, root, &socket_dir) {
            crate::agent_debug::line(
                "handoff",
                format_args!(
                    "endpoint={} root={} socket_dir={} error={error}",
                    path.display(),
                    root.display(),
                    socket_dir.display()
                ),
            );
            return Err(error);
        }
    }
    Ok(())
}

/// How long the parent waits for the request line on a handoff connection it
/// has accepted.
const HANDOFF_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const HANDOFF_REQUEST_MAX_BYTES: usize = 1024 * 1024;
const HANDOFF_READ_PER_POLL: usize = 4096;

/// Read the host's one-line handoff request off a connection the handoff
/// listener has just accepted.
///
/// The listener is nonblocking so the pause hold can poll it, and on Darwin an
/// accepted socket inherits that flag. Left in place, the read returned
/// `WouldBlock` whenever the parent accepted before the request had landed — a
/// window the host loses whenever it is descheduled between `connect` and
/// `write` — so a parent refused a claim it had not yet seen.
fn read_handoff_request(
    stream: &UnixStream,
    timeout: std::time::Duration,
) -> std::io::Result<Vec<u8>> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(timeout))?;
    let mut line = Vec::new();
    BufReader::new(stream)
        .read_until(b'\n', &mut line)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("no handoff request arrived within {timeout:?}"),
            ),
            _ => error,
        })?;
    if line.last() != Some(&b'\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the host hung up before its handoff request was complete",
        ));
    }
    Ok(line)
}

fn handoff_debug(message: &str) {
    crate::agent_debug::line("vsock", message);
}

const R_CONFIG: u64 = 0x100; // guest_cid (u64) at +0
const MMIO_LEN: u64 = 0x200;

/// The lockable inner state of the virtio-vsock device. Shared (behind `Mutex`)
/// between the vCPU thread (MMIO dispatch) and the host-I/O thread
/// ([`super::vsock_io`]); every field is touched only while the lock is held, so
/// guest RAM and the virtqueues are never accessed concurrently.
pub(super) struct VsockShared {
    transport: VsockTransportCore,
    lifecycle: VsockLifecycleState,
    handlers: VsockHandlerRegistry,
}

impl VsockShared {
    /// # Safety
    /// `ram` must point to `ram_size` bytes mapped as guest RAM at `ram_base`.
    unsafe fn new(irq: u32, ram: *mut u8, ram_base: u64, ram_size: usize) -> Self {
        let _ = irq;
        Self {
            // SAFETY: forwarded from this fn's contract.
            transport: unsafe { VsockTransportCore::new(ram, ram_base, ram_size) },
            lifecycle: VsockLifecycleState::new(),
            handlers: VsockHandlerRegistry::new(),
        }
    }

    pub(crate) fn set_agent_socket(&mut self, path: &std::path::Path) -> std::io::Result<()> {
        self.handlers.set_agent_socket(path)
    }

    pub(crate) fn set_agent_activity(&mut self, counter: Arc<std::sync::atomic::AtomicUsize>) {
        self.handlers.set_agent_activity(counter);
    }

    pub(crate) fn set_network_endpoint(&mut self, path: &std::path::Path) {
        self.handlers.set_network_endpoint(path);
    }

    pub(crate) fn set_trusted_builder_egress(&mut self) {
        self.handlers.set_trusted_builder_egress();
        self.transport
            .exempt_host_ports_from_idle(VsockHandlerRegistry::relay_ports());
    }

    pub(crate) fn set_substitution_activity(
        &mut self,
        counter: Arc<std::sync::atomic::AtomicUsize>,
    ) {
        self.handlers.set_substitution_activity(counter);
    }

    pub(crate) fn set_broker_endpoint(&mut self, path: &std::path::Path) {
        self.handlers.set_broker_endpoint(path);
    }

    pub(crate) fn set_broker_activity(&mut self, counter: Arc<std::sync::atomic::AtomicUsize>) {
        self.handlers.set_broker_activity(counter);
    }

    pub(crate) fn set_display_endpoint(&mut self, path: &std::path::Path) {
        self.handlers.set_display_endpoint(path);
    }

    pub(crate) fn set_gpu_endpoint(&mut self, path: &std::path::Path) {
        self.handlers.set_gpu_endpoint(path);
    }

    pub(crate) fn set_display_activity(&mut self, counter: Arc<std::sync::atomic::AtomicUsize>) {
        self.handlers.set_display_activity(counter);
    }

    pub(crate) fn capture_workload_exit(&mut self, stop: &'static std::sync::atomic::AtomicBool) {
        self.lifecycle.exit_stop = Some(self.handlers.capture_workload_exit(stop));
    }

    pub(crate) fn set_host_dial_sockets<'a>(
        &mut self,
        ports: impl IntoIterator<Item = (u32, &'a std::path::Path)>,
    ) -> std::io::Result<()> {
        self.handlers.set_host_dial_sockets(ports)
    }

    /// Exempt these guest ports from idle eviction in **both** layers that can
    /// reclaim a quiet stream: the host-dial bridge, which closes the host
    /// socket, and the transport's credit table, which sends the guest an
    /// `OP_RST`. Fixing only one leaves the other to sever the connection.
    pub(crate) fn set_long_lived_host_dial_ports(&mut self, ports: impl IntoIterator<Item = u32>) {
        let ports: Vec<u32> = ports.into_iter().collect();
        self.handlers
            .set_long_lived_host_dial_ports(ports.iter().copied());
        self.transport.set_long_lived_ports(ports);
    }

    pub(crate) fn set_host_dial_activity(&mut self, counter: Arc<std::sync::atomic::AtomicUsize>) {
        self.handlers.set_host_dial_activity(counter);
    }

    pub(crate) fn read(&self, offset: u64) -> u64 {
        self.transport.read(offset, R_CONFIG)
    }

    pub(crate) fn write(&mut self, offset: u64, value: u64) -> bool {
        match self.transport.write_register(offset, value) {
            RegisterWrite::None => false,
            RegisterWrite::Notify(queue) => self.on_notify(queue),
        }
    }

    fn on_notify(&mut self, queue: u32) -> bool {
        if queue == 1 {
            let packets = self.transport.take_tx_packets();
            for (hdr, payload) in packets {
                self.handle_packet(hdr, &payload);
            }
        }
        let flushed = self.transport.flush_rx();
        let drained = self.transport.interrupt_status & 1 != 0;
        drained || flushed
    }

    fn handle_packet(&mut self, hdr: VsockHdr, payload: &[u8]) {
        if !self.transport.record_tx_credit(&hdr) {
            let mut ctx = VsockHandlerContext::new(&mut self.transport, &mut self.lifecycle);
            ctx.queue_reply(&hdr, OP_RST, &[]);
            return;
        }
        let mut ctx = VsockHandlerContext::new(&mut self.transport, &mut self.lifecycle);
        if self.handlers.dispatch_packet(&mut ctx, hdr, payload) {
            return;
        }

        match hdr.op {
            OP_REQUEST => ctx.queue_reply(&hdr, OP_RESPONSE, &[]),
            OP_RW => {
                let n = (hdr.len as usize).min(payload.len());
                ctx.record_received(&payload[..n]);
                if ctx.try_add_recv(&hdr, n as u32) {
                    ctx.queue_reply(&hdr, OP_CREDIT_UPDATE, &[]);
                } else {
                    ctx.queue_reply(&hdr, OP_RST, &[]);
                }
            }
            super::vsock_transport::OP_CREDIT_REQUEST => {
                ctx.queue_reply(&hdr, OP_CREDIT_UPDATE, &[])
            }
            super::vsock_transport::OP_SHUTDOWN => {
                ctx.remove_recv(hdr.dst_port, hdr.src_port);
                ctx.queue_reply(&hdr, OP_RST, &[]);
            }
            _ => {}
        }
    }

    pub(super) fn service_host_io(&mut self) -> bool {
        let mut ctx = VsockHandlerContext::new(&mut self.transport, &mut self.lifecycle);
        self.handlers.service_host_io(&mut ctx)
    }

    pub(super) fn cancel(&mut self) {
        self.handlers.cancel();
        self.transport.recv_cnt.clear();
        self.transport.clear_tx_credit();
        self.transport.pending_rx.clear();
    }

    pub(super) fn poll_fds(&self) -> Vec<std::os::fd::RawFd> {
        self.handlers.poll_fds()
    }

    pub(super) fn readiness_timeout(&self) -> Option<std::time::Duration> {
        self.handlers.readiness_timeout()
    }

    /// Whether guest bytes are queued for a host socket that could not take
    /// them yet. Readiness alone cannot wake the host-I/O loop for these — the
    /// sockets are watched for reading — so the loop polls on a timer instead.
    pub(super) fn has_host_backlog(&self) -> bool {
        self.handlers.has_host_backlog()
    }
}

/// The virtio-vsock device the run loop drives (a [`RunDevice`](super::run::RunDevice)).
///
/// A thin handle over the lockable [`VsockShared`] plus the dedicated host-I/O
/// thread. The vCPU thread reaches guest→host work through the MMIO delegators
/// ([`Self::read`]/[`Self::write`]); the host→guest direction (accepting the agent
/// socket, draining sockets, framing rx packets, raising the IRQ) runs on the I/O
/// thread so it is never starved by the vCPU's MMIO cadence. `base`/`irq` are
/// immutable and kept out of the lock so address matching needs no lock.
pub struct VirtioVsock {
    base: u64,
    irq: u32,
    shared: Arc<Mutex<VsockShared>>,
    io: Option<super::vsock_io::IoHandle>,
    irq_line: Option<Arc<dyn IrqLine>>,
    host_runtime: VsockHostRuntimeConfig,
    handoff_listener: Option<UnixListener>,
    handoff_root: Option<PathBuf>,
    handoff_verify_key: Option<VerifyingKey>,
    handoff_stop: Option<&'static AtomicBool>,
    handoff_used: bool,
    /// Where an accepted handoff is published for the supervisor.
    handoff_accepted: Option<crate::hvf_handoff::HandoffAcceptedSender>,
    /// Whether host I/O is parked for a pause. The device is shared by every
    /// vCPU of an SMP machine and each one that parks calls the snapshot hooks,
    /// so this is what makes the transition happen once per pause rather than
    /// once per vCPU.
    /// It records this device's hook state, not proof that every vCPU is paused.
    snapshot_parked: bool,
    protected_handoff: Option<ProtectedHandoff>,
    pending_handoff: Option<PendingHandoff>,
    incoming_handoff: Option<IncomingHandoff>,
}

struct IncomingHandoff {
    stream: UnixStream,
    bytes: Vec<u8>,
    deadline: std::time::Instant,
}

struct ProtectedHandoff {
    fence: Arc<crate::hvf_handoff::HandoffFence>,
    owner: crate::hvf_handoff::CaptureControlSender,
    uart: std::sync::mpsc::SyncSender<super::device::ConsoleHandoff>,
}

struct PendingHandoff {
    stream: UnixStream,
    bindings: VsockHostBindings,
    deadline: std::time::Instant,
    started: std::time::Instant,
    /// Device-loop polls that have advanced this handoff, for the trace.
    polls: u32,
    prepared: std::sync::mpsc::Receiver<Result<Box<dyn Write + Send>, String>>,
    sink: Option<Box<dyn Write + Send>>,
    detached: Option<std::sync::mpsc::SyncSender<bool>>,
    sealed: std::sync::mpsc::Receiver<bool>,
}

impl PendingHandoff {
    fn mark(&self, phase: &str) {
        crate::agent_debug::phase(
            "handoff",
            self.started,
            format_args!("phase={phase} polls={}", self.polls),
        );
    }
}

impl VirtioVsock {
    /// # Safety
    /// `ram` must point to `ram_size` bytes mapped as guest RAM at `ram_base`,
    /// valid until the device (and its joined I/O thread) are dropped.
    pub unsafe fn new(base: u64, irq: u32, ram: *mut u8, ram_base: u64, ram_size: usize) -> Self {
        // SAFETY: forwarded from this fn's contract.
        let shared = unsafe { VsockShared::new(irq, ram, ram_base, ram_size) };
        Self {
            base,
            irq,
            shared: Arc::new(Mutex::new(shared)),
            io: None,
            irq_line: None,
            host_runtime: VsockHostRuntimeConfig::default(),
            handoff_listener: None,
            handoff_root: None,
            handoff_verify_key: None,
            handoff_stop: None,
            handoff_used: false,
            handoff_accepted: None,
            snapshot_parked: false,
            protected_handoff: None,
            pending_handoff: None,
            incoming_handoff: None,
        }
    }

    fn lock(&self) -> MutexGuard<'_, VsockShared> {
        self.shared.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn notify_io(&self) {
        if let Some(io) = &self.io {
            io.wake();
        }
    }

    pub fn set_agent_socket(&mut self, path: &std::path::Path) -> std::io::Result<()> {
        let result = self.lock().set_agent_socket(path);
        if result.is_ok() {
            self.host_runtime.bindings.agent_socket = Some(path.to_path_buf());
        }
        self.notify_io();
        result
    }

    pub fn set_agent_activity(&mut self, counter: Arc<std::sync::atomic::AtomicUsize>) {
        self.lock().set_agent_activity(Arc::clone(&counter));
        self.host_runtime.agent_activity = Some(counter);
        self.notify_io();
    }

    pub fn set_network_endpoint(&mut self, path: &std::path::Path) {
        self.lock().set_network_endpoint(path);
        self.host_runtime.bindings.network_endpoint = Some(path.to_path_buf());
        self.notify_io();
    }

    pub fn set_trusted_builder_egress(&mut self) {
        self.lock().set_trusted_builder_egress();
        self.host_runtime.trusted_builder_egress = true;
        self.notify_io();
    }

    pub fn set_substitution_activity(&mut self, counter: Arc<std::sync::atomic::AtomicUsize>) {
        self.lock().set_substitution_activity(Arc::clone(&counter));
        self.host_runtime.substitution_activity = Some(counter);
        self.notify_io();
    }

    pub fn set_broker_endpoint(&mut self, path: &std::path::Path) {
        self.lock().set_broker_endpoint(path);
        self.host_runtime.bindings.broker_endpoint = Some(path.to_path_buf());
        self.notify_io();
    }

    pub fn set_broker_activity(&mut self, counter: Arc<std::sync::atomic::AtomicUsize>) {
        self.lock().set_broker_activity(Arc::clone(&counter));
        self.host_runtime.broker_activity = Some(counter);
        self.notify_io();
    }

    pub fn set_display_endpoint(&mut self, path: &std::path::Path) {
        self.lock().set_display_endpoint(path);
        self.host_runtime.bindings.display_endpoint = Some(path.to_path_buf());
        self.notify_io();
    }

    pub fn set_gpu_endpoint(&mut self, path: &std::path::Path) {
        self.lock().set_gpu_endpoint(path);
        self.host_runtime.bindings.gpu_endpoint = Some(path.to_path_buf());
        self.notify_io();
    }

    pub fn set_display_activity(&mut self, counter: Arc<std::sync::atomic::AtomicUsize>) {
        self.lock().set_display_activity(Arc::clone(&counter));
        self.host_runtime.display_activity = Some(counter);
        self.notify_io();
    }

    pub fn capture_workload_exit(&mut self, stop: &'static std::sync::atomic::AtomicBool) {
        self.lock().capture_workload_exit(stop);
        self.host_runtime.workload_exit_stop = Some(stop);
        self.notify_io();
    }

    pub fn set_long_lived_host_dial_ports(&mut self, ports: impl IntoIterator<Item = u32>) {
        self.lock().set_long_lived_host_dial_ports(ports);
        self.notify_io();
    }

    pub fn set_host_dial_sockets<'a>(
        &mut self,
        ports: impl IntoIterator<Item = (u32, &'a std::path::Path)>,
    ) -> std::io::Result<()> {
        let ports = ports
            .into_iter()
            .map(|(port, path)| (port, path.to_path_buf()))
            .collect::<Vec<_>>();
        let result = self
            .lock()
            .set_host_dial_sockets(ports.iter().map(|(port, path)| (*port, path.as_path())));
        if result.is_ok() {
            self.host_runtime.bindings.console_sockets = ports;
        }
        self.notify_io();
        result
    }

    pub fn set_host_dial_activity(&mut self, counter: Arc<std::sync::atomic::AtomicUsize>) {
        self.lock().set_host_dial_activity(Arc::clone(&counter));
        self.host_runtime.host_dial_activity = Some(counter);
        self.notify_io();
    }

    fn restore_host_runtime(&mut self, irq_line: Arc<dyn IrqLine>) -> std::io::Result<()> {
        let config = self.host_runtime.clone();
        self.lock().handlers.clear_host_bindings();
        self.host_runtime = VsockHostRuntimeConfig::default();
        self.rebind_host_channels(&config.bindings, Arc::clone(&irq_line))?;
        if config.trusted_builder_egress {
            self.set_trusted_builder_egress();
        }
        if let Some(counter) = config.agent_activity {
            self.set_agent_activity(counter);
        }
        if let Some(counter) = config.substitution_activity {
            self.set_substitution_activity(counter);
        }
        if let Some(counter) = config.broker_activity {
            self.set_broker_activity(counter);
        }
        if let Some(counter) = config.display_activity {
            self.set_display_activity(counter);
        }
        if let Some(counter) = config.host_dial_activity {
            self.set_host_dial_activity(counter);
        }
        if let Some(stop) = config.workload_exit_stop {
            self.capture_workload_exit(stop);
        }
        Ok(())
    }

    /// Rebind host channels after a child restores guest state.
    ///
    /// Existing listeners and I/O are stopped before the caller-supplied paths
    /// are bound. The paths are never read from snapshot bytes; the caller must
    /// derive and authorize them for the child identity first.
    pub fn rebind_host_channels(
        &mut self,
        bindings: &VsockHostBindings,
        irq_line: Arc<dyn IrqLine>,
    ) -> std::io::Result<()> {
        handoff_debug("rebind begin");
        self.shutdown();
        self.lock().handlers.clear_host_bindings();
        let result = (|| {
            if let Some(path) = &bindings.agent_socket {
                self.set_agent_socket(path)?;
            }
            if let Some(path) = &bindings.network_endpoint {
                self.set_network_endpoint(path);
            }
            if let Some(path) = &bindings.broker_endpoint {
                self.set_broker_endpoint(path);
            }
            if let Some(path) = &bindings.display_endpoint {
                self.set_display_endpoint(path);
            }
            if let Some(path) = &bindings.gpu_endpoint {
                self.set_gpu_endpoint(path);
            }
            if !bindings.console_sockets.is_empty() {
                self.set_host_dial_sockets(
                    bindings
                        .console_sockets
                        .iter()
                        .map(|(port, path)| (*port, path.as_path())),
                )?;
            }
            Ok(())
        })();
        if result.is_err() {
            handoff_debug("rebind bind failed");
            self.shutdown();
            return result;
        }
        handoff_debug("rebind bindings installed");
        self.start_io(irq_line);
        handoff_debug("rebind io started");
        Ok(())
    }

    /// Bind the fixed, supervisor-owned control socket used to authorize one
    /// live standby handoff. The request contains only a child identity and is
    /// authenticated by the host key pinned in the supervisor config.
    pub fn set_handoff_control(
        &mut self,
        socket: Option<&Path>,
        root: Option<&Path>,
        verify_key: Option<&str>,
        stop: &'static AtomicBool,
    ) -> std::io::Result<()> {
        let (Some(socket), Some(root), Some(verify_key)) = (socket, root, verify_key) else {
            return Ok(());
        };
        let root = std::fs::canonicalize(root)?;
        let parent = socket.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "handoff socket has no parent",
            )
        })?;
        let parent = std::fs::canonicalize(parent)?;
        if !parent.starts_with(&root) && !mvm_core::config::is_owned_fallback_socket_dir(&parent) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "handoff socket is outside the trusted VM root",
            ));
        }
        if let Ok(metadata) = std::fs::symlink_metadata(socket) {
            if metadata.file_type().is_dir()
                || metadata.file_type().is_symlink()
                || !metadata.file_type().is_socket()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "handoff socket path is not an owned socket",
                ));
            }
            std::fs::remove_file(socket)?;
        }
        let listener = UnixListener::bind(socket)?;
        listener.set_nonblocking(true)?;
        let mut permissions = std::fs::metadata(socket)?.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            permissions.set_mode(0o600);
        }
        std::fs::set_permissions(socket, permissions)?;
        let key_bytes = hex::decode(verify_key).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid handoff public key",
            )
        })?;
        let key_bytes: [u8; 32] = key_bytes.try_into().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid handoff public key length",
            )
        })?;
        let verifying_key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid handoff public key",
            )
        })?;
        self.handoff_listener = Some(listener);
        self.handoff_root = Some(root);
        self.handoff_verify_key = Some(verifying_key);
        self.handoff_stop = Some(stop);
        Ok(())
    }

    /// Send the handoff this parent accepts to `sender`, so the process that
    /// owns it learns which child it became and under what plan.
    pub fn publish_handoffs_to(&mut self, sender: crate::hvf_handoff::HandoffAcceptedSender) {
        self.handoff_accepted = Some(sender);
    }

    pub fn start_io(&mut self, irq_line: Arc<dyn IrqLine>) {
        handoff_debug("start_io");
        if let Some(io) = self.io.take() {
            io.stop();
        }
        self.irq_line = Some(Arc::clone(&irq_line));
        self.io = Some(super::vsock_io::spawn(
            Arc::clone(&self.shared),
            irq_line,
            self.irq,
        ));
    }

    pub fn shutdown(&mut self) {
        handoff_debug("shutdown");
        if let Some(io) = self.io.take() {
            io.stop();
        }
        self.lock().cancel();
    }

    /// Stop host I/O before serializing a paused parent.
    ///
    /// The manual device codec never serializes listeners or handler objects,
    /// so the parent keeps its binding configuration in memory for
    /// [`Self::resume_after_snapshot`]. A restored child starts with a newly
    /// constructed handler registry and binds fresh authorized channels.
    ///
    /// Once per pause: every vCPU that parks calls this, and only the first has
    /// anything to stop.
    pub fn prepare_snapshot(&mut self) {
        if self.snapshot_parked {
            return;
        }
        self.snapshot_parked = true;
        let queue = self.lock().transport.queues[0];
        handoff_debug(&format!(
            "prepare_snapshot before ready={} size={} pending={}",
            queue.ready,
            queue.num,
            self.lock().transport.pending_rx.len()
        ));
        self.shutdown();
        self.lock().handlers.clear_host_bindings();
        let queue = self.lock().transport.queues[0];
        handoff_debug(&format!(
            "prepare_snapshot after ready={} size={} pending={}",
            queue.ready,
            queue.num,
            self.lock().transport.pending_rx.len()
        ));
    }

    /// Restart the live parent's host-I/O owner after a snapshot pause.
    ///
    /// Once per pause, and that is load-bearing rather than tidy. Every vCPU
    /// leaving the hold calls this, but the first one to leave runs guest code
    /// straight away — so by the time a second vCPU gets here the guest agent
    /// may already be serving a host connection. Rebinding then runs
    /// `shutdown`, which cancels every live stream. That is how a warm claim's
    /// post-restore session died with `Broken pipe` on the host while the guest
    /// logged a peer that hung up mid-handshake, and only on machines with more
    /// than one vCPU, and only when the second vCPU lost the race.
    pub fn resume_after_snapshot(&mut self) {
        if self
            .protected_handoff
            .as_ref()
            .is_some_and(|control| control.fence.held())
        {
            // A pause-exit decision may predate fence.begin(). Merely skipping
            // I/O restoration would still let that vCPU enter the guest. Abort:
            // the run loop checks should_stop after this hook and before entry.
            self.handoff_used = true;
            self.fail_handoff(
                None,
                std::io::Error::other("resume raced protected handoff"),
            );
            return;
        }
        if !std::mem::take(&mut self.snapshot_parked) {
            return;
        }
        if let Some(irq_line) = self.irq_line.clone()
            && let Err(error) = self.restore_host_runtime(irq_line)
        {
            handoff_debug(&format!("resume after snapshot failed: {error}"));
        }
    }

    pub fn received(&self) -> Vec<u8> {
        self.lock().lifecycle.received.clone()
    }

    pub fn workload_exit_code(&self) -> Option<i32> {
        self.lock().lifecycle.workload_exit_code
    }

    #[cfg(test)]
    pub(crate) fn queued_host_packets(&self) -> usize {
        self.lock().transport.pending_rx.len()
    }

    pub fn base(&self) -> u64 {
        self.base
    }
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.base && addr < self.base + MMIO_LEN
    }
    pub fn irq(&self) -> u32 {
        self.irq
    }

    pub fn read(&self, offset: u64) -> u64 {
        self.lock().read(offset)
    }

    pub fn write(&self, offset: u64, value: u64) -> bool {
        let result = self.lock().write(offset, value);
        self.notify_io();
        result
    }

    pub fn poll(&mut self) -> Option<u32> {
        let handoff = self.poll_handoff();
        if handoff || self.lock().service_host_io() {
            Some(self.irq)
        } else {
            None
        }
    }

    fn poll_handoff(&mut self) -> bool {
        if self.pending_handoff.is_some() {
            return self.advance_protected_handoff();
        }
        if self.handoff_used {
            return false;
        }
        if self.protected_handoff.is_some() {
            self.poll_protected_request(std::time::Instant::now());
            return false;
        }
        let Some(listener) = &self.handoff_listener else {
            return false;
        };
        let (mut stream, _) = match listener.accept() {
            Ok(connection) => connection,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return false,
            Err(error) => {
                self.fail_handoff(None, error);
                return false;
            }
        };
        let request = match read_handoff_request(&stream, HANDOFF_REQUEST_TIMEOUT) {
            Ok(request) => request,
            Err(error) => {
                // Nothing was judged and nothing changed, so this parent is
                // still paused and claimable. Stopping it here turned one
                // slow claim into a dead standby.
                let _ = stream.write_all(&crate::hvf_handoff::retry_line(&error.to_string()));
                handoff_debug(&format!(
                    "handoff request not read, parent stays claimable: {error}"
                ));
                return false;
            }
        };
        let result = self.accept_handoff(&request);
        match result {
            Ok(accepted) => {
                let _ = stream.write_all(crate::hvf_handoff::HANDOFF_ACCEPTED);
                self.handoff_used = true;
                if let Some(sender) = &self.handoff_accepted {
                    let _ = sender.send(accepted);
                }
                true
            }
            Err(error) => {
                let _ = stream.write_all(&crate::hvf_handoff::refusal_line(&error.to_string()));
                self.fail_handoff(Some(&mut stream), error);
                false
            }
        }
    }

    fn accept_handoff(
        &mut self,
        line: &[u8],
    ) -> std::io::Result<crate::hvf_handoff::AcceptedHandoff> {
        let (accepted, bindings) = self.validate_handoff(line)?;
        let irq_line = self.irq_line.clone().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "handoff IRQ line unavailable",
            )
        })?;
        self.rebind_host_channels(&bindings, irq_line)?;
        Ok(accepted)
    }

    fn validate_handoff(
        &self,
        line: &[u8],
    ) -> std::io::Result<(crate::hvf_handoff::AcceptedHandoff, VsockHostBindings)> {
        let request: HvfHandoffRequest = serde_json::from_slice(line).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid handoff request")
        })?;
        if request.parent_pid != std::process::id() || !valid_handoff_name(&request.child_vm_name) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "handoff identity is not bound to this supervisor",
            ));
        }
        let signature_bytes = hex::decode(&request.signature).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid handoff signature")
        })?;
        let signature_bytes: [u8; 64] = signature_bytes.try_into().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid handoff signature length",
            )
        })?;
        let signature = Signature::from_bytes(&signature_bytes);
        let key = self.handoff_verify_key.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "handoff verifier unavailable",
            )
        })?;
        key.verify(&request.message(), &signature).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "handoff signature rejected",
            )
        })?;

        let root = self.handoff_root.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "handoff root unavailable",
            )
        })?;
        let child_dir = mvm_core::config::vm_state_dir(&request.child_vm_name);
        let canonical_child_dir = std::fs::canonicalize(&child_dir)?;
        if !canonical_child_dir.starts_with(root) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "child state is outside the trusted VM root",
            ));
        }
        let bindings =
            canonical_child_bindings(&request.child_vm_name, &child_dir, request.channel_mask)?;
        validate_child_endpoints(&child_dir, &bindings, root)?;
        Ok((
            crate::hvf_handoff::AcceptedHandoff {
                child_vm_name: request.child_vm_name,
                admitted_plan: request.admitted_plan,
            },
            bindings,
        ))
    }

    pub fn protect_handoffs(
        &mut self,
        fence: Arc<crate::hvf_handoff::HandoffFence>,
        owner: crate::hvf_handoff::CaptureControlSender,
        uart: std::sync::mpsc::SyncSender<super::device::ConsoleHandoff>,
    ) {
        self.protected_handoff = Some(ProtectedHandoff { fence, owner, uart });
    }

    fn poll_protected_request(&mut self, now: std::time::Instant) {
        let result = (|| -> std::io::Result<()> {
            if self.incoming_handoff.is_none() {
                let Some(listener) = &self.handoff_listener else {
                    return Ok(());
                };
                let stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
                    Err(error) => return Err(error),
                };
                stream.set_nonblocking(true)?;
                crate::agent_debug::phase("handoff", now, "phase=request_accepted");
                self.incoming_handoff = Some(IncomingHandoff {
                    stream,
                    bytes: Vec::new(),
                    deadline: now + HANDOFF_REQUEST_TIMEOUT,
                });
            }
            let mut incoming = self.incoming_handoff.take().expect("incoming handoff");
            if now >= incoming.deadline {
                let _ = incoming
                    .stream
                    .write_all(&crate::hvf_handoff::retry_line("request timed out"));
                return Ok(());
            }
            // One bounded read per poll, even for a peer that continuously writes.
            let mut buffer = [0_u8; HANDOFF_READ_PER_POLL];
            match incoming.stream.read(&mut buffer) {
                Ok(0) => {
                    let _ = incoming
                        .stream
                        .write_all(&crate::hvf_handoff::retry_line("incomplete request"));
                    return Ok(());
                }
                Ok(count) => incoming.bytes.extend_from_slice(&buffer[..count]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
            if incoming.bytes.len() > HANDOFF_REQUEST_MAX_BYTES {
                return Err(std::io::Error::other("handoff request too large"));
            }
            if incoming.bytes.contains(&b'\n') {
                self.begin_protected_handoff(incoming.stream, &incoming.bytes)?;
            } else {
                self.incoming_handoff = Some(incoming);
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.handoff_used = true;
            self.fail_handoff(None, error);
        }
    }

    fn begin_protected_handoff(&mut self, stream: UnixStream, line: &[u8]) -> std::io::Result<()> {
        use crate::hvf_handoff::{CaptureControl, CapturePreparation};
        let started = std::time::Instant::now();
        let (child, bindings) = self.validate_handoff(line)?;
        if child.admitted_plan.is_none() {
            return Err(std::io::Error::other(
                "child capture requires an admitted plan",
            ));
        }
        // The launch protocol parks the resident before requesting transfer.
        // Do not initiate the ordinary pause/host-I/O join from this control
        // path. This is only a prerequisite; fresh per-CPU acks are still
        // required before touching capture ownership.
        if !self.snapshot_parked || self.io.is_some() {
            return Err(std::io::Error::other("handoff requires parked host I/O"));
        }
        stream.set_nonblocking(true)?;
        let control = self.protected_handoff.as_ref().expect("protected handoff");
        control.fence.begin()?;
        let (prepared, receiver) = std::sync::mpsc::sync_channel(1);
        let (detached, retired) = std::sync::mpsc::sync_channel(1);
        let (sealed, ready) = std::sync::mpsc::sync_channel(1);
        control
            .owner
            .try_send(CaptureControl::Prepare(CapturePreparation {
                child,
                prepared,
                detached: retired,
                sealed,
            }))
            .map_err(|_| std::io::Error::other("capture owner unavailable"))?;
        let pending = PendingHandoff {
            stream,
            bindings,
            deadline: std::time::Instant::now() + crate::hvf_handoff::CAPTURE_HANDOFF_TIMEOUT,
            started,
            polls: 0,
            prepared: receiver,
            sink: None,
            detached: Some(detached),
            sealed: ready,
        };
        pending.mark("prepare_sent");
        self.pending_handoff = Some(pending);
        Ok(())
    }

    fn advance_protected_handoff(&mut self) -> bool {
        use std::sync::mpsc::TryRecvError;
        let mut pending = self.pending_handoff.take().expect("pending handoff");
        pending.polls = pending.polls.saturating_add(1);
        let result = (|| -> std::io::Result<bool> {
            if std::time::Instant::now() >= pending.deadline
                || self
                    .handoff_stop
                    .is_some_and(|stop| stop.load(Ordering::Relaxed))
            {
                return Err(std::io::Error::other(
                    "protected handoff canceled or timed out",
                ));
            }
            let control = self.protected_handoff.as_ref().expect("protected handoff");
            if pending.detached.is_some() {
                if pending.sink.is_none() {
                    match pending.prepared.try_recv() {
                        Ok(Ok(sink)) => {
                            pending.sink = Some(sink);
                            pending.mark("producer_received");
                        }
                        Ok(Err(_)) | Err(TryRecvError::Disconnected) => {
                            return Err(std::io::Error::other("capture preparation failed"));
                        }
                        Err(TryRecvError::Empty) => return Ok(false),
                    }
                }
                if !control.fence.all_parked() {
                    return Ok(false);
                }
                control
                    .uart
                    .try_send(super::device::ConsoleHandoff {
                        fence: Arc::clone(&control.fence),
                        sink: pending.sink.take().expect("prepared producer"),
                        detached: pending.detached.take().expect("detach acknowledgement"),
                    })
                    .map_err(|_| std::io::Error::other("UART handoff unavailable"))?;
                pending.mark("uart_sent");
                return Ok(false);
            }
            match pending.sealed.try_recv() {
                Err(TryRecvError::Empty) => return Ok(false),
                Ok(true) => pending.mark("sealed_received"),
                _ => return Err(std::io::Error::other("parent capture finalization failed")),
            }
            let fence = Arc::clone(&control.fence);
            // Every CPU prepared its pause before acknowledging. Thus rebind
            // cannot join an old I/O owner while holding the device bus.
            if !fence.all_parked() || !self.snapshot_parked || self.io.is_some() {
                return Err(std::io::Error::other("host channels are not quiesced"));
            }
            let irq = self
                .irq_line
                .clone()
                .ok_or_else(|| std::io::Error::other("handoff IRQ unavailable"))?;
            // Omitted child endpoints and activity counters must not survive
            // in the configuration a later ordinary pause would restore.
            self.host_runtime = VsockHostRuntimeConfig::default();
            self.rebind_host_channels(&pending.bindings, irq)?;
            pending.mark("rebound");
            if let Some(stop) = self.handoff_stop {
                self.capture_workload_exit(stop);
            }
            // Prevent the ordinary pause-exit hook from restoring old bindings
            // or tearing down the newly installed child's channels.
            self.snapshot_parked = false;
            if std::time::Instant::now() >= pending.deadline
                || self
                    .handoff_stop
                    .is_some_and(|stop| stop.load(Ordering::Acquire))
            {
                return Err(std::io::Error::other("handoff canceled before ACK"));
            }
            pending
                .stream
                .write_all(crate::hvf_handoff::HANDOFF_ACCEPTED)?;
            fence.release_after_ack()?;
            pending.mark("acked");
            Ok(true)
        })();
        match result {
            Ok(false) => {
                self.pending_handoff = Some(pending);
                false
            }
            Ok(true) => {
                self.handoff_used = true;
                true
            }
            Err(error) => {
                self.handoff_used = true;
                self.fail_handoff(Some(&mut pending.stream), error);
                false
            }
        }
    }

    fn fail_handoff(&self, _stream: Option<&mut UnixStream>, error: std::io::Error) {
        crate::agent_debug::line("handoff", format_args!("rejected: {error}"));
        if let Some(stop) = self.handoff_stop {
            stop.store(true, Ordering::Relaxed);
        }
    }
}

impl VsockShared {
    fn reject_snapshot_if_live(&self, allow_parent_history: bool) -> Result<(), DeviceStateError> {
        let kind = DeviceKind::VirtioVsock;
        if self.handlers.has_host_bindings() {
            return Err(DeviceStateError::InvalidValue {
                kind,
                field: "host_endpoints_bound",
            });
        }
        if !self.handlers.poll_fds().is_empty() {
            return Err(DeviceStateError::InvalidValue {
                kind,
                field: "host_io_fds",
            });
        }
        if !self.transport.recv_cnt.is_empty() {
            return Err(DeviceStateError::InvalidValue {
                kind,
                field: "receive_credit_sessions",
            });
        }
        if self.transport.has_tx_credit() {
            return Err(DeviceStateError::InvalidValue {
                kind,
                field: "transmit_credit_sessions",
            });
        }
        if !self.transport.pending_rx.is_empty() {
            return Err(DeviceStateError::InvalidValue {
                kind,
                field: "pending_rx_packets",
            });
        }
        // Prepared capture leaves host observations in the original parent.
        // Restore and unprepared capture must still refuse that history.
        if !allow_parent_history && !self.lifecycle.received.is_empty() {
            return Err(DeviceStateError::InvalidValue {
                kind,
                field: "lifecycle_transcript",
            });
        }
        if self.lifecycle.workload_exit_code.is_some() {
            return Err(DeviceStateError::InvalidValue {
                kind,
                field: "workload_exit",
            });
        }
        Ok(())
    }
}

impl SnapshotDeviceState for VirtioVsock {
    fn device_kind(&self) -> DeviceKind {
        DeviceKind::VirtioVsock
    }

    fn snapshot_state(&self) -> Result<Vec<u8>, DeviceStateError> {
        if self.io.is_some() {
            return Err(DeviceStateError::InvalidValue {
                kind: DeviceKind::VirtioVsock,
                field: "host_io_active",
            });
        }
        let mut shared = self.lock();
        shared.reject_snapshot_if_live(self.snapshot_parked)?;
        let cursor = shared.handlers.host_port_cursor();
        let mut writer = StateWriter::new(1);
        writer.u32(shared.transport.device_features_sel);
        writer.u32(shared.transport.status);
        writer.u32(shared.transport.queue_sel);
        writer.u32(shared.transport.interrupt_status);
        for queue in shared.transport.queues {
            write_queue_state(&mut writer, queue);
        }
        // Host port numbering is guest-visible state: the resumed guest may
        // still hold connections under ports the parent handed out, so a
        // restored device must carry on past them rather than start again.
        writer.u32(cursor.agent);
        writer.u32(cursor.host_dial);
        Ok(writer.finish())
    }

    fn restore_state(&mut self, bytes: &[u8]) -> Result<(), DeviceStateError> {
        if self.io.is_some() {
            return Err(DeviceStateError::InvalidValue {
                kind: DeviceKind::VirtioVsock,
                field: "host_io_active",
            });
        }

        let kind = DeviceKind::VirtioVsock;
        let mut reader = StateReader::new(bytes);
        let version = reader.version(kind)?;
        if version != 1 {
            return Err(DeviceStateError::UnsupportedVersion(version));
        }
        let device_features_sel = reader.u32(kind, "device_features_sel")?;
        let status = reader.u32(kind, "status")?;
        let queue_sel = reader.u32(kind, "queue_sel")?;
        let interrupt_status = reader.u32(kind, "interrupt_status")?;
        let mut queues = [Queue::default(); NUM_QUEUES];
        for queue in &mut queues {
            queue.num = reader.u32(kind, "queue_num")?;
            queue.ready = reader.u32(kind, "queue_ready")?;
            queue.desc = reader.u64(kind, "desc")?;
            queue.avail = reader.u64(kind, "avail")?;
            queue.used = reader.u64(kind, "used")?;
            queue.last_avail = reader.u16(kind, "last_avail")?;
            queue.next_used = reader.u16(kind, "next_used")?;
        }
        let cursor = HostPortCursor {
            agent: reader.u32(kind, "agent_host_port_cursor")?,
            host_dial: reader.u32(kind, "host_dial_port_cursor")?,
        };
        reader.finish()?;

        if cursor.agent < super::agent_bridge::FIRST_HOST_PORT {
            return Err(DeviceStateError::InvalidValue {
                kind,
                field: "agent_host_port_cursor",
            });
        }
        if cursor.host_dial < super::host_dial_bridge::FIRST_HOST_DIAL_PORT {
            return Err(DeviceStateError::InvalidValue {
                kind,
                field: "host_dial_port_cursor",
            });
        }

        if device_features_sel > 1 {
            return Err(DeviceStateError::InvalidValue {
                kind,
                field: "device_features_sel",
            });
        }
        if usize::try_from(queue_sel).map_or(true, |index| index >= NUM_QUEUES) {
            return Err(DeviceStateError::InvalidValue {
                kind,
                field: "queue_sel",
            });
        }
        for queue in &queues {
            if queue.ready > 1 {
                return Err(DeviceStateError::InvalidValue {
                    kind,
                    field: "queue_ready",
                });
            }
            if queue.num != 0 && super::validated_queue_size(queue.num).is_none() {
                return Err(DeviceStateError::InvalidValue {
                    kind,
                    field: "queue_num",
                });
            }
        }

        let mut shared = self.lock();
        shared.reject_snapshot_if_live(false)?;
        shared.transport.device_features_sel = device_features_sel;
        shared.transport.status = status;
        shared.transport.queue_sel = queue_sel;
        shared.transport.queues = queues;
        shared.transport.interrupt_status = interrupt_status;
        shared.handlers.continue_host_ports(cursor);
        Ok(())
    }
}

fn write_queue_state(writer: &mut StateWriter, queue: Queue) {
    writer.u32(queue.num);
    writer.u32(queue.ready);
    writer.u64(queue.desc);
    writer.u64(queue.avail);
    writer.u64(queue.used);
    writer.u16(queue.last_avail);
    writer.u16(queue.next_used);
}

impl Drop for VirtioVsock {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Fuzz-only driver over the vsock [`VsockTransportCore`].
///
/// Exposes exactly the untrusted-guest entry points — MMIO register programming
/// and the queue-notify service paths — so a fuzz harness can drive hostile
/// virtqueue geometry and descriptor tables against the device without a live
/// hypervisor or the host-I/O handlers. It is not part of the device's supported
/// API: hidden from docs, and only reachable by the workspace-excluded fuzz
/// crate. Everything it wraps stays crate-private.
#[doc(hidden)]
pub struct FuzzTransportDriver(VsockTransportCore);

#[doc(hidden)]
impl FuzzTransportDriver {
    /// # Safety
    /// `ram` must point to `ram_size` writable bytes mapped at `ram_base` and
    /// stay valid (unmoved, unfreed) for the lifetime of the returned driver.
    pub unsafe fn new(ram: *mut u8, ram_base: u64, ram_size: usize) -> Self {
        // SAFETY: forwarded to the caller's contract.
        Self(unsafe { VsockTransportCore::new(ram, ram_base, ram_size) })
    }

    /// Apply one MMIO register write. A write to the queue-notify register drives
    /// the same TX/RX service dispatch the vCPU MMIO exit path runs.
    pub fn write_register(&mut self, offset: u64, value: u64) {
        match self.0.write_register(offset, value) {
            RegisterWrite::None => {}
            RegisterWrite::Notify(queue) => self.notify(queue),
        }
    }

    /// Drive the queue-notify service paths directly (queue `1` is TX). Mirrors
    /// the device's on-notify dispatch minus the packet handlers, which are out
    /// of scope for the queue-geometry / descriptor-table surface.
    pub fn notify(&mut self, queue: u32) {
        if queue == 1 {
            let _ = self.0.take_tx_packets();
        }
        let _ = self.0.flush_rx();
    }

    /// Pre-queue a host→guest packet so the RX flush path has work to service
    /// (the RX arm of the queue-geometry divide-by-zero only runs with a
    /// non-empty pending-RX buffer).
    pub fn queue_host_packet(&mut self, src_port: u32, dst_port: u32, op: u16, payload: &[u8]) {
        self.0.queue_host_packet(src_port, dst_port, op, payload);
    }

    /// Number of host→guest packets still queued — the accumulating buffer the
    /// fuzz target observes to prove RX servicing never grows it without bound.
    pub fn pending_rx_len(&self) -> usize {
        self.0.pending_rx.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{bind_unix_listener, error_chain_has_permission_denied};
    use crate::vmm::vsock_transport::MAX_CONNECTIONS;

    fn dev() -> VsockShared {
        let ram = crate::test_support::page_aligned_ram(0x1000);
        // SAFETY: page-aligned, zeroed, leaked for the test process lifetime.
        unsafe { VsockShared::new(49, ram.as_mut_ptr(), 0x4000_0000, ram.len()) }
    }

    fn virtio_dev() -> VirtioVsock {
        let ram = crate::test_support::page_aligned_ram(0x1000);
        // SAFETY: page-aligned, zeroed, leaked for the test process lifetime.
        unsafe { VirtioVsock::new(0x0a00_0000, 49, ram.as_mut_ptr(), 0x4000_0000, ram.len()) }
    }

    struct TestIrqLine;

    impl IrqLine for TestIrqLine {
        fn signal(&self, _spi: u32) {}
    }

    fn record_lifecycle_payload(device: &VirtioVsock, payload: &[u8]) {
        device.lock().handle_packet(
            VsockHdr {
                src_cid: GUEST_CID,
                dst_cid: HOST_CID,
                src_port: 1000,
                dst_port: 2000,
                len: u32::try_from(payload.len()).unwrap(),
                op: OP_RW,
                typ: TYPE_STREAM,
                buf_alloc: HOST_BUF_ALLOC,
                ..Default::default()
            },
            payload,
        );
    }

    fn transport_snapshot_view(
        device: &VirtioVsock,
    ) -> ([u32; 4], [Queue; NUM_QUEUES], HostPortCursor) {
        let mut shared = device.lock();
        (
            [
                shared.transport.device_features_sel,
                shared.transport.status,
                shared.transport.queue_sel,
                shared.transport.interrupt_status,
            ],
            shared.transport.queues,
            shared.handlers.host_port_cursor(),
        )
    }

    #[test]
    fn prepared_snapshot_preserves_parent_lifecycle_history_without_copying_it_to_child() {
        let mut parent = virtio_dev();
        let mut empty = virtio_dev();
        for device in [&parent, &empty] {
            let mut shared = device.lock();
            shared.transport.device_features_sel = 1;
            shared.transport.status = 15;
            shared.transport.queue_sel = 1;
            shared.transport.interrupt_status = 1;
            shared.transport.queues[0] = Queue {
                num: 8,
                desc: 0x4000_0100,
                avail: 0x4000_0200,
                used: 0x4000_0300,
                last_avail: 3,
                next_used: 2,
                ..Default::default()
            };
            let cursor = shared.handlers.host_port_cursor();
            shared.handlers.continue_host_ports(HostPortCursor {
                agent: cursor.agent.checked_add(3).unwrap(),
                host_dial: cursor.host_dial.checked_add(4).unwrap(),
            });
        }
        let before = b"parent lifecycle before pause\n";
        record_lifecycle_payload(&parent, before);
        parent.prepare_snapshot();
        parent.prepare_snapshot();
        assert_eq!(parent.received(), before);

        let snapshot = parent
            .snapshot_state()
            .expect("quiesced host history must not prevent a prepared snapshot");
        assert_eq!(
            StateReader::new(&snapshot)
                .version(DeviceKind::VirtioVsock)
                .unwrap(),
            1
        );
        assert_eq!(parent.snapshot_state().unwrap(), snapshot);
        empty.prepare_snapshot();
        assert_eq!(
            snapshot,
            empty.snapshot_state().unwrap(),
            "host lifecycle history must not enter the device frame"
        );
        let mut child = virtio_dev();
        child.restore_state(&snapshot).unwrap();
        assert!(child.received().is_empty());
        assert_eq!(
            transport_snapshot_view(&child),
            transport_snapshot_view(&parent)
        );
        assert_eq!(child.snapshot_state().unwrap(), snapshot);
        assert_eq!(parent.received(), before);

        parent.resume_after_snapshot();
        assert_eq!(parent.received(), before);
        parent.shutdown();
        assert!(!parent.snapshot_parked);
        assert!(matches!(
            parent.snapshot_state(),
            Err(DeviceStateError::InvalidValue {
                field: "lifecycle_transcript",
                ..
            })
        ));
        let after = b"parent lifecycle after resume\n";
        record_lifecycle_payload(&parent, after);
        let expected = [before.as_slice(), after.as_slice()].concat();
        assert_eq!(parent.received(), expected);
        parent.prepare_snapshot();
        assert_eq!(parent.snapshot_state().unwrap(), snapshot);
        assert_eq!(parent.received(), expected);
        assert!(child.received().is_empty());
    }

    #[test]
    fn lifecycle_history_still_blocks_unprepared_snapshot_and_restore() {
        let mut parent = virtio_dev();
        let history = b"retained parent lifecycle\n";
        record_lifecycle_payload(&parent, history);
        parent.shutdown();
        assert!(!parent.snapshot_parked);
        assert!(matches!(
            parent.snapshot_state(),
            Err(DeviceStateError::InvalidValue {
                field: "lifecycle_transcript",
                ..
            })
        ));
        let donor = virtio_dev();
        {
            let mut shared = donor.lock();
            let cursor = shared.handlers.host_port_cursor();
            shared.handlers.continue_host_ports(HostPortCursor {
                agent: cursor.agent.checked_add(7).unwrap(),
                host_dial: cursor.host_dial.checked_add(9).unwrap(),
            });
        }
        let frame = donor.snapshot_state().unwrap();
        parent.lock().transport.status = 15;
        parent.lock().transport.queues[0].num = 8;
        for prepared in [false, true] {
            if prepared {
                parent.prepare_snapshot();
            }
            let previous = transport_snapshot_view(&parent);
            assert!(matches!(
                parent.restore_state(&frame),
                Err(DeviceStateError::InvalidValue {
                    field: "lifecycle_transcript",
                    ..
                })
            ));
            assert_eq!(transport_snapshot_view(&parent), previous);
            assert_eq!(parent.received(), history);
            assert_eq!(parent.snapshot_parked, prepared);
        }
    }

    #[test]
    fn prepared_history_does_not_allow_terminal_or_new_transport_state() {
        let mut parent = virtio_dev();
        record_lifecycle_payload(&parent, b"retained lifecycle\n");
        parent.prepare_snapshot();
        parent.lock().lifecycle.workload_exit_code = Some(0);
        assert!(matches!(
            parent.snapshot_state(),
            Err(DeviceStateError::InvalidValue {
                field: "workload_exit",
                ..
            })
        ));
        parent.lock().lifecycle.workload_exit_code = None;
        record_lifecycle_payload(&parent, b"late transport activity\n");
        assert!(
            parent.snapshot_state().is_err(),
            "preparation cannot excuse new transport activity"
        );
        assert_eq!(
            parent.received(),
            b"retained lifecycle\nlate transport activity\n"
        );
    }

    struct PollFdOnlyHandler {
        stream: UnixStream,
        _peer: UnixStream,
    }

    impl crate::vmm::vsock_handlers::GuestPortHandler for PollFdOnlyHandler {
        fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
            self
        }

        fn on_packet(&mut self, _: &mut VsockHandlerContext<'_>, _: VsockHdr, _: &[u8]) {}

        fn poll_fds(&self) -> Vec<std::os::fd::RawFd> {
            use std::os::fd::AsRawFd as _;
            vec![self.stream.as_raw_fd()]
        }
    }

    #[test]
    fn every_live_guard_refuses_prepared_history_without_changing_it() {
        type Seed = fn(&mut VirtioVsock);
        let cases: [(&str, Seed); 7] = [
            ("host_io_active", |device| {
                device.start_io(Arc::new(TestIrqLine));
            }),
            ("host_endpoints_bound", |device| {
                device
                    .lock()
                    .handlers
                    .set_network_endpoint(Path::new("unused-test-endpoint"));
            }),
            ("host_io_fds", |device| {
                let (stream, peer) = UnixStream::pair().unwrap();
                device.lock().handlers.insert_test_guest_handler(
                    u32::MAX,
                    Box::new(PollFdOnlyHandler {
                        stream,
                        _peer: peer,
                    }),
                );
            }),
            ("receive_credit_sessions", |device| {
                assert!(
                    device
                        .lock()
                        .transport
                        .try_add_recv(&VsockHdr::default(), 1)
                );
            }),
            ("transmit_credit_sessions", |device| {
                assert!(
                    device
                        .lock()
                        .transport
                        .record_tx_credit(&VsockHdr::default())
                );
            }),
            ("pending_rx_packets", |device| {
                device
                    .lock()
                    .transport
                    .queue_host_packet(1000, 2000, OP_RW, b"pending");
            }),
            ("workload_exit", |device| {
                device.lock().lifecycle.workload_exit_code = Some(17);
            }),
        ];
        for (field, seed) in cases {
            let mut parent = virtio_dev();
            let history = b"host observations retained across refusal\n";
            record_lifecycle_payload(&parent, history);
            parent.prepare_snapshot();
            // Seed after preparation: its cancellation must not erase the
            // condition this case is intended to prove is still refused.
            seed(&mut parent);
            let previous = transport_snapshot_view(&parent);
            assert!(
                matches!(
                    parent.snapshot_state(),
                    Err(DeviceStateError::InvalidValue {
                        kind: DeviceKind::VirtioVsock,
                        field: actual,
                    }) if actual == field
                ),
                "guard {field} did not refuse capture"
            );
            assert_eq!(transport_snapshot_view(&parent), previous);
            assert_eq!(parent.received(), history);
            parent.resume_after_snapshot();
            parent.shutdown();
            assert!(!parent.snapshot_parked);
            assert_eq!(parent.received(), history);
        }
    }

    /// Wait for the device to pick up a host connection and return the host
    /// port it assigned, read off the `OP_REQUEST` it queued for the guest.
    fn next_queued_request_port(device: &VirtioVsock) -> u32 {
        let started = std::time::Instant::now();
        loop {
            if let Some(port) = device
                .lock()
                .transport
                .pending_rx
                .iter()
                .find(|(hdr, _)| hdr.op == OP_REQUEST)
                .map(|(hdr, _)| hdr.src_port)
            {
                return port;
            }
            assert!(
                started.elapsed() < std::time::Duration::from_secs(2),
                "the device never picked up the host connection"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// A rebind must not hand out a host port a guest may still hold.
    ///
    /// Host ports are the guest's connection identity. A guest restored from a
    /// snapshot can still believe a port is connected: the parent's last
    /// session closes just before capture, its `OP_RST` is still queued when
    /// the pause cancels host I/O, and the guest is frozen holding the socket.
    /// Reissuing that port gets the new connection reset by the guest kernel on
    /// sight. Starting every rebind back at the first host port is what made a
    /// warm claim's post-restore session collide with the parent's activation
    /// session, one claim in a few, depending only on which connection drew the
    /// stale number.
    #[test]
    fn a_rebind_never_reissues_a_host_port() {
        let dir = tempfile::Builder::new()
            .prefix("vsk")
            .tempdir_in("/tmp")
            .unwrap();
        let agent_socket = dir.path().join("agent.sock");
        let bindings = VsockHostBindings {
            agent_socket: Some(agent_socket.clone()),
            ..VsockHostBindings::default()
        };
        let mut device = virtio_dev();
        if device
            .rebind_host_channels(&bindings, Arc::new(TestIrqLine))
            .is_err()
        {
            return;
        }
        let _first_client = std::os::unix::net::UnixStream::connect(&agent_socket).unwrap();
        let first = next_queued_request_port(&device);

        device
            .rebind_host_channels(&bindings, Arc::new(TestIrqLine))
            .unwrap();
        let _second_client = std::os::unix::net::UnixStream::connect(&agent_socket).unwrap();
        let second = next_queued_request_port(&device);

        assert!(
            second > first,
            "a rebind reissued host port {second} after {first} had already been handed out"
        );
        device.shutdown();
    }

    /// A child restored into a new process gets a newly constructed device, so
    /// the rebind guarantee above only reaches it if the numbering travels in
    /// the snapshot. The guest it resumes holds whatever the parent held.
    #[test]
    fn a_restored_device_continues_host_port_numbering_from_its_snapshot() {
        let dir = tempfile::Builder::new()
            .prefix("vsk")
            .tempdir_in("/tmp")
            .unwrap();
        let agent_socket = dir.path().join("agent.sock");
        let mut source = virtio_dev();
        if source
            .rebind_host_channels(
                &VsockHostBindings {
                    agent_socket: Some(agent_socket.clone()),
                    ..VsockHostBindings::default()
                },
                Arc::new(TestIrqLine),
            )
            .is_err()
        {
            return;
        }
        let _client = std::os::unix::net::UnixStream::connect(&agent_socket).unwrap();
        let handed_out = next_queued_request_port(&source);

        source.prepare_snapshot();
        let bytes = source.snapshot_state().unwrap();

        let mut restored = virtio_dev();
        restored.restore_state(&bytes).unwrap();
        let cursor = restored.lock().handlers.host_port_cursor();
        assert!(
            cursor.agent > handed_out,
            "a restored device would reissue host port {} after the parent had handed out \
             {handed_out}",
            cursor.agent
        );
    }

    /// A snapshot is read back through `restore_state`, so a cursor that points
    /// into another bridge's range, or below the first host port, is refused
    /// rather than trusted.
    #[test]
    fn a_snapshot_with_a_host_port_cursor_out_of_range_is_refused() {
        let mut source = virtio_dev();
        source.prepare_snapshot();
        let mut bytes = source.snapshot_state().unwrap();
        // The cursor is the last eight bytes: agent then host-dial, both u32 LE.
        let agent_at = bytes.len() - 8;
        bytes[agent_at..agent_at + 4].copy_from_slice(&7u32.to_le_bytes());
        let error = virtio_dev().restore_state(&bytes).unwrap_err();
        assert!(matches!(
            error,
            DeviceStateError::InvalidValue {
                kind: DeviceKind::VirtioVsock,
                field: "agent_host_port_cursor"
            }
        ));
    }

    /// Every vCPU of an SMP machine runs its own copy of the run loop, and each
    /// one that parks for a pause calls `prepare_snapshot` and then
    /// `resume_after_snapshot` on the one shared device. The second vCPU to
    /// leave the hold must not tear down what the first already brought back:
    /// by then the guest is running, and the host may be mid-handshake with it.
    ///
    /// Checked on the connection rather than on `io.is_some()`, because a
    /// second rebind also leaves I/O running — it just drops every live stream
    /// on the way. That was the warm-claim failure: the host's post-restore
    /// session died with `Broken pipe` while the guest logged a peer that hung
    /// up mid-handshake.
    #[test]
    fn a_second_vcpu_leaving_the_pause_hold_keeps_the_first_ones_connections() {
        // Short root: macOS caps a socket path at 104 bytes, and the default
        // temp dir alone eats most of that.
        let dir = tempfile::Builder::new()
            .prefix("vsk")
            .tempdir_in("/tmp")
            .unwrap();
        let agent_socket = dir.path().join("agent.sock");
        let mut device = virtio_dev();
        device.irq_line = Some(Arc::new(TestIrqLine));
        if device.set_agent_socket(&agent_socket).is_err() {
            return;
        }
        device.start_io(Arc::new(TestIrqLine));

        // Two vCPUs park.
        device.prepare_snapshot();
        device.prepare_snapshot();

        // The first leaves the hold, restoring host I/O; the host connects.
        device.resume_after_snapshot();
        let mut client = std::os::unix::net::UnixStream::connect(&agent_socket).unwrap();
        // Set while the stream is healthy. macOS refuses `setsockopt` with
        // EINVAL on a socket whose connection has already been torn down, which
        // would report the bug as an unexplained unwrap.
        client
            .set_read_timeout(Some(std::time::Duration::from_millis(200)))
            .unwrap();
        let accepted = std::time::Instant::now();
        while device.queued_host_packets() == 0
            && accepted.elapsed() < std::time::Duration::from_secs(2)
        {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            device.queued_host_packets() > 0,
            "the device never picked up the host connection, so the rest of this \
             test would pass without exercising anything"
        );

        // The second leaves the hold.
        device.resume_after_snapshot();

        let mut byte = [0u8; 1];
        match std::io::Read::read(&mut client, &mut byte) {
            Ok(0) => panic!("the second vCPU's resume closed a connection the first one served"),
            Ok(_) => {}
            Err(error) => assert!(
                matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
                "the second vCPU's resume broke a live connection: {error}"
            ),
        }
        assert!(
            device.queued_host_packets() > 0,
            "the second vCPU's resume discarded the pending connection request"
        );
        device.shutdown();
    }

    #[test]
    fn idle_control_state_roundtrips_without_host_state() {
        let source = virtio_dev();
        {
            let mut shared = source.lock();
            shared.transport.device_features_sel = 1;
            shared.transport.status = 4;
            shared.transport.queue_sel = 2;
            shared.transport.interrupt_status = 1;
            shared.transport.queues[0] = Queue {
                num: 128,
                ready: 1,
                desc: 0x1000,
                avail: 0x2000,
                used: 0x3000,
                last_avail: 7,
                next_used: 9,
            };
        }

        let encoded = source.snapshot_state().expect("idle vsock state captures");
        let mut target = virtio_dev();
        target
            .restore_state(&encoded)
            .expect("idle vsock state restores");
        assert_eq!(target.snapshot_state().unwrap(), encoded);
    }

    #[test]
    fn active_vsock_state_is_rejected_before_capture() {
        let source = virtio_dev();
        {
            let mut shared = source.lock();
            let hdr = VsockHdr {
                src_port: 1000,
                dst_port: 2000,
                ..Default::default()
            };
            assert!(shared.transport.try_add_recv(&hdr, 1));
            shared.transport.pending_rx.clear();
        }
        assert!(matches!(
            source.snapshot_state(),
            Err(DeviceStateError::InvalidValue {
                kind: DeviceKind::VirtioVsock,
                field: "receive_credit_sessions"
            })
        ));
    }

    #[test]
    fn transmit_credit_state_is_rejected_before_capture() {
        let source = virtio_dev();
        {
            let mut shared = source.lock();
            shared.handle_packet(
                VsockHdr {
                    src_cid: GUEST_CID,
                    dst_cid: HOST_CID,
                    src_port: 1000,
                    dst_port: mvm_agentd::vsock::EGRESS_PORT,
                    op: OP_CREDIT_UPDATE,
                    typ: TYPE_STREAM,
                    buf_alloc: 64,
                    ..Default::default()
                },
                &[],
            );
            shared.transport.pending_rx.clear();
        }
        assert!(matches!(
            source.snapshot_state(),
            Err(DeviceStateError::InvalidValue {
                kind: DeviceKind::VirtioVsock,
                field: "transmit_credit_sessions"
            })
        ));
    }

    #[test]
    fn host_endpoint_binding_is_rejected_before_capture() {
        let dir = tempfile::tempdir().unwrap();
        let source = virtio_dev();
        source
            .lock()
            .set_network_endpoint(&dir.path().join("egress.sock"));
        assert!(matches!(
            source.snapshot_state(),
            Err(DeviceStateError::InvalidValue {
                kind: DeviceKind::VirtioVsock,
                field: "host_endpoints_bound"
            })
        ));
    }

    #[test]
    fn snapshot_pause_rebinds_the_live_parents_host_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = dir.path().join("egress.sock");
        let mut source = virtio_dev();
        source.set_network_endpoint(&endpoint);
        source.irq_line = Some(Arc::new(TestIrqLine));

        source.prepare_snapshot();
        source
            .snapshot_state()
            .expect("paused device contains no host-owned handles");
        assert_eq!(
            source.host_runtime.bindings.network_endpoint.as_deref(),
            Some(endpoint.as_path())
        );

        source.resume_after_snapshot();
        assert!(source.io.is_some(), "live parent host I/O must restart");
        assert!(matches!(
            source.snapshot_state(),
            Err(DeviceStateError::InvalidValue {
                kind: DeviceKind::VirtioVsock,
                field: "host_io_active"
            })
        ));
        source.shutdown();
    }

    #[test]
    fn identity_and_config() {
        let d = dev();
        assert_eq!(d.read(0x000) as u32, VIRTIO_MAGIC);
        assert_eq!(d.read(0x008) as u32, VIRTIO_ID_VSOCK);
        assert_eq!(d.read(R_CONFIG) as u32, GUEST_CID as u32);
        assert_eq!(d.read(0x004) as u32, VIRTIO_VERSION);
    }

    #[test]
    fn hdr_round_trips() {
        let h = VsockHdr {
            src_cid: 3,
            dst_cid: 2,
            src_port: 1234,
            dst_port: 5678,
            len: 9,
            typ: TYPE_STREAM,
            op: OP_RW,
            flags: 0,
            buf_alloc: 4096,
            fwd_cnt: 7,
        };
        let b = h.to_bytes();
        let h2 = VsockHdr::from_bytes(&b);
        assert_eq!(h2.src_port, 1234);
        assert_eq!(h2.dst_port, 5678);
        assert_eq!(h2.op, OP_RW);
        assert_eq!(h2.len, 9);
        assert_eq!(h2.buf_alloc, 4096);
    }

    #[test]
    fn request_queues_a_response_and_rw_is_captured() {
        let mut d = dev();
        let req = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 1000,
            dst_port: 2000,
            op: OP_REQUEST,
            typ: TYPE_STREAM,
            ..Default::default()
        };
        d.handle_packet(req, &[]);
        assert_eq!(d.transport.pending_rx.len(), 1);
        assert_eq!(d.transport.pending_rx[0].0.op, OP_RESPONSE);
        assert_eq!(d.transport.pending_rx[0].0.src_port, 2000);
        assert_eq!(d.transport.pending_rx[0].0.dst_port, 1000);

        let rw = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 1000,
            dst_port: 2000,
            len: 5,
            op: OP_RW,
            typ: TYPE_STREAM,
            buf_alloc: HOST_BUF_ALLOC,
            ..Default::default()
        };
        d.handle_packet(rw, b"hello");
        assert_eq!(d.lifecycle.received, b"hello");
    }

    #[test]
    fn guest_stream_cap_returns_reset_for_a_new_identity() {
        let mut d = dev();
        for src_port in 0..MAX_CONNECTIONS as u32 {
            d.handle_packet(
                VsockHdr {
                    src_cid: GUEST_CID,
                    dst_cid: HOST_CID,
                    src_port,
                    dst_port: mvm_agentd::vsock::WORKLOAD_EXIT_PORT,
                    len: 1,
                    typ: TYPE_STREAM,
                    op: OP_RW,
                    ..Default::default()
                },
                b"x",
            );
        }

        d.handle_packet(
            VsockHdr {
                src_cid: GUEST_CID,
                dst_cid: HOST_CID,
                src_port: MAX_CONNECTIONS as u32,
                dst_port: mvm_agentd::vsock::WORKLOAD_EXIT_PORT,
                len: 1,
                typ: TYPE_STREAM,
                op: OP_RW,
                ..Default::default()
            },
            b"x",
        );

        assert_eq!(d.transport.pending_rx.len(), MAX_CONNECTIONS + 1);
        assert_eq!(
            d.transport.pending_rx.back().map(|(hdr, _)| hdr.op),
            Some(OP_RST)
        );
    }

    #[test]
    fn egress_port_relays_frame_to_endpoint_and_back() {
        use std::io::{Read, Write};
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("subst.sock");

        let Some(listener) = bind_unix_listener(&sock) else {
            return;
        };
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = c.read(&mut buf).unwrap();
            let mut reply = b"OK:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            c.write_all(&reply).unwrap();
            buf[..n].to_vec()
        });

        let mut d = dev();
        d.set_network_endpoint(&sock);

        let raw = b"1.2.3.4:80\n".to_vec();
        let rw = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 1500,
            dst_port: mvm_agentd::vsock::EGRESS_PORT,
            len: raw.len() as u32,
            op: OP_RW,
            typ: TYPE_STREAM,
            buf_alloc: HOST_BUF_ALLOC,
            ..Default::default()
        };
        d.handle_packet(rw, &raw);

        assert!(d.lifecycle.received.is_empty());
        assert!(
            d.transport
                .pending_rx
                .iter()
                .any(|(h, _)| h.op == OP_CREDIT_UPDATE)
        );

        let got_by_endpoint = server.join().unwrap();
        assert_eq!(got_by_endpoint, raw);

        let mut reply = None;
        for _ in 0..200 {
            let _ = d.service_host_io();
            if let Some((h, payload)) = d
                .transport
                .pending_rx
                .iter()
                .find(|(h, _)| h.op == OP_RW && h.dst_port == 1500)
            {
                reply = Some((*h, payload.clone()));
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let (h, payload) = reply.expect("endpoint reply framed back to the guest");
        assert_eq!(h.src_port, mvm_agentd::vsock::EGRESS_PORT);
        assert!(payload.starts_with(b"OK:"));
    }

    /// The last `fwd_cnt` the device reported to guest port `guest_port`.
    fn last_reported_fwd_cnt(d: &VsockShared, guest_port: u32) -> Option<u32> {
        d.transport
            .pending_rx
            .iter()
            .rev()
            .find(|(h, _)| h.op == OP_CREDIT_UPDATE && h.dst_port == guest_port)
            .map(|(h, _)| h.fwd_cnt)
    }

    /// The endpoint is another process, and it reads when the host schedules
    /// it. Guest bytes it has not read yet must wait for it rather than be
    /// dropped: a gap desynchronises the FlowMux stream the endpoint parses, and
    /// the session dies with a frame that will not decode. The guest's window
    /// has to follow what the endpoint actually took, or nothing holds the guest
    /// back while the endpoint is stalled.
    #[test]
    fn egress_bytes_wait_for_a_stalled_endpoint_and_arrive_intact() {
        use std::io::Read;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("subst.sock");
        let Some(listener) = bind_unix_listener(&sock) else {
            return;
        };
        let payload: Vec<u8> = (0..crate::vmm::host_write::MAX_HOST_BACKLOG)
            .map(|i| (i % 251) as u8)
            .collect();
        let expected = payload.len();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            released.recv().unwrap();
            let mut all = vec![0u8; expected];
            c.read_exact(&mut all).unwrap();
            all
        });

        let mut d = dev();
        d.set_network_endpoint(&sock);
        d.set_trusted_builder_egress();
        for chunk in payload.chunks(4096) {
            let rw = VsockHdr {
                src_cid: GUEST_CID,
                dst_cid: HOST_CID,
                src_port: 1500,
                dst_port: mvm_agentd::vsock::EGRESS_PORT,
                len: chunk.len() as u32,
                op: OP_RW,
                typ: TYPE_STREAM,
                buf_alloc: HOST_BUF_ALLOC,
                ..Default::default()
            };
            d.handle_packet(rw, chunk);
        }

        let stalled = last_reported_fwd_cnt(&d, 1500).expect("the guest was credited");
        assert!(
            (stalled as usize) < expected,
            "bytes the endpoint has not read must not be reported forwarded"
        );
        assert!(d.has_host_backlog());

        release.send(()).unwrap();
        let started = std::time::Instant::now();
        while d.has_host_backlog() {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "the queued bytes never reached the endpoint"
            );
            let _ = d.service_host_io();
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        assert_eq!(server.join().unwrap(), payload);
        assert_eq!(last_reported_fwd_cnt(&d, 1500), Some(expected as u32));
    }

    /// A trusted builder's egress session carries every flow the build has
    /// open. Evicting it for a minute of silence — a derivation compiling
    /// without fetching — resets all of them.
    #[test]
    fn a_trusted_builder_egress_session_is_not_evicted_for_being_idle() {
        let mut d = dev();
        d.set_trusted_builder_egress();
        let rw = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 1500,
            dst_port: mvm_agentd::vsock::EGRESS_PORT,
            op: OP_RW,
            typ: TYPE_STREAM,
            buf_alloc: HOST_BUF_ALLOC,
            ..Default::default()
        };
        assert!(d.transport.record_tx_credit(&rw));
        assert!(d.transport.try_add_recv(&rw, 0));

        let later = std::time::Instant::now()
            + crate::vmm::vsock_transport::CONNECTION_IDLE_TIMEOUT
            + std::time::Duration::from_secs(1);
        assert!(d.transport.evict_idle_connections_at(later).is_empty());
    }

    #[test]
    fn egress_port_resets_without_endpoint() {
        let mut d = dev();
        let rw = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 2000,
            dst_port: mvm_agentd::vsock::EGRESS_PORT,
            len: 16,
            op: OP_RW,
            typ: TYPE_STREAM,
            ..Default::default()
        };
        d.handle_packet(rw, b"93.184.216.34:80");
        assert!(d.lifecycle.received.is_empty());
        assert!(d.transport.pending_rx.iter().any(|(h, _)| h.op == OP_RST));
    }

    /// The regression a FlowMux launch died on: the session handshake opens
    /// with the *host's* `SessionHello`, so the guest connects and reads. A
    /// bridge that dials the endpoint only on the first guest payload leaves
    /// the endpoint with no socket to greet on, and both halves wait — which
    /// surfaced as "no guest authenticated" with a guest that had connected.
    #[test]
    fn egress_port_delivers_a_host_first_greeting_after_only_a_connect() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("subst.sock");

        let Some(listener) = bind_unix_listener(&sock) else {
            return;
        };
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            c.write_all(b"HELLO").unwrap();
            // The real endpoint holds the session open waiting for the guest's
            // reply; dropping here would close the socket before the drain.
            std::thread::sleep(std::time::Duration::from_millis(500));
        });

        let mut d = dev();
        d.set_network_endpoint(&sock);

        let request = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 1600,
            dst_port: mvm_agentd::vsock::EGRESS_PORT,
            len: 0,
            op: OP_REQUEST,
            typ: TYPE_STREAM,
            buf_alloc: HOST_BUF_ALLOC,
            ..Default::default()
        };
        d.handle_packet(request, &[]);
        assert!(
            d.transport
                .pending_rx
                .iter()
                .any(|(h, _)| h.op == OP_RESPONSE),
            "the connect itself must still be accepted"
        );

        let mut greeting = None;
        for _ in 0..200 {
            let _ = d.service_host_io();
            if let Some((h, payload)) = d
                .transport
                .pending_rx
                .iter()
                .find(|(h, _)| h.op == OP_RW && h.dst_port == 1600)
            {
                greeting = Some((*h, payload.clone()));
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let (h, payload) =
            greeting.expect("the endpoint's greeting reaches a guest that has only connected");
        assert_eq!(h.src_port, mvm_agentd::vsock::EGRESS_PORT);
        assert_eq!(payload, b"HELLO");
        server.join().unwrap();
    }

    /// With nothing bound the refusal now lands on the connect rather than on
    /// the first payload, so a guest waiting to be greeted learns immediately
    /// instead of blocking until its own timeout.
    #[test]
    fn egress_port_resets_a_connect_without_endpoint() {
        let mut d = dev();
        let request = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 2100,
            dst_port: mvm_agentd::vsock::EGRESS_PORT,
            len: 0,
            op: OP_REQUEST,
            typ: TYPE_STREAM,
            ..Default::default()
        };
        d.handle_packet(request, &[]);
        assert!(d.transport.pending_rx.iter().any(|(h, _)| h.op == OP_RST));
        assert!(
            !d.transport
                .pending_rx
                .iter()
                .any(|(h, _)| h.op == OP_RESPONSE),
            "a connect with no endpoint must not read as accepted"
        );
    }

    #[test]
    fn teardown_cancellation_clears_vsock_state() {
        let mut d = dev();
        d.handle_packet(
            VsockHdr {
                src_cid: GUEST_CID,
                dst_cid: HOST_CID,
                src_port: 2000,
                dst_port: mvm_agentd::vsock::WORKLOAD_EXIT_PORT,
                len: 1,
                op: OP_RW,
                typ: TYPE_STREAM,
                ..Default::default()
            },
            b"x",
        );
        assert!(!d.transport.recv_cnt.is_empty());
        assert!(!d.transport.pending_rx.is_empty());

        d.cancel();

        assert!(d.transport.recv_cnt.is_empty());
        assert!(d.transport.pending_rx.is_empty());
    }

    #[test]
    fn broker_port_relays_frame_to_endpoint_and_back() {
        use std::io::{Read, Write};
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("hvf-broker.sock");

        let Some(listener) = bind_unix_listener(&sock) else {
            return;
        };
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = c.read(&mut buf).unwrap();
            let mut reply = b"OK:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            c.write_all(&reply).unwrap();
            buf[..n].to_vec()
        });

        let mut d = dev();
        d.set_broker_endpoint(&sock);

        let raw = b"host.audit.v1 request\n".to_vec();
        let rw = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 1600,
            dst_port: mvm_agentd::vsock::BROKER_PORT,
            len: raw.len() as u32,
            op: OP_RW,
            typ: TYPE_STREAM,
            buf_alloc: HOST_BUF_ALLOC,
            ..Default::default()
        };
        d.handle_packet(rw, &raw);

        assert!(d.lifecycle.received.is_empty());
        assert!(
            d.transport
                .pending_rx
                .iter()
                .any(|(h, _)| h.op == OP_CREDIT_UPDATE)
        );

        let got_by_broker = server.join().unwrap();
        assert_eq!(got_by_broker, raw);

        let mut reply = None;
        for _ in 0..200 {
            let _ = d.service_host_io();
            if let Some((h, payload)) = d
                .transport
                .pending_rx
                .iter()
                .find(|(h, _)| h.op == OP_RW && h.dst_port == 1600)
            {
                reply = Some((*h, payload.clone()));
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let (h, payload) = reply.expect("broker reply framed back to the guest");
        assert_eq!(h.src_port, mvm_agentd::vsock::BROKER_PORT);
        assert!(payload.starts_with(b"OK:"));
    }

    #[test]
    fn broker_port_resets_without_endpoint() {
        let mut d = dev();
        let rw = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 2100,
            dst_port: mvm_agentd::vsock::BROKER_PORT,
            len: 8,
            op: OP_RW,
            typ: TYPE_STREAM,
            ..Default::default()
        };
        d.handle_packet(rw, b"audit v1");
        assert!(d.lifecycle.received.is_empty());
        assert!(d.transport.pending_rx.iter().any(|(h, _)| h.op == OP_RST));
    }

    #[test]
    fn host_agent_request_advertises_zero_credit_so_guest_does_not_reset() {
        let mut d = dev();
        let cap = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 7000,
            dst_port: 9000,
            len: 5,
            op: OP_RW,
            typ: TYPE_STREAM,
            buf_alloc: HOST_BUF_ALLOC,
            ..Default::default()
        };
        d.handle_packet(cap, b"hello");
        let credit = d
            .transport
            .pending_rx
            .iter()
            .find(|(h, _)| h.op == OP_CREDIT_UPDATE && h.dst_port == 7000)
            .expect("capture stream acked");
        assert_eq!(credit.0.fwd_cnt, 5);
        d.transport.pending_rx.clear();

        d.transport.queue_host_packet(
            1 << 20,
            mvm_agentd::vsock::GUEST_AGENT_PORT,
            OP_REQUEST,
            &[],
        );
        let req = &d.transport.pending_rx[0].0;
        assert_eq!(req.op, OP_REQUEST);
        assert_eq!(req.dst_port, mvm_agentd::vsock::GUEST_AGENT_PORT);
        assert_eq!(req.fwd_cnt, 0);
        assert_eq!(req.buf_alloc, HOST_BUF_ALLOC);
    }

    #[test]
    fn receive_credit_is_tracked_per_connection() {
        let mut d = dev();
        let a = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 7000,
            dst_port: 9000,
            len: 3,
            op: OP_RW,
            typ: TYPE_STREAM,
            ..Default::default()
        };
        d.handle_packet(a, b"abc");
        let b = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 8000,
            dst_port: 9000,
            len: 10,
            op: OP_RW,
            typ: TYPE_STREAM,
            ..Default::default()
        };
        d.handle_packet(b, b"0123456789");
        let ca = d
            .transport
            .pending_rx
            .iter()
            .find(|(h, _)| h.op == OP_CREDIT_UPDATE && h.dst_port == 7000)
            .expect("stream A credit");
        let cb = d
            .transport
            .pending_rx
            .iter()
            .find(|(h, _)| h.op == OP_CREDIT_UPDATE && h.dst_port == 8000)
            .expect("stream B credit");
        assert_eq!(ca.0.fwd_cnt, 3);
        assert_eq!(cb.0.fwd_cnt, 10);
    }

    #[test]
    fn service_host_io_drains_egress_replies() {
        use std::io::{Read, Write};
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("subst.sock");
        let Some(listener) = bind_unix_listener(&sock) else {
            return;
        };
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = c.read(&mut buf).unwrap();
            c.write_all(b"OK").unwrap();
            buf[..n].to_vec()
        });

        let mut d = dev();
        d.set_network_endpoint(&sock);
        let rw = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: 1500,
            dst_port: mvm_agentd::vsock::EGRESS_PORT,
            len: 5,
            op: OP_RW,
            typ: TYPE_STREAM,
            buf_alloc: HOST_BUF_ALLOC,
            ..Default::default()
        };
        d.handle_packet(rw, b"1.2.3");
        server.join().unwrap();
        d.transport.pending_rx.clear();

        let mut framed = false;
        for _ in 0..200 {
            let _ = d.service_host_io();
            if d.transport
                .pending_rx
                .iter()
                .any(|(h, _)| h.op == OP_RW && h.dst_port == 1500)
            {
                framed = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(framed);
    }

    #[test]
    fn host_honors_guest_transmit_credit_and_resumes_after_update() {
        use std::io::{Read, Write};

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("credit.sock");
        let Some(listener) = bind_unix_listener(&sock) else {
            return;
        };
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let mut request = [0u8; 64];
            let _ = connection.read(&mut request).unwrap();
            connection.write_all(&[b'x'; 200]).unwrap();
            connection.flush().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(100));
        });

        let mut device = dev();
        device.set_network_endpoint(&sock);
        let target = b"files.pythonhosted.org:443\n";
        device.handle_packet(
            VsockHdr {
                src_cid: GUEST_CID,
                dst_cid: HOST_CID,
                src_port: 1700,
                dst_port: mvm_agentd::vsock::EGRESS_PORT,
                len: target.len() as u32,
                op: OP_RW,
                typ: TYPE_STREAM,
                buf_alloc: 64,
                ..Default::default()
            },
            target,
        );

        let mut received = Vec::new();
        for _ in 0..100 {
            let _ = device.service_host_io();
            for (header, payload) in device.transport.pending_rx.drain(..) {
                if header.op == OP_RW && header.dst_port == 1700 {
                    received.extend_from_slice(&payload);
                }
            }
            if !received.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let first_window = received.len();

        device.handle_packet(
            VsockHdr {
                src_cid: GUEST_CID,
                dst_cid: HOST_CID,
                src_port: 1700,
                dst_port: mvm_agentd::vsock::EGRESS_PORT,
                op: OP_CREDIT_UPDATE,
                typ: TYPE_STREAM,
                buf_alloc: 64,
                fwd_cnt: 64,
                ..Default::default()
            },
            &[],
        );
        for _ in 0..100 {
            let _ = device.service_host_io();
            for (header, payload) in device.transport.pending_rx.drain(..) {
                if header.op == OP_RW && header.dst_port == 1700 {
                    received.extend_from_slice(&payload);
                }
            }
            if received.len() >= 128 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        server.join().unwrap();
        assert_eq!(first_window, 64, "host exceeded the guest's first window");
        assert_eq!(
            received.len(),
            128,
            "host did not stop at or resume for the second window"
        );
    }

    #[test]
    fn large_egress_reply_obeys_credit_and_arrives_without_loss() {
        use std::io::{Read, Write};

        const PAYLOAD_LEN: usize = 32 * 1024 * 1024;
        const GUEST_WINDOW: usize = 64 * 1024;
        const SERVER_CHUNK: usize = 16 * 1024;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("large-credit.sock");
        let Some(listener) = bind_unix_listener(&sock) else {
            return;
        };
        let server = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let mut byte = [0u8; 1];
            loop {
                connection.read_exact(&mut byte).unwrap();
                if byte[0] == b'\n' {
                    break;
                }
            }
            let mut offset = 0usize;
            let mut chunk = [0u8; SERVER_CHUNK];
            while offset < PAYLOAD_LEN {
                let len = SERVER_CHUNK.min(PAYLOAD_LEN - offset);
                for (index, byte) in chunk[..len].iter_mut().enumerate() {
                    *byte = ((offset + index) % 251) as u8;
                }
                connection.write_all(&chunk[..len])?;
                offset += len;
            }
            Ok::<(), std::io::Error>(())
        });

        let mut device = dev();
        device.set_network_endpoint(&sock);
        let target = b"files.pythonhosted.org:443\n";
        device.handle_packet(
            VsockHdr {
                src_cid: GUEST_CID,
                dst_cid: HOST_CID,
                src_port: 1800,
                dst_port: mvm_agentd::vsock::EGRESS_PORT,
                len: target.len() as u32,
                op: OP_RW,
                typ: TYPE_STREAM,
                buf_alloc: GUEST_WINDOW as u32,
                ..Default::default()
            },
            target,
        );

        let mut received = Vec::with_capacity(PAYLOAD_LEN);
        let mut largest_window = 0usize;
        let mut shutdown_seen = false;
        for _ in 0..40_000 {
            let _ = device.service_host_io();
            let mut window_bytes = 0usize;
            for (header, payload) in device.transport.pending_rx.drain(..) {
                if header.op == OP_RW && header.dst_port == 1800 {
                    window_bytes += payload.len();
                    received.extend_from_slice(&payload);
                } else if header.op == OP_SHUTDOWN && header.dst_port == 1800 {
                    shutdown_seen = true;
                }
            }
            largest_window = largest_window.max(window_bytes);
            if window_bytes > 0 {
                device.handle_packet(
                    VsockHdr {
                        src_cid: GUEST_CID,
                        dst_cid: HOST_CID,
                        src_port: 1800,
                        dst_port: mvm_agentd::vsock::EGRESS_PORT,
                        op: OP_CREDIT_UPDATE,
                        typ: TYPE_STREAM,
                        buf_alloc: GUEST_WINDOW as u32,
                        fwd_cnt: received.len() as u32,
                        ..Default::default()
                    },
                    &[],
                );
            }
            if !shutdown_seen {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            if shutdown_seen {
                break;
            }
        }

        drop(device);
        let server_result = server.join().unwrap();
        assert!(
            shutdown_seen,
            "large egress stream did not close gracefully"
        );
        assert!(server_result.is_ok(), "large egress writer was cut off");
        assert!(
            largest_window <= GUEST_WINDOW,
            "host queued {largest_window} bytes into an {GUEST_WINDOW}-byte guest window"
        );
        assert_eq!(received.len(), PAYLOAD_LEN);
        assert!(
            received
                .iter()
                .enumerate()
                .all(|(index, byte)| *byte == (index % 251) as u8),
            "large egress stream was corrupted"
        );
    }

    #[test]
    fn cancel_clears_transmit_credit_state() {
        let mut device = dev();
        device.handle_packet(
            VsockHdr {
                src_cid: GUEST_CID,
                dst_cid: HOST_CID,
                src_port: 1900,
                dst_port: mvm_agentd::vsock::EGRESS_PORT,
                op: OP_CREDIT_UPDATE,
                typ: TYPE_STREAM,
                buf_alloc: 64,
                ..Default::default()
            },
            &[],
        );
        assert_eq!(
            device
                .transport
                .tx_credit_available(mvm_agentd::vsock::EGRESS_PORT, 1900),
            64
        );

        device.cancel();

        assert_eq!(
            device
                .transport
                .tx_credit_available(mvm_agentd::vsock::EGRESS_PORT, 1900),
            0
        );
    }

    #[test]
    fn host_agent_connection_frames_op_request_and_routes_replies() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let mut d = dev();
        if let Err(err) = d.set_agent_socket(&sock) {
            if error_chain_has_permission_denied(&err) {
                eprintln!(
                    "skipping test: sandbox denied agent socket setup at {}: {err}",
                    sock.display()
                );
                return;
            }
            panic!("agent socket setup failed at {}: {err}", sock.display());
        }

        let _client = std::os::unix::net::UnixStream::connect(&sock).unwrap();

        let mut hdr = None;
        for _ in 0..200 {
            let _ = d.service_host_io();
            if let Some((h, _)) = d.transport.pending_rx.front() {
                hdr = Some(*h);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let hdr = hdr.expect("OP_REQUEST framed for the host connection");
        assert_eq!(hdr.op, OP_REQUEST);
        assert_eq!(hdr.dst_port, mvm_agentd::vsock::GUEST_AGENT_PORT);
        assert_eq!(hdr.src_cid, HOST_CID);
        assert_eq!(hdr.dst_cid, GUEST_CID);
        let conn_id = hdr.src_port;
        assert!(d.handlers.is_agent_stream(conn_id));

        let reply = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: mvm_agentd::vsock::GUEST_AGENT_PORT,
            dst_port: conn_id,
            len: 5,
            op: OP_RW,
            typ: TYPE_STREAM,
            ..Default::default()
        };
        d.handle_packet(reply, b"world");
        assert!(d.lifecycle.received.is_empty());
    }

    #[test]
    fn cold_readiness_packet_reset_retries_on_poll_timer_then_establishes_same_stream() {
        use std::io::{Read, Write};
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let mut d = dev();
        if let Err(err) = d.set_agent_socket(&sock) {
            if error_chain_has_permission_denied(&err) {
                return;
            }
            panic!("agent socket setup failed: {err}");
        }
        let mut client = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        d.service_host_io();
        let (request, payload) = d.transport.pending_rx.pop_front().unwrap();
        assert_eq!(request.op, OP_REQUEST);
        assert!(payload.is_empty());
        let id = request.src_port;
        let fd = d.handlers.agent_stream_fd(id).unwrap();
        let inbound = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: mvm_agentd::vsock::GUEST_AGENT_PORT,
            dst_port: id,
            typ: TYPE_STREAM,
            buf_alloc: HOST_BUF_ALLOC,
            op: OP_RST,
            ..Default::default()
        };
        // Exercise actual dispatch and AgentVsockHandler::on_packet. Neither
        // side supplies more I/O: only a mio timeout can drive the next request.
        d.handle_packet(inbound, &[]);
        assert_eq!(d.handlers.agent_stream_fd(id), Some(fd));
        assert!(d.transport.pending_rx.is_empty(), "early RST is not echoed");
        let mut poll = mio::Poll::new().unwrap();
        let mut events = mio::Events::with_capacity(4);
        let until = Instant::now() + Duration::from_secs(1);
        loop {
            let timeout = d.readiness_timeout().expect("pending cold timer");
            assert!(timeout <= Duration::from_millis(250));
            poll.poll(&mut events, Some(timeout)).unwrap();
            assert!(events.is_empty(), "progress must not depend on readiness");
            d.service_host_io();
            if !d.transport.pending_rx.is_empty() {
                break;
            }
            assert!(Instant::now() < until, "timer failed to reissue request");
        }
        let (retry, bytes) = d.transport.pending_rx.pop_front().unwrap();
        assert_eq!(retry.op, OP_REQUEST);
        assert_eq!(retry.src_port, id);
        assert_eq!(retry.dst_port, request.dst_port);
        assert!(bytes.is_empty());
        assert_eq!(d.handlers.agent_stream_fd(id), Some(fd));
        assert!(d.transport.pending_rx.is_empty());

        // Bytes written before the response stay on the original socket.
        client.write_all(b"original handshake").unwrap();
        d.handle_packet(
            VsockHdr {
                op: OP_RESPONSE,
                ..inbound
            },
            &[],
        );
        assert_eq!(d.readiness_timeout(), None);
        d.service_host_io();
        let (data, bytes) = d.transport.pending_rx.pop_front().unwrap();
        assert_eq!((data.op, data.src_port), (OP_RW, id));
        assert_eq!(bytes, b"original handshake");
        d.handle_packet(
            VsockHdr {
                op: OP_RW,
                len: 5,
                ..inbound
            },
            b"world",
        );
        let mut reply = [0; 5];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"world");
        let (credit, _) = d.transport.pending_rx.pop_front().unwrap();
        assert_eq!(credit.op, OP_CREDIT_UPDATE);
        assert_eq!(credit.fwd_cnt, 5);
        assert_eq!(d.handlers.agent_stream_fd(id), Some(fd));

        // An established reset takes the terminal match arm and clears credit.
        d.handle_packet(inbound, &[]);
        assert!(!d.handlers.is_agent_stream(id));
        assert_eq!(d.handlers.agent_stream_fd(id), None);
        assert_eq!(d.readiness_timeout(), None);
        assert_eq!(d.transport.tx_credit_available(id, inbound.src_port), 0);
        assert_eq!(d.transport.pending_rx.pop_front().unwrap().0.op, OP_RST);
        d.service_host_io();
        assert!(d.transport.pending_rx.is_empty(), "no post-session retry");
        assert_eq!(client.read(&mut reply).unwrap(), 0);
    }

    #[test]
    fn host_console_connection_frames_op_request_on_the_console_port() {
        use std::io::{Read, Write};
        let dir = tempfile::tempdir().unwrap();
        let port = 20005u32;
        let sock = dir.path().join("vsock-20005.sock");
        let mut d = dev();
        if let Err(err) = d.set_host_dial_sockets([(port, sock.as_path())]) {
            if error_chain_has_permission_denied(&err) {
                eprintln!(
                    "skipping test: sandbox denied console socket setup at {}: {err}",
                    sock.display()
                );
                return;
            }
            panic!("console socket setup failed at {}: {err}", sock.display());
        }
        if !sock.exists() {
            eprintln!(
                "skipping test: console socket was not created at {}",
                sock.display()
            );
            return;
        }

        let mut client = std::os::unix::net::UnixStream::connect(&sock).unwrap();
        client.write_all(b"ls\n").unwrap();
        client.set_nonblocking(true).unwrap();

        let mut hdr = None;
        for _ in 0..200 {
            let _ = d.service_host_io();
            if let Some((h, _)) = d.transport.pending_rx.front() {
                hdr = Some(*h);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let hdr = hdr.expect("OP_REQUEST framed for the host console connection");
        assert_eq!(hdr.op, OP_REQUEST);
        assert_eq!(hdr.dst_port, port);
        assert_ne!(hdr.dst_port, mvm_agentd::vsock::GUEST_AGENT_PORT);
        assert_eq!(hdr.src_cid, HOST_CID);
        assert_eq!(hdr.dst_cid, GUEST_CID);
        let conn_id = hdr.src_port;
        assert!(d.handlers.is_host_dial_stream(conn_id));
        assert!(!d.handlers.is_agent_stream(conn_id));

        let accept = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: port,
            dst_port: conn_id,
            op: OP_RESPONSE,
            typ: TYPE_STREAM,
            ..Default::default()
        };
        d.handle_packet(accept, &[]);
        d.transport.pending_rx.clear();
        let mut relayed = false;
        for _ in 0..200 {
            let _ = d.service_host_io();
            if d.transport
                .pending_rx
                .iter()
                .any(|(h, p)| h.op == OP_RW && h.dst_port == port && p == b"ls\n")
            {
                relayed = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(relayed);

        let out = VsockHdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: port,
            dst_port: conn_id,
            len: 2,
            op: OP_RW,
            typ: TYPE_STREAM,
            ..Default::default()
        };
        d.handle_packet(out, b"# ");
        assert!(d.lifecycle.received.is_empty());
        let mut buf = [0u8; 16];
        let mut n = 0;
        for _ in 0..200 {
            match client.read(&mut buf) {
                Ok(k) if k > 0 => {
                    n = k;
                    break;
                }
                _ => std::thread::sleep(std::time::Duration::from_millis(5)),
            }
        }
        assert_eq!(&buf[..n], b"# ");
    }

    #[test]
    fn telemetry_handoff_is_independent_and_rebinds_the_child_listener() {
        let dir = tempfile::tempdir().unwrap();
        let bindings = canonical_child_bindings(
            "telemetry-child",
            dir.path(),
            crate::hvf_handoff::HANDOFF_TELEMETRY,
        )
        .unwrap();
        assert!(bindings.agent_socket.is_none());
        assert!(bindings.network_endpoint.is_none());
        assert!(bindings.broker_endpoint.is_none());
        let port = mvm_core::protocol::telemetry::TELEMETRY_PORT;
        let socket = mvm_core::config::vm_hvf_vsock_port_socket_at(dir.path(), port);
        assert_eq!(bindings.console_sockets, vec![(port, socket.clone())]);
        assert!(
            canonical_child_bindings("telemetry-child", dir.path(), 0)
                .unwrap()
                .console_sockets
                .is_empty()
        );
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let mut device = virtio_dev();
        device
            .rebind_host_channels(&bindings, Arc::new(TestIrqLine))
            .unwrap();
        assert!(socket.exists());
        let _client = UnixStream::connect(&socket).unwrap();
        device.shutdown();
        assert!(device.io.is_none());
        assert_ne!(
            HvfHandoffRequest::signing_message(42, "telemetry-child", 0, None),
            HvfHandoffRequest::signing_message(
                42,
                "telemetry-child",
                crate::hvf_handoff::HANDOFF_TELEMETRY,
                None
            ),
        );
    }

    #[test]
    fn empty_console_sockets_bind_nothing() {
        let mut d = dev();
        d.set_host_dial_sockets([]).unwrap();
        assert!(!d.service_host_io());
        assert!(d.transport.pending_rx.is_empty());
    }

    #[test]
    fn host_channel_rebind_starts_a_fresh_io_owner_without_dropping_bindings() {
        struct NoopIrq;
        impl IrqLine for NoopIrq {
            fn signal(&self, _spi: u32) {}
        }

        let dir = tempfile::tempdir().unwrap();
        let agent_socket = dir.path().join("agent.sock");
        let mut device = virtio_dev();
        device
            .rebind_host_channels(
                &VsockHostBindings {
                    agent_socket: Some(agent_socket.clone()),
                    ..VsockHostBindings::default()
                },
                Arc::new(NoopIrq),
            )
            .unwrap();
        assert!(device.io.is_some());
        assert!(agent_socket.exists());
        let _client = std::os::unix::net::UnixStream::connect(agent_socket).unwrap();
        device.shutdown();
        assert!(device.io.is_none());
    }

    /// The refusal a claiming host reads back names what the parent refused.
    ///
    /// Driven through the real handoff socket and `poll`, not the line encoder,
    /// because the encoder being right says nothing about whether the refusal
    /// path calls it. A bare `ERR` would pass a line-encoder test.
    #[test]
    fn a_refused_handoff_tells_the_host_why() {
        let Some(HandoffParent {
            dir: _dir,
            socket,
            stop,
            mut device,
        }) = handoff_parent()
        else {
            return;
        };

        let client_socket = socket.clone();
        let host = std::thread::spawn(move || {
            let mut stream = std::os::unix::net::UnixStream::connect(client_socket).unwrap();
            stream.write_all(b"not a handoff request\n").unwrap();
            let mut reply = String::new();
            BufReader::new(stream).read_line(&mut reply).unwrap();
            reply
        });

        let started = std::time::Instant::now();
        while !stop.load(Ordering::Relaxed) {
            device.poll();
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "the parent never answered the handoff attempt"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        assert_eq!(host.join().unwrap(), "ERR invalid handoff request\n");
    }

    /// A paused parent listening for one handoff, as the supervisor arms it.
    struct HandoffParent {
        dir: tempfile::TempDir,
        socket: PathBuf,
        stop: &'static AtomicBool,
        device: VirtioVsock,
    }

    fn handoff_parent() -> Option<HandoffParent> {
        let dir = tempfile::Builder::new()
            .prefix("vsk")
            .tempdir_in("/tmp")
            .unwrap();
        let socket = dir.path().join("hvf-handoff.sock");
        let verify_key = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let mut device = virtio_dev();
        device
            .set_handoff_control(Some(&socket), Some(dir.path()), Some(&verify_key), stop)
            .ok()?;
        Some(HandoffParent {
            dir,
            socket,
            stop,
            device,
        })
    }

    /// A deep state dir moves the parent's sockets to the short `/tmp`
    /// namespace; the handoff socket must be bindable there, but nowhere else
    /// outside the trusted root.
    #[test]
    fn handoff_control_binds_in_the_fallback_socket_dir_and_nowhere_else_outside_the_root() {
        let root = tempfile::tempdir().unwrap();
        let key = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let bind_in = |dir: &Path| {
            virtio_dev().set_handoff_control(
                Some(&dir.join("hvf-handoff.sock")),
                Some(root.path()),
                Some(&key),
                stop,
            )
        };
        let fallback = tempfile::Builder::new()
            .prefix("mvm-sock-")
            .tempdir_in("/tmp")
            .unwrap();
        mvm_core::private_fs::set_mode(fallback.path(), 0o700).unwrap();
        if let Err(error) = bind_in(fallback.path()) {
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied,
                "unexpected failure binding in the fallback dir: {error}"
            );
            assert!(
                !error.to_string().contains("outside the trusted VM root"),
                "the fallback dir must be accepted: {error}"
            );
            return; // sandbox forbids binding unix sockets here
        }
        let stray = tempfile::Builder::new()
            .prefix("vsk")
            .tempdir_in("/tmp")
            .unwrap();
        let error = bind_in(stray.path()).expect_err("outside the root and not a fallback dir");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    struct ProtectedProbe {
        device: VirtioVsock,
        fence: Arc<crate::hvf_handoff::HandoffFence>,
        peer: UnixStream,
        prepared: std::sync::mpsc::SyncSender<Result<Box<dyn Write + Send>, String>>,
        sealed: std::sync::mpsc::SyncSender<bool>,
        detached: std::sync::mpsc::Receiver<bool>,
        uart: Option<std::sync::mpsc::Receiver<super::super::device::ConsoleHandoff>>,
        stop: &'static AtomicBool,
    }

    fn protected_probe() -> ProtectedProbe {
        let mut device = virtio_dev();
        let fence = Arc::new(crate::hvf_handoff::HandoffFence::new(2));
        fence.begin().unwrap();
        let (owner, _requests) = std::sync::mpsc::sync_channel(1);
        let (uart, commands) = std::sync::mpsc::sync_channel(1);
        let (prepared, producer) = std::sync::mpsc::sync_channel(1);
        let (detached, retired) = std::sync::mpsc::sync_channel(1);
        let (sealed, ready) = std::sync::mpsc::sync_channel(1);
        let (stream, peer) = UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let stop = Box::leak(Box::new(AtomicBool::new(false)));
        device.handoff_stop = Some(stop);
        device.irq_line = Some(Arc::new(TestIrqLine));
        device.snapshot_parked = true;
        device.protect_handoffs(Arc::clone(&fence), owner, uart);
        device.pending_handoff = Some(PendingHandoff {
            stream,
            bindings: VsockHostBindings::default(),
            deadline: std::time::Instant::now() + crate::hvf_handoff::CAPTURE_HANDOFF_TIMEOUT,
            started: std::time::Instant::now(),
            polls: 0,
            prepared: producer,
            sink: None,
            detached: Some(detached),
            sealed: ready,
        });
        ProtectedProbe {
            device,
            fence,
            peer,
            prepared,
            sealed,
            detached: retired,
            uart: Some(commands),
            stop,
        }
    }

    fn no_protected_ack(probe: &mut ProtectedProbe) {
        let mut bytes = [0_u8; 3];
        match probe.peer.read(&mut bytes) {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            result => panic!("unexpected pre-commit reply: {result:?} {bytes:?}"),
        }
    }

    #[test]
    fn protected_handoff_moves_real_producers_before_ack_and_never_replays_parent_bytes() {
        use super::super::device::{MmioDevice, Pl011};
        use crate::host::console_capture::bounded;
        let mut probe = protected_probe();
        probe.device.host_runtime.bindings.network_endpoint = Some("parent-egress.sock".into());
        probe.device.host_runtime.trusted_builder_egress = true;
        let (parent, old_reader) = bounded::channel();
        let (child, new_reader) = bounded::channel();
        let mut uart = Pl011::new(0);
        uart.stream_to(Box::new(parent));
        uart.handoffs_from(probe.uart.take().unwrap());
        for byte in b"parent-partial" {
            uart.write(0, u64::from(*byte), 1);
        }
        probe.prepared.try_send(Ok(Box::new(child))).ok().unwrap();
        assert!(!probe.device.advance_protected_handoff());
        probe.fence.acknowledge(0);
        assert!(!probe.device.advance_protected_handoff());
        uart.poll_handoff();
        assert!(
            probe.detached.try_recv().is_err(),
            "one vCPU is still running"
        );
        no_protected_ack(&mut probe);
        probe.fence.acknowledge(1);
        assert!(!probe.device.advance_protected_handoff());
        uart.poll_handoff();
        assert!(probe.detached.try_recv().unwrap());
        assert_eq!(
            old_reader.receiver.recv().unwrap().as_bytes(),
            b"parent-partial"
        );
        assert!(old_reader.receiver.recv().is_err());
        assert!(uart.output.is_empty());
        assert!(
            !probe.device.advance_protected_handoff(),
            "owner has not sealed yet"
        );
        assert!(
            probe.fence.held(),
            "clearing the caller pause cannot release this fence"
        );
        no_protected_ack(&mut probe);
        probe.sealed.try_send(true).unwrap();
        assert!(probe.device.advance_protected_handoff());
        let mut ack = [0_u8; 3];
        probe.peer.read_exact(&mut ack).unwrap();
        assert_eq!(&ack, crate::hvf_handoff::HANDOFF_ACCEPTED);
        assert!(!probe.fence.held());
        assert!(!probe.device.snapshot_parked);
        assert_eq!(
            probe.device.host_runtime.bindings,
            VsockHostBindings::default()
        );
        assert!(!probe.device.host_runtime.trusted_builder_egress);
        probe.device.prepare_snapshot();
        probe.device.resume_after_snapshot();
        assert_eq!(
            probe.device.host_runtime.bindings,
            VsockHostBindings::default()
        );
        for byte in b"child-marker\n" {
            uart.write(0, u64::from(*byte), 1);
        }
        assert_eq!(
            new_reader.receiver.recv().unwrap().as_bytes(),
            b"child-marker\n"
        );
        assert!(old_reader.receiver.recv().is_err());
    }

    #[test]
    fn protected_handoff_pause_exit_race_stops_before_guest_reentry() {
        use super::super::hv::{CoreReg, HypervisorVcpu, SysReg, VcpuExit, VcpuHandle};
        use super::super::run::{self, RunControl, RunHooks, RunOutcome};
        use std::cell::Cell;
        #[derive(Clone, Copy)]
        struct Handle;
        impl VcpuHandle for Handle {
            fn force_exit(_: &[Self]) {}
        }
        struct Cpu(Cell<usize>);
        impl HypervisorVcpu for Cpu {
            type Error = ();
            type Handle = Handle;
            fn exit_token(&self) -> Handle {
                Handle
            }
            fn get_core(&self, _: CoreReg) -> Result<u64, ()> {
                Err(())
            }
            fn set_core(&self, _: CoreReg, _: u64) -> Result<(), ()> {
                Err(())
            }
            fn get_sys(&self, _: SysReg) -> Result<u64, ()> {
                Err(())
            }
            fn set_sys(&self, _: SysReg, _: u64) -> Result<(), ()> {
                Err(())
            }
            fn complete_read(&self, _: u64) -> Result<(), ()> {
                Ok(())
            }
            fn step(&self) -> Result<VcpuExit, ()> {
                self.0.set(self.0.get() + 1);
                assert_eq!(self.0.get(), 1, "guest re-entered before ACK");
                Ok(VcpuExit::Canceled)
            }
        }
        let mut probe = protected_probe();
        probe.fence = Arc::new(crate::hvf_handoff::HandoffFence::new(2));
        probe.device.protected_handoff.as_mut().unwrap().fence = Arc::clone(&probe.fence);
        let pause_checks = Cell::new(0);
        let cpu = Cpu(Cell::new(0));
        let outcome = run::run(
            &cpu,
            |_, _| Ok(()),
            &mut [&mut probe.device],
            RunHooks::new(
                |_, _, _| Ok(RunControl::Continue),
                || probe.stop.load(Ordering::Acquire),
                || {
                    pause_checks.set(pause_checks.get() + 1);
                    if pause_checks.get() == 1 {
                        true
                    } else {
                        // Model a cached "resume" decision racing admission.
                        probe.fence.begin().unwrap();
                        false
                    }
                },
            ),
        )
        .unwrap();
        assert_eq!(outcome, RunOutcome::Canceled);
        assert_eq!(cpu.0.get(), 1);
        assert!(probe.fence.held());
        assert!(!probe.fence.all_parked());
        assert!(probe.device.snapshot_parked);
        assert!(probe.device.io.is_none());
        assert!(probe.device.handoff_used);
        no_protected_ack(&mut probe);
    }

    #[test]
    fn protected_handoff_failures_never_ack_or_release_or_reuse() {
        for failure in ["prepare", "timeout", "stop", "seal", "install", "ack"] {
            let mut probe = protected_probe();
            match failure {
                "prepare" => probe.prepared.try_send(Err("failed".into())).ok().unwrap(),
                "timeout" => {
                    // A stalled worker and a missing CPU cannot block a poll.
                    for _ in 0..20 {
                        assert!(!probe.device.advance_protected_handoff());
                    }
                    probe.device.pending_handoff.as_mut().unwrap().deadline =
                        std::time::Instant::now();
                }
                "stop" => probe.stop.store(true, Ordering::Relaxed),
                _ => {
                    probe.fence.acknowledge(0);
                    probe.fence.acknowledge(1);
                    let pending = probe.device.pending_handoff.as_mut().unwrap();
                    pending.detached = None;
                    if failure == "install" {
                        pending.bindings.agent_socket = Some(PathBuf::from("x".repeat(256)));
                    }
                    if failure == "ack" {
                        // Close the peer rather than just shutting down its
                        // read side (Darwin may still accept a final write).
                        probe.peer = UnixStream::pair().unwrap().0;
                    }
                    probe.sealed.try_send(failure != "seal").unwrap();
                }
            }
            assert!(!probe.device.advance_protected_handoff(), "{failure}");
            assert!(probe.stop.load(Ordering::Relaxed), "{failure}");
            assert!(probe.fence.held(), "{failure}");
            assert!(probe.device.handoff_used, "{failure}");
            assert!(probe.device.pending_handoff.is_none(), "{failure}");
            no_protected_ack(&mut probe);
            assert!(probe.fence.begin().is_err(), "{failure}");
        }
    }

    #[test]
    fn largest_protected_request_progresses_at_paused_poll_cadence() {
        use ed25519_dalek::Signer;
        let mut env = mvm_core::util::test_env::TestEnv::new();
        let home = tempfile::tempdir().unwrap();
        env.isolate_mvm_home(home.path());
        let child = mvm_core::config::vm_state_dir("large-child");
        std::fs::create_dir_all(&child).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        let plan = mvm_core::plan::test_support::PlanFixture::new().build();
        let mut request = HvfHandoffRequest {
            child_vm_name: "large-child".into(),
            parent_pid: std::process::id(),
            channel_mask: 0,
            admitted_plan: Some(serde_json::to_string(&plan).unwrap()),
            signature: String::new(),
        };
        request.signature = hex::encode(key.sign(&request.message()).to_bytes());
        let mut wire = serde_json::to_vec(&request).unwrap();
        wire.resize(HANDOFF_REQUEST_MAX_BYTES - 1, b' ');
        wire.push(b'\n');
        let (stream, mut peer) = UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        let start = std::time::Instant::now();
        let mut device = virtio_dev();
        device.handoff_root = Some(std::fs::canonicalize(home.path()).unwrap());
        device.handoff_verify_key = Some(key.verifying_key());
        device.snapshot_parked = true;
        let fence = Arc::new(crate::hvf_handoff::HandoffFence::new(2));
        let (owner, requests) = std::sync::mpsc::sync_channel(1);
        let (uart, _commands) = std::sync::mpsc::sync_channel(1);
        device.protect_handoffs(Arc::clone(&fence), owner, uart);
        device.incoming_handoff = Some(IncomingHandoff {
            stream,
            bytes: Vec::new(),
            deadline: start + HANDOFF_REQUEST_TIMEOUT,
        });
        for (poll, chunk) in wire.chunks(HANDOFF_READ_PER_POLL).enumerate() {
            peer.write_all(chunk).unwrap();
            // The actual paused run loop sleeps 1ms between polls. Advance a
            // deterministic clock rather than relying on scheduler timing.
            let now = start + std::time::Duration::from_millis(poll as u64);
            assert!(now < start + HANDOFF_REQUEST_TIMEOUT);
            device.poll_protected_request(now);
        }
        assert!(device.incoming_handoff.is_none());
        assert!(device.pending_handoff.is_some());
        assert!(fence.held());
        let crate::hvf_handoff::CaptureControl::Prepare(prepared) = requests.try_recv().unwrap()
        else {
            panic!("expected capture preparation");
        };
        assert_eq!(prepared.child.child_vm_name, "large-child");
        assert_eq!(prepared.child.admitted_plan, request.admitted_plan);
        assert!(!fence.all_parked(), "parsing a request is not quiescence");
    }

    #[test]
    fn signed_handoff_cannot_be_reassigned_to_another_instance() {
        use ed25519_dalek::Signer;
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let mut request = HvfHandoffRequest {
            child_vm_name: "original-instance".into(),
            parent_pid: std::process::id(),
            channel_mask: 0,
            admitted_plan: Some("{}".into()),
            signature: String::new(),
        };
        request.signature = hex::encode(key.sign(&request.message()).to_bytes());
        request.child_vm_name = "different-instance".into();
        let mut device = virtio_dev();
        device.handoff_verify_key = Some(key.verifying_key());
        let error = device
            .validate_handoff(&serde_json::to_vec(&request).unwrap())
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        request.parent_pid = std::process::id().wrapping_add(1);
        request.signature = hex::encode(key.sign(&request.message()).to_bytes());
        let error = device
            .validate_handoff(&serde_json::to_vec(&request).unwrap())
            .unwrap_err();
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied,
            "stale parent"
        );
    }

    fn read_reply(stream: UnixStream) -> String {
        let mut reply = String::new();
        BufReader::new(stream).read_line(&mut reply).unwrap();
        reply
    }

    /// The host connects, and is descheduled before it writes. The parent
    /// accepts in between, so the request is not there yet when it reads.
    /// On Darwin the accepted socket inherited the listener's nonblocking
    /// flag, and the parent refused — and stopped — over `EAGAIN`.
    #[test]
    fn a_handoff_request_that_lands_after_the_accept_is_still_read() {
        let Some(HandoffParent {
            dir: _dir,
            socket,
            stop,
            mut device,
        }) = handoff_parent()
        else {
            return;
        };
        let mut stream = UnixStream::connect(&socket).unwrap();
        let host = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            stream.write_all(b"not a handoff request\n").unwrap();
            read_reply(stream)
        });

        // The connection is already queued, so this one poll accepts it and
        // reads before the request exists.
        device.poll();

        assert_eq!(
            host.join().unwrap(),
            "ERR invalid handoff request\n",
            "the parent must judge the request it waited for, not refuse an empty read"
        );
        assert!(
            stop.load(Ordering::Relaxed),
            "a request that was read and refused still ends the parent"
        );
    }

    /// A claim that never delivers its request must not cost the pool its
    /// standby: the parent says so, stays paused, and serves the next claim.
    #[test]
    fn a_handoff_request_that_never_arrives_leaves_the_parent_claimable() {
        let Some(HandoffParent {
            dir: _dir,
            socket,
            stop,
            mut device,
        }) = handoff_parent()
        else {
            return;
        };

        // Half a request, then the host stops writing.
        let mut cut_short = UnixStream::connect(&socket).unwrap();
        cut_short.write_all(b"{\"child_vm_name\"").unwrap();
        cut_short.shutdown(std::net::Shutdown::Write).unwrap();
        device.poll();
        let reply = read_reply(cut_short);
        assert!(reply.starts_with("RETRY "), "{reply:?}");
        assert_eq!(
            crate::hvf_handoff::HandoffReply::parse(reply.as_bytes()),
            crate::hvf_handoff::HandoffReply::Retry(
                "the host hung up before its handoff request was complete".to_string()
            )
        );

        // A host that hangs up having sent nothing at all.
        drop(UnixStream::connect(&socket).unwrap());
        device.poll();

        assert!(!stop.load(Ordering::Relaxed), "the parent must not stop");
        assert!(!device.handoff_used, "nothing was handed off");

        // Still listening, and still judging the next claim on its merits.
        let mut next = UnixStream::connect(&socket).unwrap();
        next.write_all(b"not a handoff request\n").unwrap();
        device.poll();
        assert_eq!(read_reply(next), "ERR invalid handoff request\n");
        assert!(stop.load(Ordering::Relaxed));
    }

    #[test]
    fn a_handoff_request_read_waits_out_an_inherited_nonblocking_flag() {
        let (parent, mut host) = UnixStream::pair().unwrap();
        // What `accept` on a nonblocking listener hands back on Darwin.
        parent.set_nonblocking(true).unwrap();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            host.write_all(b"{\"request\":1}\n").unwrap();
            host
        });

        let line = read_handoff_request(&parent, std::time::Duration::from_secs(2))
            .expect("the read must wait for the request, not fail with WouldBlock");
        assert_eq!(line, b"{\"request\":1}\n");
        drop(writer.join().unwrap());
    }

    #[test]
    fn a_handoff_request_read_is_bounded_by_its_timeout() {
        let (parent, _host) = UnixStream::pair().unwrap();
        parent.set_nonblocking(true).unwrap();
        let started = std::time::Instant::now();
        let error = read_handoff_request(&parent, std::time::Duration::from_millis(50))
            .expect_err("a host that sends nothing cannot hold the parent");
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(error.to_string().contains("no handoff request arrived"));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    /// The console and telemetry sockets live one level down, in `vsock/`,
    /// which only the binder creates. Endpoints are validated before anything
    /// is bound, so a child carrying them used to be refused with `ENOENT`.
    #[test]
    fn child_endpoints_in_the_vsock_subdir_validate_before_it_exists() {
        let dir = tempfile::Builder::new()
            .prefix("vsk")
            .tempdir_in("/tmp")
            .unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let child_dir = dir.path().join("child");
        std::fs::create_dir_all(&child_dir).unwrap();
        let vsock_dir = mvm_core::config::vm_hvf_vsock_dir_at(&child_dir);
        assert!(!vsock_dir.exists());
        let bindings = canonical_child_bindings(
            "child",
            &child_dir,
            HANDOFF_CONSOLE | crate::hvf_handoff::HANDOFF_TELEMETRY,
        )
        .unwrap();
        assert!(
            bindings
                .console_sockets
                .iter()
                .all(|(_, path)| path.parent() == Some(vsock_dir.as_path()))
        );

        validate_child_endpoints(&child_dir, &bindings, &root)
            .expect("endpoints inside the child's socket dir are confined");
        assert!(vsock_dir.is_dir());
    }

    #[test]
    fn child_endpoints_still_refuse_a_vsock_subdir_that_escapes_the_root() {
        let dir = tempfile::Builder::new()
            .prefix("vsk")
            .tempdir_in("/tmp")
            .unwrap();
        let outside = tempfile::Builder::new()
            .prefix("vsk")
            .tempdir_in("/tmp")
            .unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let child_dir = dir.path().join("child");
        std::fs::create_dir_all(&child_dir).unwrap();
        std::os::unix::fs::symlink(
            outside.path(),
            mvm_core::config::vm_hvf_vsock_dir_at(&child_dir),
        )
        .unwrap();
        let bindings = canonical_child_bindings("child", &child_dir, HANDOFF_CONSOLE).unwrap();

        let error = validate_child_endpoints(&child_dir, &bindings, &root)
            .expect_err("a vsock dir planted outside the root must still be refused");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn handoff_names_cannot_escape_the_state_root() {
        assert!(valid_handoff_name("child-123"));
        assert!(!valid_handoff_name("../child"));
        assert!(!valid_handoff_name("child/name"));
        assert!(!valid_handoff_name(""));
    }

    #[test]
    fn handoff_endpoint_rejects_symlink_outside_state_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("vms");
        let child = root.join("child");
        std::fs::create_dir_all(&child).expect("child state dir");
        let outside = dir.path().join("outside.sock");
        let listener = UnixListener::bind(&outside).expect("outside listener");
        let escape = child.join("escape.sock");
        std::os::unix::fs::symlink(&outside, &escape).expect("escape symlink");
        let result = validate_handoff_endpoint(&escape, &root, &child);
        drop(listener);
        assert!(result.is_err());
    }
}

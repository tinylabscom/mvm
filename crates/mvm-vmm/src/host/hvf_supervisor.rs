//! Config contract for `mvm-hvf-supervisor` — the per-VM host process for the
//! raw HVF macOS backend. Lives here (below both `mvm-backend` and
//! `mvm-vm-host`) so the writer (`mvm_runtime::backends::hvf::HvfBackend`) and the reader
//! (the `mvm-hvf-supervisor` bin) share one definition — the same way libkrun's
//! `SupervisorConfig` does. The backend writes this as JSON on the supervisor's
//! stdin; the supervisor boots the guest and captures its console.
//!
//! `#[serde(deny_unknown_fields)]` keeps the host↔supervisor contract
//! fail-closed (strict-schema): an unexpected field is a hard parse error,
//! never a silently-ignored option.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[cfg(unix)]
pub mod failure_record;
#[cfg(unix)]
mod startup_diagnostics;
#[cfg(unix)]
pub use startup_diagnostics::{StartupDiagnostics, StartupReporter, StartupStage, StartupSummary};

/// One virtio-blk device attached to the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HvfDisk {
    /// Host path to the backing image.
    pub path: PathBuf,
    /// Attach read-only — hypervisor-enforced: the device advertises
    /// `VIRTIO_BLK_F_RO` and rejects guest writes. A read-write disk persists
    /// guest writes back to the host file (e.g. the builder's nix-store).
    #[serde(default)]
    pub read_only: bool,
    /// Load the whole image into guest RAM and drop writes on exit, rather than
    /// serving it from the host file. For a writable rootfs whose mutations must
    /// not persist to a shared base image (the workload default). Ignored when
    /// `read_only` — a read-only disk is always served straight from the file.
    #[serde(default)]
    pub ephemeral: bool,
}

/// Refuse actual ambient overrides at both checked startup and literal loading.
/// This is an environment guard, not a checked-owner or admission constructor.
pub fn refuse_bootarg_overrides() -> std::io::Result<()> {
    inspect_bootarg_environment(|key| std::env::var_os(key))
}

fn inspect_bootarg_environment(
    mut lookup: impl FnMut(&str) -> Option<std::ffi::OsString>,
) -> std::io::Result<()> {
    if ["MVM_HVF_BOOTARGS", "MVM_HVF_BOOTARGS_EXTRA"]
        .iter()
        .any(|key| lookup(key).is_some())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "literal image boot refuses ambient bootarg overrides",
        ));
    }
    Ok(())
}

/// The initramfs a supervisor loads. A legacy launch sends the bare path, as
/// it always has; checked startup refuses that form before its registration is
/// spent and requires the path with its verified digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum HvfInitramfs {
    /// A legacy launch: the path alone, with no digest to check.
    Path(PathBuf),
    /// Checked startup: the path and the digest the verified runtime declares.
    Checked { path: PathBuf, sha256: String },
}

impl HvfInitramfs {
    pub fn path(&self) -> &std::path::Path {
        match self {
            Self::Path(path) | Self::Checked { path, .. } => path,
        }
    }
}

/// Descriptor locators only, never authenticated facts or launch authority.
/// Rootfs and verity occupy guest disk slots zero and one respectively;
/// metadata and root-hash text are verification inputs, not guest disks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootImageFds {
    pub rootfs: i32,
    pub verity: i32,
    pub metadata: i32,
    pub root_hash: i32,
}

impl BootImageFds {
    pub fn descriptors(self) -> [i32; 4] {
        [self.rootfs, self.verity, self.metadata, self.root_hash]
    }
}

/// Inherited backing and sidecar for one persistent writable disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HvfWritableDiskFds {
    /// Index in the supervisor's slot-ordered disk table.
    pub disk: usize,
    pub backing: i32,
    pub sidecar: i32,
}

/// Untrusted locator and content expectation for the single input DATA disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HvfReadOnlyDataDiskFd {
    pub disk: usize,
    pub fd: i32,
    pub expected: crate::driver::readonly_data::DataDiskExpectation,
}

/// Syntactic claims only. The consumed caller must authenticate their bytes.
pub struct BootImageClaims<'a> {
    cmdline: &'a str,
    root_hash: &'a str,
}

impl BootImageClaims<'_> {
    pub fn cmdline(&self) -> &str {
        self.cmdline
    }

    pub fn root_hash(&self) -> &str {
        self.root_hash
    }
}

/// A host UDS the supervisor binds on behalf of one guest vsock port the guest
/// listens on and the host dials — a console data stream or a builder control
/// channel. Which ports appear is a policy decision made by the caller;
/// see `host::spec_map`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDialSocket {
    /// The vsock port the guest is listening on.
    pub guest_port: u32,
    /// Host UDS path the supervisor binds so a host client can connect.
    pub host_socket: PathBuf,
}

/// What the supervisor needs to stand up a trusted builder's egress endpoint
/// and the identity drive that boot's guest reads its keys off.
///
/// Deliberately narrow: it names paths and a VM, and grants no ability to spawn
/// an endpoint for any other tier or policy. The supervisor applies the
/// trusted-builder egress policy and an empty secret set unconditionally, so
/// nothing on this wire can widen what the endpoint serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuilderEgressEndpoint {
    /// VM name; keys the endpoint's per-VM env path and its FlowMux session.
    pub vm_name: String,
    /// Per-VM state dir; the endpoint's pid file and session marker land here.
    pub state_dir: PathBuf,
    /// UDS the endpoint binds — the same path `egress_relay_socket` names, so
    /// the supervisor's relay finds it.
    pub socket: PathBuf,
    /// Where to write this boot's FlowMux identity drive. The guest reads its
    /// signing key and the host anchor off it and will not start its egress
    /// client without them, so it has to exist before the VM boots.
    pub identity_drive: PathBuf,
}

pub use crate::hvf_handoff::HvfHandoffRequest;

/// Filename for the optional supervisor-internal shutdown profile.
pub const SHUTDOWN_TIMING_FILE: &str = "shutdown-timing.json";

/// Supervisor-internal shutdown spans persisted before the live PID marker is
/// removed. Values are microseconds and contain no workload data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HvfShutdownTimingRecord {
    /// Wire schema for strict consumers.
    pub schema_version: u32,
    /// From watchdog stop observation through vCPU run-loop return.
    pub watchdog_to_vcpu_exit_micros: u64,
    /// Watchdog thread join after vCPU return.
    pub watchdog_join_micros: u64,
    /// Event-driven host-I/O wake and thread join.
    pub io_thread_join_micros: u64,
    /// Hypervisor.framework vCPU destruction.
    pub vcpu_destroy_micros: u64,
    /// Hypervisor.framework VM destruction.
    pub vm_destroy_micros: u64,
    /// Captured console write and flush.
    pub console_write_micros: u64,
    /// Workload-exit marker write, or zero when no code was reported.
    pub workload_exit_write_micros: u64,
}

/// Filename for the record of the teardown scrub of guest RAM.
pub const RAM_SCRUB_FILE: &str = "ram-scrub.json";

/// What the teardown scrub did to the host mapping of a guest's RAM, written
/// before the supervisor publishes that it has finished. It attests to this
/// process's own mapping only: it says nothing about a physical wipe, the
/// guest's internal state, swap, or any copy the host made elsewhere. A
/// supervisor that is killed rather than stopped writes no record at all.
/// Contains counts, never workload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HvfRamScrubRecord {
    /// Wire schema for strict consumers.
    pub schema_version: u32,
    /// Length of the guest RAM mapping.
    pub mapped_bytes: u64,
    /// Host pages overwritten with zeros.
    pub scrubbed_pages: u64,
    /// Non-zero bytes found on re-reading exactly those pages afterwards.
    pub nonzero_bytes_after: u64,
    /// True when residency could not be read and the whole mapping was scrubbed.
    pub whole_mapping: bool,
}

/// Resolve the RAM scrub record within one canonical VM state directory.
pub fn ram_scrub_path(state_dir: &std::path::Path) -> PathBuf {
    state_dir.join(RAM_SCRUB_FILE)
}

/// Resolve the timing record within one canonical VM state directory.
pub fn shutdown_timing_path(state_dir: &std::path::Path) -> PathBuf {
    state_dir.join(SHUTDOWN_TIMING_FILE)
}

/// Marker a restoring supervisor writes into its state directory once the
/// saved state is adopted, mapped, validated and applied and its vCPUs are
/// released. The launcher reports a restore as started only after it appears.
pub const RESTORE_READY_FILE: &str = "restore.ready";

/// Resolve the restore-ready marker within one canonical VM state directory.
pub fn restore_ready_path(state_dir: &std::path::Path) -> PathBuf {
    state_dir.join(RESTORE_READY_FILE)
}

/// The host requires an encrypted supervisor-owned console, never a file sink.
/// A required wire field makes older strict helpers refuse instead of silently
/// ignoring a security requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HvfConsoleCapture {
    Encrypted,
}

/// Sanitized guidance; never append raw helper output to public errors.
pub const PROTECTED_DIAGNOSTICS_HINT: &str = "inspect protected console history and supervisor status; raw supervisor stderr is not retained";

/// The supervisor, not a launcher-owned pipe or file, owns capture. Raw helper
/// stderr is deliberately discarded until an encrypted stderr collector exists.
pub fn protected_supervisor_stderr() -> std::process::Stdio {
    std::process::Stdio::null()
}

/// Payload-free supervisor evidence, usable when raw stderr is discarded.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedSupervisorStatus {
    Starting,
    CaptureSetupFailed,
    BootFailed,
    Running,
    Stopped,
    CaptureFailed,
    UnsafeHandoffRefused,
}

impl ProtectedSupervisorStatus {
    pub fn publish(self, state: &std::path::Path) -> std::io::Result<()> {
        let bytes = serde_json::to_vec(&self).map_err(std::io::Error::other)?;
        let path = state.join("supervisor-status.json");
        // Progress records describe a live supervisor and are submit-only; a
        // terminal outcome stays on the durable write.
        let write = match self {
            Self::Starting | Self::Running => mvm_core::util::atomic_io::atomic_write_submitted,
            _ => mvm_core::util::atomic_io::atomic_write,
        };
        write(&path, &bytes).map_err(std::io::Error::other)
    }
}

/// Everything the supervisor needs to boot one guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HvfSupervisorConfig {
    pub console_capture: HvfConsoleCapture,
    /// Concrete instance bound by the trusted launcher, not the plan workload.
    pub vm_name: String,
    /// arm64 `Image` to boot.
    pub kernel: PathBuf,
    /// Verified unlinked kernel descriptor supplied by the launcher. When
    /// present the supervisor adopts it; `kernel` is diagnostic only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_fd: Option<i32>,
    /// Untrusted cold-boot locators; the child authenticates the adopted files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_image_fds: Option<BootImageFds>,
    /// Original locked files for every persistent writable disk. Paths in the
    /// disk table remain diagnostic; the writer consumes these exact objects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writable_disk_fds: Vec<HvfWritableDiskFds>,
    /// Private read-only DATA files, never boot-image roles or launch authority.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub readonly_data_disk_fds: Vec<HvfReadOnlyDataDiskFd>,
    /// Full kernel cmdline. `None` ⇒ the supervisor's built-in default (workload
    /// contract: `init=/init`). Set it to boot an image whose PID 1 differs — e.g.
    /// the builder rootfs, which boots the static `/sbin/mvm-host-vm-init`. The
    /// `MVM_HVF_BOOTARGS` env override still wins over this (dev hook).
    #[serde(default)]
    pub cmdline: Option<String>,
    /// Guest RAM in MiB. `0` (the default) ⇒ the supervisor's built-in default
    /// (512 MiB). A builder sets several GiB so `nix build` doesn't OOM.
    #[serde(default)]
    pub memory_mib: u32,
    /// Guest vCPUs. `0` (the default) ⇒ 1.
    ///
    /// The count has to reach *this* process because the supervisor is what
    /// calls `hv_vcpu_create`, and it also has to reach the device tree, which
    /// is built here: a guest cannot online a CPU the DTB does not describe,
    /// and describing one the VMM never creates hangs the boot waiting for a
    /// secondary that never arrives. Both readers take this one field so they
    /// cannot disagree.
    #[serde(default)]
    pub vcpus: u32,
    /// Optional initramfs (cpio, gzip-or-raw), with the digest checked startup
    /// requires.
    #[serde(default)]
    pub initramfs: Option<HvfInitramfs>,
    /// virtio-blk devices in `/dev/vda`, `/dev/vdb`, … order. Empty ⇒ a disk-less
    /// (initramfs / freestanding) boot.
    #[serde(default)]
    pub disks: Vec<HvfDisk>,

    /// Attach a virtio-vsock device.
    #[serde(default)]
    pub vsock: bool,
    /// Trusted-builder VM: relay egress without the per-workload byte-rate cap.
    /// A builder carries no untrusted workload and pulls multi-gigabyte
    /// substituter closures. Defaults false so a workload stays metered.
    #[serde(default)]
    pub trusted_builder_egress: bool,
    /// Where to write the captured guest console.
    pub console_log: PathBuf,
    /// Where to write this process's PID once booting starts (the backend polls
    /// for it to confirm launch, and reads it to stop/status the VM).
    pub pid_file: PathBuf,
    /// Where to persist the workload exit code (`<state>/workload.exit`, decimal)
    /// when the guest reports it over the workload-exit vsock port — the transient
    /// run-to-exit result the backend's `wait` reads.
    pub workload_exit: PathBuf,
    /// Marker written only after the vCPU has entered the pause hold. The
    /// backend waits for this marker before treating pause as complete.
    #[serde(default)]
    pub pause_state: Option<PathBuf>,
    /// Host-side request file used to ask a paused parent to serialize its
    /// in-process HVF state into the requested RAM file and sibling frame.
    #[serde(default)]
    pub snapshot_request: Option<PathBuf>,
    /// Fixed supervisor-owned raw RAM output for a parent snapshot.
    #[serde(default)]
    pub snapshot_ram: Option<PathBuf>,
    /// Fixed supervisor-owned vCPU/device frame output for a parent snapshot.
    #[serde(default)]
    pub snapshot_frame: Option<PathBuf>,
    /// The saved guest RAM a restored child is built from. Names the source for
    /// diagnostics only: the supervisor maps [`Self::restore_fds`], never this
    /// path, so the bytes it runs are the bytes the launcher verified.
    #[serde(default)]
    pub restore_ram: Option<PathBuf>,
    /// The saved vCPU and device frame, named for the same reason as
    /// [`Self::restore_ram`].
    #[serde(default)]
    pub restore_frame: Option<PathBuf>,
    /// Inherited descriptors of the verified, unlinked private copies of the
    /// two files above. Set only by the launching process, immediately before
    /// spawning, and meaningless anywhere else.
    #[serde(default)]
    pub restore_fds: Option<HvfRestoreFds>,
    /// Run budget in seconds — a booting kernel never exits on its own, so the
    /// guest is forced out after this long. `0` means no backstop.
    ///
    /// This is **not** the plan's wall-clock bound and never has been: the
    /// workload path sets it from the `MVM_HVF_TIMEOUT` dev env var, which is
    /// unset in normal use. A plan's bound is enforced from [`Self::plan`],
    /// which is audited and exits `124`; this is an unaudited backstop against
    /// a guest that never reports its exit.
    pub timeout_secs: u64,
    /// The admitted `ExecutionPlan` envelope, when the launch carries one. The
    /// supervisor arms the plan's wall-clock bound from it, and refuses to boot
    /// a bounded workload whose kill it could not audit.
    #[serde(default)]
    pub plan: Option<serde_json::Value>,
    /// Immutable caller registration installed only on trusted cold startup.
    /// Omission preserves the exact legacy config bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_registration: Option<mvm_core::vm_backend::caller_registration::CallerRegistration>,
    /// `~/.mvm/audit/` — where the chain-signed wall-clock kill entry lands.
    #[serde(default)]
    pub audit_dir: Option<PathBuf>,
    /// `~/.mvm/keys/host-signer.ed25519` — the key that chain is signed under.
    #[serde(default)]
    pub signing_key_path: Option<PathBuf>,
    /// Ask the supervisor to spawn — and therefore own — the trusted builder's
    /// egress endpoint, instead of inheriting one a caller spawned.
    ///
    /// This exists because of a lifetime mismatch, not a capability one. The
    /// endpoint self-reaps the instant it is orphaned
    /// (`mvm_hostd::parent_death::exit_when_orphaned`), which is right when the
    /// spawner owns the VM — a one-shot build, a workload run. A *persistent*
    /// builder session inverts that: the command that starts it exits and the
    /// VM outlives it, so an endpoint parented to that command dies seconds
    /// after boot and the guest silently loses its only route to the network.
    /// Parenting it to the supervisor restores the invariant the guard is
    /// really for: the endpoint dies exactly when the VM does.
    ///
    /// Carries no key material. The endpoint's config needs the host signer by
    /// *value*, and this struct is persisted to disk beside the VM — so the
    /// supervisor mints the FlowMux identity itself from
    /// `~/.mvm/keys/host-signer.ed25519`, the same key [`Self::signing_key_path`]
    /// already names by path.
    #[serde(default)]
    pub builder_egress_endpoint: Option<BuilderEgressEndpoint>,
    /// Per-VM host→guest agent RPC socket. The supervisor binds it so host clients
    /// (`machine invoke`) reach the guest agent over vsock. `None` ⇒ no agent
    /// listener (the supervisor falls back to the `MVM_HVF_AGENT_SOCKET` dev hook).
    /// Threading it here is the productionized path off that env hook.
    #[serde(default)]
    pub agent_socket: Option<PathBuf>,
    /// Per-VM substitution-endpoint socket. When set, the supervisor
    /// routes `EGRESS_PORT` to the `mvm-network-endpoint` bound here
    /// (WireRequest substitution; claims 10/12/13). `None` ⇒ the legacy raw-TCP
    /// egress path (no secret-bearing egress). The backend spawns the endpoint and
    /// sets this only when the admitted plan carries egress secrets.
    #[serde(default)]
    pub substitution_socket: Option<PathBuf>,
    /// Per-VM unified egress bridge UDS. When set, the supervisor wires
    /// `EGRESS_PORT` as a pure relay to it — the endpoint bound here gates
    /// (claim-10) and substitutes secrets, so `network_policy` is unused for this
    /// VM. `None` ⇒ the in-loop-gated paths (raw egress / gated substitution).
    #[serde(default)]
    pub egress_relay_socket: Option<PathBuf>,
    /// Per-VM host-services broker UDS. When set, the supervisor wires `BROKER_PORT`
    /// as a pure relay to it — the socket the per-tenant host-agent daemon bound for
    /// this VM — so a guest `host.audit.v1` call reaches the broker exactly as on the
    /// other backends. `None` ⇒ `BROKER_PORT` fails closed (no broker reachable).
    #[serde(default)]
    pub broker_socket: Option<PathBuf>,
    /// Per-VM view-only display sink. The guest can only dial out to it.
    #[serde(default)]
    pub display_socket: Option<PathBuf>,
    /// Per-VM host GPU endpoint the guest's CUDA/NVML shims dial. `None`
    /// when the boot did not ask for the GPU plane.
    #[serde(default)]
    pub gpu_socket: Option<PathBuf>,
    /// Additional host-dial sockets: telemetry, dev-only console channels and
    /// declared TCP ingress forwards. Telemetry does not require console or
    /// ingress grants. An empty list binds no extra guest ports.
    #[serde(default)]
    pub console_data_sockets: Vec<HostDialSocket>,
    /// Builder-tier control sockets: job dispatch and the resident daemon's
    /// typed channel, for a persistent builder VM. Empty for every workload —
    /// a guest that isn't the build engine serves neither port.
    #[serde(default)]
    pub builder_control_sockets: Vec<HostDialSocket>,
    /// Sidecar lock this supervisor must hold for its whole life, conferring
    /// the exclusive right to write the store image its guest attaches.
    ///
    /// Set only by the persistent builder, whose VM outlives the command that
    /// started it. An `flock` dies with the process holding it, so a
    /// CLI-held lock would be released the moment that command exits, leaving
    /// a running VM writing an image another builder is free to attach.
    /// Holding it here ties the lock to the process whose lifetime matches the
    /// VM's. `None` keeps the caller-held arrangement every one-shot path uses,
    /// which is correct there because the caller outlives the VM.
    #[serde(default)]
    pub exclusive_image_lock: Option<PathBuf>,
    /// Fixed supervisor-owned control socket for a live standby handoff.
    /// `None` disables this privileged path for ordinary VMs.
    #[serde(default)]
    pub handoff_socket: Option<PathBuf>,
    /// Trusted VM-state root from which child channel paths are derived.
    #[serde(default)]
    pub handoff_root: Option<PathBuf>,
    /// Hex-encoded host identity key used to authenticate handoff requests.
    #[serde(default)]
    pub handoff_verify_key: Option<String>,
    /// CPU share to enforce via the in-process HVF quota scheduler.
    /// `None` ⇒ no quota.
    #[serde(default)]
    pub cpu_millicores: Option<u32>,
    /// Where the supervisor should write the measured quota record on exit.
    /// `None` ⇒ no record is written.
    #[serde(default)]
    pub quota_record: Option<PathBuf>,
}

/// Descriptor numbers of a restore's verified saved state, inherited by the
/// supervisor from the process that verified it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HvfRestoreFds {
    /// Guest RAM image.
    pub ram: i32,
    /// vCPU, GIC and device frame.
    pub frame: i32,
}

/// Why a config's restore inputs are inconsistent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreInputsError {
    /// One of the two saved-state files is named without the other.
    Incomplete,
    /// Saved state is named but no verified descriptors were handed over, so
    /// the only way to load it would be to reopen it by path.
    Unverified,
    /// Descriptors were handed over for a boot that restores nothing.
    Unexpected,
    /// Both files were handed over as one descriptor, which cannot have two
    /// owners.
    SharedDescriptor,
}

impl std::fmt::Display for RestoreInputsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Incomplete => "a restore needs both its RAM image and its frame",
            Self::Unverified => {
                "a restore was named without verified descriptors; refusing to load saved \
                 state by path"
            }
            Self::Unexpected => "restore descriptors were passed to a boot that restores nothing",
            Self::SharedDescriptor => "the restore RAM image and frame share one descriptor",
        })
    }
}

impl std::error::Error for RestoreInputsError {}

impl HvfSupervisorConfig {
    /// Every descriptor the supervisor adopts at startup: kernel, checked boot
    /// images, restore RAM and frame, read-only DATA disks, and each writable
    /// disk's backing and sidecar. Preflight validates exactly this set, and a
    /// self re-exec keeps exactly this set (plus its diagnostics writer).
    pub fn startup_descriptors(&self) -> Vec<i32> {
        self.kernel_fd
            .into_iter()
            .chain(
                self.boot_image_fds
                    .into_iter()
                    .flat_map(BootImageFds::descriptors),
            )
            .chain(
                self.restore_fds
                    .into_iter()
                    .flat_map(|fds| [fds.ram, fds.frame]),
            )
            .chain(self.readonly_data_disk_fds.iter().map(|disk| disk.fd))
            .chain(
                self.writable_disk_fds
                    .iter()
                    .flat_map(|disk| [disk.backing, disk.sidecar]),
            )
            .collect()
    }

    /// Validate DATA roles without granting checked-cold or builder authority.
    ///
    /// # Errors
    /// Refuses extra/duplicate slots, boot substitution, writable recipes, restore
    /// and checked caller entry. Checked entrypoint recipes do not authorize DATA.
    pub fn validate_readonly_data_disks(&self) -> Result<(), &'static str> {
        if self.readonly_data_disk_fds.is_empty() {
            return Ok(());
        }
        if self.readonly_data_disk_fds.len() != 1
            || self.readonly_data_disk_fds[0].disk
                != usize::from(crate::driver::readonly_data::INPUT_DATA_SLOT)
        {
            return Err("read-only DATA table requires exactly the input DATA slot");
        }
        let disk = self
            .disks
            .get(self.readonly_data_disk_fds[0].disk)
            .ok_or("read-only DATA disk is absent")?;
        if !disk.read_only || disk.ephemeral {
            return Err("read-only DATA recipe must be read-only and file-served");
        }
        if self.caller_registration.is_some() || self.boot_image_fds.is_some() {
            return Err("checked entrypoint authority does not allow DATA descriptors");
        }
        if self.restore_ram.is_some()
            || self.restore_frame.is_some()
            || self.restore_fds.is_some()
            || self.handoff_socket.is_some()
            || self.handoff_root.is_some()
            || self.handoff_verify_key.is_some()
        {
            return Err("read-only DATA descriptors require a fresh original launch");
        }
        Ok(())
    }

    /// Check fixed device placement and unambiguous literal command claims.
    /// This is not publisher authentication or caller admission.
    pub fn boot_image_claims(&self) -> Result<BootImageClaims<'_>, &'static str> {
        if self.disks.len() < 2
            || self.disks[..2]
                .iter()
                .any(|disk| !disk.read_only || disk.ephemeral)
        {
            return Err("boot image slots require two read-only non-ephemeral disks");
        }
        let cmdline = self
            .cmdline
            .as_deref()
            .ok_or("explicit image cmdline required")?;
        if !cmdline.is_ascii()
            || cmdline
                .bytes()
                .any(|b| matches!(b, b'\'' | b'"' | b'\\' | 0))
        {
            return Err("ambiguous image cmdline");
        }
        let mut hash = None;
        let mut data = None;
        let mut tree = None;
        for token in cmdline.split_ascii_whitespace() {
            let (key, value) = token.split_once('=').unwrap_or((token, ""));
            let slot = match key {
                "mvm.roothash" => &mut hash,
                "mvm.data" => &mut data,
                "mvm.hash" => &mut tree,
                _ => continue,
            };
            if value.is_empty() || slot.replace(value).is_some() {
                return Err("missing or repeated image selector");
            }
        }
        let root_hash = hash.ok_or("missing image root hash")?;
        if root_hash.len() != 64
            || !root_hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || data != Some("/dev/vda")
            || tree != Some("/dev/vdb")
        {
            return Err("image selectors do not match the fixed device layout");
        }
        Ok(BootImageClaims { cmdline, root_hash })
    }

    /// The verified descriptors this boot restores from, or `None` for a cold
    /// boot.
    pub fn restore_descriptors(&self) -> Result<Option<HvfRestoreFds>, RestoreInputsError> {
        match (&self.restore_ram, &self.restore_frame, self.restore_fds) {
            (None, None, None) => Ok(None),
            (Some(_), Some(_), Some(fds)) if fds.ram == fds.frame => {
                Err(RestoreInputsError::SharedDescriptor)
            }
            (Some(_), Some(_), Some(fds)) => Ok(Some(fds)),
            (Some(_), Some(_), None) => Err(RestoreInputsError::Unverified),
            (None, None, Some(_)) => Err(RestoreInputsError::Unexpected),
            _ => Err(RestoreInputsError::Incomplete),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn status_publish_writes_the_same_bytes_for_progress_and_terminal_states() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("supervisor-status.json");
        for (status, text) in [
            (ProtectedSupervisorStatus::Starting, "\"starting\""),
            (ProtectedSupervisorStatus::Running, "\"running\""),
            (ProtectedSupervisorStatus::Stopped, "\"stopped\""),
            (ProtectedSupervisorStatus::BootFailed, "\"boot_failed\""),
        ] {
            status.publish(dir.path()).unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn the_ram_scrub_record_round_trips_and_refuses_unknown_fields() {
        let record = HvfRamScrubRecord {
            schema_version: 1,
            mapped_bytes: 1 << 30,
            scrubbed_pages: 7,
            nonzero_bytes_after: 0,
            whole_mapping: false,
        };
        let json = serde_json::to_string(&record).unwrap();
        assert_eq!(
            serde_json::from_str::<HvfRamScrubRecord>(&json).unwrap(),
            record
        );
        let extra = json.replace('}', ",\"plaintext\":\"x\"}");
        assert!(serde_json::from_str::<HvfRamScrubRecord>(&extra).is_err());
    }

    #[test]
    fn the_ram_scrub_record_lives_in_the_vm_state_dir() {
        let dir = std::path::Path::new("/var/mvm/vms/a");
        assert_eq!(ram_scrub_path(dir), dir.join("ram-scrub.json"));
    }

    use super::*;

    #[cfg(unix)]
    #[test]
    fn literal_bootargs_refuse_override_presence_including_nonunicode() {
        use std::os::unix::ffi::OsStringExt;
        assert!(super::inspect_bootarg_environment(|_| None).is_ok());
        for key in ["MVM_HVF_BOOTARGS", "MVM_HVF_BOOTARGS_EXTRA"] {
            for value in [
                std::ffi::OsString::new(),
                std::ffi::OsString::from_vec(vec![0xff]),
            ] {
                assert!(
                    super::inspect_bootarg_environment(|candidate| {
                        (candidate == key).then(|| value.clone())
                    })
                    .is_err()
                );
            }
        }
        // Only environment selection is tested; no kernel/VM is constructed.
    }

    #[test]
    fn boot_image_claims_require_fixed_slots_and_unique_literal_selectors() {
        let mut cfg = full_config_fixture();
        cfg.disks[1].read_only = true;
        let valid = format!(
            "init=/init mvm.roothash={} mvm.data=/dev/vda mvm.hash=/dev/vdb",
            "a".repeat(64)
        );
        cfg.cmdline = Some(valid.clone());
        assert_eq!(cfg.boot_image_claims().unwrap().root_hash(), "a".repeat(64));
        for invalid in [
            format!("{valid} mvm.data=/dev/vda"),
            format!("{valid} mvm.roothash"),
            valid.replace("mvm.hash=/dev/vdb", "mvm.hash=/dev/vda"),
            valid.replace("mvm.data=/dev/vda", "mvm.data"),
            valid.replace("mvm.data=/dev/vda", "\"mvm.data=/dev/vda\""),
            valid.replace(&"a".repeat(64), &"A".repeat(64)),
            valid.replace("mvm.hash=/dev/vdb", ""),
        ] {
            cfg.cmdline = Some(invalid);
            assert!(cfg.boot_image_claims().is_err());
        }
        cfg.cmdline = Some(valid);
        cfg.disks[0].ephemeral = true;
        assert!(cfg.boot_image_claims().is_err());
        cfg.disks[0].ephemeral = false;
        cfg.disks[1].read_only = false;
        assert!(cfg.boot_image_claims().is_err());
    }

    /// Every field populated, so the shape pin below sees the whole schema.
    fn full_config_fixture() -> HvfSupervisorConfig {
        HvfSupervisorConfig {
            console_capture: HvfConsoleCapture::Encrypted,
            vm_name: "fixture-vm".into(),
            kernel: "/k/Image".into(),
            kernel_fd: None,
            boot_image_fds: None,
            writable_disk_fds: Vec::new(),
            readonly_data_disk_fds: vec![HvfReadOnlyDataDiskFd {
                disk: 2,
                fd: 42,
                expected: crate::driver::readonly_data::DataDiskExpectation {
                    len: 512,
                    sha256: "ab".repeat(32),
                },
            }],
            cmdline: Some("console=ttyAMA0 root=/dev/vda ro init=/sbin/mvm-host-vm-init".into()),
            memory_mib: 8192,
            vcpus: 1,
            initramfs: Some(HvfInitramfs::Checked {
                path: "/k/initrd.cpio".into(),
                sha256: "cd".repeat(32),
            }),
            disks: vec![
                HvfDisk {
                    path: "/k/rootfs.ext4".into(),
                    read_only: true,
                    ephemeral: false,
                },
                HvfDisk {
                    path: "/k/nix-store.img".into(),
                    read_only: false,
                    ephemeral: false,
                },
            ],
            vsock: true,
            trusted_builder_egress: false,
            builder_egress_endpoint: None,
            console_log: "/state/console.log".into(),
            pid_file: "/state/hvf.pid".into(),
            workload_exit: "/state/workload.exit".into(),
            pause_state: Some("/state/pause.state".into()),
            snapshot_request: Some("/state/snapshot.request".into()),
            snapshot_ram: Some("/state/snapshot.ram".into()),
            snapshot_frame: Some("/state/snapshot.frame".into()),
            restore_ram: None,
            restore_frame: None,
            restore_fds: None,
            timeout_secs: 30,
            plan: None,
            caller_registration: None,
            audit_dir: None,
            signing_key_path: None,
            agent_socket: Some("/state/hvf-agent.sock".into()),
            substitution_socket: Some("/state/substitution-endpoint.sock".into()),
            egress_relay_socket: Some("/state/egress-bridge.sock".into()),
            broker_socket: Some("/state/hvf-broker.sock".into()),
            display_socket: Some("/state/hvf-display.sock".into()),
            gpu_socket: None,
            console_data_sockets: vec![],
            builder_control_sockets: vec![],
            exclusive_image_lock: None,
            handoff_socket: Some("/state/handoff.sock".into()),
            handoff_root: Some("/state/vms".into()),
            handoff_verify_key: Some("11".repeat(32)),
            cpu_millicores: Some(500),
            quota_record: Some("/state/quota.json".into()),
        }
    }

    /// The startup set is everything the supervisor adopts once it runs, so a
    /// self re-exec that keeps only this set loses nothing it later needs.
    #[test]
    fn the_startup_descriptors_are_every_descriptor_startup_adopts() {
        let mut cfg = full_config_fixture();
        cfg.kernel_fd = Some(10);
        cfg.boot_image_fds = Some(BootImageFds {
            rootfs: 11,
            verity: 12,
            metadata: 13,
            root_hash: 14,
        });
        cfg.restore_fds = Some(HvfRestoreFds { ram: 15, frame: 16 });
        cfg.writable_disk_fds = vec![HvfWritableDiskFds {
            disk: 1,
            backing: 17,
            sidecar: 18,
        }];
        let mut listed = cfg.startup_descriptors();
        listed.sort_unstable();
        assert_eq!(listed, vec![10, 11, 12, 13, 14, 15, 16, 17, 18, 42]);
    }

    #[test]
    fn json_roundtrip_with_all_fields() {
        let cfg = full_config_fixture();
        let json = serde_json::to_string(&cfg).unwrap();
        assert_eq!(
            serde_json::from_str::<HvfSupervisorConfig>(&json).unwrap(),
            cfg
        );
    }

    #[test]
    fn console_protection_is_required_and_cannot_request_plaintext() {
        let mut value = serde_json::to_value(full_config_fixture()).unwrap();
        value.as_object_mut().unwrap().remove("console_capture");
        assert!(serde_json::from_value::<HvfSupervisorConfig>(value.clone()).is_err());
        value["console_capture"] = serde_json::json!("plaintext");
        assert!(serde_json::from_value::<HvfSupervisorConfig>(value).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn protected_helper_stderr_never_reaches_launcher_output_or_a_file() {
        let root = tempfile::tempdir().unwrap();
        let mut command = std::process::Command::new("/bin/sh");
        command
            .current_dir(root.path())
            .args(["-c", "echo synthetic-sensitive-stderr-marker >&2; exit 17"]);
        let output = command
            .stderr(protected_supervisor_stderr())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(17));
        assert!(output.stderr.is_empty());
        assert!(output.stdout.is_empty());
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
        assert!(!PROTECTED_DIAGNOSTICS_HINT.contains("synthetic-sensitive-stderr-marker"));
    }

    /// The config contract is version-stamped (see `mvm_core::helper_contract`),
    /// and this pin forces the stamp to move with the schema: serializing
    /// the full fixture must hash to the pinned value, so adding, renaming,
    /// or retyping a field fails here until the contract version and the pin
    /// are updated together. Without it a same-tree config change could keep
    /// the old version number and an older helper would be probed as current
    /// while still refusing the new field at spawn.
    #[test]
    fn config_shape_matches_the_pinned_hash() {
        let json = serde_json::to_string(&full_config_fixture()).unwrap();
        let hash = crate::host::helper_contract::fnv1a_64(json.as_bytes());
        assert_eq!(
            hash,
            crate::host::helper_contract::HVF_CONFIG_SHAPE_HASH,
            "HvfSupervisorConfig's shape changed: bump              HOST_HELPER_CONTRACT_VERSION in mvm_core::helper_contract and update              HVF_CONFIG_SHAPE_HASH to 0x{hash:016x}"
        );
    }

    #[test]
    fn socket_fields_default_to_none() {
        // Older configs (and non-secret VMs) omit the socket fields → None.
        let json = r#"{"console_capture":"encrypted","vm_name":"fixture-vm","kernel":"/k/Image","console_log":"/c.log","pid_file":"/p.pid","workload_exit":"/w.exit","timeout_secs":5}"#;
        let cfg: HvfSupervisorConfig = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.agent_socket, None);
        assert_eq!(cfg.substitution_socket, None);
        assert_eq!(cfg.egress_relay_socket, None);
        assert_eq!(cfg.broker_socket, None);
        assert_eq!(cfg.display_socket, None);
        assert_eq!(cfg.pause_state, None);
        assert_eq!(cfg.handoff_socket, None);
        assert_eq!(cfg.handoff_root, None);
        assert_eq!(cfg.handoff_verify_key, None);
        assert_eq!(cfg.cpu_millicores, None);
        assert_eq!(cfg.quota_record, None);
    }

    #[test]
    fn optional_fields_default() {
        let json = r#"{"console_capture":"encrypted","vm_name":"fixture-vm","kernel":"/k/Image","console_log":"/c.log","pid_file":"/p.pid","workload_exit":"/w.exit","timeout_secs":5}"#;
        let cfg: HvfSupervisorConfig = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.cmdline, None);
        assert_eq!(cfg.initramfs, None);
        assert!(cfg.disks.is_empty());
        assert!(!cfg.vsock);
        assert_eq!(cfg.timeout_secs, 5);
    }

    #[test]
    fn unknown_field_is_rejected() {
        // deny_unknown_fields: a typo'd / unexpected field fails closed.
        let json = r#"{"console_capture":"encrypted","vm_name":"fixture-vm","kernel":"/k","console_log":"/c","pid_file":"/p","workload_exit":"/w","timeout_secs":1,"bogus":1}"#;
        assert!(serde_json::from_str::<HvfSupervisorConfig>(json).is_err());
    }

    #[test]
    fn shutdown_timing_record_roundtrips_strictly() {
        let record = HvfShutdownTimingRecord {
            schema_version: 1,
            watchdog_to_vcpu_exit_micros: 1,
            watchdog_join_micros: 2,
            io_thread_join_micros: 3,
            vcpu_destroy_micros: 4,
            vm_destroy_micros: 5,
            console_write_micros: 6,
            workload_exit_write_micros: 7,
        };
        let json = serde_json::to_vec(&record).expect("serialize shutdown timing");
        assert_eq!(
            serde_json::from_slice::<HvfShutdownTimingRecord>(&json)
                .expect("parse shutdown timing"),
            record
        );
        let mut value = serde_json::to_value(record).expect("timing value");
        value["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<HvfShutdownTimingRecord>(value).is_err());
    }

    #[test]
    fn hvf_supervisor_console_data_sockets_roundtrip() {
        let cfg = HvfSupervisorConfig {
            console_capture: HvfConsoleCapture::Encrypted,
            vm_name: "fixture-vm".into(),
            kernel: "/k/Image".into(),
            kernel_fd: None,
            boot_image_fds: None,
            writable_disk_fds: Vec::new(),
            readonly_data_disk_fds: Vec::new(),
            cmdline: None,
            memory_mib: 0,
            vcpus: 1,
            initramfs: None,
            disks: vec![],
            vsock: true,
            trusted_builder_egress: false,
            builder_egress_endpoint: None,
            console_log: "/state/console.log".into(),
            pid_file: "/state/hvf.pid".into(),
            workload_exit: "/state/workload.exit".into(),
            pause_state: None,
            snapshot_request: None,
            snapshot_ram: None,
            snapshot_frame: None,
            restore_ram: None,
            restore_frame: None,
            restore_fds: None,
            timeout_secs: 30,
            plan: None,
            caller_registration: None,
            audit_dir: None,
            signing_key_path: None,
            agent_socket: None,
            substitution_socket: None,
            egress_relay_socket: None,
            broker_socket: None,
            display_socket: None,
            gpu_socket: None,
            builder_control_sockets: vec![],
            exclusive_image_lock: None,
            console_data_sockets: vec![
                HostDialSocket {
                    guest_port: 20001,
                    host_socket: "/state/vsock/vsock-20001.sock".into(),
                },
                HostDialSocket {
                    guest_port: 20002,
                    host_socket: "/state/vsock/vsock-20002.sock".into(),
                },
            ],
            handoff_socket: None,
            handoff_root: None,
            handoff_verify_key: None,
            cpu_millicores: None,
            quota_record: None,
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let decoded: HvfSupervisorConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, cfg);
        assert_eq!(decoded.console_data_sockets.len(), 2);
        assert_eq!(decoded.console_data_sockets[0].guest_port, 20001);
        assert_eq!(
            decoded.console_data_sockets[0].host_socket,
            PathBuf::from("/state/vsock/vsock-20001.sock")
        );
    }

    #[test]
    fn hvf_supervisor_console_data_sockets_defaults_to_empty() {
        // Configs without console_data_sockets (prod or pre-Task-2 configs) parse
        // to an empty vec — the serde(default) guarantee.
        let json = r#"{"console_capture":"encrypted","vm_name":"fixture-vm","kernel":"/k/Image","console_log":"/c.log","pid_file":"/p.pid","workload_exit":"/w.exit","timeout_secs":5}"#;
        let cfg: HvfSupervisorConfig = serde_json::from_str(json).unwrap();
        assert!(cfg.console_data_sockets.is_empty());
    }

    #[test]
    fn handoff_signature_message_binds_channel_authority() {
        let base = HvfHandoffRequest::signing_message(42, "child", 0b0011, None);
        let other_pid = HvfHandoffRequest::signing_message(43, "child", 0b0011, None);
        let other_channels = HvfHandoffRequest::signing_message(42, "child", 0b0111, None);
        assert_ne!(base, other_pid);
        assert_ne!(base, other_channels);
    }

    #[test]
    fn a_cold_boot_names_no_restore_inputs() {
        assert_eq!(full_config_fixture().restore_descriptors(), Ok(None));
    }

    #[test]
    fn a_restore_loads_only_through_verified_descriptors() {
        let mut cfg = full_config_fixture();
        cfg.restore_ram = Some("/state/memory.bin".into());
        cfg.restore_frame = Some("/state/memory.bin.hvf-frame".into());
        assert_eq!(
            cfg.restore_descriptors(),
            Err(RestoreInputsError::Unverified)
        );

        cfg.restore_fds = Some(HvfRestoreFds { ram: 7, frame: 7 });
        assert_eq!(
            cfg.restore_descriptors(),
            Err(RestoreInputsError::SharedDescriptor)
        );

        let fds = HvfRestoreFds { ram: 7, frame: 8 };
        cfg.restore_fds = Some(fds);
        assert_eq!(cfg.restore_descriptors(), Ok(Some(fds)));

        cfg.restore_frame = None;
        assert_eq!(
            cfg.restore_descriptors(),
            Err(RestoreInputsError::Incomplete)
        );

        cfg.restore_ram = None;
        assert_eq!(
            cfg.restore_descriptors(),
            Err(RestoreInputsError::Unexpected)
        );
    }

    #[test]
    fn restore_descriptors_round_trip_and_refuse_unknown_fields() {
        let fds = HvfRestoreFds { ram: 3, frame: 4 };
        let json = serde_json::to_string(&fds).unwrap();
        assert_eq!(serde_json::from_str::<HvfRestoreFds>(&json).unwrap(), fds);
        assert!(
            serde_json::from_str::<HvfRestoreFds>(r#"{"ram":3,"frame":4,"path":"/x"}"#).is_err()
        );
    }
}

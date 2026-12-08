//! `LocalBackend` — the `MvmClient` over this host's microVMs, in-process.
//!
//! Lives here rather than in `mvm-core` because it links the runtime backend
//! (`mvm-backend`); keeping that edge above the foundation crate is what lets
//! `mvm-sdk` enable `mvm-core/client` for the trait without a dependency cycle.
//!
//! `list`/`stop`/`logs` go straight to the backend dispatch (they act on VMs
//! that already exist, so they carry no admission concern). `run` boots through
//! the signed-plan admission gate in-process — no subprocess, no CLI. It
//! resolves the spec's image to a host-materialized rootfs — a ready
//! `rootfs.ext4`, an unpacked OCI directory (inject runtime + pure-materialize),
//! or a registry ref (pull + unpack + inject + materialize) — reusing the exact
//! `mvm_build::run_image` orchestration the CLI's `run --image` uses, then hands
//! it to `mvm_hostd::run::admit_and_boot_local`. A workload never boots on a
//! path that skipped admission.

mod capture_recovery;
pub(crate) mod oci;
mod resume;
#[cfg(all(test, feature = "test-support"))]
mod resume_ledger_tests;
mod rootfs;
#[cfg(test)]
mod rootfs_tests;
#[cfg(all(test, feature = "test-support"))]
mod seal_gate_tests;
#[cfg(all(test, feature = "test-support"))]
mod spec_refusal_tests;
mod state;

pub use rootfs::materialize_image_rootfs;
#[cfg(test)]
pub(crate) use rootfs::{RootfsPlan, materialize_from_dir, plan_rootfs_source, run_rootfs_output};
pub(crate) use rootfs::{
    TreeMaterializeOptions, UnpackedLayers, host_verity_sidecars, materialize_tree,
    resolve_local_rootfs, unpack_one_layer,
};
pub(crate) use state::map_status;
use state::{registered_vm_info, to_state};

#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;

use async_trait::async_trait;
use mvm_core::protocol::vm_backend::{BackendKind, VmId, VmInfo, VmStatus};
use mvm_runtime::AnyBackend;

use mvm_core::client::dto::{
    ExecResult, LogOpts, MachineFilter, MachineId, MachineSpec, MachineState, MachineStatus,
    MailboxExpiry, PauseOpts, PauseOutcome, ResumeOpts, ResumeOutcome,
};
use mvm_core::client::{BackendCapabilityReport, ClientOperationCapabilities};
use mvm_core::client::{
    MvmClient, MvmError, Result, TelemetryReadRequest, TelemetryReadResponse, TelemetryStatus,
};
use mvm_core::config::vm_state_dir;
use mvm_core::util::cancel;
use mvm_hostd::seal_gate::Mutation;
#[cfg(feature = "test-support")]
use mvm_runtime::vm::instance_snapshot::CannedIO;
use mvm_runtime::vm::instance_snapshot::{
    FirecrackerIO, HeldGuestDials, LoadBegan, POST_RESTORE_READY_TIMEOUT, PostRestoreOutcome,
    PostRestoreSignal, SnapshotIO, VsockPostRestoreSignal, VsockPrimedSignalSource,
    admit_host_snapshot_key, await_primed_barrier, describe_missing_reseed, pause_and_seal,
    signal_post_restore, verify_and_resume,
};
use mvm_runtime::vm::name_registry::VmNameRegistry;

/// Drives the host's VM backend directly. Construct with [`LocalBackend::new`]
/// (auto-selected backend) or [`LocalBackend::with_hypervisor`].
pub struct LocalBackend {
    pub(crate) backend: AnyBackend,
    /// Injected secret lifecycle service for launch-time reference
    /// validation/recording. `None` builds the production-wired
    /// [`crate::secret::SecretService::local`] on first use.
    pub(crate) secret_service: Option<std::sync::Arc<crate::secret::SecretService>>,
    /// Starts a launch's command once its machine is up: the guest agent,
    /// unless a caller supplied another.
    pub(crate) command_starter: std::sync::Arc<dyn crate::launch::detached::CommandStarter>,
}

/// vCPUs to give a guest when the caller does not say.
///
/// A plain constant, not resolved per backend. HVF
/// accepted exactly one vCPU and refused anything else while being the macOS
/// default — so the default configuration and the default backend were
/// mutually exclusive there. HVF has real SMP now, which removes the ceiling
/// and with it the reason to vary the default by backend. Varying it anyway
/// would quietly hand a macOS caller half the CPUs everyone else gets.
#[must_use]
pub fn default_vcpus() -> u32 {
    2
}

/// Name of the workload backend selected by the canonical host ladder.
///
/// Keeps callers on the client facade instead of coupling them to the runtime
/// backend enum merely to resolve the standard platform default.
#[must_use]
pub fn auto_selected_backend_name() -> String {
    AnyBackend::auto_select().name().to_string()
}

impl LocalBackend {
    pub fn new() -> Self {
        Self {
            backend: AnyBackend::auto_select(),
            secret_service: None,
            command_starter: std::sync::Arc::new(crate::launch::detached::GuestAgentStarter),
        }
    }

    pub fn with_hypervisor(name: &str) -> Self {
        Self {
            backend: AnyBackend::from_hypervisor(name),
            secret_service: None,
            command_starter: std::sync::Arc::new(crate::launch::detached::GuestAgentStarter),
        }
    }

    /// Client over a caller-configured mock backend.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn with_mock(mock: mvm_runtime::MockBackend) -> Self {
        Self {
            backend: AnyBackend::Mock(mock),
            secret_service: None,
            command_starter: std::sync::Arc::new(crate::launch::detached::GuestAgentStarter),
        }
    }

    /// Client bound to the backend that actually started `vm`, falling back to
    /// the host default when the VM has left no marker.
    ///
    /// A verb operating an *existing* machine must reach the VMM that owns it.
    /// Choosing from a flag default instead sent `pause` at Firecracker for a
    /// guest running on HVF, which failed on a socket that was never going to
    /// exist.
    #[must_use]
    pub fn for_started_vm(vm: &str) -> Self {
        Self {
            backend: AnyBackend::for_started_vm(vm).unwrap_or_else(AnyBackend::auto_select),
            secret_service: None,
            command_starter: std::sync::Arc::new(crate::launch::detached::GuestAgentStarter),
        }
    }

    /// Replace the secret lifecycle service this client validates and
    /// records machine secret references through (tests inject a fixture
    /// store; production uses the default).
    #[must_use]
    pub fn with_secret_service(
        mut self,
        service: std::sync::Arc<crate::secret::SecretService>,
    ) -> Self {
        self.secret_service = Some(service);
        self
    }

    /// Replace what starts a launch's command once its machine is up. The
    /// default speaks to the machine's guest agent; a caller whose machines
    /// have no reachable agent — a test double backend — supplies its own.
    #[must_use]
    pub fn with_command_starter(
        mut self,
        starter: std::sync::Arc<dyn crate::launch::detached::CommandStarter>,
    ) -> Self {
        self.command_starter = starter;
        self
    }

    /// The backend-observed VMs on this host — every VMM's live listing plus this
    /// client's own backend, deduped by name — as the target set for a bulk stop.
    ///
    /// This is deliberately NOT [`list_machines`](MvmClient::list_machines): it
    /// omits the registry-only rows that call folds in (a stopped registration
    /// with no backend process), which must never be swept by `down`, and it
    /// KEEPS a crashed VM that still holds a pid marker — reported `Stopped` by
    /// its backend — so [`stop_machine`](MvmClient::stop_machine) can reap that
    /// VM's orphaned per-VM subprocesses (secret substitution, broker, …).
    ///
    /// Infallible: a per-backend listing error degrades to fewer rows rather than
    /// aborting a host-wide stop before it can reap anything.
    pub fn list_stop_targets(&self) -> Vec<MachineState> {
        let mut infos: Vec<VmInfo> = AnyBackend::list_all();
        for vm in self.backend.list().unwrap_or_default() {
            if !infos.iter().any(|existing| existing.name == vm.name) {
                infos.push(vm);
            }
        }
        infos.into_iter().map(|i| to_state(i, None)).collect()
    }

    /// Resolve an existing machine's owning backend from its live marker. A
    /// marker-less machine falls back to the backend explicitly carried by this
    /// client, preserving the hermetic mock path and explicit CLI overrides.
    fn lifecycle_backend_for(&self, vm_name: &str) -> AnyBackend {
        AnyBackend::for_started_vm(vm_name)
            .unwrap_or_else(|| AnyBackend::from_hypervisor(self.backend.name()))
    }

    /// Firecracker and the hermetic mock use the sealed snapshot lifecycle.
    /// Other backends own their pause/resume mechanics directly.
    fn uses_sealed_snapshot(backend: &AnyBackend) -> bool {
        matches!(backend.kind(), BackendKind::Firecracker | BackendKind::Mock)
    }

    fn is_mock_backend(backend: &AnyBackend) -> bool {
        backend.kind() == BackendKind::Mock
    }

    /// Pick the `SnapshotIO` matching the resolved machine owner. The mock writes
    /// deterministic `CannedIO` stub bytes so the seal/verify round-trip runs
    /// without a real Firecracker socket; every other backend drives
    /// `FirecrackerIO` against the running Firecracker VM's UDS control socket.
    /// Backend-native lifecycle paths never call this helper. The mock
    /// arm is gated behind `test-support` along with `is_mock()`'s only
    /// possible `true` outcome — outside that feature `AnyBackend::Mock`
    /// doesn't exist, so `is_mock()` is always `false` and this falls
    /// straight through to the real Firecracker path.
    fn snapshot_io_for(&self, backend: &AnyBackend, vm_name: &str) -> Result<Box<dyn SnapshotIO>> {
        #[cfg(feature = "test-support")]
        if Self::is_mock_backend(backend) {
            let dir = mvm_runtime::MockBackend::vm_dir(vm_name);
            if !dir.exists() {
                return Err(backend_err(format!(
                    "mock VM {vm_name:?} is not running (no directory at {})",
                    dir.display()
                )));
            }
            return Ok(Box::new(CannedIO::new(
                b"mock-vmstate".to_vec(),
                b"mock-mem".to_vec(),
            )));
        }
        debug_assert_eq!(
            backend.kind(),
            BackendKind::Firecracker,
            "only Firecracker reaches the production sealed-snapshot transport"
        );
        let vm_dir = mvm_runtime::microvm::resolve_running_vm_dir(vm_name)
            .map_err(|e| backend_err(format!("VM {vm_name:?} is not running: {e:#}")))?;
        mvm_runtime::microvm::ensure_fc_sockets_in_state_dir(&vm_dir, "a sealed snapshot")
            .map_err(|e| backend_err(format!("{e:#}")))?;
        Ok(Box::new(FirecrackerIO::new(firecracker_socket(&vm_dir))))
    }
}

/// Restore a machine's sealed snapshot and admit its guest, or refuse it.
///
/// An interrupt requested before the admission is observed here, between stages
/// and during the guest's exchange, and settled by this thread; one requested
/// after it is not asked about, so the records are completed.
///
/// The guest is admitted by recording `fc.admitted` next to its
/// `fc.pid`, and only then is the machine marked resumed; the admission record
/// is what reconcile trusts, so a failed registry write cannot make an admitted
/// guest look unadmitted.
fn resume_sealed<S: PostRestoreSignal + Send + 'static>(
    name: &str,
    io: &dyn SnapshotIO,
    signal: S,
    timeouts: AdmissionTimeouts,
    touched: &std::cell::Cell<bool>,
) -> Result<(mvm_core::crypto::snapshot_hmac::IntegritySidecar, String)> {
    // Only a machine the registry records as paused is restored. A running
    // machine would lose everything since its last pause to an old snapshot,
    // and a machine reconcile cannot see as paused could not be found and
    // stopped if this process died before admitting its guest.
    require_registry_paused(name)?;
    if cancel::requested().is_some() {
        return Err(cancel_resume(name, None, || io.teardown_paused()));
    }
    let state_dir = vm_state_dir(name);
    // The restored guest runs on reused random state until it confirms a
    // reseed, so none of the channels it dials is reachable before then. Every
    // failure leaves them that way.
    let channels = HeldGuestDials::hold(&state_dir)
        .map_err(|error| backend_err(format!("refusing to resume VM {name:?}: {error:#}")))?;
    // From here a failure can leave vCPUs running: a resume request that
    // reports an error may have taken effect, and stopping the VMM after it can
    // fail too.
    touched.set(true);
    // The replay-refusal gate: `verify_and_resume` rejects a snapshot whose
    // epoch is below the persisted high-water mark before restoring anything.
    // Called unchanged — this is the security property of resume.
    let restored = verify_and_resume(name, io);
    // Refused before any VMM was loaded, so no guest ran: its channels go back.
    if restored
        .as_ref()
        .is_err_and(|error| error.downcast_ref::<LoadBegan>().is_none())
        && let Err(error) = channels.release()
    {
        tracing::warn!(vm = %name, error = %format!("{error:#}"), "could not restore the guest's channels");
    }
    if cancel::requested().is_some() {
        return Err(cancel_resume(name, Some(restored.map(drop)), || {
            io.teardown_paused()
        }));
    }
    let sidecar = restored.map_err(|e| backend_err(format!("resuming VM {name:?}: {e:#}")))?;

    // The pause marker names the process the restore just replaced; it no
    // longer describes this VM.
    if let Err(error) = mvm_runtime::vm::admission::clear_paused(&state_dir) {
        tracing::warn!(vm = %name, error = %format!("{error:#}"), "could not clear the pause marker");
    }
    let reseed = admit_resumed_guest(
        name,
        signal,
        timeouts,
        || {
            mvm_runtime::vm::admission::record_admitted(&state_dir)?;
            channels.release().inspect_err(|_| {
                if let Err(error) = mvm_runtime::vm::admission::withdraw_admission(&state_dir) {
                    tracing::warn!(vm = %name, error = %format!("{error:#}"),
                        "could not withdraw a refused guest's admission");
                }
            })
        },
        || io.teardown_paused(),
    )?;
    mark_resumed_after_restore(name, " and its guest reseeded and was admitted")?;
    Ok((sidecar, reseed))
}

/// Mark `name` resumed after its restore, naming the running guest and the
/// recovery path if the registry write fails once the guest is already
/// running. `detail` names what already succeeded beyond the restore itself.
fn mark_resumed_after_restore(name: &str, detail: &str) -> Result<()> {
    set_registry_resumed(name).map_err(|e| {
        backend_err(format!(
            "VM {name:?} resumed{detail}, but {e}. \
             The guest is running. Do not run resume again: the registry still \
             says paused, so another resume would restore over the running guest \
             and discard what it has done since. Fix the registry, then pause or \
             stop the machine as usual."
        ))
    })
}

/// Refuse to restore `name` unless the registry records it as paused.
///
/// The `paused` flag is load-bearing here: it must mean this machine was
/// sealed by a real pause, with its current snapshot beside it. Anything else
/// that parks a machine — the host idle-sleep reaper, for one — must not set
/// it without also discarding or invalidating the sealed snapshot, or a
/// resume of the parked machine would restore a stale snapshot over it.
fn require_registry_paused(name: &str) -> Result<()> {
    let registry_path = mvm_runtime::vm::name_registry::registry_path();
    let paused = {
        let _lock = mvm_runtime::vm::name_registry::acquire_registry_lock(&registry_path)
            .map_err(|e| backend_err(format!("{e:#}")))?;
        VmNameRegistry::load(&registry_path)
            .map_err(|e| backend_err(format!("{e:#}")))?
            .lookup(name)
            .map(|record| record.paused)
    };
    match paused {
        Some(true) => Ok(()),
        Some(false) => Err(backend_err(format!(
            "VM {name:?} is not paused; resume restores its sealed snapshot and would \
             discard everything the running machine has done since that pause. If a pause \
             of it was interrupted, run the pause again first"
        ))),
        None => Err(backend_err(format!(
            "VM {name:?} has no registry record, so a resume of it could not be tracked \
             or recovered; refusing to restore it"
        ))),
    }
}

/// Deliver the post-restore signal to a resumed guest and admit the resume only
/// if the guest confirms it reseeded; otherwise stop its VMM and refuse.
///
/// A plain resume can restore the same sealed memory image more than once:
/// the epoch check refuses only an older snapshot, and resume reloads the
/// snapshot into a fresh VMM whether or not the last one is still running. A
/// guest that did not reseed would draw again on random state it has already
/// used, nonces and keys included — the clone problem in time rather than in
/// space. So every way of not confirming a reseed is refused the same way: a
/// reported shortfall, an agent that never became reachable, a failed or
/// unacknowledged signal, and a clock that did not resync. The workload shares
/// its agent's uid, so it can stall the agent on purpose; a refusal is what
/// keeps that from leaving it running on reused state.
///
/// The whole exchange is held to `timeouts`: the signal runs on its own thread,
/// and a guest that has not answered by the deadline is refused, so the time
/// an unadmitted guest runs is bounded by the deadline rather than by the
/// transport's own connect retries and read timeouts. That thread is then
/// abandoned: it ends when its own connect retries and read timeout run out, or
/// sooner if stopping the VMM closes a connection it is reading from, and its
/// late answer is dropped.
fn admit_resumed_guest<S: PostRestoreSignal + Send + 'static>(
    name: &str,
    signal: S,
    timeouts: AdmissionTimeouts,
    record_admission: impl FnOnce() -> anyhow::Result<()>,
    stop: impl FnOnce() -> anyhow::Result<()>,
) -> Result<String> {
    // The verb-emits-at-least-one-audit invariant extends to the vsock messages a
    // verb dispatches; this records the PostRestore RPC alongside where it fires.
    mvm_core::audit_emit!(
        NetworkPolicyAllow,
        vm: name,
        "scope=rpc,direction=in,kind=vsock,verb={verb}",
        verb = "post-restore",
    );
    let delivered = signal_within(name, signal, timeouts);
    // The last point it is asked: past the record below the guest is admitted.
    if cancel::requested().is_some() {
        return Err(refuse_resume(name, INTERRUPTED_RESUME, stop));
    }
    let why = match resume_reseed_verdict(delivered) {
        Ok(summary) => match record_admission() {
            Ok(()) => return Ok(summary),
            Err(error) => {
                format!("the guest reseeded, but its admission could not be recorded ({error:#})")
            }
        },
        Err(why) => why,
    };
    Err(refuse_resume(name, &why, stop))
}

/// The reason audited for a resume interrupted before its admission.
const INTERRUPTED_RESUME: &str = "the resume was interrupted before the guest was admitted";

/// Whether `error` is the cancellation itself, also inside a [`LoadBegan`].
fn is_cancelled(error: &anyhow::Error) -> bool {
    let bare = |error: &anyhow::Error| error.chain().any(|link| link.is::<cancel::Cancelled>());
    bare(error)
        || error
            .downcast_ref::<LoadBegan>()
            .is_some_and(|began| bare(began.inner()))
}

/// Settle a resume that observed an interrupt before or around its restore;
/// `restored` is how the restore ended, if it started. Until its load began
/// nothing acted on a VMM; from there on `stop` ends what it started and says
/// whether it could.
fn cancel_resume(
    name: &str,
    restored: Option<anyhow::Result<()>>,
    stop: impl FnOnce() -> anyhow::Result<()>,
) -> MvmError {
    let load_began = restored.as_ref().is_some_and(|restored| match restored {
        Ok(()) => true,
        Err(error) => error.downcast_ref::<LoadBegan>().is_some(),
    });
    let failure = restored
        .and_then(std::result::Result::err)
        .filter(|error| !is_cancelled(error));
    let why = match failure {
        Some(error) => format!("{INTERRUPTED_RESUME}; the restore also failed ({error:#})"),
        None => INTERRUPTED_RESUME.to_string(),
    };
    if load_began {
        refuse_resume(name, &why, stop)
    } else {
        record_refusal(
            name,
            &why,
            "nothing was loaded and the paused VMM was not touched",
        )
    }
}

/// How long a resumed guest has to confirm its reseed: `ready` for its agent
/// to become reachable, then `reply` for the post-restore exchange itself.
#[derive(Debug, Clone, Copy)]
struct AdmissionTimeouts {
    ready: std::time::Duration,
    reply: std::time::Duration,
}

impl AdmissionTimeouts {
    /// The most time a resumed guest runs before it is admitted or refused.
    fn deadline(self) -> std::time::Duration {
        self.ready + self.reply
    }
}

/// The production admission budget: five seconds for the agent to come up,
/// ten for the exchange. Fifteen seconds is the bound the documentation
/// states for how long a refused guest can have run.
const RESUME_ADMISSION: AdmissionTimeouts = AdmissionTimeouts {
    ready: POST_RESTORE_READY_TIMEOUT,
    reply: std::time::Duration::from_secs(10),
};

/// Deliver the post-restore signal on a separate thread and wait for its
/// outcome no longer than `timeouts` allows.
fn signal_within<S: PostRestoreSignal + Send + 'static>(
    name: &str,
    signal: S,
    timeouts: AdmissionTimeouts,
) -> anyhow::Result<PostRestoreOutcome> {
    let (sender, outcome) = std::sync::mpsc::channel();
    let owned = name.to_string();
    let inherit = cancel::inherit();
    std::thread::Builder::new()
        .name("post-restore".to_string())
        .spawn(move || {
            inherit();
            // The receiver is gone once the deadline has passed; the late
            // outcome has nowhere to go and is dropped.
            let _ = sender.send(signal_post_restore(&owned, &signal, timeouts.ready));
        })
        .map_err(|error| anyhow::anyhow!("starting the post-restore exchange: {error}"))?;
    let deadline = timeouts.deadline();
    let until = std::time::Instant::now() + deadline;
    loop {
        let left = until.saturating_duration_since(std::time::Instant::now());
        if let Ok(outcome) = outcome.recv_timeout(left.min(CANCEL_POLL)) {
            return outcome;
        }
        cancel::check()?;
        anyhow::ensure!(
            !left.is_zero(),
            "the guest did not answer the post-restore signal within {deadline:?}"
        );
    }
}

/// How often a wait for the guest looks for an interrupt.
const CANCEL_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// The resume summary if the guest confirmed a reseed, or why it did not.
fn resume_reseed_verdict(
    delivered: anyhow::Result<PostRestoreOutcome>,
) -> std::result::Result<String, String> {
    use mvm_core::vm_backend::ReseedStatus;
    match delivered {
        Ok(outcome) if outcome.reseeded => Ok(ReseedStatus::Rotated.resume_summary().to_string()),
        Ok(outcome) => Err(describe_missing_reseed(
            outcome.reseed_shortfall,
            outcome.detail.as_deref(),
        )),
        Err(error) => Err(format!(
            "the guest did not confirm a reseed ({error:#}); retry the resume"
        )),
    }
}

/// Refuse a resume that may have started its guest: stop its VMM with `stop`, mark
/// the machine paused again, and record the refusal under its own audit kind.
///
/// The sealed snapshot is not touched, so the resume can be retried; the retry
/// restores the snapshot into a fresh VMM and must reseed in turn.
fn refuse_resume(name: &str, why: &str, stop: impl FnOnce() -> anyhow::Result<()>) -> MvmError {
    let stopped = match stop() {
        Ok(()) => "its VMM was stopped".to_string(),
        Err(error) => format!("stopping its VMM also failed ({error:#}); stop it before retrying"),
    };
    record_refusal(
        name,
        why,
        &format!("{stopped}, and any sealed snapshot is kept"),
    )
}

/// Mark `name` paused again and record why its resume was refused and what
/// became of its VMM.
fn record_refusal(name: &str, why: &str, vmm: &str) -> MvmError {
    let kept_paused = match set_registry_paused(name, true) {
        Ok(()) => String::new(),
        Err(error) => format!(" (marking it paused also failed: {error})"),
    };
    let refusal = format!("refusing to resume VM {name:?}: {why}; {vmm}{kept_paused}");
    tracing::warn!(vm = %name, detail = %refusal, "refused a resume");
    mvm_core::audit_emit!(ResumeRefused, vm: name, "{refusal}");
    backend_err(refusal)
}

/// Admit a warm resume only if the guest rotated its generation identity, or
/// the backend's warm start involves no restored memory to rotate from; the
/// reason for a refusal otherwise.
///
/// Refused on the same ground as a plain resume: live memory restored without
/// a reseed repeats random state the guest has already used. An undelivered
/// token is refused too, since nothing says the guest rotated.
fn warm_resume_reseed_verdict(
    reseed: mvm_core::vm_backend::ReseedStatus,
) -> std::result::Result<String, String> {
    use mvm_core::vm_backend::ReseedStatus;
    match reseed {
        ReseedStatus::Rotated | ReseedStatus::NotApplicable => {
            Ok(reseed.resume_summary().to_string())
        }
        ReseedStatus::NotRotated | ReseedStatus::Undelivered => Err(format!(
            "the warm start did not reseed the guest ({}); retry the resume",
            reseed.resume_summary()
        )),
    }
}

/// The detail of the `WorkloadWake` entry an admitted resume records: the
/// verified snapshot's epoch and lengths for a plain resume, the backend for a
/// warm one, and in both cases what happened to the guest's random state.
fn wake_audit_detail(warm: bool, backend: &str, outcome: &ResumeOutcome) -> String {
    let reseed = outcome.reseed.as_deref().unwrap_or("no reseed requested");
    if warm {
        format!("warm_start backend={backend} {reseed}")
    } else {
        format!(
            "epoch={} vmstate={} mem={} {reseed}",
            outcome.epoch, outcome.vmstate_len, outcome.mem_len
        )
    }
}

/// The production post-restore signal for a resume: a fresh generation token,
/// so the guest rotates its VMGenID and reseeds its CSPRNG, and the machine's
/// name as the guest hostname.
fn post_restore_signal(name: &str) -> VsockPostRestoreSignal {
    let token = mvm_core::crypto::vmgenid::fresh_generation_token(name).token;
    let mut signal = VsockPostRestoreSignal::for_resumed_child(token, None);
    signal.hostname = Some(name.to_string());
    signal
}

/// The primed-barrier timeout to enforce before sealing, or `None` when the
/// barrier is not requested (or the backend is the hermetic mock, which has no
/// live guest agent to answer). Pure so the opt-in gating is unit-tested.
fn primed_barrier_timeout(opts: &PauseOpts, is_mock: bool) -> Option<std::time::Duration> {
    if opts.primed_barrier && !is_mock {
        Some(std::time::Duration::from_secs(opts.primed_timeout_secs))
    } else {
        None
    }
}

/// The Firecracker control socket path inside a running VM's state dir — the
/// `fc.socket` the start path actually creates.
fn firecracker_socket(vm_dir: &str) -> PathBuf {
    PathBuf::from(format!("{vm_dir}/fc.socket"))
}

/// Record the pause in the VM's state directory: stamp the live Firecracker
/// pid into `fc.paused`, so the quiesce gate can tell paused from running (FC
/// keeps its pid across a pause, so liveness alone cannot) and reconcile can
/// tell a paused VMM from an unadmitted resume, and withdraw the previous
/// admission. A VM with no `fc.pid` is not Firecracker and gets no marker. A
/// failure is an error: reconcile acts on this marker's absence.
fn write_fc_paused_marker(name: &str) -> Result<()> {
    mvm_runtime::vm::admission::record_paused(&vm_state_dir(name)).map_err(|e| {
        backend_err(format!(
            "VM {name:?} was paused and sealed, but recording the pause failed: {e:#}"
        ))
    })
}

/// Flip the persistent name-registry `paused` flag for `name`, under the
/// registry lock. A machine with no entry (a direct-boot VM) is not an error;
/// a registry that cannot be locked, read or written is, since reconcile acts
/// on this flag.
fn set_registry_paused(name: &str, paused: bool) -> Result<()> {
    let registry_path = mvm_runtime::vm::name_registry::registry_path();
    mvm_runtime::vm::name_registry::update_registry(&registry_path, |registry| {
        registry.set_paused(name, paused).map(|_| ())
    })
    .map_err(|e| backend_err(format!("updating the registry for VM {name:?}: {e:#}")))
}

/// Mark `name` resumed in the name registry and refresh its idle tracking so the
/// freshly-woken VM isn't immediately re-slept by the idle reaper. Same locking
/// and error rules as [`set_registry_paused`].
fn set_registry_resumed(name: &str) -> Result<()> {
    let registry_path = mvm_runtime::vm::name_registry::registry_path();
    mvm_runtime::vm::name_registry::update_registry(&registry_path, |registry| {
        registry.set_paused(name, false)?;
        registry.touch_last_active(name, mvm_core::time::utc_now())?;
        Ok(())
    })
    .map_err(|e| backend_err(format!("updating the registry for VM {name:?}: {e:#}")))
}

impl Default for LocalBackend {
    fn default() -> Self {
        Self::new()
    }
}

/// Load the persistent VM name registry; a missing file is an empty registry.
fn load_name_registry() -> Result<VmNameRegistry> {
    let path = mvm_runtime::vm::name_registry::registry_path();
    VmNameRegistry::load(&path).map_err(|e| backend_err(format!("loading VM name registry: {e}")))
}

/// Wait for a contended machine transition without blocking an async executor.
pub(crate) async fn machine_lifecycle(
    name: &str,
) -> Result<mvm_runtime::vm::instance_snapshot::MachineLifecycleLock> {
    let name = name.to_owned();
    tokio::task::spawn_blocking(move || {
        mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire(&name)
    })
    .await
    .map_err(backend_err)?
    .map_err(backend_err)
}

/// Remove a stopped machine's runtime state directory.
///
/// A stop that leaves it behind leaves whatever the last run put there for the
/// next machine under the name, until a later reconcile pass reaps it.
///
/// The directory stays when something still owns it: a supervisor that
/// survived the stop, or another process holding the machine's lifecycle lock
/// while it fills the directory.
///
/// It also stays for a transient run whose exit has not been reported yet. A
/// transient reports its exit by reading `workload.exit` from this directory
/// after the machine stops, then removes the directory through its own
/// cleanup; reaping here would delete that unconsumed exit before it is read.
/// A persistent machine — the restored-checkpoint case this exists for —
/// reports no exit through the stop path, so it always reaps.
fn remove_stopped_runtime_state(
    name: &str,
    lifecycle: &mvm_runtime::vm::instance_snapshot::MachineLifecycleLock,
) -> Result<bool> {
    let state_dir = vm_state_dir(name);
    let transient_exit_pending = !mvm_core::config::machine_spec_path(name).exists()
        && mvm_core::exit_capture::exit_file_path(&state_dir).exists();
    if transient_exit_pending {
        tracing::debug!(
            machine = name,
            "transient exit not yet reported; leaving state dir for its own cleanup"
        );
        return Ok(false);
    }
    let removed = lifecycle
        .reap_unowned_state()
        .map_err(|e| format!("{e:#}"))
        .map_err(|e| {
            backend_err(format!(
                "machine {name:?} stopped, but removing its state dir {} failed: {e}",
                state_dir.display()
            ))
        })?;
    if !removed {
        tracing::debug!(
            machine = name,
            "state dir still owned after stop; left in place"
        );
    }
    Ok(removed)
}

/// Complete a confirmed partial-start abort under the existing lifecycle gate.
/// If reaping fails, leave both stop evidence and registry ownership for retry.
pub(crate) fn cleanup_confirmed_launch_abort(
    name: &str,
    lifecycle: &mvm_runtime::vm::instance_snapshot::MachineLifecycleLock,
) -> Result<()> {
    lifecycle.require_name(name).map_err(backend_err)?;
    lifecycle.mark_confirmed_stop().map_err(backend_err)?;
    if remove_stopped_runtime_state(name, lifecycle)? {
        deregister_from_name_registry(name);
        lifecycle.clear_confirmed_stop().map_err(backend_err)?;
    }
    Ok(())
}

impl LocalBackend {
    /// Refuse to stop a machine whose API socket is served by a VMM its
    /// `fc.pid` does not name: a stop would take that VMM as already gone,
    /// talk to it, and remove the state dir that is the only trace of it.
    /// Callers that record anything about a stop ask this first, so a
    /// refused stop changes nothing.
    pub fn ensure_stoppable(&self, id: &MachineId) -> Result<()> {
        let state_dir = vm_state_dir(&id.0);
        if mvm_runtime::vm::reconcile::served_by_an_unnamed_vmm(&state_dir) {
            return Err(backend_err(format!(
                "machine {:?} not stopped: {}",
                id.0,
                mvm_runtime::vm::reconcile::unnamed_vmm_advice(&state_dir)
            )));
        }
        Ok(())
    }

    /// Stop while the caller retains the machine's lifecycle transition.
    ///
    /// `expected` says only which instance is meant: a mismatch refuses before
    /// helpers, volume leases or successor state change. It asks nothing less
    /// of the guest, which must acknowledge its flush as for any other stop.
    pub fn stop_machine_in_lifecycle(
        &self,
        id: &MachineId,
        lifecycle: &mvm_runtime::vm::instance_snapshot::MachineLifecycleLock,
        expected: Option<&mvm_core::protocol::hvf_control::HvfInstance>,
    ) -> Result<()> {
        self.stop_instance_in_lifecycle(id, lifecycle, expected, AnyBackend::stop_hvf_instance)
    }

    /// Stop the instance a health probe found unresponsive, so it can be
    /// restarted. Its agent may be what stopped answering, so the flush is
    /// asked for but a guest that cannot acknowledge it is stopped anyway.
    pub fn stop_unresponsive_machine_in_lifecycle(
        &self,
        id: &MachineId,
        lifecycle: &mvm_runtime::vm::instance_snapshot::MachineLifecycleLock,
        unresponsive: &mvm_core::protocol::hvf_control::HvfInstance,
    ) -> Result<()> {
        self.stop_instance_in_lifecycle(
            id,
            lifecycle,
            Some(unresponsive),
            AnyBackend::stop_unresponsive_hvf_instance,
        )
    }

    fn stop_instance_in_lifecycle(
        &self,
        id: &MachineId,
        lifecycle: &mvm_runtime::vm::instance_snapshot::MachineLifecycleLock,
        expected: Option<&mvm_core::protocol::hvf_control::HvfInstance>,
        stop_pinned: fn(
            &AnyBackend,
            &mvm_core::protocol::hvf_control::HvfInstance,
        )
            -> anyhow::Result<Option<mvm_runtime::workload_runner::StopTiming>>,
    ) -> Result<()> {
        lifecycle.require_name(&id.0).map_err(backend_err)?;
        if let Some(expected) = expected
            && expected.vm_id != id.0
        {
            return Err(backend_err(
                "the expected instance names a different machine",
            ));
        }
        self.stop_in_lifecycle_with(
            id,
            lifecycle,
            expected.is_none(),
            |backend, vid| match expected {
                Some(expected) => stop_pinned(backend, expected),
                None => backend.stop(vid),
            },
        )
    }

    /// Stop a machine without asking its guest anything: no resume, no
    /// filesystem flush, straight to termination. For a workload that is no
    /// longer trusted to cooperate, such as one being quarantined; unflushed
    /// guest writes are lost.
    pub async fn stop_machine_without_guest(&self, id: &MachineId) -> Result<()> {
        let lifecycle = machine_lifecycle(&id.0).await?;
        lifecycle.require_name(&id.0).map_err(backend_err)?;
        self.stop_in_lifecycle_with(id, &lifecycle, true, |backend, vid| {
            backend.abort_start(vid)
        })
    }

    fn stop_in_lifecycle_with(
        &self,
        id: &MachineId,
        lifecycle: &mvm_runtime::vm::instance_snapshot::MachineLifecycleLock,
        record_failure: bool,
        stop: impl FnOnce(
            &AnyBackend,
            &VmId,
        ) -> anyhow::Result<Option<mvm_runtime::workload_runner::StopTiming>>,
    ) -> Result<()> {
        self.ensure_stoppable(id)?;
        let vid = VmId(id.0.clone());
        let stopped_session = mvm_core::config::machine_spec_path(&id.0)
            .exists()
            .then(|| mvm_hostd::audit::plan_persist::read_plan(&id.0).ok())
            .flatten();
        let owner = AnyBackend::for_started_vm(&id.0);
        let backend = owner.as_ref().unwrap_or(&self.backend);
        let result = stop(backend, &vid);
        if result.is_ok() {
            if let Some(plan) = &stopped_session {
                crate::launch::seal_stopped_session(plan, &id.0);
            }
            deregister_from_name_registry(&id.0);
            self.release_stopped_leases(&id.0).map_err(|error| {
                backend_err(format!(
                    "machine {:?} stopped, but volume lease cleanup failed: {error}",
                    id.0
                ))
            })?;
            remove_stopped_runtime_state(&id.0, lifecycle)?;
        } else if record_failure && let (Err(e), Some(plan)) = (&result, &stopped_session) {
            crate::launch::record_session_stop_failure(Some(plan), &id.0, &format!("{e:#}"));
        }
        result.map(|_| ()).map_err(backend_err)
    }
}

/// Best-effort removal of a machine name from the persistent VM name registry
/// after a successful stop, so it stops showing as registered. A load or save
/// failure is ignored — a direct-boot VM carries no registry entry, and the
/// stop this follows already succeeded regardless.
pub(crate) fn deregister_from_name_registry(name: &str) {
    let path = mvm_runtime::vm::name_registry::registry_path();
    if let Ok(mut registry) = VmNameRegistry::load(&path) {
        registry.deregister(name);
        let _ = registry.save(&path);
    }
}

pub(crate) fn backend_err(e: impl std::fmt::Display) -> MvmError {
    MvmError::Backend {
        reason: e.to_string(),
    }
}

/// Pass a change to machine `name` through the host's seal gate; a sealed
/// unit's refusal is already audited and comes back as `Rejected`.
fn authorize_change(name: &str, mutation: Mutation) -> Result<()> {
    mvm_hostd::seal_gate::authorize(name, mutation).map_err(|e| MvmError::Rejected {
        reason: format!("{e:#}"),
    })
}

/// Expire and compact what is due in the mailbox store of the stopped machine
/// `name`, whose workload is quarantined. Synchronous, so a caller already
/// inside a runtime needs no second one. Each commit is ordered by the
/// workload ledger; this starts the policy coordinator if it is not running.
pub fn expire_quarantined_mailbox(name: &str) -> Result<MailboxExpiry> {
    use std::io::ErrorKind;

    mvm_core::naming::validate_vm_name(name).map_err(|e| MvmError::InvalidSpec {
        reason: format!("{e:#}"),
    })?;
    let done = mvm_hostd::mailbox_process::expire_quarantined_mailbox(name).map_err(|error| {
        let reason = error.to_string();
        match error.kind() {
            ErrorKind::NotFound => MvmError::NotFound { id: name.into() },
            ErrorKind::ResourceBusy => MvmError::Conflict { reason },
            ErrorKind::PermissionDenied | ErrorKind::Unsupported => MvmError::Rejected { reason },
            _ => MvmError::Backend { reason },
        }
    })?;
    mvm_core::audit_emit!(
        MailboxExpired,
        vm: name,
        "expired={} compactions={} complete={}",
        done.expired,
        done.compactions,
        done.complete
    );
    Ok(MailboxExpiry {
        expired: done.expired,
        compactions: done.compactions,
        complete: done.complete,
    })
}

/// Record when `name` expires on its host name-registry entry, or clear it
/// with `None`; the TTL reaper stops a machine past it. Synchronous, so a
/// caller already inside a runtime (the host library) sets a TTL without
/// nesting one. A machine with no registry entry is `NotFound`.
pub fn set_machine_expiry(name: &str, expires_at: Option<String>) -> Result<()> {
    let path = mvm_runtime::vm::name_registry::registry_path();
    let mut registry = VmNameRegistry::load(&path).map_err(|e| {
        backend_err(format!(
            "loading VM name registry at {}: {e}",
            path.display()
        ))
    })?;
    let updated = registry
        .set_expires_at(name, expires_at)
        .map_err(|e| backend_err(format!("updating registry record: {e}")))?;
    if !updated {
        return Err(MvmError::NotFound {
            id: name.to_string(),
        });
    }
    registry.save(&path).map_err(|e| {
        backend_err(format!(
            "saving VM name registry at {}: {e}",
            path.display()
        ))
    })
}

/// A telemetry read failure as the facade reports it: a stale cursor is the
/// caller's to fix (start over), anything else is the host's.
fn telemetry_err(e: crate::telemetry::TelemetryReadError) -> MvmError {
    match e {
        crate::telemetry::TelemetryReadError::CursorInvalid { .. } => MvmError::InvalidSpec {
            reason: e.to_string(),
        },
        other => MvmError::Backend {
            reason: other.to_string(),
        },
    }
}

/// A machine id becomes a directory name under the mvm home, so refuse one that
/// could name anything else before building a path from it.
fn checked_name(id: &MachineId) -> Result<&str> {
    mvm_core::naming::validate_vm_name(&id.0).map_err(|e| MvmError::InvalidSpec {
        reason: format!("{e:#}"),
    })?;
    Ok(&id.0)
}

#[async_trait]
impl MvmClient for LocalBackend {
    async fn backend_capabilities(&self) -> Result<BackendCapabilityReport> {
        // Straight from the backend that will actually run the workload, so
        // the report cannot drift from the thing it describes.
        let capabilities = self.backend.capabilities();
        Ok(
            BackendCapabilityReport::new(self.backend.kind(), capabilities.clone())
                .with_operations(
                    ClientOperationCapabilities::builder()
                        .list(true)
                        .inspect(true)
                        .create(true)
                        .run(true)
                        .start(true)
                        .stop(true)
                        .pause(capabilities.pause_resume)
                        .resume(capabilities.pause_resume)
                        .remove(true)
                        .logs(true)
                        .reconfigure(true)
                        .set_ttl(true)
                        .telemetry(true)
                        .build(),
                ),
        )
    }

    async fn telemetry_status(&self, id: &MachineId) -> Result<TelemetryStatus> {
        let reader = crate::telemetry::LocalTelemetryReader::for_machine(checked_name(id)?);
        if !reader.state_dir_exists() {
            // Defined but never booted is "not provisioned"; unknown is
            // "not found". The inspect path already draws that line.
            self.inspect_machine(id).await?;
            return Ok(TelemetryStatus::NotProvisioned);
        }
        reader.status().map_err(telemetry_err)
    }

    async fn telemetry_records(
        &self,
        id: &MachineId,
        request: TelemetryReadRequest,
    ) -> Result<TelemetryReadResponse> {
        let reader = crate::telemetry::LocalTelemetryReader::for_machine(checked_name(id)?);
        if !reader.state_dir_exists() {
            self.inspect_machine(id).await?;
            return Ok(TelemetryReadResponse {
                records: Vec::new(),
                next_cursor: request.cursor(),
                undecodable: 0,
                exhausted: true,
            });
        }
        reader.read(&request).map_err(telemetry_err)
    }

    async fn list_machines(&self, filter: MachineFilter) -> Result<Vec<MachineState>> {
        let registry = load_name_registry()?;

        // Aggregate every backend's live VMs (the host-wide view `mvmctl ls`
        // shows), then fold in this backend's own listing — the in-process mock
        // is excluded from `list_all`, so a single-backend caller (tests, a
        // mock-driven consumer) would otherwise see nothing. Dedup by name.
        let mut infos: Vec<VmInfo> = AnyBackend::list_all();
        for vm in self.backend.list().map_err(backend_err)? {
            if !infos.iter().any(|existing| existing.name == vm.name) {
                infos.push(vm);
            }
        }

        // Fold in registered-but-not-running machines as stopped rows so the
        // registry's TTL/tag metadata is listable; the CLI hides these unless
        // `--all` is asked.
        let listed: std::collections::BTreeSet<&str> =
            infos.iter().map(|i| i.name.as_str()).collect();
        let registry_only: Vec<VmInfo> = registry
            .vms
            .iter()
            .filter(|(name, _)| !listed.contains(name.as_str()))
            .map(|(name, reg)| registered_vm_info(name, reg))
            .collect();
        infos.extend(registry_only);

        let machines = state::observed_states(infos, &registry)?;
        Ok(machines.into_iter().filter(|m| filter.matches(m)).collect())
    }

    async fn inspect_machine(&self, id: &MachineId) -> Result<MachineState> {
        let registry = load_name_registry()?;
        if let Some(info) = self
            .backend
            .list()
            .map_err(backend_err)?
            .into_iter()
            .find(|v| v.id.0 == id.0)
        {
            let reg = registry.lookup(&info.name);
            let mut state = to_state(info, reg);
            // A live machine's grants come from its definition, like a stopped
            // one's. The read is best-effort: a corrupt or missing definition
            // must not take down inspect for a machine the backend still
            // tracks, so the state keeps the (empty) defaults in that case.
            if let Ok(Some(spec)) = crate::inventory::read_persisted_spec(&state.name) {
                state.allow_host = spec.allow_host;
            }
            return Ok(state);
        }
        let spec = crate::inventory::read_persisted_spec(&id.0)?
            .ok_or_else(|| MvmError::NotFound { id: id.0.clone() })?;
        let observed = registry
            .lookup(&spec.name)
            .map(|reg| to_state(registered_vm_info(&spec.name, reg), Some(reg)));
        Ok(crate::inventory::persisted_machine_state(&spec, observed))
    }

    async fn create_machine(&self, spec: MachineSpec) -> Result<MachineState> {
        if !spec.env.is_empty() {
            return Err(MvmError::InvalidSpec {
                reason: "the persisted machine definition carries no environment variables; \
                         refusing to silently drop them (use the CLI run path)"
                    .into(),
            });
        }
        let mut builder = crate::launch::LaunchRequest::builder(
            crate::launch::LifecycleMode::Persistent,
            spec.image,
        )
        .name(spec.name)
        .cpus(spec.cpus)
        .memory_mib(spec.memory_mib);
        // Carried, never dropped — the same reason the env refusal above
        // exists. A permission set the caller believes is in force and is not
        // is worse than none at all, because it is believed. This is also the
        // only way a library caller expresses an egress allow-list.
        if let Some(grants) = spec.grants {
            builder = builder.grants(grants);
        }
        if let Some(path) = spec.assurance_campaign {
            builder = builder.assurance_campaign(path);
        }
        let request = builder.build()?;
        let name = request
            .name
            .as_deref()
            .ok_or_else(|| MvmError::InvalidSpec {
                reason: "persistent machine requires a name".into(),
            })?;
        let lifecycle = machine_lifecycle(name).await?;
        self.create_from_request_in_lifecycle(&request, &lifecycle)
    }

    async fn run_machine(&self, spec: MachineSpec) -> Result<MachineState> {
        // Env vars have no delivery seam on the in-process boot path; refuse
        // rather than silently drop values the caller believes were set.
        if !spec.env.is_empty() {
            return Err(MvmError::InvalidSpec {
                reason: "guest environment variables are not supported by the in-process \
                         local backend (no delivery seam); use the CLI run path"
                    .into(),
            });
        }
        let mut builder = crate::launch::LaunchRequest::builder(
            crate::launch::LifecycleMode::Transient,
            spec.image,
        )
        .name(spec.name)
        .cpus(spec.cpus)
        .memory_mib(spec.memory_mib);
        if let Some(grants) = spec.grants {
            builder = builder.grants(grants);
        }
        if let Some(path) = spec.assurance_campaign {
            builder = builder.assurance_campaign(path);
        }
        let outcome = self.launch(builder.build()?).await?;
        Ok(outcome.machine)
    }

    async fn start_machine(&self, id: &MachineId) -> Result<MachineState> {
        self.start_persistent(&id.0).await
    }

    async fn stop_machine(&self, id: &MachineId) -> Result<()> {
        let lifecycle = machine_lifecycle(&id.0).await?;
        self.stop_machine_in_lifecycle(id, &lifecycle, None)
    }

    async fn pause_machine(&self, id: &MachineId, opts: PauseOpts) -> Result<PauseOutcome> {
        checked_name(id)?;
        let name = &id.0;
        authorize_change(name, Mutation::Pause)?;
        let backend = self.lifecycle_backend_for(name);
        // The same per-machine lock a resume holds: a pause racing a resume
        // would otherwise seal and mark paused a machine the resume then marks
        // resumed, or the reverse.
        let _lifecycle = mvm_runtime::vm::instance_snapshot::lock_resume(name)
            .map_err(|e| backend_err(format!("{e:#}")))?;

        // A sealed snapshot is always encrypted. Its key is admitted before
        // anything else happens, and that same key encrypts the capture, so a
        // pause without usable key material refuses with nothing captured.
        let snapshot_key = if Self::uses_sealed_snapshot(&backend) {
            Some(
                admit_host_snapshot_key()
                    .map_err(|e| backend_err(format!("pausing VM {name:?}: {e}")))?,
            )
        } else {
            None
        };

        // Opt-in warm-base barrier: wait for the workload to signal "primed"
        // before sealing. Fails closed — a timeout propagates so no half-warmed
        // snapshot is sealed. Skipped for the mock (no guest agent to answer).
        if let Some(timeout) = primed_barrier_timeout(&opts, Self::is_mock_backend(&backend)) {
            let source = VsockPrimedSignalSource {
                vm_name: name.clone(),
                poll_interval: std::time::Duration::from_millis(500),
            };
            await_primed_barrier(&source, timeout)
                .map_err(|e| backend_err(format!("primed barrier for VM {name:?}: {e:#}")))?;
        }

        let outcome = if let Some(key) = &snapshot_key {
            let io = self.snapshot_io_for(&backend, name)?;
            let sidecar = pause_and_seal(name, &*io, key)
                .map_err(|e| capture_recovery::resume_after_failed_capture(&*io, name, &e))?;
            write_fc_paused_marker(name)?;
            set_registry_paused(name, true)?;
            PauseOutcome {
                epoch: sidecar.epoch,
                vmstate_len: sidecar.vmstate_len,
                mem_len: sidecar.mem_len,
            }
        } else {
            backend
                .pause(&VmId(name.clone()))
                .map_err(|e| backend_err(format!("pausing VM {name:?}: {e:#}")))?;
            set_registry_paused(name, true)?;
            PauseOutcome::default()
        };
        // Recorded here, like the resume's `WorkloadWake`, so a pause from any
        // surface leaves the same entry.
        mvm_core::audit_emit!(WorkloadSleep, vm: name, "epoch={} vmstate={} mem={}",
            outcome.epoch, outcome.vmstate_len, outcome.mem_len
        );
        Ok(outcome)
    }

    async fn resume_machine(&self, id: &MachineId, opts: ResumeOpts) -> Result<ResumeOutcome> {
        authorize_change(checked_name(id)?, Mutation::Resume)?;
        let _barrier = mvm_core::host_interface::activation_barrier::ActivationBarrier::shared()
            .map_err(backend_err)?;
        crate::policy_profiles::coordinator::recover_workload_ledger().map_err(backend_err)?;
        if cfg!(target_os = "linux") && self.backend.kind() != BackendKind::Mock {
            crate::policy_profiles::coordinator::ensure_if_activated().map_err(backend_err)?;
        }
        let backend = self.lifecycle_backend_for(&id.0);
        // One resume of a machine at a time, held until its guest is admitted
        // or refused: a second resume must not restore over a guest the first
        // is still admitting, or stop the VMM the first is waiting on.
        let _resuming = mvm_runtime::vm::instance_snapshot::lock_resume(&id.0)
            .map_err(|e| backend_err(format!("{e:#}")))?;
        if backend.kind() == BackendKind::Firecracker {
            let _prior_plan =
                crate::policy_profiles::coordinator::restore_plan(&id.0).map_err(backend_err)?;
        }
        // `warm` routes through the backend's live-memory warm-start path (fails
        // closed on a disk-only backend); the default plain path verifies +
        // restores the sealed snapshot and signals the guest.
        let plan = resume::persisted_plan(&id.0)?;
        // From here to the wake record an interrupt is only a request, which
        // this thread observes and settles itself.
        let _owner = cancel::own();
        let outcome = resume::resume_under_ledger(
            &id.0,
            plan.as_ref(),
            |touched| {
                if opts.warm {
                    self.warm_resume(&backend, &id.0, touched)
                } else {
                    self.plain_resume(&backend, &id.0, touched)
                }
            },
            || backend.abort_start(&VmId(id.0.clone())).map(drop),
        )?;
        // Recorded here rather than by each caller, so a resume from any
        // surface leaves the same entry, carrying the reseed outcome.
        let detail = wake_audit_detail(opts.warm, backend.kind().as_str(), &outcome);
        mvm_core::audit_emit!(WorkloadWake, vm: &id.0, "{detail}");
        Ok(outcome)
    }

    async fn set_ttl(&self, id: &MachineId, expires_at: Option<String>) -> Result<()> {
        authorize_change(&id.0, Mutation::Expiry)?;
        let detail = match &expires_at {
            Some(at) => format!("expires_at={at}"),
            None => "expires_at=cleared".to_string(),
        };
        set_machine_expiry(&id.0, expires_at)?;
        mvm_core::audit_emit!(VmTtlSet, vm: &id.0, "{detail}");
        Ok(())
    }

    async fn expire_quarantined_mailbox(&self, id: &MachineId) -> Result<MailboxExpiry> {
        expire_quarantined_mailbox(&id.0)
    }

    async fn remove_machine(&self, id: &MachineId) -> Result<()> {
        // The non-forced flow: a RUNNING persistent machine is refused (the
        // reviewed force flow is `remove_machine_with`); a stopped persistent
        // definition is deleted; a spec-less name gets idempotent transient
        // cleanup. Removing an absent machine is `Ok` (trait contract).
        self.remove_machine_with(id, crate::launch::RemoveOptions::default())
            .await
    }

    async fn machine_logs(&self, id: &MachineId, opts: LogOpts) -> Result<Vec<u8>> {
        let name = checked_name(id)?;
        let lines = opts.tail_lines.unwrap_or(200);
        let text = self
            .backend
            .logs(&VmId(name.to_owned()), lines, false)
            .map_err(backend_err)?;
        Ok(text.into_bytes())
    }

    async fn exec_machine(&self, _id: &MachineId, _command: Vec<String>) -> Result<ExecResult> {
        // The backend dispatch (`AnyBackend`) exposes no exec seam; in-guest exec
        // goes through the agent RPC path, which is not wired here.
        Err(MvmError::Backend {
            reason: "local exec requires the guest-agent exec seam (not wired)".into(),
        })
    }

    async fn reconfigure_machine(
        &self,
        id: &MachineId,
        cfg: mvm_core::client::dto::ReconfigureRequest,
    ) -> Result<MachineState> {
        use mvm_runtime::machine::persist as mp;

        // Claim-10: this backend's in-process boot does not enforce network
        // policy, so a net/allow_host change would persist-but-not-enforce.
        // Refuse rather than silently fail open.
        if cfg.net.is_some() || cfg.allow_host.is_some() {
            return Err(MvmError::InvalidSpec {
                reason: "changing network policy (net/allow_host) via reconfigure is not \
                         supported on the in-process local backend (its boot path does not \
                         enforce egress policy); use the CLI verb or the gateway backend"
                    .into(),
            });
        }

        // A microVM with 0 vCPUs is invalid; the CLI create path already
        // rejects it — don't apply/persist/relaunch a 0-cpu spec here either.
        if cfg.cpus == Some(0) {
            return Err(MvmError::InvalidSpec {
                reason: "cpus must be >= 1".into(),
            });
        }

        let existing = mp::load_machine_spec(&id.0).map_err(backend_err)?;

        let patch = mp::ReconfigurePatch {
            net: None,
            allow_host: None,
            cpus: cfg.cpus,
            memory: cfg.memory_mib.map(|m| format!("{m}M")),
            mem_initial: None,
        };
        let desired = mp::apply_patch(existing.clone(), &patch);

        mp::validate_machine_memory(&desired.memory, desired.mem_initial.as_deref())
            .map_err(backend_err)?;

        let changed = mp::machine_config_diff(&existing, &desired);
        if changed.is_empty() {
            // Report the machine's actual status rather than assuming
            // Stopped — a no-op reconfigure on a running machine should
            // still say Running.
            let status = match self.backend.status(&VmId(id.0.clone())) {
                Ok(s) => map_status(&s),
                Err(_) => MachineStatus::Stopped,
            };
            return Ok(MachineState {
                id: id.clone(),
                name: existing.name,
                status,
                ..Default::default()
            });
        }

        mp::overwrite_machine_spec(&desired).map_err(backend_err)?;

        // Relaunch if running: stop then in-process admitted boot with the new resources.
        let vid = VmId(id.0.clone());
        let was_running = matches!(self.backend.status(&vid), Ok(VmStatus::Running));
        if was_running {
            // Released before the start below, which takes it again.
            {
                let lifecycle = machine_lifecycle(&id.0).await?;
                self.stop_for_recreate(&id.0, &lifecycle)?;
            }
            // Relaunch the persisted definition through the persistent start
            // path — the same admitted boot every lifecycle verb uses.
            return self.start_persistent(&desired.name).await;
        }

        Ok(MachineState {
            id: id.clone(),
            name: desired.name,
            status: MachineStatus::Stopped,
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "test-support")]
    use mvm_core::util::test_env::TestEnv;

    #[cfg(feature = "test-support")]
    use mvm_core::util::cancel;
    use mvm_runtime::vm::instance_snapshot::ReseedShortfall;

    /// Point `MVM_HOME` at `home` and select the published guest runtime, the
    /// default a released `mvmctl` and its host library launch under.
    fn published_runtime_home(home: &Path) -> mvm_core::util::test_env::TestEnv {
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(home);
        env.remove(crate::launch::runtime_overlay::RUNTIME_OVERLAY_ACQUIRE_MODE_ENV);
        env
    }

    /// A minimal unpacked image tree.
    fn unpacked_tree(home: &Path) -> PathBuf {
        let tree = home.join("unpacked");
        std::fs::create_dir_all(tree.join("etc")).unwrap();
        std::fs::write(tree.join("etc/hostname"), b"image\n").unwrap();
        tree
    }

    /// The host library injects the guest runtime the CLI's preparation
    /// installed, from the OCI cache the CLI reads it from. Looking one
    /// level up finds nothing, since nothing installs one there, and would refuse every image a release
    /// `mvmctl` could boot with "legacy rootfs guest-runtime injection is
    /// unavailable".
    #[test]
    fn a_library_launch_injects_the_guest_runtime_the_cli_prepared() {
        let home = tempfile::tempdir().unwrap();
        let _env = published_runtime_home(home.path());
        let layout = mvm_build::guest_agent_build::GuestAgentLayout::under(
            &mvm_core::config::oci_cache_dir(),
            env!("CARGO_PKG_VERSION"),
            mvm_core::arch::GuestArch::host(),
        );
        std::fs::create_dir_all(&layout.dir).unwrap();
        for bin in [
            &layout.agent,
            &layout.netinit,
            &layout.egress_client,
            &layout.entrypoint_runner,
        ] {
            std::fs::write(bin, b"\x7fELF-stub").unwrap();
        }

        let rootfs = materialize_from_dir(
            &unpacked_tree(home.path()),
            "lib-run",
            UnpackedLayers::default(),
        )
        .expect("the prepared guest runtime is injected");

        assert!(rootfs.is_file(), "{} was not written", rootfs.display());
        assert!(rootfs.starts_with(home.path()));
    }

    /// Without a prepared runtime the library refuses at the CLI's boundary,
    /// naming the verb that prepares one, rather than at the legacy fallback.
    #[test]
    fn a_library_launch_without_a_prepared_runtime_names_the_preparation_verb() {
        let home = tempfile::tempdir().unwrap();
        let _env = published_runtime_home(home.path());

        let err = materialize_from_dir(
            &unpacked_tree(home.path()),
            "lib-run",
            UnpackedLayers::default(),
        )
        .expect_err("no guest runtime is prepared");

        let message = err.to_string();
        assert!(
            message.contains("guest runtime is not prepared; run `mvmctl bootstrap` first"),
            "{message}"
        );
        assert!(!message.contains("legacy rootfs"), "{message}");
    }

    /// How a fake resumed guest answers the post-restore signal.
    #[derive(Clone, Copy)]
    enum Guest {
        /// The agent never becomes reachable (stopped, wedged, or slow).
        Unreachable,
        /// The signal is sent and the RPC fails.
        RpcFails,
        /// The guest answers but does not acknowledge the restore.
        NoAck,
        /// The guest acknowledges but did not resync its wall clock.
        ClockNotResynced,
        /// The guest acknowledges and reports it did not reseed.
        NotReseeded(ReseedShortfall),
        /// The guest acknowledges and reseeded.
        Reseeded,
        /// The exchange hangs well past any admission budget.
        Hangs,
    }

    impl PostRestoreSignal for Guest {
        fn probe_ready(&self, _: &str) -> bool {
            !matches!(self, Guest::Unreachable)
        }

        fn post_restore(&self, _: &str) -> anyhow::Result<PostRestoreOutcome> {
            let replied = |acknowledged, clock_resynced, reseeded, reseed_shortfall| {
                Ok(PostRestoreOutcome {
                    acknowledged,
                    detail: Some("from the fake guest".to_string()),
                    reseeded,
                    clock_resynced,
                    reseed_shortfall,
                    seccomp_tier: None,
                    volumes_mounted: None,
                })
            };
            match *self {
                Guest::Unreachable => unreachable!("never probed ready"),
                Guest::RpcFails => anyhow::bail!("vsock connection reset"),
                Guest::NoAck => replied(false, true, false, None),
                Guest::ClockNotResynced => replied(true, false, true, None),
                Guest::NotReseeded(shortfall) => replied(true, true, false, Some(shortfall)),
                Guest::Reseeded => replied(true, true, true, None),
                Guest::Hangs => {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    replied(true, true, true, None)
                }
            }
        }
    }

    const QUICK: AdmissionTimeouts = AdmissionTimeouts {
        ready: std::time::Duration::from_millis(20),
        reply: std::time::Duration::from_millis(200),
    };

    fn verdict(guest: Guest) -> std::result::Result<String, String> {
        resume_reseed_verdict(signal_within("vm-a", guest, QUICK))
    }

    /// A guest whose exchange never finishes is refused at the admission
    /// deadline, not after the transport's own timeouts.
    #[test]
    fn a_guest_that_does_not_answer_is_refused_at_the_deadline() {
        let started = std::time::Instant::now();
        let why = verdict(Guest::Hangs).expect_err("refused");
        assert!(why.contains("did not answer"), "{why}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(4),
            "refused after {:?}, not at the deadline",
            started.elapsed()
        );
    }

    #[test]
    fn the_production_admission_deadline_is_the_documented_fifteen_seconds() {
        assert_eq!(
            RESUME_ADMISSION.deadline(),
            std::time::Duration::from_secs(15)
        );
    }

    /// Every way a resumed guest can fail to confirm a reseed is a refusal,
    /// not only a reported shortfall: a stalled agent, a failed RPC, an
    /// unacknowledged signal and an unsynced clock included.
    #[test]
    fn every_unconfirmed_reseed_is_refused() {
        for (guest, expect) in [
            (Guest::Unreachable, "did not become reachable"),
            (Guest::RpcFails, "vsock connection reset"),
            (Guest::NoAck, "did not acknowledge"),
            (Guest::ClockNotResynced, "wall clock"),
            (
                Guest::NotReseeded(ReseedShortfall::HelperMissing),
                "rebuild the image",
            ),
            (
                Guest::NotReseeded(ReseedShortfall::Failed),
                "retry the restore",
            ),
        ] {
            let why = verdict(guest).expect_err("refused");
            assert!(why.contains(expect), "{why}");
        }
    }

    /// A reported shortfall is refused with the fork path's own words.
    #[test]
    fn a_reported_shortfall_uses_the_fork_paths_guidance() {
        let why = verdict(Guest::NotReseeded(ReseedShortfall::HelperMissing)).unwrap_err();
        assert_eq!(
            why,
            describe_missing_reseed(
                Some(ReseedShortfall::HelperMissing),
                Some("from the fake guest")
            )
        );
    }

    #[test]
    fn a_confirmed_reseed_is_admitted() {
        assert_eq!(verdict(Guest::Reseeded).as_deref(), Ok("VMGenID rotated"));
    }

    #[test]
    fn a_warm_resume_without_a_rotation_is_refused() {
        use mvm_core::vm_backend::ReseedStatus;
        for admitted in [ReseedStatus::Rotated, ReseedStatus::NotApplicable] {
            assert!(warm_resume_reseed_verdict(admitted).is_ok());
        }
        for refused in [ReseedStatus::NotRotated, ReseedStatus::Undelivered] {
            let why = warm_resume_reseed_verdict(refused).unwrap_err();
            assert!(why.contains("did not reseed"), "{why}");
        }
    }

    #[test]
    fn the_wake_entry_carries_the_reseed_outcome() {
        let plain = ResumeOutcome {
            epoch: 3,
            vmstate_len: 12,
            mem_len: 8,
            reseed: Some("VMGenID rotated".to_string()),
        };
        assert_eq!(
            wake_audit_detail(false, "firecracker", &plain),
            "epoch=3 vmstate=12 mem=8 VMGenID rotated"
        );
        let warm = ResumeOutcome {
            reseed: Some("VMGenID rotated".to_string()),
            ..Default::default()
        };
        assert_eq!(
            wake_audit_detail(true, "hvf", &warm),
            "warm_start backend=hvf VMGenID rotated"
        );
        assert!(
            wake_audit_detail(false, "firecracker", &ResumeOutcome::default())
                .ends_with("no reseed requested")
        );
    }

    /// The side effects of a refusal, against an isolated `MVM_HOME`: the VMM
    /// is stopped, the machine is paused in the registry rather than resumed,
    /// and the refusal is audited under its own kind.
    #[cfg(feature = "test-support")]
    fn refusal_side_effects(guest: Guest) -> (bool, String, String) {
        let data = IsolatedDataDir::new();
        let registry_path = mvm_runtime::vm::name_registry::registry_path();
        let mut registry = VmNameRegistry::default();
        registry
            .register(mvm_runtime::vm::name_registry::RegisterParams::minimal(
                "vm-a",
                "/vms/vm-a",
                "default",
            ))
            .expect("register");
        registry.save(&registry_path).expect("save registry");

        let stopped = std::cell::Cell::new(false);
        let refusal = admit_resumed_guest(
            "vm-a",
            guest,
            QUICK,
            || Ok(()),
            || {
                stopped.set(true);
                Ok(())
            },
        )
        .expect_err("refused")
        .to_string();

        let paused = VmNameRegistry::load(&registry_path)
            .expect("registry")
            .lookup("vm-a")
            .map(|record| record.paused)
            .unwrap_or(false);
        assert!(paused, "a refused machine is paused, not resumed");
        let log = std::fs::read_to_string(mvm_core::policy::audit::default_audit_log())
            .unwrap_or_default();
        drop(data);
        (stopped.get(), refusal, log)
    }

    #[test]
    #[cfg(feature = "test-support")]
    fn a_refused_resume_stops_the_vmm_pauses_the_machine_and_is_audited() {
        for guest in [
            Guest::Unreachable,
            Guest::RpcFails,
            Guest::NoAck,
            Guest::ClockNotResynced,
            Guest::NotReseeded(ReseedShortfall::Failed),
            Guest::Hangs,
        ] {
            let (stopped, refusal, log) = refusal_side_effects(guest);
            assert!(stopped, "the VMM must not keep running: {refusal}");
            assert!(refusal.contains("its VMM was stopped"), "{refusal}");
            assert!(refusal.contains("sealed snapshot is kept"), "{refusal}");
            assert!(log.contains("\"resume_refused\""), "{log}");
            assert!(!log.contains("\"vm_stop\""), "not an ordinary stop: {log}");
        }
    }

    /// Registers `name` in the isolated registry, unpaused.
    #[cfg(feature = "test-support")]
    fn register(name: &str) -> std::path::PathBuf {
        let registry_path = mvm_runtime::vm::name_registry::registry_path();
        let mut registry = VmNameRegistry::load(&registry_path).expect("registry");
        registry
            .register(mvm_runtime::vm::name_registry::RegisterParams::minimal(
                name,
                &format!("/vms/{name}"),
                "default",
            ))
            .expect("register");
        registry.save(&registry_path).expect("save registry");
        registry_path
    }

    #[cfg(feature = "test-support")]
    fn is_paused(registry_path: &std::path::Path, name: &str) -> bool {
        VmNameRegistry::load(registry_path)
            .expect("registry")
            .lookup(name)
            .is_some_and(|record| record.paused)
    }

    #[cfg(feature = "test-support")]
    fn audit_log() -> String {
        std::fs::read_to_string(mvm_core::policy::audit::default_audit_log()).unwrap_or_default()
    }

    /// Where a test delivers the interrupt in a sealed resume.
    #[cfg(feature = "test-support")]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum CancelAt {
        BeforeRestore,
        LoadPaused,
        RuntimeArtifacts,
        DeviceModel,
        Resume,
        ProbeReady,
        PostRestore,
    }

    /// A snapshot IO and guest that interrupt the resume at one point.
    #[cfg(feature = "test-support")]
    struct Interrupting {
        inner: CannedIO,
        at: CancelAt,
        cancel: Box<dyn Fn(i32) + Send>,
        teardown_fails: bool,
    }

    #[cfg(feature = "test-support")]
    impl Interrupting {
        fn reach(&self, here: CancelAt) {
            if self.at == here {
                (self.cancel)(libc::SIGINT);
            }
        }
    }

    #[cfg(feature = "test-support")]
    impl SnapshotIO for Interrupting {
        fn create_snapshot(&self, dir: &Path) -> anyhow::Result<()> {
            self.inner.create_snapshot(dir)
        }
        fn runtime_artifacts(
            &self,
        ) -> anyhow::Result<mvm_vmm::runtime_artifacts::RuntimeArtifacts> {
            self.reach(CancelAt::RuntimeArtifacts);
            self.inner.runtime_artifacts()
        }
        fn load_snapshot_paused(&self, dir: &Path) -> anyhow::Result<()> {
            self.reach(CancelAt::LoadPaused);
            self.inner.load_snapshot_paused(dir)
        }
        fn load_snapshot_for_fork_paused(&self, dir: &Path) -> anyhow::Result<()> {
            self.inner.load_snapshot_for_fork_paused(dir)
        }
        fn restored_network_interface_count(&self) -> anyhow::Result<usize> {
            self.reach(CancelAt::DeviceModel);
            self.inner.restored_network_interface_count()
        }
        fn resume(&self) -> anyhow::Result<()> {
            self.reach(CancelAt::Resume);
            self.inner.resume()
        }
        fn teardown_paused(&self) -> anyhow::Result<()> {
            self.inner.teardown_paused()?;
            anyhow::ensure!(!self.teardown_fails, "still running");
            Ok(())
        }
    }

    /// A guest that reseeds, interrupting the resume while it is asked.
    #[cfg(feature = "test-support")]
    struct InterruptingGuest {
        at: CancelAt,
        cancel: Box<dyn Fn(i32) + Send + Sync>,
    }

    #[cfg(feature = "test-support")]
    impl PostRestoreSignal for InterruptingGuest {
        fn probe_ready(&self, _: &str) -> bool {
            if self.at == CancelAt::ProbeReady {
                (self.cancel)(libc::SIGINT);
                return false;
            }
            true
        }
        fn post_restore(&self, _: &str) -> anyhow::Result<PostRestoreOutcome> {
            if self.at == CancelAt::PostRestore {
                (self.cancel)(libc::SIGINT);
            }
            Guest::Reseeded.post_restore("")
        }
    }

    /// Resume a freshly sealed machine `name`, interrupted at `at`.
    #[cfg(feature = "test-support")]
    fn interrupted_at(
        name: &str,
        at: CancelAt,
        teardown_fails: bool,
    ) -> (Result<String>, Vec<&'static str>) {
        let canned = CannedIO::new(b"vmstate".to_vec(), b"mem".to_vec());
        sealed_with_egress(name, &canned);
        let sealed_calls = canned.calls().len();
        let _owner = cancel::own();
        let io = Interrupting {
            inner: canned,
            at,
            cancel: Box::new(cancel::requester()),
            teardown_fails,
        };
        let on_guest = std::sync::Mutex::new(cancel::requester());
        let guest = InterruptingGuest {
            at,
            cancel: Box::new(move |signal| (on_guest.lock().unwrap())(signal)),
        };
        if at == CancelAt::BeforeRestore {
            cancel::requester()(libc::SIGTERM);
        }
        let result =
            resume_sealed(name, &io, guest, QUICK, &Default::default()).map(|(_, reseed)| reseed);
        (result, io.inner.calls()[sealed_calls..].to_vec())
    }

    /// An interrupt at any stage before the admission is observed by the
    /// resume itself, which starts nothing more, undoes what it started and
    /// records the refusal.
    #[test]
    #[cfg(feature = "test-support")]
    fn an_interrupted_resume_tears_itself_down_at_every_stage() {
        use CancelAt::*;
        let _data = IsolatedDataDir::new();
        let cases: [(CancelAt, &[&str]); 7] = [
            (BeforeRestore, &[]),
            (
                LoadPaused,
                &[
                    "load_paused",
                    "restored_device_model",
                    "teardown_paused",
                    "teardown_paused",
                ],
            ),
            (
                RuntimeArtifacts,
                &[
                    "load_paused",
                    "restored_device_model",
                    "teardown_paused",
                    "teardown_paused",
                ],
            ),
            (
                DeviceModel,
                &[
                    "load_paused",
                    "restored_device_model",
                    "teardown_paused",
                    "teardown_paused",
                ],
            ),
            (
                Resume,
                &[
                    "load_paused",
                    "restored_device_model",
                    "resume",
                    "teardown_paused",
                ],
            ),
            (
                ProbeReady,
                &[
                    "load_paused",
                    "restored_device_model",
                    "resume",
                    "teardown_paused",
                ],
            ),
            (
                PostRestore,
                &[
                    "load_paused",
                    "restored_device_model",
                    "resume",
                    "teardown_paused",
                ],
            ),
        ];
        for (at, calls) in cases {
            let name = format!("vm-{at:?}").to_lowercase();
            let (result, seen) = interrupted_at(&name, at, false);
            let refusal = result
                .expect_err("an interrupted resume admits nothing")
                .to_string();
            assert_eq!(seen, calls, "{at:?}");
            assert!(refusal.contains("interrupted"), "{at:?}: {refusal}");
            assert_eq!(
                refusal.contains("its VMM was stopped"),
                at != BeforeRestore,
                "{at:?}: {refusal}"
            );
            assert_eq!(
                refusal.contains("the paused VMM was not touched"),
                at == BeforeRestore,
                "{at:?}: {refusal}"
            );
            let state_dir = vm_state_dir(&name);
            assert!(!state_dir.join("fc.admitted").exists(), "{at:?}");
            assert!(
                is_paused(&mvm_runtime::vm::name_registry::registry_path(), &name),
                "{at:?}"
            );
            let log = audit_log();
            assert!(
                log.lines()
                    .any(|line| line.contains("resume_refused") && line.contains(&name)),
                "{at:?}: {log}"
            );
        }
    }

    /// Channels held for a resume that is refused before anything loads go back.
    #[test]
    #[cfg(feature = "test-support")]
    fn a_resume_stopped_before_any_load_gives_its_channels_back() {
        let _data = IsolatedDataDir::new();
        for (name, interrupt) in [("vm-held-cut", true), ("vm-held-refused", false)] {
            // A large memory image keeps the verification after the hold busy
            // long enough for the interrupt to land inside it.
            let canned = CannedIO::new(b"vmstate".to_vec(), vec![7u8; 48 << 20]);
            let link = sealed_with_egress(name, &canned);
            let held = PathBuf::from(format!("{}.held", link.display()));
            let _owner = cancel::own();
            let interrupter = interrupt.then(|| {
                let request = cancel::requester();
                let held = held.clone();
                std::thread::spawn(move || {
                    // As soon as the channels are held, before any load.
                    while !held.is_symlink() {
                        std::thread::yield_now();
                    }
                    request(libc::SIGINT);
                })
            });
            if !interrupt {
                // The sealed snapshot is gone: refused before the load.
                std::fs::remove_dir_all(mvm_runtime::vm::instance_snapshot::snapshot_dir(name))
                    .unwrap();
            }
            resume_sealed(name, &canned, Guest::Reseeded, QUICK, &Default::default())
                .expect_err(name);
            if let Some(interrupter) = interrupter {
                interrupter.join().unwrap();
            }
            assert!(!canned.calls().contains(&"load_paused"), "{name}");
            assert!(link.is_symlink(), "{name}: the dial link is back");
            assert!(!held.exists(), "{name}: nothing is left held");
        }
    }

    /// A cancellation inside a load marker is still a cancellation.
    #[test]
    fn a_cancellation_inside_a_load_marker_is_still_one() {
        let error = anyhow::Error::new(LoadBegan::new(anyhow::Error::new(cancel::Cancelled {
            signal: 2,
        })));
        assert!(is_cancelled(&error));
        assert!(!is_cancelled(&anyhow::Error::new(LoadBegan::new(
            anyhow::anyhow!("x")
        ))));
    }

    #[test]
    #[cfg(feature = "test-support")]
    fn an_interrupted_resume_never_claims_a_stop_it_cannot_confirm() {
        let _data = IsolatedDataDir::new();
        let (result, _) = interrupted_at("vm-unconfirmed", CancelAt::PostRestore, true);
        let refusal = result.expect_err("refused").to_string();
        assert!(
            refusal.contains("stopping its VMM also failed"),
            "{refusal}"
        );
        assert!(!refusal.contains("its VMM was stopped"), "{refusal}");
    }

    /// A guest whose agent answers only after the resume gave up on it,
    /// counting what is still sent to it.
    #[cfg(feature = "test-support")]
    struct SlowGuest {
        interrupt: std::sync::Mutex<Box<dyn Fn(i32) + Send>>,
        probes: std::sync::atomic::AtomicUsize,
        sent: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    #[cfg(feature = "test-support")]
    impl PostRestoreSignal for SlowGuest {
        fn probe_ready(&self, _: &str) -> bool {
            if self
                .probes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                == 0
            {
                (self.interrupt.lock().unwrap())(libc::SIGINT);
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
            true
        }
        fn post_restore(&self, _: &str) -> anyhow::Result<PostRestoreOutcome> {
            self.sent.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Guest::Reseeded.post_restore("")
        }
    }

    /// The exchange runs on its own thread, which has to see the interrupt
    /// too, or it sends to a guest the resume has already given up on.
    #[test]
    #[cfg(feature = "test-support")]
    fn an_abandoned_exchange_sends_nothing_after_an_interrupt() {
        let _owner = cancel::own();
        let sent = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let guest = SlowGuest {
            interrupt: std::sync::Mutex::new(Box::new(cancel::requester())),
            probes: Default::default(),
            sent: std::sync::Arc::clone(&sent),
        };
        let timeouts = AdmissionTimeouts {
            ready: std::time::Duration::from_secs(2),
            reply: std::time::Duration::from_secs(2),
        };
        signal_within("vm-a", guest, timeouts).expect_err("interrupted");
        std::thread::sleep(std::time::Duration::from_millis(600));
        assert_eq!(sent.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A load that fails for its own reason while an interrupt arrives, with
    /// the paused marker still naming a live process and a stop that fails.
    #[cfg(feature = "test-support")]
    struct FailingLoad(CannedIO, Box<dyn Fn(i32) + Send>);

    #[cfg(feature = "test-support")]
    impl SnapshotIO for FailingLoad {
        fn create_snapshot(&self, dir: &Path) -> anyhow::Result<()> {
            self.0.create_snapshot(dir)
        }
        fn load_snapshot_paused(&self, _: &Path) -> anyhow::Result<()> {
            (self.1)(libc::SIGINT);
            anyhow::bail!("stopping paused Firecracker before snapshot restore: refused")
        }
        fn load_snapshot_for_fork_paused(&self, dir: &Path) -> anyhow::Result<()> {
            self.0.load_snapshot_for_fork_paused(dir)
        }
        fn restored_network_interface_count(&self) -> anyhow::Result<usize> {
            self.0.restored_network_interface_count()
        }
        fn resume(&self) -> anyhow::Result<()> {
            self.0.resume()
        }
        fn teardown_paused(&self) -> anyhow::Result<()> {
            anyhow::bail!("the old writer is still running")
        }
    }

    /// Once the load began, the paused VMM may have been acted on: the refusal
    /// says what the stop could confirm and keeps the restore's own error.
    #[test]
    #[cfg(feature = "test-support")]
    fn an_interrupt_keeps_the_restore_error_and_claims_nothing_untouched() {
        let _data = IsolatedDataDir::new();
        let canned = CannedIO::new(b"vmstate".to_vec(), b"mem".to_vec());
        sealed_with_egress("vm-halfway", &canned);
        mvm_runtime::vm::admission::record_paused(&vm_state_dir("vm-halfway")).unwrap();
        let _owner = cancel::own();
        let io = FailingLoad(canned, Box::new(cancel::requester()));
        let refusal = resume_sealed(
            "vm-halfway",
            &io,
            Guest::Reseeded,
            QUICK,
            &Default::default(),
        )
        .expect_err("refused")
        .to_string();
        assert!(!refusal.contains("not touched"), "{refusal}");
        assert!(
            refusal.contains("stopping its VMM also failed"),
            "{refusal}"
        );
        assert!(
            refusal.contains("before snapshot restore: refused"),
            "{refusal}"
        );
    }

    /// A resume already interrupted when it reaches the ledger starts nothing.
    #[test]
    #[cfg(feature = "test-support")]
    fn a_resume_interrupted_before_it_starts_runs_nothing() {
        let _data = IsolatedDataDir::new();
        let _owner = cancel::own();
        cancel::requester()(libc::SIGINT);
        let error = resume::resume_under_ledger(
            "vm-early",
            None,
            |_| panic!("nothing starts"),
            || panic!("nothing to stop"),
        )
        .expect_err("interrupted");
        assert!(error.to_string().contains("before it started"), "{error}");
        assert!(audit_log().contains("before it started"));
    }

    /// Once the admission is recorded the resume no longer asks, so every
    /// record of the running guest is completed.
    #[test]
    #[cfg(feature = "test-support")]
    fn an_interrupt_after_the_admission_leaves_every_record_complete() {
        let _data = IsolatedDataDir::new();
        register("vm-late");
        let _owner = cancel::own();
        let interrupt = cancel::requester();
        let stopped = std::cell::Cell::new(false);
        admit_resumed_guest(
            "vm-late",
            Guest::Reseeded,
            QUICK,
            || {
                interrupt(libc::SIGINT);
                Ok(())
            },
            || {
                stopped.set(true);
                Ok(())
            },
        )
        .expect("the committed admission stands");
        assert!(!stopped.get());
        assert!(!audit_log().contains("\"resume_refused\""));
    }

    /// A guest that reseeded but whose admission could not be recorded is
    /// refused, and the reason says so rather than blaming the guest.
    #[test]
    #[cfg(feature = "test-support")]
    fn an_admission_that_cannot_be_recorded_is_refused_for_that_reason() {
        let _data = IsolatedDataDir::new();
        register("vm-rec");
        let refusal = admit_resumed_guest(
            "vm-rec",
            Guest::Reseeded,
            QUICK,
            || anyhow::bail!("no space left on device"),
            || Ok(()),
        )
        .expect_err("refused")
        .to_string();
        assert!(refusal.contains("could not be recorded"), "{refusal}");
        assert!(refusal.contains("no space left"), "{refusal}");
    }

    /// A sealed resume restores only a machine the registry records as
    /// paused, and refuses before it loads anything otherwise.
    #[test]
    #[cfg(feature = "test-support")]
    fn a_sealed_resume_refuses_a_machine_that_is_not_paused() {
        let _data = IsolatedDataDir::new();
        let canned = CannedIO::new(b"vmstate".to_vec(), b"mem".to_vec());
        mvm_runtime::vm::instance_snapshot::pause_and_seal("vm-run", &canned, &test_snapshot_key())
            .expect("sealed");
        let before = canned.calls().len();

        let unregistered = resume_sealed(
            "vm-run",
            &canned,
            Guest::Reseeded,
            QUICK,
            &Default::default(),
        )
        .expect_err("no record")
        .to_string();
        assert!(
            unregistered.contains("no registry record"),
            "{unregistered}"
        );

        register("vm-run");
        let running = resume_sealed(
            "vm-run",
            &canned,
            Guest::Reseeded,
            QUICK,
            &Default::default(),
        )
        .expect_err("not paused")
        .to_string();
        assert!(running.contains("is not paused"), "{running}");
        assert_eq!(canned.calls().len(), before, "nothing was loaded");
    }

    /// A pause waits for a resume of the same machine to finish.
    #[test]
    #[cfg(feature = "test-support")]
    fn a_pause_waits_for_a_resume_in_progress() {
        let _data = IsolatedDataDir::new();
        std::fs::create_dir_all(mvm_runtime::MockBackend::vm_dir("vm-race")).unwrap();
        let resuming = mvm_runtime::vm::instance_snapshot::lock_resume("vm-race").expect("lock");
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished = std::sync::Arc::clone(&done);
        let pause = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let result = runtime.block_on(
                LocalBackend::with_hypervisor("mock")
                    .pause_machine(&MachineId("vm-race".into()), PauseOpts::default()),
            );
            finished.store(true, std::sync::atomic::Ordering::SeqCst);
            result
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            !done.load(std::sync::atomic::Ordering::SeqCst),
            "the pause must wait while a resume holds the machine"
        );
        drop(resuming);
        pause
            .join()
            .unwrap()
            .expect("the pause completes once the resume is done");
    }

    /// A sealed resume records the admission next to `fc.pid` and marks the
    /// machine resumed, registering nothing for a signal handler to run.
    #[test]
    #[cfg(feature = "test-support")]
    fn a_sealed_resume_records_its_admission() {
        let _data = IsolatedDataDir::new();
        let canned = CannedIO::new(b"vmstate".to_vec(), b"mem".to_vec());
        sealed_with_egress("vm-seal", &canned);
        let (_, reseed) = resume_sealed(
            "vm-seal",
            &canned,
            Guest::Reseeded,
            QUICK,
            &Default::default(),
        )
        .expect("admitted");
        assert_eq!(reseed, "VMGenID rotated");
        assert!(vm_state_dir("vm-seal").join("fc.admitted").exists());
        assert!(!is_paused(
            &mvm_runtime::vm::name_registry::registry_path(),
            "vm-seal"
        ));
    }

    /// A guest that records whether its egress endpoint could be dialled
    /// while it was still being asked to reseed.
    #[cfg(feature = "test-support")]
    struct EgressObservingGuest {
        link: PathBuf,
        answer: Guest,
        dialable: std::sync::Arc<std::sync::Mutex<Option<bool>>>,
    }

    #[cfg(feature = "test-support")]
    impl PostRestoreSignal for EgressObservingGuest {
        fn probe_ready(&self, _: &str) -> bool {
            true
        }
        fn post_restore(&self, _: &str) -> anyhow::Result<PostRestoreOutcome> {
            *self.dialable.lock().unwrap() = Some(self.link.is_symlink());
            self.answer.post_restore("")
        }
    }

    /// A sealed, paused Firecracker-shaped machine whose guest can dial its
    /// egress endpoint, and the link it dials through.
    #[cfg(feature = "test-support")]
    fn sealed_with_egress(name: &str, io: &CannedIO) -> PathBuf {
        register(name);
        mvm_runtime::vm::instance_snapshot::pause_and_seal(name, io, &test_snapshot_key())
            .expect("sealed");
        let state_dir = vm_state_dir(name);
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(state_dir.join("fc.pid"), std::process::id().to_string()).unwrap();
        set_registry_paused(name, true).unwrap();
        let link = PathBuf::from(format!(
            "{}_{}",
            mvm_runtime::microvm::firecracker_vsock_uds_path(&state_dir.to_string_lossy()),
            mvm_agentd::vsock::EGRESS_PORT
        ));
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("/run/egress.sock", &link).unwrap();
        link
    }

    #[test]
    #[cfg(feature = "test-support")]
    fn a_sealed_resume_gives_back_egress_only_after_the_reseed_is_confirmed() {
        let _data = IsolatedDataDir::new();
        for (name, answer, admitted) in [
            ("vm-egress-ok", Guest::Reseeded, true),
            ("vm-egress-no", Guest::NoAck, false),
        ] {
            let canned = CannedIO::new(b"vmstate".to_vec(), b"mem".to_vec());
            let link = sealed_with_egress(name, &canned);
            let dialable = std::sync::Arc::new(std::sync::Mutex::new(None));
            let guest = EgressObservingGuest {
                link: link.clone(),
                answer,
                dialable: std::sync::Arc::clone(&dialable),
            };
            let result = resume_sealed(name, &canned, guest, QUICK, &Default::default());
            assert_eq!(result.is_ok(), admitted, "{name}");
            assert_eq!(
                *dialable.lock().unwrap(),
                Some(false),
                "{name}: no egress while unadmitted"
            );
            assert_eq!(link.is_symlink(), admitted, "{name}");
        }
    }

    /// The broker, and any other channel the guest dials, is a way to cause
    /// effects too.
    #[test]
    #[cfg(feature = "test-support")]
    fn a_sealed_resume_holds_every_channel_the_guest_dials() {
        let _data = IsolatedDataDir::new();
        let canned = CannedIO::new(b"vmstate".to_vec(), b"mem".to_vec());
        let egress = sealed_with_egress("vm-broker", &canned);
        let broker = PathBuf::from(egress.to_str().unwrap().replace(
            &format!("_{}", mvm_agentd::vsock::EGRESS_PORT),
            &format!("_{}", mvm_agentd::vsock::BROKER_PORT),
        ));
        std::os::unix::fs::symlink("/run/broker.sock", &broker).unwrap();
        let dialable = std::sync::Arc::new(std::sync::Mutex::new(None));
        let guest = EgressObservingGuest {
            link: broker.clone(),
            answer: Guest::Reseeded,
            dialable: std::sync::Arc::clone(&dialable),
        };
        resume_sealed("vm-broker", &canned, guest, QUICK, &Default::default()).expect("admitted");
        assert_eq!(*dialable.lock().unwrap(), Some(false));
        assert!(
            broker.is_symlink() && egress.is_symlink(),
            "both given back"
        );
    }

    /// Answers as a reseeded guest after putting a directory where the held
    /// route has to go back.
    #[cfg(feature = "test-support")]
    struct ObstructingGuest(PathBuf);

    #[cfg(feature = "test-support")]
    impl PostRestoreSignal for ObstructingGuest {
        fn probe_ready(&self, _: &str) -> bool {
            true
        }
        fn post_restore(&self, _: &str) -> anyhow::Result<PostRestoreOutcome> {
            std::fs::create_dir_all(self.0.join("occupied"))?;
            Guest::Reseeded.post_restore("")
        }
    }

    #[test]
    #[cfg(feature = "test-support")]
    fn a_resume_whose_routes_cannot_be_given_back_leaves_no_admission() {
        let _data = IsolatedDataDir::new();
        let canned = CannedIO::new(b"vmstate".to_vec(), b"mem".to_vec());
        let link = sealed_with_egress("vm-stuck-release", &canned);
        resume_sealed(
            "vm-stuck-release",
            &canned,
            ObstructingGuest(link),
            QUICK,
            &Default::default(),
        )
        .expect_err("the route could not be given back");
        assert!(
            !vm_state_dir("vm-stuck-release")
                .join("fc.admitted")
                .exists(),
            "a refused guest is not recorded as admitted"
        );
    }

    /// A resume request that reports failure may still have started the vCPUs,
    /// so a quarantine committed meanwhile has to stop the VM.
    #[test]
    #[cfg(feature = "test-support")]
    fn a_resume_failing_once_vcpus_started_still_stops_a_quarantined_machine() {
        let data = IsolatedDataDir::new();
        let canned = CannedIO::new(b"vmstate".to_vec(), b"mem".to_vec()).with_failing_resume();
        sealed_with_egress("vm-half-started", &canned);
        let stopped = std::cell::Cell::new(false);
        let error = resume::resume_under_ledger(
            "vm-half-started",
            None,
            |touched| {
                mvm_hostd::policy_generation::workload_store::OwnedWorkloadStore::open(data.path())
                    .unwrap()
                    .commit(
                        &mvm_core::host_interface::workload::WorkloadChange::Quarantine {
                            workload: "vm-half-started".into(),
                        },
                    )
                    .unwrap();
                resume_sealed("vm-half-started", &canned, Guest::Reseeded, QUICK, touched)?;
                Ok(ResumeOutcome::default())
            },
            || {
                stopped.set(true);
                Ok(())
            },
        )
        .expect_err("the resume failed");
        assert!(canned.calls().contains(&"resume"), "{:?}", canned.calls());
        assert!(stopped.get(), "{error}");
        assert!(error.to_string().contains("quarantined"), "{error}");
    }

    #[test]
    #[cfg(feature = "test-support")]
    fn a_sealed_resume_that_cannot_hold_egress_restores_nothing() {
        let _data = IsolatedDataDir::new();
        let canned = CannedIO::new(b"vmstate".to_vec(), b"mem".to_vec());
        let link = sealed_with_egress("vm-egress-stuck", &canned);
        // A non-empty directory where the held link goes cannot be replaced.
        let held = PathBuf::from(format!("{}.held", link.display()));
        std::fs::create_dir_all(held.join("occupied")).unwrap();
        resume_sealed(
            "vm-egress-stuck",
            &canned,
            Guest::Reseeded,
            QUICK,
            &Default::default(),
        )
        .expect_err("egress could not be held");
        assert!(!canned.calls().contains(&"resume"), "{:?}", canned.calls());
    }

    #[test]
    #[cfg(feature = "test-support")]
    fn a_refusal_whose_stop_fails_says_so() {
        let _data = IsolatedDataDir::new();
        let refusal = admit_resumed_guest(
            "vm-a",
            Guest::NoAck,
            QUICK,
            || Ok(()),
            || anyhow::bail!("still running after SIGTERM and SIGKILL"),
        )
        .expect_err("refused")
        .to_string();
        assert!(
            refusal.contains("stopping its VMM also failed"),
            "{refusal}"
        );
        assert!(refusal.contains("still running"), "{refusal}");
        assert!(!refusal.contains("its VMM was stopped"), "{refusal}");
    }

    #[test]
    fn auto_selected_backend_name_exposes_only_standard_backends() {
        assert!(
            matches!(auto_selected_backend_name().as_str(), "firecracker" | "hvf"),
            "automatic selection must never expose an opt-in backend"
        );
    }

    // Only the mock-driven `LocalBackend` tests below need an isolated
    // `MVM_HOME` (they boot/list/stop machines against real on-disk state);
    // gated together with the mock backend those tests exercise.
    #[cfg(feature = "test-support")]
    static DATA_DIR_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(feature = "test-support")]
    struct IsolatedDataDir {
        _lock: std::sync::MutexGuard<'static, ()>,
        env: TestEnv,
        dir: tempfile::TempDir,
    }

    /// The snapshot key [`IsolatedDataDir`] selects, admitted.
    #[cfg(feature = "test-support")]
    fn test_snapshot_key() -> mvm_runtime::vm::instance_snapshot::SnapshotKey {
        admit_host_snapshot_key().expect("IsolatedDataDir selects a snapshot key")
    }

    /// The snapshot key every isolated test pauses under.
    #[cfg(feature = "test-support")]
    const TEST_SNAPSHOT_KEY_HEX: &str =
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    #[cfg(feature = "test-support")]
    impl IsolatedDataDir {
        fn new() -> Self {
            let lock = DATA_DIR_TEST_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let dir = tempfile::tempdir().unwrap();
            let mut env = TestEnv::new();
            env.set("MVM_HOME", dir.path());
            // Sealing a snapshot requires a key; tests that exercise its
            // absence remove it.
            env.set(
                mvm_runtime::vm::instance_snapshot::SNAPSHOT_TENANT_KEY_ENV,
                TEST_SNAPSHOT_KEY_HEX,
            );
            Self {
                _lock: lock,
                env,
                dir,
            }
        }

        fn path(&self) -> &std::path::Path {
            self.dir.path()
        }
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn local_operation_report_omits_the_unwired_exec_seam() {
        let operations = LocalBackend::with_hypervisor("mock")
            .backend_capabilities()
            .await
            .expect("local capabilities")
            .operations;
        assert!(operations.list && operations.inspect && operations.run);
        assert!(operations.create && operations.start && operations.stop);
        assert!(operations.remove && operations.logs && operations.reconfigure);
        assert!(operations.set_ttl);
        assert!(!operations.exec);
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn list_over_mock_backend_succeeds() {
        // `list_machines` unions the host-wide backend scan + name registry, so
        // isolate the data dir or leftover real `~/.mvm/vms` state leaks in.
        let _data = IsolatedDataDir::new();
        let be = LocalBackend::with_hypervisor("mock");
        let machines = be.list_machines(MachineFilter::all()).await.unwrap();
        let none = be
            .list_machines(MachineFilter {
                name: Some("definitely-not-present-xyz".into()),
                status: None,
            })
            .await
            .unwrap();
        assert!(none.len() <= machines.len());
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn registry_read_list_refuses_corruption_instead_of_losing_stopped_entries() {
        let _data = IsolatedDataDir::new();
        let be = LocalBackend::with_hypervisor("mock");
        let path = register("registry-only");
        let mut registry = VmNameRegistry::load(&path).unwrap();
        let entry = registry.vms.get_mut("registry-only").unwrap();
        entry.tags.insert("purpose".into(), "inventory-test".into());
        entry.expires_at = Some("2030-01-02T03:04:05Z".into());
        registry.save(&path).unwrap();

        let machines = be.list_machines(MachineFilter::all()).await.unwrap();
        assert_eq!(machines.len(), 1);
        assert_eq!(machines[0].name, "registry-only");
        assert_eq!(machines[0].status, MachineStatus::Stopped);
        assert_eq!(machines[0].tags["purpose"], "inventory-test");
        assert_eq!(
            machines[0].expires_at.as_deref(),
            Some("2030-01-02T03:04:05Z")
        );
        assert!(be.list_stop_targets().is_empty());

        std::fs::write(&path, r#"{"vms":"private-registry-content"}"#).unwrap();
        let error = be
            .list_machines(MachineFilter::all())
            .await
            .expect_err("a corrupt registry must not look like an empty inventory");
        assert!(matches!(&error, MvmError::Backend { .. }), "{error}");
        assert!(error.to_string().contains("loading VM name registry"));
        assert!(!error.to_string().contains("private-registry-content"));
        assert!(be.list_stop_targets().is_empty());
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn registry_read_inspect_refuses_corruption_but_stop_targets_remain_available() {
        let data = IsolatedDataDir::new();
        let rootfs = data.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"hashable-rootfs-bytes\n").unwrap();
        let be = LocalBackend::with_hypervisor("mock");
        let state = be
            .run_machine(MachineSpec {
                name: "registry-inspect".into(),
                image: rootfs.to_string_lossy().parse().unwrap(),
                cpus: 1,
                memory_mib: 128,
                env: vec![],
                grants: None,
                assurance_campaign: None,
            })
            .await
            .expect("mock machine");
        let path = mvm_runtime::vm::name_registry::registry_path();
        let mut registry = VmNameRegistry::load(&path).unwrap();
        let entry = registry.vms.get_mut(&state.name).unwrap();
        entry.tags.insert("purpose".into(), "inventory-test".into());
        entry.expires_at = Some("2030-01-02T03:04:05Z".into());
        registry.save(&path).unwrap();

        let inspected = be.inspect_machine(&state.id).await.unwrap();
        assert_eq!(inspected.tags["purpose"], "inventory-test");
        assert_eq!(
            inspected.expires_at.as_deref(),
            Some("2030-01-02T03:04:05Z")
        );
        // A selected-backend hit must not acquire a dependency on persisted
        // definitions, including an unreadable definition for the live name.
        for name in [state.name.as_str(), "unrelated-corrupt"] {
            let spec_path = mvm_core::config::machine_spec_path(name);
            std::fs::create_dir_all(spec_path.parent().unwrap()).unwrap();
            std::fs::write(&spec_path, b"{").unwrap();
            assert_eq!(be.inspect_machine(&state.id).await.unwrap(), inspected);
            std::fs::remove_file(spec_path).unwrap();
        }
        let stop_targets = be.list_stop_targets();
        assert_eq!(stop_targets.len(), 1);
        assert_eq!(stop_targets[0].id, state.id);

        std::fs::write(&path, r#"{"vms":"private-registry-content"}"#).unwrap();
        let error = be
            .inspect_machine(&state.id)
            .await
            .expect_err("a corrupt registry must not fabricate metadata-free state");
        assert!(matches!(&error, MvmError::Backend { .. }), "{error}");
        assert!(error.to_string().contains("loading VM name registry"));
        assert!(!error.to_string().contains("private-registry-content"));
        let after = be.list_stop_targets();
        assert_eq!(after.len(), stop_targets.len());
        assert_eq!(after[0].id, stop_targets[0].id);
        assert_eq!(after[0].status, stop_targets[0].status);

        std::fs::remove_file(&path).unwrap();
        let inspected = be.inspect_machine(&state.id).await.unwrap();
        assert_eq!(inspected.id, state.id);
        assert!(inspected.tags.is_empty());
        assert!(inspected.expires_at.is_none());
        assert_eq!(
            be.list_machines(MachineFilter::all()).await.unwrap().len(),
            1
        );
        assert!(!path.exists(), "inventory reads must not create a registry");
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn registry_read_missing_registry_preserves_empty_initial_inventory() {
        let _data = IsolatedDataDir::new();
        let be = LocalBackend::with_hypervisor("mock");
        let path = mvm_runtime::vm::name_registry::registry_path();
        assert!(!path.exists());
        assert!(
            be.list_machines(MachineFilter::all())
                .await
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            be.inspect_machine(&MachineId("absent".into())).await,
            Err(MvmError::NotFound { .. })
        ));
        assert!(be.list_stop_targets().is_empty());
        assert!(!path.exists());
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn run_boots_admitted_plan_from_materialized_rootfs() {
        let data = IsolatedDataDir::new();
        let rootfs = data.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"hashable-rootfs-bytes\n").unwrap();

        let be = LocalBackend::with_hypervisor("mock");
        let spec = MachineSpec {
            name: "local-boot-from-image-path".into(),
            image: rootfs.to_string_lossy().parse().expect("a path parses"),
            cpus: 1,
            memory_mib: 128,
            env: vec![],
            grants: None,
            assurance_campaign: None,
        };
        let state = be
            .run_machine(spec)
            .await
            .expect("in-process admitted boot");
        assert_eq!(state.name, "local-boot-from-image-path");
        assert_eq!(state.status, MachineStatus::Running);
        // The boot really landed a VM: it shows up in the backend listing.
        let listed = be.list_machines(MachineFilter::all()).await.unwrap();
        assert!(
            listed
                .iter()
                .any(|m| m.name == "local-boot-from-image-path")
        );
    }

    /// The facade's telemetry read seam over the collector's files: an
    /// unknown machine is not found, a known one with no snapshot was not
    /// provisioned, and a staged snapshot and records file are served as the
    /// typed status and a cursor-paged stream. A cursor the stream no longer
    /// honors is the caller's error, not the host's.
    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn telemetry_reads_serve_the_collector_files_beside_the_vm_state() {
        use mvm_core::client::{CollectorState, TelemetryCursor, TelemetryStatus};
        use mvm_core::protocol::telemetry::served::ReceivedRecord;
        use mvm_core::protocol::telemetry::{
            CoverageState, ProducerEpoch, RecordBody, SourceKind, TelemetryRecord,
        };

        let data = IsolatedDataDir::new();
        let be = LocalBackend::with_hypervisor("mock");

        let unknown = MachineId("no-such-machine".into());
        assert!(matches!(
            be.telemetry_status(&unknown).await,
            Err(MvmError::NotFound { .. })
        ));
        assert!(matches!(
            be.telemetry_records(&unknown, TelemetryReadRequest::default())
                .await,
            Err(MvmError::NotFound { .. })
        ));

        // A machine the backend knows, booted without a collector.
        let rootfs = data.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"hashable-rootfs-bytes\n").unwrap();
        let booted = be
            .run_machine(MachineSpec {
                name: "telemetry-quiet".into(),
                image: rootfs.to_string_lossy().parse().expect("a path parses"),
                cpus: 1,
                memory_mib: 128,
                env: vec![],
                grants: None,
                assurance_campaign: None,
            })
            .await
            .expect("in-process admitted boot");
        assert_eq!(
            be.telemetry_status(&booted.id).await.unwrap(),
            TelemetryStatus::NotProvisioned
        );
        let page = be
            .telemetry_records(&booted.id, TelemetryReadRequest::default())
            .await
            .unwrap();
        assert!(page.records.is_empty() && page.exhausted);

        // A collector's files staged where the embedded collector writes them.
        let state_dir = vm_state_dir("telemetry-web");
        std::fs::create_dir_all(&state_dir).unwrap();
        let (status_path, records_path) = crate::telemetry::collector_files(&state_dir);
        std::fs::write(
            &status_path,
            serde_json::to_vec(&mvm_hostd::telemetry_collector::CollectorStatusSnapshot {
                vm_name: "telemetry-web".into(),
                status: "collecting".into(),
                generation: Some(3),
                shed: 1,
                losses: Default::default(),
            })
            .unwrap(),
        )
        .unwrap();
        let record = TelemetryRecord::builder()
            .epoch(ProducerEpoch::new([4; 16]).unwrap())
            .producer(1)
            .sequence(1)
            .monotonic_ns(5)
            .source(SourceKind::GuestAgent)
            .body(RecordBody::Coverage {
                state: CoverageState::Started,
                code: "guest-agent".try_into().unwrap(),
            })
            .build()
            .unwrap();
        // Sealed the way the collector seals them, under the key the spawner
        // provisions and the reader unwraps.
        let key = mvm_vmm::host::telemetry_provisioning::provision_records_key(
            &state_dir,
            &mvm_core::config::mvm_keys_dir(),
        )
        .unwrap();
        let line = ReceivedRecord::seal_line(&key, 1_700_000_000_000, &record).unwrap();
        std::fs::write(&records_path, [line.clone(), line.clone()].concat()).unwrap();

        let id = MachineId("telemetry-web".into());
        let TelemetryStatus::Provisioned {
            vm_name,
            state,
            shed,
            records_bytes,
            ..
        } = be.telemetry_status(&id).await.unwrap()
        else {
            panic!("provisioned");
        };
        assert_eq!(vm_name, "telemetry-web");
        assert_eq!(state, CollectorState::Collecting { generation: 3 });
        assert_eq!((shed, records_bytes), (1, line.len() as u64 * 2));

        let first = be
            .telemetry_records(&id, TelemetryReadRequest::builder().limit(1).build())
            .await
            .unwrap();
        assert_eq!(first.records.len(), 1);
        assert_eq!(first.records[0].received_at_ms, Some(1_700_000_000_000));
        assert_eq!(first.records[0].record, record);
        assert!(!first.exhausted);
        let rest = be
            .telemetry_records(
                &id,
                TelemetryReadRequest::builder()
                    .cursor(first.next_cursor)
                    .build(),
            )
            .await
            .unwrap();
        assert_eq!(rest.records.len(), 1);
        assert!(rest.exhausted);

        let stale = TelemetryReadRequest::builder()
            .cursor(TelemetryCursor { offset: 3 })
            .build();
        assert!(matches!(
            be.telemetry_records(&id, stale).await,
            Err(MvmError::InvalidSpec { .. })
        ));
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn remove_drops_the_machine_from_list_and_is_idempotent() {
        let data = IsolatedDataDir::new();
        let rootfs = data.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"hashable-rootfs-bytes\n").unwrap();

        let be = LocalBackend::with_hypervisor("mock");
        let spec = MachineSpec {
            name: "local-remove-target".into(),
            image: rootfs.to_string_lossy().parse().expect("a path parses"),
            cpus: 1,
            memory_mib: 128,
            env: vec![],
            grants: None,
            assurance_campaign: None,
        };
        let state = be.run_machine(spec).await.expect("boot");
        assert!(
            be.list_machines(MachineFilter::all())
                .await
                .unwrap()
                .iter()
                .any(|m| m.id == state.id),
            "the booted machine should list before removal"
        );

        // Remove drops it from the backend's view.
        be.remove_machine(&state.id).await.expect("remove");
        assert!(
            !be.list_machines(MachineFilter::all())
                .await
                .unwrap()
                .iter()
                .any(|m| m.id == state.id),
            "removed machine must not list"
        );

        // Idempotent: removing the now-absent machine, and a never-existed id,
        // both succeed rather than erroring.
        be.remove_machine(&state.id).await.expect("re-remove is Ok");
        be.remove_machine(&MachineId("never-existed-xyz".into()))
            .await
            .expect("removing an absent machine is Ok");
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn stop_machine_falls_back_to_configured_backend_and_is_idempotent() {
        // A mock-driven VM writes no pid marker, so `for_started_vm` finds no
        // owning VMM and the stop must fall back to this client's configured
        // backend (mock). That fallback is what keeps `with_hypervisor("mock")`
        // hermetic — no platform default, no real VMM reached.
        let data = IsolatedDataDir::new();
        let rootfs = data.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"hashable-rootfs-bytes\n").unwrap();

        let be = LocalBackend::with_hypervisor("mock");
        let spec = MachineSpec {
            name: "local-stop-target".into(),
            image: rootfs.to_string_lossy().parse().expect("a path parses"),
            cpus: 1,
            memory_mib: 128,
            env: vec![],
            grants: None,
            assurance_campaign: None,
        };
        let state = be.run_machine(spec).await.expect("boot");
        assert!(
            be.list_machines(MachineFilter::all())
                .await
                .unwrap()
                .iter()
                .any(|m| m.id == state.id),
            "the booted machine should list before the stop"
        );

        // Stop drops it from the backend's live view.
        be.stop_machine(&state.id).await.expect("stop");
        assert!(
            !be.list_machines(MachineFilter::all())
                .await
                .unwrap()
                .iter()
                .any(|m| m.id == state.id),
            "stopped machine must not list as running"
        );

        // Idempotent: stopping the now-stopped machine, and a never-existed id,
        // both succeed rather than erroring.
        be.stop_machine(&state.id).await.expect("re-stop is Ok");
        be.stop_machine(&MachineId("never-existed-xyz".into()))
            .await
            .expect("stopping an absent machine is Ok");
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn stop_waits_for_a_restore_transition_before_removing_its_state() {
        let _data = IsolatedDataDir::new();
        let be = LocalBackend::with_hypervisor("mock");
        let name = "restoring-machine";
        std::fs::create_dir_all(vm_state_dir(name)).unwrap();
        std::fs::write(vm_state_dir(name).join("rootfs.ext4"), b"rootfs").unwrap();

        let restore = mvm_runtime::vm::instance_snapshot::lock_resume(name).unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let stop = std::thread::spawn(move || {
            entered_tx.send(()).unwrap();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let result = runtime.block_on(be.stop_machine(&MachineId(name.into())));
            done_tx.send(result).unwrap();
        });
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let completed_while_restoring = done_rx
            .recv_timeout(std::time::Duration::from_millis(100))
            .ok();
        let preserved = vm_state_dir(name).join("rootfs.ext4").is_file();
        drop(restore);
        if completed_while_restoring.is_none() {
            done_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap()
                .expect("stop after restore");
        }
        stop.join().unwrap();
        assert!(
            completed_while_restoring.is_none(),
            "stop must serialize with restore"
        );
        assert!(
            preserved,
            "in-progress restore retains its state until releasing the transition"
        );
        assert!(!vm_state_dir(name).exists());
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn stopping_a_first_launch_waits_before_touching_its_preparing_state() {
        let _data = IsolatedDataDir::new();
        let be = LocalBackend::with_hypervisor("mock");
        let name = "first-launch-stop";
        let id = MachineId(name.into());
        let launch = mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire(name)
            .expect("first launch owns the transition");
        let mut stop = Box::pin(be.stop_machine(&id));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), stop.as_mut())
                .await
                .is_err(),
            "absence of runtime files does not let stop bypass first launch"
        );
        let state = vm_state_dir(name);
        std::fs::create_dir_all(&state).expect("prepare runtime state");
        std::fs::write(state.join("rootfs.ext4"), b"preparing").expect("prepare rootfs");
        assert!(state.join("rootfs.ext4").is_file());
        drop(launch);
        tokio::time::timeout(std::time::Duration::from_secs(5), stop)
            .await
            .expect("stop completes after launch releases the transition")
            .expect("stop");
        assert!(!state.exists());
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn stopping_a_machine_with_no_state_establishes_the_transition_lock() {
        let _data = IsolatedDataDir::new();
        let be = LocalBackend::with_hypervisor("mock");

        be.stop_machine(&MachineId("never-started".into()))
            .await
            .expect("stop");

        assert!(mvm_core::config::instance_dir("never-started").exists());
        assert!(!vm_state_dir("never-started").exists());
        assert!(!mvm_core::config::machine_spec_path("never-started").exists());
    }

    // ---------------------------------------------------------------------------
    // pause / resume tests
    // ---------------------------------------------------------------------------

    #[test]
    fn primed_barrier_timeout_is_opt_in_and_skips_mock() {
        // Default off → no barrier.
        assert!(primed_barrier_timeout(&PauseOpts::default(), false).is_none());
        // Opt-in on a real backend → barrier with the requested timeout.
        let on = PauseOpts {
            primed_barrier: true,
            primed_timeout_secs: 30,
        };
        assert_eq!(
            primed_barrier_timeout(&on, false),
            Some(std::time::Duration::from_secs(30))
        );
        // The hermetic mock has no live guest agent — never gate it.
        assert!(primed_barrier_timeout(&on, true).is_none());
    }

    #[test]
    fn firecracker_socket_is_fc_socket_in_vm_dir() {
        assert_eq!(
            firecracker_socket("/tmp/vms/web"),
            std::path::PathBuf::from("/tmp/vms/web/fc.socket")
        );
    }

    #[test]
    #[cfg(feature = "test-support")]
    fn lifecycle_backend_prefers_the_started_vm_marker() {
        let _data = IsolatedDataDir::new();
        let state_dir = mvm_core::config::vm_state_dir("hvf-owned");
        std::fs::create_dir_all(&state_dir).expect("create VM state directory");
        std::fs::write(state_dir.join("hvf.pid"), "123").expect("write HVF owner marker");

        let firecracker_client = LocalBackend::with_hypervisor("firecracker");
        let owner = firecracker_client.lifecycle_backend_for("hvf-owned");

        assert_eq!(owner.kind(), BackendKind::Hvf);
        assert!(!LocalBackend::uses_sealed_snapshot(&owner));
    }

    #[test]
    #[cfg(feature = "test-support")]
    fn lifecycle_backend_falls_back_to_the_explicit_test_backend_without_a_marker() {
        let _data = IsolatedDataDir::new();
        let mock_client = LocalBackend::with_hypervisor("mock");

        let owner = mock_client.lifecycle_backend_for("marker-less");

        assert_eq!(owner.kind(), BackendKind::Mock);
        assert!(LocalBackend::uses_sealed_snapshot(&owner));
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn pause_seals_and_resume_verifies_over_mock_canned_io() {
        // The mock snapshot transport keys off the mock VM's per-VM dir existing.
        let _data = IsolatedDataDir::new();
        let vm_dir = mvm_runtime::MockBackend::vm_dir("snap-roundtrip");
        std::fs::create_dir_all(&vm_dir).unwrap();

        let be = LocalBackend::with_hypervisor("mock");
        let id = MachineId("snap-roundtrip".into());

        // A resume is admitted only for a machine the registry records as
        // paused; this test drives the backend directly, so it records that
        // itself.
        let registry_path = register("snap-roundtrip");
        let mut registry = VmNameRegistry::load(&registry_path).expect("registry");
        assert!(
            registry
                .set_paused("snap-roundtrip", true)
                .expect("pause flag")
        );
        registry.save(&registry_path).expect("save registry");

        let outcome = be
            .pause_machine(&id, PauseOpts::default())
            .await
            .expect("pause seals the canned snapshot");
        // CannedIO writes 12-byte vmstate + 8-byte mem stubs; the seal records
        // the lengths of their ciphertext, which carries a header, a nonce
        // and a tag on top.
        let sealed_len = |stub: &[u8]| {
            use mvm_core::crypto::snapshot_encryption::{HEADER_SIZE, NONCE_SIZE, TAG_SIZE};
            (HEADER_SIZE + NONCE_SIZE + stub.len() + TAG_SIZE) as u64
        };
        assert_eq!(outcome.vmstate_len, sealed_len(b"mock-vmstate"));
        assert_eq!(outcome.mem_len, sealed_len(b"mock-mem"));
        assert!(outcome.epoch >= 1);

        // Plain resume drives the replay-refusal gate (`verify_and_resume`) and,
        // for the mock, skips the guest PostRestore signal.
        be.resume_machine(&id, ResumeOpts::default())
            .await
            .expect("resume verifies the sealed envelope and restores");

        // The client records both halves, so a pause from any surface is
        // audited exactly as a resume is.
        let log = audit_log();
        assert!(log.contains("\"workload_sleep\""), "{log}");
        assert!(
            log.contains(&format!("epoch={} vmstate=", outcome.epoch)),
            "{log}"
        );
        assert!(log.contains("\"workload_wake\""), "{log}");
    }

    /// Both refusals come before the policy coordinator would be started.
    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn mailbox_expiry_refuses_an_unsafe_name_and_an_unknown_machine() {
        let _data = IsolatedDataDir::new();
        let be = LocalBackend::with_hypervisor("mock");
        let unsafe_name = be
            .expire_quarantined_mailbox(&MachineId("../escape".into()))
            .await
            .expect_err("a name that is not a VM name");
        assert!(
            matches!(unsafe_name, MvmError::InvalidSpec { .. }),
            "{unsafe_name:?}"
        );
        let unknown = be
            .expire_quarantined_mailbox(&MachineId("never-launched".into()))
            .await
            .expect_err("no stored plan");
        assert!(matches!(unknown, MvmError::NotFound { .. }), "{unknown:?}");
    }

    /// Setting or clearing a TTL is recorded by the client, so a TTL set
    /// through the host library is audited like one set by the CLI; an
    /// unregistered machine changes nothing and records nothing.
    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn set_ttl_records_the_expiry_it_set_and_cleared() {
        let _data = IsolatedDataDir::new();
        register("vm-ttl");
        let be = LocalBackend::with_hypervisor("mock");
        let id = MachineId("vm-ttl".into());

        be.set_ttl(&id, Some("2030-01-02T03:04:05Z".into()))
            .await
            .expect("a registered machine takes a TTL");
        be.set_ttl(&id, None).await.expect("and drops it");
        let log = audit_log();
        assert_eq!(log.matches("\"vm_ttl_set\"").count(), 2, "{log}");
        assert!(log.contains("expires_at=2030-01-02T03:04:05Z"), "{log}");
        assert!(log.contains("expires_at=cleared"), "{log}");

        let missing = be
            .set_ttl(&MachineId("vm-absent".into()), None)
            .await
            .expect_err("an unregistered machine is refused");
        assert!(matches!(missing, MvmError::NotFound { .. }), "{missing:?}");
        assert_eq!(audit_log().matches("\"vm_ttl_set\"").count(), 2);
    }

    /// A plain resume restores only a machine the registry records as paused,
    /// on the non-sealed and mock paths exactly as on the sealed one.
    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn a_plain_resume_refuses_a_machine_the_registry_does_not_record_paused() {
        let _data = IsolatedDataDir::new();
        let be = LocalBackend::with_hypervisor("mock");
        let id = MachineId("vm-plain".into());

        let missing = be
            .resume_machine(&id, ResumeOpts::default())
            .await
            .expect_err("no record")
            .to_string();
        assert!(missing.contains("no registry record"), "{missing}");

        let registry_path = register("vm-plain");
        let mut registry = VmNameRegistry::load(&registry_path).expect("registry");
        registry
            .set_paused("vm-plain", false)
            .expect("recorded running");
        registry.save(&registry_path).expect("save registry");

        let running = be
            .resume_machine(&id, ResumeOpts::default())
            .await
            .expect_err("running")
            .to_string();
        assert!(running.contains("is not paused"), "{running}");
    }

    /// A warm resume is held to the same paused-record precondition, before it
    /// touches the backend at all.
    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn a_warm_resume_refuses_a_machine_the_registry_does_not_record_paused() {
        let _data = IsolatedDataDir::new();
        let be = LocalBackend::with_hypervisor("mock");
        let id = MachineId("vm-warm".into());

        let missing = be
            .resume_machine(&id, ResumeOpts { warm: true })
            .await
            .expect_err("no record")
            .to_string();
        assert!(missing.contains("no registry record"), "{missing}");

        let registry_path = register("vm-warm");
        let mut registry = VmNameRegistry::load(&registry_path).expect("registry");
        registry
            .set_paused("vm-warm", false)
            .expect("recorded running");
        registry.save(&registry_path).expect("save registry");

        let running = be
            .resume_machine(&id, ResumeOpts { warm: true })
            .await
            .expect_err("running")
            .to_string();
        assert!(running.contains("is not paused"), "{running}");
    }

    /// A registry write that fails after the restore names the running guest
    /// and tells the operator not to resume it again.
    #[test]
    #[cfg(feature = "test-support")]
    fn a_failed_resume_mark_warns_against_resuming_again() {
        let _data = IsolatedDataDir::new();
        let registry_path = register("vm-mark");
        std::fs::write(&registry_path, "not a registry").expect("corrupt the registry");

        let error = mark_resumed_after_restore("vm-mark", "").expect_err("corrupt registry");
        let msg = error.to_string();
        assert!(msg.contains("Do not run resume again"), "{msg}");
        assert!(msg.contains("guest is running"), "{msg}");
    }

    /// The sealed pause encrypts the capture, and the resume decrypts it.
    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn a_sealed_pause_stores_only_ciphertext() {
        let _data = IsolatedDataDir::new();
        std::fs::create_dir_all(mvm_runtime::MockBackend::vm_dir("snap-enc")).unwrap();
        register("snap-enc");
        let be = LocalBackend::with_hypervisor("mock");
        let id = MachineId("snap-enc".into());
        be.pause_machine(&id, PauseOpts::default())
            .await
            .expect("paused");
        let dir = mvm_runtime::vm::instance_snapshot::snapshot_dir("snap-enc");
        for name in [
            mvm_core::crypto::snapshot_hmac::VMSTATE_FILENAME,
            mvm_core::crypto::snapshot_hmac::MEM_FILENAME,
        ] {
            assert!(
                mvm_core::crypto::snapshot_encryption::probe(&dir.join(name))
                    .unwrap()
                    .is_some(),
                "{name} is encrypted"
            );
        }
        be.resume_machine(&id, ResumeOpts::default())
            .await
            .expect("the resume decrypts under the same key");
    }

    /// A pause whose key is missing or malformed is refused before the
    /// machine is touched: nothing is captured, it is not marked paused, and
    /// no sleep is recorded.
    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn a_pause_without_a_usable_key_is_refused_before_capture() {
        use mvm_runtime::vm::instance_snapshot::SNAPSHOT_TENANT_KEY_ENV;
        let mut data = IsolatedDataDir::new();
        std::fs::create_dir_all(mvm_runtime::MockBackend::vm_dir("snap-nokey")).unwrap();
        let registry_path = register("snap-nokey");
        let be = LocalBackend::with_hypervisor("mock");
        let id = MachineId("snap-nokey".into());
        let bad = "7q".repeat(32);
        for (value, expect) in [
            (None, "no snapshot key is configured"),
            (Some(&bad), "not a usable key"),
        ] {
            match value {
                Some(value) => data.env.set(SNAPSHOT_TENANT_KEY_ENV, value),
                None => data.env.remove(SNAPSHOT_TENANT_KEY_ENV),
            }
            let msg = be
                .pause_machine(&id, PauseOpts::default())
                .await
                .expect_err("refused")
                .to_string();
            assert!(msg.contains(expect), "{msg}");
            assert!(!msg.contains("7q"), "the key is not echoed: {msg}");
        }
        assert!(!mvm_runtime::vm::instance_snapshot::snapshot_dir("snap-nokey").exists());
        assert!(!audit_log().contains("\"workload_sleep\""));
        assert!(!is_paused(&registry_path, "snap-nokey"));
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn pause_on_absent_mock_vm_is_error() {
        let _data = IsolatedDataDir::new();
        let be = LocalBackend::with_hypervisor("mock");
        let err = be
            .pause_machine(&MachineId("never-brought-up".into()), PauseOpts::default())
            .await
            .unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("is not running"),
            "absent mock VM must fail with 'is not running'; got: {msg}"
        );
    }

    // ---------------------------------------------------------------------------
    // reconfigure_machine tests
    // ---------------------------------------------------------------------------

    /// Persist a minimal image-backed spec named `name` into the current
    /// `MVM_HOME`-derived machine state dir. Only used by the
    /// `reconfigure_*` tests below, which all drive the mock backend.
    #[cfg(feature = "test-support")]
    fn persist_test_spec(name: &str) {
        use mvm_runtime::machine::persist::{
            MACHINE_SPEC_SCHEMA_VERSION, MachineSpec as PersistSpec, save_machine_spec,
        };
        let spec = PersistSpec {
            caller_commitment: None,
            schema_version: MACHINE_SPEC_SCHEMA_VERSION,
            name: name.to_string(),
            image: Some("alpine:latest".to_string()),
            manifest: None,
            policy_generation: None,
            runtime_pack: false,
            registry_pack_image: None,
            resolved_digest: None,
            prepared_image: None,
            net: false,
            allow_host: vec![],
            peer: vec![],
            routes: vec![],
            cpus: 2,
            memory: "512M".to_string(),
            mem_initial: None,
            profile: "standard".to_string(),
            volumes: vec![],
            init: vec![],
            agent_verb: vec![],
            workload_dir: None,
            created_at: None,
            last_started_at: None,
            health_check: None,
            deployment: None,
            grants: None,
            gpu: false,
            gpu_device: None,
            ports: vec![],
            ai: None,
        };
        save_machine_spec(&spec, false).expect("persist_test_spec: save failed");
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn reconfigure_refuses_network_changes_on_local_backend() {
        let _data = IsolatedDataDir::new();
        persist_test_spec("web");
        let be = LocalBackend::with_hypervisor("mock");
        let err = be
            .reconfigure_machine(
                &MachineId("web".into()),
                mvm_core::client::dto::ReconfigureRequest {
                    net: Some(true),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("network"),
            "must refuse net on local backend; got: {msg}"
        );
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn reconfigure_refuses_allow_host_changes_on_local_backend() {
        let _data = IsolatedDataDir::new();
        persist_test_spec("web2");
        let be = LocalBackend::with_hypervisor("mock");
        let err = be
            .reconfigure_machine(
                &MachineId("web2".into()),
                mvm_core::client::dto::ReconfigureRequest {
                    allow_host: Some(vec!["api.example.com:443".into()]),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("network"),
            "must refuse allow_host on local backend; got: {msg}"
        );
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn reconfigure_unknown_machine_is_error() {
        let _data = IsolatedDataDir::new();
        let be = LocalBackend::with_hypervisor("mock");
        let err = be
            .reconfigure_machine(
                &MachineId("nope".into()),
                mvm_core::client::dto::ReconfigureRequest {
                    cpus: Some(2),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        let msg = format!("{err}").to_lowercase();
        assert!(
            msg.contains("does not exist") || msg.contains("not found"),
            "expected 'does not exist' or 'not found'; got: {msg}"
        );
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn reconfigure_stopped_machine_updates_spec_and_returns_stopped() {
        let _data = IsolatedDataDir::new();
        persist_test_spec("myapp");
        let be = LocalBackend::with_hypervisor("mock");
        // Machine is not running in the mock backend — just patching the spec.
        let state = be
            .reconfigure_machine(
                &MachineId("myapp".into()),
                mvm_core::client::dto::ReconfigureRequest {
                    cpus: Some(4),
                    ..Default::default()
                },
            )
            .await
            .expect("reconfigure stopped machine");
        assert_eq!(state.name, "myapp");
        assert_eq!(state.status, MachineStatus::Stopped);

        // The spec was actually persisted: load it back and confirm cpus updated.
        let loaded =
            mvm_runtime::machine::persist::load_machine_spec("myapp").expect("load patched spec");
        assert_eq!(loaded.cpus, 4, "persisted cpus should be 4");
        assert_eq!(loaded.memory, "512M", "memory should be unchanged");
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn reconfigure_rejects_zero_cpus() {
        let _data = IsolatedDataDir::new();
        persist_test_spec("zero-cpu-machine");
        let be = LocalBackend::with_hypervisor("mock");
        let err = be
            .reconfigure_machine(
                &MachineId("zero-cpu-machine".into()),
                mvm_core::client::dto::ReconfigureRequest {
                    cpus: Some(0),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("cpus"),
            "must refuse cpus=0 with a message mentioning cpus; got: {msg}"
        );

        // The spec must not have been overwritten.
        let loaded = mvm_runtime::machine::persist::load_machine_spec("zero-cpu-machine")
            .expect("load spec");
        assert_eq!(loaded.cpus, 2, "cpus must remain unchanged after refusal");
    }

    #[tokio::test]
    #[cfg(feature = "test-support")]
    async fn reconfigure_noop_returns_stopped_without_overwriting_spec() {
        let _data = IsolatedDataDir::new();
        persist_test_spec("noop-machine");
        let be = LocalBackend::with_hypervisor("mock");
        // No fields changed → should short-circuit, not error.
        let state = be
            .reconfigure_machine(
                &MachineId("noop-machine".into()),
                mvm_core::client::dto::ReconfigureRequest::default(),
            )
            .await
            .expect("noop reconfigure should succeed");
        assert_eq!(state.status, MachineStatus::Stopped);
    }
}

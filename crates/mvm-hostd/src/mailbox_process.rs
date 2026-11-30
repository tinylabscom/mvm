//! The guest mailbox as its own host process.
//!
//! A granted launch serves the guest's mailbox port from a separate process,
//! not from the supervisor and not from the confined egress endpoint. That
//! keeps mailbox material out of the egress endpoint, and it keeps the host
//! signing seed out of this process: the launcher derives the keys for this one
//! mailbox ([`derive_launch_keys`]) and hands over only those, as JSON on
//! stdin. Nothing secret travels in argv or the environment.
//!
//! The process lives as long as its launcher or its VM does, the rule the
//! per-VM egress endpoint's keeper applies, and it also stops when the VM's
//! state directory is gone. The stop path reaps it by its pid file with the
//! VM's other helpers.
//!
//! Whether a backend can serve one is the backend's own declaration
//! (`VmCapabilities::guest_mailbox`). A granted plan puts a host-dialed
//! `Mailbox` port in the workload's standing vsock channels; a backend that
//! bridges it to a per-port socket, or reaches the guest through its vsock mux,
//! declares the capability. A grant on one that does not refuses the launch
//! rather than boot a guest that asserts a mailbox nobody serves.
//!
//! Admitted Dev launches retain the ephemeral Send queue. Production requires
//! an explicit signed retention window, verified guest boot, and retained
//! custody before binding a receipt-bearing local journal and guest reader.
//! The same-host anchor authorizes `AcceptedLocalDurable`, never the stronger
//! whole-host rollback-resistant `AcceptedDurable` claim.

use std::io::{Error, ErrorKind, Result, Write as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::time::Duration;

use mvm_contract::protocol::mailbox::{ExecutionEpoch, MAILBOX_PORT, MailboxGrant};
use mvm_core::mailbox::journal::{FileJournalAnchor, JournalError, JournalLimits, MailboxJournal};
use mvm_core::plan::{ExecutionPlan, Variant};
use mvm_core::vm_backend::{HostDialRoute, VmId, VmStartConfig};
use mvm_runtime::backend::AnyBackend;
use mvm_vmm::host::aux_bin::AuxBin;
use mvm_vmm::host::flowmux_identity::{MAILBOX_READER_BOOT_FILE, MailboxReaderBootBinding};

use crate::mailbox_commit::{
    ActorOrdering, Coordinated, CoordinatorSocket, Destination, JournalOrder, OrderingFlags,
    coordinate_with, require_reached, stop_if_unordered,
};
use crate::mailbox_custody::RetainedMailboxKeys;
use crate::mailbox_launch::{
    DerivedMailboxKeys, LAUNCH_LIMITS, derive_launch_keys, mint_epoch_secret, shred_epoch_secret,
};
use crate::mailbox_service::durable::DurableMailboxService;
use crate::mailbox_service::{MailboxService, UnitGate};
use crate::plan_admission::{MailboxLaunchPosture, MailboxPostureHandoff};
use crate::vm_lifetime::{endpoint_needed, launcher_is_alive};

mod offline;
mod reader;
mod restart;

pub use offline::{MailboxExpiry, expire_quarantined_mailbox};

/// The helper binary this module spawns.
pub const MAILBOX_BIN: &str = "mvm-mailbox";
/// Path-override variable for the helper binary.
pub const MAILBOX_BIN_ENV: &str = "MVM_MAILBOX_PATH";
/// Where the process's pid is recorded, beside the VM.
pub use mvm_vmm::host::vm_helpers::MAILBOX_PID_FILE;
const POLL_INTERVAL: Duration = Duration::from_millis(500);
const READY_TIMEOUT: Duration = Duration::from_secs(10);
const READY_MARKER: &[u8; 6] = b"READY\n";
const MAX_HELPER_PLAN_BYTES: u64 = 1024 * 1024;
const LOCAL_JOURNAL_LIMITS: JournalLimits = JournalLimits {
    max_records: 10_000,
    max_bytes: 64 * 1024 * 1024,
};

/// What the process reads on stdin. `deny_unknown_fields`, so a field a newer
/// launcher adds fails closed here.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxProcessConfig {
    pub grant: MailboxGrant,
    pub keys: DerivedMailboxKeys,
    /// Actor-only purpose keys, derived by the trusted launcher, never the helper.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<crate::mailbox_launch::actor_template::ActorEndpointMaterial>,
    /// Absolute host key directory from the launcher; helper environment is empty.
    pub keys_dir: PathBuf,
    /// The launcher's mvm home, where the workload ledger the service reads
    /// its unit's current epoch from lives.
    pub home: PathBuf,
    pub socket: PathBuf,
    /// How the backend says the guest's mailbox port is dialed.
    pub route: HostDialRoute,
    /// Absent on an old or unauthenticated restart: fail closed, never default Dev.
    pub posture: Option<MailboxPostureHandoff>,
    /// Public ACK key and boot identity pinned to the admitted cold plan.
    /// Absent on a warm child until it rekeys and enrolls.
    pub reader_boot: Option<MailboxReaderBootBinding>,
    /// The VM whose lifetime bounds this process.
    pub vm_state_dir: PathBuf,
    /// The policy coordinator's socket. A production destination commits
    /// through it, so containment and acceptance share one order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinator: Option<PathBuf>,
}

/// Parse the stdin config.
pub fn parse(raw: &[u8]) -> serde_json::Result<MailboxProcessConfig> {
    serde_json::from_slice(raw)
}

fn load_admitted_plan(state_dir: &Path) -> Result<ExecutionPlan> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(state_dir.join("plan.json"))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > MAX_HELPER_PLAN_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "mailbox helper plan is not a bounded single-link regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_HELPER_PLAN_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_HELPER_PLAN_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "mailbox helper plan is oversized",
        ));
    }
    mvm_core::plan::plan_from_admitted_json(
        std::str::from_utf8(&bytes).map_err(|error| Error::new(ErrorKind::InvalidData, error))?,
    )
    .map_err(|error| Error::new(ErrorKind::InvalidData, error))
}

/// Serve until neither the launcher nor the VM is left; the exit code.
pub fn serve(config: MailboxProcessConfig) -> i32 {
    match serve_verified(config) {
        Ok(()) => 0,
        Err(error) => {
            tracing::error!(%error, "mailbox service failed closed");
            1
        }
    }
}

fn serve_verified(config: MailboxProcessConfig) -> Result<()> {
    serve_restarting(config, restart::Backoff::default(), &STOP_REQUESTED)
}

/// Serve, reopening from disk when a run ends only because a commit's outcome
/// stayed unknown. Every reopen repeats the whole start, checks included.
fn serve_restarting(
    config: MailboxProcessConfig,
    backoff: restart::Backoff,
    stop: &'static AtomicBool,
) -> Result<()> {
    // SAFETY: `getppid` is async-signal-safe and infallible. Read once: after
    // the launcher exits the helper is reparented and the id changes.
    let launcher = unsafe { libc::getppid() };
    let life = Lifetime { launcher, stop };
    let vm_state_dir = config.vm_state_dir.clone();
    let ready = restart::Readiness::default();
    let keep = || keep_serving(life, &vm_state_dir);
    let began = std::time::Instant::now();
    restart::run_restarting(
        || {
            let flags = OrderingFlags::default();
            serve_once(life, config.clone(), &ready, &flags)
                .map_err(|error| restart::classify(error, &ready, &flags, keep()))
        },
        keep,
        |wait| {
            let end = std::time::Instant::now() + wait;
            while std::time::Instant::now() < end && keep() {
                std::thread::sleep(POLL_INTERVAL.min(wait));
            }
        },
        || began.elapsed(),
        backoff,
    )
}

fn serve_once(
    life: Lifetime,
    config: MailboxProcessConfig,
    ready: &restart::Readiness,
    flags: &OrderingFlags,
) -> Result<()> {
    let MailboxProcessConfig {
        grant,
        keys,
        actor,
        keys_dir,
        home,
        socket,
        route,
        posture,
        reader_boot,
        vm_state_dir,
        coordinator,
    } = config;
    let posture = posture.ok_or_else(|| {
        Error::new(
            ErrorKind::PermissionDenied,
            "mailbox helper has no admitted posture",
        )
    })?;
    let plan = load_admitted_plan(&vm_state_dir)?;
    let vm_name = vm_state_dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "mailbox VM identity is invalid"))?;
    if reader_boot != load_reader_boot_for_plan(&vm_state_dir, &plan)? {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "mailbox reader boot changed since the admitted helper handoff",
        ));
    }
    posture
        .verify(
            &plan,
            vm_name,
            reader_boot.as_ref().map(|binding| binding.boot),
        )
        .map_err(Error::other)?;
    if plan.mailbox != Some(grant) {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "mailbox helper grant does not match its admitted plan",
        ));
    }
    if let Some(material) = actor {
        return serve_actor(
            life,
            ready,
            flags,
            &plan,
            MailboxProcessConfig {
                grant,
                keys,
                actor: None,
                keys_dir,
                home,
                socket,
                route,
                posture: Some(posture),
                reader_boot,
                vm_state_dir,
                coordinator,
            },
            material,
        );
    }
    if plan.workflow.is_some() {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "actor mailbox handoff is missing",
        ));
    }
    if posture.variant() == Variant::Prod {
        return serve_local(
            life,
            ready,
            flags,
            &plan,
            MailboxProcessConfig {
                grant,
                keys,
                actor: None,
                keys_dir,
                home,
                socket,
                route,
                posture: Some(posture),
                reader_boot,
                vm_state_dir,
                coordinator,
            },
        );
    }
    if posture.variant() != Variant::Dev {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "invalid mailbox posture",
        ));
    }
    let gate = UnitGate::bind(&home, &plan.workload.0)?;
    let (policy, sealer) = keys.trust(gate.epoch());
    let sealer = sealer.with_grant(&grant)?;
    let service = MailboxService::bind_live(
        &socket,
        LAUNCH_LIMITS,
        policy.with_grant(&grant)?.gated(gate),
    )?;
    ready.announce()?;
    let mut sealer = sealer;
    while keep_serving(life, &vm_state_dir) {
        if service
            .serve_guest_while(&route, &mut sealer, || keep_serving(life, &vm_state_dir))
            .is_err()
        {
            std::thread::sleep(POLL_INTERVAL);
        }
    }
    Ok(())
}

fn serve_actor(
    life: Lifetime,
    ready: &restart::Readiness,
    flags: &OrderingFlags,
    plan: &ExecutionPlan,
    config: MailboxProcessConfig,
    material: crate::mailbox_launch::actor_template::ActorEndpointMaterial,
) -> Result<()> {
    use crate::mailbox_service::actor_operations::{
        ActorConversationEndpoint, ActorOperationConfig,
    };
    use mvm_core::mailbox::conversation_wire::ConversationBinding;

    material.verify_plan(plan)?;
    let gate = UnitGate::bind(&config.home, &plan.workload.0)?;
    let current_epoch = gate.epoch();
    let posture = config
        .posture
        .as_ref()
        .ok_or_else(|| Error::new(ErrorKind::PermissionDenied, "actor posture missing"))?;
    if posture.variant() != Variant::Prod && posture.variant() != Variant::Dev {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "unsupported actor mailbox posture",
        ));
    }
    let boot = config
        .reader_boot
        .clone()
        .ok_or_else(|| Error::new(ErrorKind::PermissionDenied, "actor reader boot missing"))?;
    let binding = ConversationBinding {
        reader: boot.clone(),
        address: material.address,
        policy_epoch: material.template.capability.policy_epoch,
    };
    let signer = material.authority_key();
    let mut reader_send = material.template.capability.clone();
    reader_send.operations =
        mvm_contract::protocol::mailbox::CapabilityOperations::from_operations(&[
            mvm_contract::protocol::mailbox::MailboxOperation::Send,
        ]);
    {
        use sha2::{Digest, Sha256};
        let body = serde_json::to_vec(&("mvm.actor.reader-send.v1", &reader_send))
            .map_err(Error::other)?;
        reader_send.capability_id =
            mvm_contract::protocol::mailbox::CapabilityId::from_bytes(Sha256::digest(body).into());
    }
    let reader = reader::load_or_enroll(
        &config.vm_state_dir,
        &config.grant,
        boot,
        &reader_send,
        &signer,
    )?;
    let directory = material.registry_directory.with_extension("state");
    let max_storage_bytes = usize::try_from(material.max_storage_bytes).map_err(Error::other)?;
    let coordinator = if posture.variant() == Variant::Prod {
        Some(config.coordinator.clone().ok_or_else(|| {
            Error::new(
                ErrorKind::PermissionDenied,
                "production actor mailbox has no policy coordinator to order its commits",
            )
        })?)
    } else {
        None
    };
    let mut ordering = None;
    let owner = ActorConversationEndpoint::open(
        ActorOperationConfig {
            plan: plan.clone(),
            binding: binding.clone(),
            directory: directory.clone(),
            max_storage_bytes,
            now_unix_ms: crate::mailbox_launch::actor_template::current_time_ms()?,
            current_epoch,
        },
        material,
        |directory| {
            let Some(socket) = coordinator else {
                return Ok(JournalOrder::Unordered);
            };
            // The key signs prepared heads and nothing else.
            let (key, _) = mvm_core::crypto::ed25519_keypair::load_or_init(
                &directory.join("commit.ed25519"),
                &directory.join("commit.ed25519.pub"),
            )
            .map_err(|_| mvm_core::mailbox::frame::Refusal::Unavailable)?;
            let ledger = std::sync::Arc::new(ActorOrdering {
                authority: std::sync::Arc::new(CoordinatorSocket(socket)),
                key,
                workload: plan.workload.0.clone(),
                epoch: ExecutionEpoch::new(plan.execution_epoch)
                    .map_err(|_| mvm_core::mailbox::frame::Refusal::Unavailable)?,
                flags: flags.clone(),
            });
            ordering = Some(std::sync::Arc::clone(&ledger));
            Ok(JournalOrder::Ledger(ledger))
        },
    )
    .map_err(Error::other)?
    .gated(gate.clone());
    let (journal, anchor) = owner.control_journal().map_err(Error::other)?;
    let (policy, mut sealer) = config.keys.trust(current_epoch);
    let service = DurableMailboxService::bind_local(
        &config.socket,
        LAUNCH_LIMITS,
        policy.with_grant(&config.grant)?.gated(gate),
        signer,
        journal,
        anchor,
    )?;
    let remaining_ms = reader
        .capability
        .grant
        .expires_at_unix_ms
        .min(plan.valid_until.unix_millis())
        .saturating_sub(crate::mailbox_launch::actor_template::current_time_ms()?);
    let remaining = Duration::from_millis(u64::try_from(remaining_ms).unwrap_or(0));
    let started = std::time::Instant::now();
    let ordered = || {
        ordering.as_ref().is_none_or(|ordering| {
            stop_if_unordered(&ordering.flags.refused, &ordering.flags.unknown).is_ok()
        })
    };
    let active =
        || started.elapsed() < remaining && keep_serving(life, &config.vm_state_dir) && ordered();
    service.install_guest_reader(reader)?;
    service.install_conversation(binding, owner)?;
    ready.announce()?;
    while active() {
        let result = service.serve_guest_while(&config.route, &mut sealer, active);
        match result {
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound
                        | ErrorKind::ConnectionRefused
                        | ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::BrokenPipe
                        | ErrorKind::TimedOut
                        | ErrorKind::Interrupted
                ) =>
            {
                std::thread::sleep(POLL_INTERVAL.min(remaining.saturating_sub(started.elapsed())));
            }
            Err(error) => return Err(error),
        }
    }
    match &ordering {
        Some(ordering) => stop_if_unordered(&ordering.flags.refused, &ordering.flags.unknown),
        None => Ok(()),
    }
}

fn serve_local(
    life: Lifetime,
    ready: &restart::Readiness,
    flags: &OrderingFlags,
    plan: &ExecutionPlan,
    config: MailboxProcessConfig,
) -> Result<()> {
    let MailboxProcessConfig {
        grant,
        keys,
        actor: _,
        keys_dir,
        home,
        socket,
        route,
        posture,
        reader_boot,
        vm_state_dir,
        coordinator,
    } = config;
    let posture = posture.ok_or_else(|| {
        Error::new(
            ErrorKind::PermissionDenied,
            "production mailbox has no admitted posture",
        )
    })?;
    let vm_name = vm_state_dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "mailbox VM identity is invalid"))?;
    if !keys_dir.is_absolute() {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "mailbox custody directory must be absolute",
        ));
    }
    let binding = reader_boot.as_ref().ok_or_else(|| {
        Error::new(
            ErrorKind::PermissionDenied,
            "production mailbox requires a verified guest reader boot",
        )
    })?;
    let retention = grant.retention.ok_or_else(|| {
        Error::new(
            ErrorKind::PermissionDenied,
            "production mailbox has no signed retention",
        )
    })?;
    let gate = UnitGate::bind(&home, &plan.workload.0)?;
    let current_epoch = gate.epoch();
    let address = mvm_contract::protocol::mailbox::MailboxAddress {
        mailbox: grant.mailbox,
        ..keys.address()
    };
    let retained = RetainedMailboxKeys::open_existing(
        &keys_dir,
        plan,
        vm_name,
        &posture,
        Some(binding.boot),
        address,
    )
    .map_err(Error::other)?;
    if retained.retention().map_err(Error::other)? != retention {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "local mailbox retention differs from signed custody",
        ));
    }
    let paths = retained.storage_paths(&keys_dir).map_err(Error::other)?;
    let derived = keys.with_retained(&retained)?;
    let (signer, _, _) = derived.durable_material();
    let (policy, sealer) = derived.trust(current_epoch);
    let mut sealer = sealer.with_grant(&grant)?;
    mvm_core::private_fs::ensure_private_dir(&paths.source_intents).map_err(Error::other)?;
    sealer.intent_dir = Some(paths.source_intents);
    let coordinator = coordinator.ok_or_else(|| {
        Error::new(
            ErrorKind::PermissionDenied,
            "production mailbox has no policy coordinator to order its commits",
        )
    })?;
    let (commit_key, _) =
        mvm_core::crypto::ed25519_keypair::load_or_init(&paths.commit_key, &paths.commit_key_pub)
            .map_err(Error::other)?;
    // Built before the journal opens so a suffix the anchor has not yet seen
    // is ordered by the same authority as a live commit.
    let Coordinated {
        anchor,
        refused,
        unknown,
        retention: retention_flag,
        enrolled,
    } = coordinate_with(
        FileJournalAnchor::open(&paths.anchor, address, retained.anchor_key())
            .map_err(Error::other)?,
        std::sync::Arc::new(CoordinatorSocket(coordinator)),
        Destination {
            id: paths.destination,
            workload: plan.workload.0.clone(),
            epoch: ExecutionEpoch::new(plan.execution_epoch).map_err(Error::other)?,
            key: commit_key,
        },
        flags.clone(),
    )
    .map_err(Error::other)?;
    let journal = MailboxJournal::open_local_with_custody(
        &paths.journal,
        retained.history_reference(),
        signer.verifying_key(),
        LOCAL_JOURNAL_LIMITS,
        &retained,
        &anchor,
        retention,
    )
    .map_err(Error::other)?;
    require_reached(&anchor, &enrolled).map_err(Error::other)?;
    let reader = reader::load_or_enroll(
        &vm_state_dir,
        &grant,
        binding.clone(),
        &sealer.capability,
        &signer,
    )?;
    let service = DurableMailboxService::bind_local(
        &socket,
        LAUNCH_LIMITS,
        policy.with_grant(&grant)?.gated(gate),
        signer,
        journal,
        anchor,
    )?;
    service.install_guest_reader(reader)?;
    ready.announce()?;
    let still_ordered = || stop_if_unordered(&refused, &unknown).is_ok();
    let unit = plan.workload.0.as_str();
    while keep_serving(life, &vm_state_dir) && still_ordered() {
        if workload_is_quarantined(&home, unit, current_epoch) {
            return Err(run_retention_pass(&service, &retention_flag));
        }
        if service
            .serve_guest_while(&route, &mut sealer, || {
                keep_serving(life, &vm_state_dir) && still_ordered()
            })
            .is_err()
        {
            std::thread::sleep(POLL_INTERVAL);
        }
        stop_if_unordered(&refused, &unknown)?;
        // Read again: the wait on the guest can outlast a quarantine, and an
        // unmarked expiry commit after one is refused and poisons the journal.
        if workload_is_quarantined(&home, unit, current_epoch) {
            return Err(run_retention_pass(&service, &retention_flag));
        }
        match service.maintain_local() {
            Ok(()) | Err(JournalError::MaintenancePending) => {}
            Err(error) => return Err(Error::other(error)),
        }
    }
    stop_if_unordered(&refused, &unknown)?;
    // The loop also ends on a stop request or a dead VM, and an operator stops
    // the VM right after quarantining it.
    if workload_is_quarantined(&home, unit, current_epoch) {
        return Err(run_retention_pass(&service, &retention_flag));
    }
    Ok(())
}

/// Does the ledger name this helper's workload quarantined? Any other gate
/// outcome, including an unreadable ledger, is not a quarantine.
fn workload_is_quarantined(home: &Path, unit: &str, epoch: ExecutionEpoch) -> bool {
    mvm_core::host_interface::epoch_gate::CommandGate::load_at(home).is_ok_and(|gate| {
        matches!(
            gate.admit(unit, epoch),
            Err(mvm_core::host_interface::error::Denial::WorkloadQuarantined(_))
        )
    })
}

/// Rounds of maintenance the final pass runs before giving up.
const RETENTION_ROUNDS: usize = 64;

/// The one pass a helper makes once its workload is quarantined: expire and
/// compact under commits the ledger accepts as retention-only, then report the
/// quarantine as the reason to exit.
fn run_retention_pass(service: &DurableMailboxService, retention: &AtomicBool) -> Error {
    retention.store(true, Ordering::SeqCst);
    for _ in 0..RETENTION_ROUNDS {
        match service.maintain_local() {
            Err(JournalError::MaintenancePending) => {}
            Ok(()) => break,
            Err(error) => {
                tracing::warn!(%error, "the retention pass after a quarantine stopped early");
                break;
            }
        }
    }
    Error::new(
        ErrorKind::PermissionDenied,
        "the workload is quarantined; the mailbox helper stopped after its retention pass",
    )
}

fn vm_is_alive(state_dir: &Path) -> bool {
    mvm_vmm::host::process_liveness::state_dir_has_live_process(state_dir)
}

/// Set by SIGTERM in the helper process.
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop_signal(_: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

/// Make SIGTERM end the serving loop instead of the process, so a helper that
/// is stopped with its VM still runs its exit path. The helper binary calls
/// this once before it serves.
pub fn stop_on_sigterm() {
    // SAFETY: the handler is one atomic store, which is async-signal-safe.
    unsafe {
        let handler = on_stop_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::signal(libc::SIGTERM, handler);
    }
}

/// What bounds one helper's serving: its launcher and a request to stop.
#[derive(Clone, Copy)]
struct Lifetime {
    launcher: libc::pid_t,
    stop: &'static AtomicBool,
}

fn keep_serving(life: Lifetime, state_dir: &Path) -> bool {
    !life.stop.load(Ordering::SeqCst)
        && state_dir.exists()
        && endpoint_needed(launcher_is_alive(life.launcher), vm_is_alive(state_dir))
}

/// The process config for `grant` on the VM at `state_dir`, with keys derived
/// from the host key directory `keys_dir` and a fresh per-epoch secret minted
/// into `state_dir`. A failure after the mint shreds the secret again. `home`
/// is where the service reads its unit's current epoch when it binds.
pub fn build_config(
    keys_dir: &Path,
    home: &Path,
    grant: &MailboxGrant,
    state_dir: &Path,
    route: HostDialRoute,
) -> Result<MailboxProcessConfig> {
    let secret = mint_epoch_secret(state_dir)?;
    let keys = derive_launch_keys(keys_dir, grant, &secret).inspect_err(|_| {
        let _ = shred_epoch_secret(state_dir);
    })?;
    Ok(MailboxProcessConfig {
        grant: *grant,
        keys,
        actor: None,
        keys_dir: keys_dir.to_path_buf(),
        home: home.to_path_buf(),
        socket: mvm_core::config::vm_mailbox_socket_at(state_dir),
        route,
        posture: None,
        reader_boot: None,
        vm_state_dir: state_dir.to_path_buf(),
        coordinator: None,
    })
}

fn load_reader_boot_for_plan(
    state_dir: &Path,
    plan: &ExecutionPlan,
) -> Result<Option<MailboxReaderBootBinding>> {
    use base64::Engine as _;
    let path = state_dir.join(MAILBOX_READER_BOOT_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "mailbox reader boot binding is not a regular file",
            ));
        }
        Ok(_) => {}
    }
    let binding = MailboxReaderBootBinding::load(state_dir).map_err(Error::other)?;
    binding.check_plan(plan).map_err(|_| {
        Error::new(
            ErrorKind::PermissionDenied,
            "mailbox reader boot binding does not match the admitted plan",
        )
    })?;
    let identity = mvm_vmm::host::flowmux_identity::load_inheritable_identity(state_dir)
        .map_err(Error::other)?
        .ok_or_else(|| Error::new(ErrorKind::PermissionDenied, "guest identity is absent"))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(identity.guest_verifying_key_base64)
        .map_err(|_| Error::new(ErrorKind::InvalidData, "guest identity encoding is invalid"))?;
    if bytes != binding.guest_identity_key {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "mailbox ACK key belongs to a different guest boot identity",
        ));
    }
    Ok(Some(binding))
}

/// The command that starts the process: no arguments, an empty environment,
/// its own process group, config over a pipe. The process parses guest bytes
/// and holds derived keys, and reads no variable, so it is given none.
fn command(bin: &Path) -> Command {
    let mut cmd = mvm_core::env_hygiene::helper_command(bin);
    cmd.env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    #[cfg(feature = "hvf-live-validation")]
    cmd.stderr(Stdio::inherit());
    cmd
}

fn wait_ready(mut stdout: impl std::io::Read + Send + 'static, timeout: Duration) -> Result<()> {
    let (tx, rx) = sync_channel(1);
    std::thread::spawn(move || {
        let mut marker = [0u8; READY_MARKER.len()];
        let outcome = stdout.read_exact(&mut marker).map(|()| marker);
        let _ = tx.send(outcome);
    });
    let marker = rx
        .recv_timeout(timeout)
        .map_err(|_| Error::new(ErrorKind::TimedOut, "mailbox helper readiness timed out"))??;
    if &marker != READY_MARKER {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "mailbox helper sent an invalid readiness marker",
        ));
    }
    Ok(())
}

/// Refuse a launch whose plan grants a mailbox on a backend that cannot reach
/// the guest's mailbox port. The guest would be told to serve a port nobody
/// dials, so the launch fails instead.
fn require_wired(plan: &ExecutionPlan, backend: &AnyBackend) -> Result<()> {
    crate::mailbox_launch::require_legacy_launch(plan.mailbox.as_ref())?;
    if plan.mailbox.is_some() && !backend.capabilities().guest_mailbox {
        return Err(Error::new(
            ErrorKind::Unsupported,
            format!(
                "the plan grants a mailbox, which the {:?} backend cannot serve",
                backend.kind()
            ),
        ));
    }
    Ok(())
}

/// The plan `config` boots under, when it grants a mailbox. Read the way the
/// guest's `mvm.mailbox=1` cmdline token reads it, so the two cannot disagree.
fn granted_plan(config: &VmStartConfig) -> Result<Option<ExecutionPlan>> {
    let Some(json) = config.plan_json.as_deref() else {
        return Ok(None);
    };
    let plan = mvm_core::plan::plan_from_admitted_json(json).map_err(|_| {
        Error::new(
            ErrorKind::InvalidData,
            "mailbox launch plan is malformed or unsupported",
        )
    })?;
    Ok(plan.mailbox.is_some().then_some(plan))
}

/// Refuse, before the VM boots, a config whose guest would be told to serve a
/// mailbox this backend cannot.
pub fn require_servable(
    config: &VmStartConfig,
    backend: &AnyBackend,
    posture: Option<&MailboxLaunchPosture>,
) -> anyhow::Result<()> {
    match granted_plan(config)? {
        Some(plan) => {
            let posture = posture.ok_or_else(|| {
                Error::new(
                    ErrorKind::PermissionDenied,
                    "mailbox launch has no admitted posture",
                )
            })?;
            posture.verify(&plan, &config.name)?;
            crate::mailbox_launch::actor_template::verify_plan(
                &mvm_core::config::mvm_keys_dir(),
                &plan,
            )?;
            if posture.variant() == Variant::Prod
                && plan.mailbox.is_some_and(|grant| grant.retention.is_none())
            {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    "production mailbox requires signed retention",
                )
                .into());
            }
            Ok(require_wired(&plan, backend)?)
        }
        None => Ok(()),
    }
}

/// Serve the mailbox `config` grants, now that its VM `id` is up on `backend`.
/// The cmdline token and this process come from the same plan, so a guest
/// asserts a mailbox exactly when one is served. A grant that cannot be served
/// stops the VM and fails the launch.
pub fn serve_started(
    backend: &AnyBackend,
    id: &VmId,
    config: &VmStartConfig,
    posture: Option<&MailboxLaunchPosture>,
) -> anyhow::Result<()> {
    serve_started_with(backend, id, config, posture, spawn_for_launch)
}

/// A mailbox launch refusal whose compensating VM stop could not be confirmed.
#[derive(Debug, thiserror::Error)]
#[error("{primary:#}; mailbox rollback remains unconfirmed: {stop:#}")]
pub struct MailboxStopUnconfirmed {
    #[source]
    primary: anyhow::Error,
    stop: anyhow::Error,
}

fn serve_started_with(
    backend: &AnyBackend,
    id: &VmId,
    config: &VmStartConfig,
    posture: Option<&MailboxLaunchPosture>,
    spawn: impl FnOnce(
        &ExecutionPlan,
        &AnyBackend,
        &str,
        Option<&MailboxLaunchPosture>,
    ) -> Result<Option<u32>>,
) -> anyhow::Result<()> {
    let outcome = (|| -> anyhow::Result<()> {
        let Some(plan) = granted_plan(config)? else {
            return Ok(());
        };
        require_servable(config, backend, posture)?;
        spawn(&plan, backend, &id.0, posture)?;
        Ok(())
    })();
    if let Err(error) = outcome {
        let primary = error.context("the granted guest mailbox could not be served");
        if let Err(stop) = backend.stop(id) {
            tracing::warn!(vm = %id.0, error = %stop, "stopping a VM whose mailbox could not be served failed");
            return Err(anyhow::Error::new(MailboxStopUnconfirmed { primary, stop }));
        }
        return Err(primary);
    }
    Ok(())
}

/// Start the mailbox process for a launched VM when `plan` grants a mailbox
/// and `backend` declares the capability; its pid, or `None` when nothing was started.
pub fn spawn_for_launch(
    plan: &ExecutionPlan,
    backend: &AnyBackend,
    vm_name: &str,
    posture: Option<&MailboxLaunchPosture>,
) -> Result<Option<u32>> {
    Ok(spawn_for_launch_owned(plan, backend, vm_name, posture)?.map(|child| child.id()))
}

/// Retain the original mailbox process for a lifecycle owner that verifies exit.
pub fn spawn_for_launch_owned(
    plan: &ExecutionPlan,
    backend: &AnyBackend,
    vm_name: &str,
    posture: Option<&MailboxLaunchPosture>,
) -> Result<Option<std::process::Child>> {
    let Some(grant) = &plan.mailbox else {
        return Ok(None);
    };
    let posture = posture.ok_or_else(|| {
        Error::new(
            ErrorKind::PermissionDenied,
            "mailbox launch has no admitted posture",
        )
    })?;
    posture.verify(plan, vm_name).map_err(Error::other)?;
    crate::mailbox_launch::actor_template::verify_plan(&mvm_core::config::mvm_keys_dir(), plan)?;
    if posture.variant() == Variant::Prod && grant.retention.is_none() {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "production mailbox requires signed retention",
        ));
    }
    require_wired(plan, backend)?;
    let state_dir = mvm_core::config::vm_state_dir(vm_name);
    let route = backend
        .host_dial_route(&state_dir, MAILBOX_PORT)
        .ok_or_else(|| {
            Error::new(
                ErrorKind::Unsupported,
                format!(
                    "the {:?} backend names no route to the guest's mailbox port",
                    backend.kind()
                ),
            )
        })?;
    let home = PathBuf::from(mvm_core::config::mvm_home());
    let mut config = build_config(
        &mvm_core::config::mvm_keys_dir(),
        &home,
        grant,
        &state_dir,
        route,
    )?;
    let started = (|| {
        if plan.workflow.is_some() {
            config.actor =
                crate::mailbox_launch::actor_template::endpoint_material(&config.keys_dir, plan)?;
            if config.actor.is_none() {
                return Err(Error::new(
                    ErrorKind::PermissionDenied,
                    "actor mailbox material is missing",
                ));
            }
        }
        config.reader_boot = load_reader_boot_for_plan(&state_dir, plan)?;
        if config.actor.is_none() && posture.variant() == Variant::Prod {
            let binding = config.reader_boot.as_ref().ok_or_else(|| {
                Error::new(
                    ErrorKind::PermissionDenied,
                    "production mailbox requires guest boot binding",
                )
            })?;
            let address = mvm_contract::protocol::mailbox::MailboxAddress {
                mailbox: grant.mailbox,
                ..config.keys.address()
            };
            RetainedMailboxKeys::provision_or_open(
                &config.keys_dir,
                plan,
                vm_name,
                posture,
                Some(binding.boot),
                address,
            )
            .map_err(Error::other)?;
        }
        if posture.variant() == Variant::Prod {
            config.coordinator =
                Some(crate::policy_generation::coordinator::ensure(&home).map_err(Error::other)?);
        }
        config.posture =
            Some(posture.handoff(config.reader_boot.as_ref().map(|binding| binding.boot)));
        spawn_serving(&config, &state_dir)
    })();
    if started.is_err() {
        let _ = shred_epoch_secret(&state_dir);
    }
    started
}

fn spawn_serving(
    config: &MailboxProcessConfig,
    state_dir: &Path,
) -> Result<Option<std::process::Child>> {
    let bin = mvm_vmm::host::broker_services_spawn::resolve_subprocess_bin_to_spawn(&AuxBin::new(
        MAILBOX_BIN,
        MAILBOX_BIN_ENV,
        "mvm-hostd",
    ))
    .map_err(|e| Error::new(ErrorKind::NotFound, format!("{e:#}")))?;
    let mut child = command(&bin).spawn()?;
    let written = child
        .stdin
        .take()
        .ok_or_else(|| Error::other("mvm-mailbox stdin was not piped"))
        .and_then(|mut stdin| stdin.write_all(&serde_json::to_vec(config)?));
    if let Err(error) = written {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let ready = child
        .stdout
        .take()
        .ok_or_else(|| Error::other("mvm-mailbox stdout was not piped"))
        .and_then(|stdout| wait_ready(stdout, READY_TIMEOUT));
    if let Err(error) = ready {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    if let Err(error) = std::fs::write(state_dir.join(MAILBOX_PID_FILE), child.id().to_string()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    Ok(Some(child))
}

#[cfg(test)]
mod retention_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mailbox_commit::coordinate;
    use mvm_contract::protocol::mailbox::{ExecutionEpoch, MailboxId};
    use std::sync::Arc;

    #[test]
    fn helper_readiness_requires_the_exact_marker_before_launch_succeeds() {
        let timeout = Duration::from_millis(100);
        assert!(wait_ready(std::io::Cursor::new(*READY_MARKER), timeout).is_ok());
        assert_eq!(
            wait_ready(std::io::Cursor::new(*b"WRONG\n"), timeout)
                .expect_err("wrong marker")
                .kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            wait_ready(std::io::Cursor::new(Vec::<u8>::new()), timeout)
                .expect_err("helper exited")
                .kind(),
            ErrorKind::UnexpectedEof
        );
        let (blocked, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(
            wait_ready(blocked, Duration::from_millis(1))
                .expect_err("silent helper cannot hang the launch")
                .kind(),
            ErrorKind::TimedOut
        );
        drop(peer);
    }

    fn test_route() -> HostDialRoute {
        HostDialRoute::PortSocket(PathBuf::from("/p"))
    }

    #[test]
    fn the_config_round_trips_each_route() {
        let dir = keys_dir();
        let state = tempfile::tempdir().unwrap();
        for route in [test_route(), HostDialRoute::Mux(PathBuf::from("/m"))] {
            let config = build_config(
                dir.path(),
                dir.path(),
                &grant(dir.path()),
                state.path(),
                route.clone(),
            )
            .unwrap();
            let back = parse(&serde_json::to_vec(&config).unwrap()).unwrap();
            assert_eq!(back.route, route);
        }
    }

    #[test]
    fn firecracker_and_hvf_name_the_routes_the_process_used_to_hardcode() {
        let state = Path::new("/vm");
        assert!(matches!(
            backend_named("firecracker").host_dial_route(state, MAILBOX_PORT),
            Some(HostDialRoute::Mux(_))
        ));
        assert_eq!(
            backend_named("hvf").host_dial_route(state, MAILBOX_PORT),
            Some(HostDialRoute::PortSocket(
                mvm_core::config::vm_hvf_vsock_port_socket_at(state, MAILBOX_PORT)
            ))
        );
    }

    fn test_secret() -> mvm_core::crypto::aead::Key {
        mvm_core::crypto::aead::Key::from_bytes([5; 32])
    }

    fn keys_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        crate::audit::host_keypair::load_or_init_at(dir.path()).unwrap();
        dir
    }

    fn accept_guest(listener: &std::os::unix::net::UnixListener) -> std::os::unix::net::UnixStream {
        use std::os::fd::AsRawFd as _;
        let mut ready = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `ready` is a live pollfd for this owned listener, valid for one entry.
        let result = unsafe { libc::poll(&mut ready, 1, 10_000) };
        assert_eq!(result, 1, "helper did not dial before the guest deadline");
        assert_ne!(
            ready.revents & libc::POLLIN,
            0,
            "guest port was not readable"
        );
        let (stream, _) = listener.accept().expect("helper dialed guest port");
        stream
            .set_nonblocking(false)
            .expect("blocking guest exchange");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("bounded guest read");
        stream
    }

    fn grant(dir: &Path) -> MailboxGrant {
        let mailbox = MailboxId::from_bytes([4; 32]);
        MailboxGrant {
            mailbox,
            authority_key: crate::mailbox_launch::authority_key_for(
                dir,
                &mailbox,
                ExecutionEpoch::new(1).unwrap(),
            )
            .unwrap()
            .to_bytes(),
            epoch: ExecutionEpoch::new(1).unwrap(),
            report: None,
            retention: None,
            service_blind: None,
        }
    }

    #[test]
    fn an_ungranted_plan_spawns_nothing() {
        let plan = mvm_core::plan::test_support::PlanFixture::new().build();
        assert!(plan.mailbox.is_none());
        let started =
            spawn_for_launch(&plan, &backend_named("firecracker"), "no-such-vm", None).unwrap();
        assert_eq!(started, None);
    }

    fn backend_named(name: &str) -> AnyBackend {
        AnyBackend::from_hypervisor(name)
    }

    #[test]
    fn a_granted_plan_on_an_unwired_backend_is_refused() {
        let dir = keys_dir();
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        plan.mailbox = Some(grant(dir.path()));
        plan.image.name = "no-such-vm".into();
        plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
        let posture = MailboxLaunchPosture::for_test(&plan, Variant::Dev);
        let error = spawn_for_launch(&plan, &backend_named("wasm"), "no-such-vm", Some(&posture))
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Unsupported);
    }

    #[test]
    fn building_the_config_mints_the_secret_in_the_state_dir_and_never_puts_it_in_the_config() {
        let dir = keys_dir();
        let state = tempfile::tempdir().unwrap();
        let path = mvm_core::config::vm_mailbox_secret_at(state.path());
        let config = build_config(
            dir.path(),
            dir.path(),
            &grant(dir.path()),
            state.path(),
            test_route(),
        )
        .unwrap();
        let secret = std::fs::read(&path).unwrap();
        assert_eq!(secret.len(), 32);
        let json = serde_json::to_string(&config).unwrap();
        assert!(!json.contains(&hex::encode(&secret)));
        assert!(
            !json.contains(
                serde_json::to_string(&secret)
                    .unwrap()
                    .trim_matches(['[', ']'])
            )
        );
        // A launch that fails after the mint leaves no secret behind.
        let mut foreign = grant(dir.path());
        foreign.authority_key = [1; 32];
        assert!(
            build_config(dir.path(), dir.path(), &foreign, state.path(), test_route()).is_err()
        );
        assert!(!path.exists());
    }

    #[test]
    fn the_config_refuses_unknown_fields() {
        let dir = keys_dir();
        let state = tempfile::tempdir().unwrap();
        let config = build_config(
            dir.path(),
            dir.path(),
            &grant(dir.path()),
            state.path(),
            test_route(),
        )
        .unwrap();
        let mut value = serde_json::to_value(&config).unwrap();
        assert!(parse(value.to_string().as_bytes()).is_ok());
        value["seed"] = serde_json::json!("00");
        assert!(parse(value.to_string().as_bytes()).is_err());
    }

    #[test]
    fn mailbox_process_dials_only_the_route_declared_by_its_backend() {
        let dir = keys_dir();
        let state = tempfile::tempdir().unwrap();
        let grant = grant(dir.path());
        for (backend, expected_mux) in [("hvf", false), ("firecracker", true)] {
            let backend = backend_named(backend);
            let route = backend.host_dial_route(state.path(), MAILBOX_PORT).unwrap();
            let config =
                build_config(dir.path(), dir.path(), &grant, state.path(), route.clone()).unwrap();
            assert_eq!(matches!(config.route, HostDialRoute::Mux(_)), expected_mux);
            assert_eq!(config.route, route);
        }
        assert!(
            backend_named("wasm")
                .host_dial_route(state.path(), MAILBOX_PORT)
                .is_none()
        );
    }

    #[test]
    fn guest_reader_boot_must_match_the_admitted_plan_and_pinned_guest_identity() {
        use base64::Engine as _;
        use mvm_vmm::host::flowmux_identity::{
            InheritableIdentity, MAILBOX_READER_BOOT_FILE, MailboxAckKeyMaterial,
        };
        let keys = keys_dir();
        let state = tempfile::tempdir().unwrap();
        let guest = ed25519_dalek::SigningKey::from_bytes(&[66; 32]);
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        plan.mailbox = Some(grant(keys.path()));
        plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
        let ack = MailboxAckKeyMaterial::mint().unwrap();
        let binding = MailboxReaderBootBinding::mint(
            &plan,
            guest.verifying_key(),
            ack.verifying_key().to_bytes(),
        )
        .unwrap();
        binding.persist(state.path()).unwrap();
        InheritableIdentity {
            session_id: "guest-current".into(),
            guest_verifying_key_base64: base64::engine::general_purpose::STANDARD
                .encode(guest.verifying_key().as_bytes()),
        }
        .persist(state.path())
        .unwrap();
        assert_eq!(
            load_reader_boot_for_plan(state.path(), &plan).unwrap(),
            Some(binding.clone())
        );
        let mut tampered = plan.clone();
        tampered.audit_labels.insert("changed".into(), "yes".into());
        assert!(
            load_reader_boot_for_plan(state.path(), &tampered).is_err(),
            "a changed plan body cannot reuse its old content address"
        );
        let mut stale = plan.clone();
        stale.nonce = mvm_core::plan::Nonce::from_bytes([99; 16]);
        assert!(load_reader_boot_for_plan(state.path(), &stale).is_err());
        InheritableIdentity {
            session_id: "guest-other".into(),
            guest_verifying_key_base64: base64::engine::general_purpose::STANDARD.encode(
                ed25519_dalek::SigningKey::from_bytes(&[67; 32])
                    .verifying_key()
                    .as_bytes(),
            ),
        }
        .persist(state.path())
        .unwrap();
        assert!(load_reader_boot_for_plan(state.path(), &plan).is_err());
        std::fs::remove_file(state.path().join(MAILBOX_READER_BOOT_FILE)).unwrap();
        let outside = state.path().join("outside");
        std::fs::write(&outside, serde_json::to_vec(&binding).unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, state.path().join(MAILBOX_READER_BOOT_FILE)).unwrap();
        assert!(load_reader_boot_for_plan(state.path(), &plan).is_err());
    }

    #[test]
    fn the_config_carries_no_seed_and_the_command_carries_no_argv_or_env_secret() {
        let dir = keys_dir();
        let seed = std::fs::read(dir.path().join("host-signer.ed25519")).unwrap();
        let state = tempfile::tempdir().unwrap();
        let config = build_config(
            dir.path(),
            dir.path(),
            &grant(dir.path()),
            state.path(),
            test_route(),
        )
        .unwrap();
        let json = serde_json::to_string(&config).unwrap();
        assert!(!json.contains(&hex::encode(&seed)));
        assert!(
            !json.contains(
                serde_json::to_string(&seed)
                    .unwrap()
                    .trim_matches(['[', ']'])
            ),
            "seed bytes in the config"
        );
        let cmd = command(Path::new("/bin/true"));
        assert_eq!(cmd.get_args().count(), 0);
        // Cleared, not filtered: whatever the parent holds is not inherited,
        // and the builder sets nothing back.
        assert_eq!(cmd.get_envs().count(), 0, "no variable is passed");
        let out = command(Path::new("/usr/bin/env"))
            .stdout(Stdio::piped())
            .output()
            .unwrap();
        assert!(out.stdout.is_empty(), "the child's environ is empty");
        for (_, value) in cmd.get_envs() {
            let value = value
                .map(|v| v.to_string_lossy().into_owned())
                .unwrap_or_default();
            assert!(!value.contains(&hex::encode(&seed)));
        }
    }

    fn config_for(grant: Option<MailboxGrant>) -> VmStartConfig {
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        plan.mailbox = grant;
        plan.image.name = "vm-under-test".into();
        plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
        VmStartConfig {
            name: "vm-under-test".into(),
            plan_json: Some(serde_json::to_string(&plan).unwrap()),
            ..Default::default()
        }
    }

    type Spawns = std::cell::RefCell<Vec<String>>;

    #[test]
    fn selector_malformed_present_plan_refuses_instead_of_becoming_no_mailbox() {
        let backend = backend_named("mock");
        for raw in ["not json".to_string(), "{}".to_string()] {
            let config = VmStartConfig {
                plan_json: Some(raw),
                ..Default::default()
            };
            assert!(require_servable(&config, &backend, None).is_err());
        }
        require_servable(&VmStartConfig::default(), &backend, None).unwrap();
        require_servable(&config_for(None), &backend, None).unwrap();
    }

    #[test]
    fn selector_invalid_profile_refuses_at_bare_and_signed_plan_boundaries() {
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        let keys = keys_dir();
        plan.mailbox = Some(grant(keys.path()));
        let signer = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let backend = backend_named("mock");
        for profile in [
            serde_json::json!({"version": 3}),
            serde_json::json!({
                "version": 4,
                "descriptor_commitment": vec![1; 32],
                "owner_policy_commitment": vec![2; 32]
            }),
        ] {
            let mut value = serde_json::to_value(&plan).unwrap();
            value["mailbox"]["service_blind"] = profile;
            let raw = value.to_string();
            let mut signed = mvm_core::plan::sign_plan(&plan, &signer, "test");
            signed.0.payload = raw.as_bytes().to_vec();
            for json in [raw, serde_json::to_string(&signed).unwrap()] {
                let config = VmStartConfig {
                    plan_json: Some(json),
                    ..Default::default()
                };
                assert!(require_servable(&config, &backend, None).is_err());
            }
        }
    }

    #[test]
    fn selector_valid_shape_never_qualifies_a_legacy_mailbox_backend() {
        let keys = keys_dir();
        let mut selected = grant(keys.path());
        selected.service_blind = Some(
            mvm_contract::protocol::mailbox::service_blind::LaunchProfile::new([1; 32], [2; 32])
                .unwrap(),
        );
        selected.retention =
            Some(mvm_contract::protocol::mailbox::MailboxRetentionPolicy::new(10_000).unwrap());
        let config = config_for(Some(selected));
        for variant in [Variant::Dev, Variant::Prod] {
            let posture = posture_for(&config, variant).unwrap();
            for name in ["firecracker", "mock"] {
                let error =
                    require_servable(&config, &backend_named(name), Some(&posture)).unwrap_err();
                assert_eq!(
                    error.to_string(),
                    "service-blind V3 mailbox launch is unavailable"
                );
            }
        }
    }

    #[test]
    fn selector_invalid_started_plan_stops_without_spawning_mailbox() {
        let backend = backend_named("mock");
        let mut config = VmStartConfig {
            name: "invalid-started-plan".into(),
            ..Default::default()
        };
        let id = backend.start(&config).unwrap();
        config.plan_json = Some("invalid".into());
        let result = serve_started_with(&backend, &id, &config, None, |_, _, _, _| {
            panic!("malformed plan cannot spawn a mailbox helper")
        });
        assert!(result.is_err());
        assert!(!matches!(
            backend.status(&id),
            Ok(mvm_core::vm_backend::VmStatus::Running)
        ));
    }

    #[test]
    fn selector_invalid_started_plan_retains_uncertain_stop_custody() {
        let backend = AnyBackend::Mock(mvm_runtime::mock::MockBackend::new().with_failing_stop());
        let mut config = VmStartConfig {
            name: "invalid-plan-stop-uncertain".into(),
            ..Default::default()
        };
        let id = backend.start(&config).expect("mock starts");
        config.plan_json = Some("invalid".into());

        let error = serve_started_with(&backend, &id, &config, None, |_, _, _, _| {
            panic!("malformed plan cannot spawn a mailbox helper")
        })
        .expect_err("invalid plan refuses");

        assert!(error.is::<MailboxStopUnconfirmed>(), "{error:#}");
        assert!(matches!(
            backend.status(&id),
            Ok(mvm_core::vm_backend::VmStatus::Running)
        ));
    }

    fn posture_for(config: &VmStartConfig, variant: Variant) -> Option<MailboxLaunchPosture> {
        granted_plan(config)
            .unwrap()
            .map(|plan| MailboxLaunchPosture::for_test(&plan, variant))
    }

    fn serve_with(
        config: &VmStartConfig,
        spawns: &Spawns,
        outcome: Result<Option<u32>>,
    ) -> anyhow::Result<()> {
        let backend = AnyBackend::from_hypervisor("firecracker");
        let posture = posture_for(config, Variant::Dev);
        serve_started_with(
            &backend,
            &VmId("vm-under-test".into()),
            config,
            posture.as_ref(),
            |_, _, name, _| {
                spawns.borrow_mut().push(name.to_string());
                outcome
            },
        )
    }

    /// The guest's token and the host process come from one plan: a granted
    /// config has both, an ungranted one neither.
    #[test]
    fn the_token_and_the_host_process_come_together() {
        let dir = keys_dir();
        let token = |c: &VmStartConfig| mvm_vmm::host::egress_bridge::mailbox_cmdline_token(c);
        let spawns = Spawns::default();

        let granted = config_for(Some(grant(dir.path())));
        assert!(token(&granted).is_some());
        serve_with(&granted, &spawns, Ok(Some(7))).unwrap();
        assert_eq!(*spawns.borrow(), ["vm-under-test"]);

        let ungranted = config_for(None);
        let none = Spawns::default();
        assert!(token(&ungranted).is_none());
        serve_with(&ungranted, &none, Ok(Some(7))).unwrap();
        assert!(none.borrow().is_empty());
        assert!(VmStartConfig::default().plan_json.is_none());
        serve_with(&VmStartConfig::default(), &none, Ok(None)).unwrap();
        assert!(none.borrow().is_empty());
    }

    /// An idle process with nothing dialing it still exits once its VM's state
    /// directory is gone, however long the dial loop has been running.
    #[test]
    fn the_process_exits_when_the_state_dir_disappears() {
        let dir = keys_dir();
        let grant = grant(dir.path());
        let state = tempfile::tempdir().unwrap();
        let state_path = state.path().to_path_buf();
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        plan.mailbox = Some(grant);
        plan.image.name = state_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
        std::fs::write(
            state_path.join("plan.json"),
            serde_json::to_vec(&plan).unwrap(),
        )
        .unwrap();
        let config = MailboxProcessConfig {
            keys: derive_launch_keys(dir.path(), &grant, &test_secret()).unwrap(),
            keys_dir: dir.path().to_path_buf(),
            home: dir.path().to_path_buf(),
            grant,
            socket: dir.path().join("mailbox.sock"),
            route: HostDialRoute::PortSocket(dir.path().join("absent-port")),
            posture: Some(MailboxLaunchPosture::for_test(&plan, Variant::Dev).handoff(None)),
            reader_boot: None,
            vm_state_dir: state_path,
            coordinator: None,
            actor: None,
        };
        let socket = config.socket.clone();
        let serving = std::thread::spawn(move || serve(config));
        let started = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !socket.exists() {
            assert!(std::time::Instant::now() < started, "mailbox never bound");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(state);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !serving.is_finished() {
            assert!(std::time::Instant::now() < deadline, "process did not exit");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(serving.join().unwrap(), 0);
    }

    #[test]
    fn dev_send_stays_live_without_a_false_durable_receipt() {
        use mvm_contract::protocol::mailbox::PrincipalId;
        use mvm_core::mailbox::frame::{OWN_MAILBOX_RECIPIENT, OutboxMessage};
        let keys = keys_dir();
        let state = tempfile::tempdir().unwrap();
        let grant = grant(keys.path());
        let vm_name = state
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        plan.mailbox = Some(grant);
        plan.image.name = vm_name;
        plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
        std::fs::write(
            state.path().join("plan.json"),
            serde_json::to_vec(&plan).unwrap(),
        )
        .unwrap();

        let guest_port = keys.path().join("guest-port.sock");
        let listener = std::os::unix::net::UnixListener::bind(&guest_port).unwrap();
        let outbox = keys.path().join("outbox");
        mvm_agentd::mailbox_outbox::write_outbox(
            &outbox,
            &OutboxMessage::new(
                PrincipalId::from_bytes(OWN_MAILBOX_RECIPIENT),
                b"ephemeral dev send".to_vec(),
            ),
        )
        .unwrap();
        let socket = keys.path().join("mailbox.sock");
        let config = MailboxProcessConfig {
            keys: derive_launch_keys(keys.path(), &grant, &test_secret()).unwrap(),
            keys_dir: keys.path().to_path_buf(),
            home: keys.path().to_path_buf(),
            grant,
            socket: socket.clone(),
            route: HostDialRoute::PortSocket(guest_port),
            posture: Some(MailboxLaunchPosture::for_test(&plan, Variant::Dev).handoff(None)),
            reader_boot: None,
            vm_state_dir: state.path().to_path_buf(),
            coordinator: None,
            actor: None,
        };
        let helper = std::thread::spawn(move || serve(config));
        let ready = std::time::Instant::now() + Duration::from_secs(5);
        while !socket.exists() {
            assert!(
                std::time::Instant::now() < ready,
                "dev mailbox did not bind"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let guest = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            mvm_agentd::mailbox_outbox::wait_and_forward_outbox(&mut stream, &outbox).unwrap();
            let (mut reader, _) = listener.accept().unwrap();
            reader
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            mvm_core::mailbox::reader_wire::write_request(
                &mut reader,
                &mvm_core::mailbox::reader_wire::ReaderRequest::Receive,
            )
            .unwrap();
            assert_eq!(
                mvm_core::mailbox::reader_wire::read_response(&mut reader),
                Ok(mvm_core::mailbox::reader_wire::ReaderResponse::Refused {
                    reason: mvm_core::mailbox::frame::Refusal::Unavailable
                }),
                "ephemeral Send cannot grant a guest Receive lease"
            );
        });
        guest.join().unwrap();
        assert_eq!(
            crate::mailbox_service::recv(&socket).unwrap().message,
            Some(hex::encode(b"ephemeral dev send"))
        );
        assert!(!state.path().join("mailbox-journal").exists());
        assert!(!state.path().join("mailbox-anchor").exists());
        drop(state);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !helper.is_finished() {
            assert!(
                std::time::Instant::now() < deadline,
                "ephemeral helper did not stop"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(helper.join().unwrap(), 0);
    }

    #[test]
    fn production_helper_requires_retained_custody_and_returns_signed_local_receipt() {
        use ed25519_dalek::SigningKey;
        use mvm_contract::protocol::mailbox::{DeliveryOutcome, PrincipalId};
        use mvm_core::mailbox::frame::{OWN_MAILBOX_RECIPIENT, OutboxMessage};

        let home = tempfile::tempdir_in("/tmp").expect("isolated host home");
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(home.path());
        let keys_dir = mvm_core::config::mvm_keys_dir();
        crate::audit::host_keypair::load_or_init_at(&keys_dir).expect("host signer");
        let state = tempfile::tempdir_in("/tmp").expect("VM state");
        let mut grant = grant(&keys_dir);
        grant.retention = Some(
            mvm_contract::protocol::mailbox::MailboxRetentionPolicy::new(10_000)
                .expect("signed retention"),
        );
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        plan.mailbox = Some(grant);
        plan.image.name = state
            .path()
            .file_name()
            .expect("VM name")
            .to_string_lossy()
            .into_owned();
        plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
        std::fs::write(
            state.path().join("plan.json"),
            serde_json::to_vec(&plan).expect("plan"),
        )
        .expect("admitted plan");
        let binding = MailboxReaderBootBinding::mint(
            &plan,
            SigningKey::from_bytes(&[45; 32]).verifying_key(),
            SigningKey::from_bytes(&[44; 32]).verifying_key().to_bytes(),
        )
        .expect("cold boot identity");
        binding.persist(state.path()).expect("persist guest boot");
        {
            use base64::Engine as _;
            mvm_vmm::host::flowmux_identity::InheritableIdentity {
                session_id: "production-guest".into(),
                guest_verifying_key_base64: base64::engine::general_purpose::STANDARD
                    .encode(SigningKey::from_bytes(&[45; 32]).verifying_key().as_bytes()),
            }
            .persist(state.path())
            .expect("persist pinned guest identity");
        }
        let posture = MailboxLaunchPosture::for_test(&plan, Variant::Prod);
        let keys =
            derive_launch_keys(&keys_dir, &grant, &test_secret()).expect("derived mailbox keys");
        let address = mvm_contract::protocol::mailbox::MailboxAddress {
            mailbox: grant.mailbox,
            ..keys.address()
        };
        let retained = RetainedMailboxKeys::provision_or_open(
            &keys_dir,
            &plan,
            &plan.image.name,
            &posture,
            Some(binding.boot),
            address,
        )
        .expect("signed custody");
        let paths = retained.storage_paths(&keys_dir).expect("persistent paths");
        let guest_port = home.path().join("guest-port.sock");
        let listener = std::sync::Arc::new(
            std::os::unix::net::UnixListener::bind(&guest_port).expect("guest port"),
        );
        listener
            .set_nonblocking(true)
            .expect("bounded guest accept");
        let coordinator = crate::policy_generation::coordinator::serve_in_process(home.path())
            .expect("coordinator for the destination");
        let socket = home.path().join("mailbox.sock");
        let restart_keys = keys.clone();
        let restart_binding = binding.clone();
        let wrong_keys = MailboxProcessConfig {
            actor: None,
            keys: keys.clone(),
            keys_dir: home.path().join("missing-keys"),
            home: home.path().to_path_buf(),
            grant,
            socket: socket.clone(),
            route: HostDialRoute::PortSocket(guest_port.clone()),
            posture: Some(posture.handoff(Some(binding.boot))),
            reader_boot: Some(binding.clone()),
            vm_state_dir: state.path().to_path_buf(),
            coordinator: None,
        };
        assert!(
            serve_verified(wrong_keys).is_err(),
            "the helper must load exact retained custody, not use its launch keys alone"
        );
        assert!(!socket.exists(), "failed custody cannot bind a listener");
        let config = MailboxProcessConfig {
            actor: None,
            keys,
            keys_dir: keys_dir.clone(),
            home: home.path().to_path_buf(),
            grant,
            socket: socket.clone(),
            route: HostDialRoute::PortSocket(guest_port.clone()),
            posture: Some(posture.handoff(Some(binding.boot))),
            reader_boot: Some(binding),
            vm_state_dir: state.path().to_path_buf(),
            coordinator: Some(coordinator.clone()),
        };
        let (stopped_tx, stopped_rx) = sync_channel(1);
        let helper = std::thread::spawn(move || {
            let outcome = serve_verified(config);
            let _ = stopped_tx.send(());
            outcome
        });
        let outbox = home.path().join("outbox");
        let message = OutboxMessage::new(
            PrincipalId::from_bytes(OWN_MAILBOX_RECIPIENT),
            b"local report".to_vec(),
        );
        mvm_agentd::mailbox_outbox::write_outbox(&outbox, &message).expect("outbox");
        let retry_outbox = outbox.clone();
        let send_listener = std::sync::Arc::clone(&listener);
        let guest = std::thread::spawn(move || {
            let mut stream = accept_guest(&send_listener);
            mvm_agentd::mailbox_outbox::forward_local_outbox(
                &mut stream,
                &outbox,
                &ed25519_dalek::VerifyingKey::from_bytes(&grant.authority_key).expect("authority"),
                grant.mailbox,
                grant.epoch,
            )
            .expect("verified signed local receipt")
        });
        let accepted = match guest.join() {
            Ok(accepted) => accepted,
            Err(panic) => {
                if helper.is_finished() {
                    panic!(
                        "production helper failed: {:?}",
                        helper.join().expect("helper task")
                    );
                }
                std::panic::resume_unwind(panic);
            }
        };
        assert_eq!(
            accepted.receipt.outcome,
            DeliveryOutcome::AcceptedLocalDurable
        );
        assert!(paths.journal.is_dir(), "history survives outside VM state");
        assert!(paths.anchor.is_file(), "anchor committed before receipt");

        use mvm_contract::protocol::mailbox::{
            DeliveryAckNonce, MailboxDeliveryAck, ProtocolVersion, SignatureAlgorithm,
        };
        use mvm_core::mailbox::reader::{sign_delivery_ack, sign_reader_possession};
        use mvm_core::mailbox::reader_wire::{
            ReaderRequest, ReaderResponse, read_response, write_request,
        };
        let ack_key = SigningKey::from_bytes(&[44; 32]);
        let mut receiving = accept_guest(&listener);
        write_request(&mut receiving, &ReaderRequest::Receive).expect("request Receive");
        let ReaderResponse::Challenge {
            enrollment,
            challenge,
            ..
        } = read_response(&mut receiving).expect("reader challenge")
        else {
            panic!("guest did not receive a boot-bound challenge");
        };
        let signature = sign_reader_possession(&enrollment, &challenge, &ack_key)
            .expect("guest possession proof");
        write_request(
            &mut receiving,
            &ReaderRequest::Possession {
                signature: signature.to_vec(),
            },
        )
        .expect("answer challenge");
        let ReaderResponse::Delivery { lease, payload, .. } =
            read_response(&mut receiving).expect("leased delivery")
        else {
            panic!("guest did not receive a durable lease");
        };
        assert_eq!(payload, b"local report");
        drop(receiving);

        let now: i64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis()
            .try_into()
            .expect("bounded time");
        let signed_ack = sign_delivery_ack(
            MailboxDeliveryAck {
                protocol_version: ProtocolVersion::V1,
                signature_algorithm: SignatureAlgorithm::ED25519,
                lease: *lease,
                ack_nonce: DeliveryAckNonce::from_bytes([66; 16]),
                acknowledged_at_unix_ms: now,
            },
            &ack_key,
        )
        .expect("signed guest ACK");
        let mut forged = signed_ack.clone();
        forged.signature[0] ^= 1;
        let mut rejecting = accept_guest(&listener);
        write_request(
            &mut rejecting,
            &ReaderRequest::Ack {
                signed: Box::new(forged),
            },
        )
        .expect("forged guest ACK request");
        assert_eq!(
            read_response(&mut rejecting),
            Ok(ReaderResponse::Refused {
                reason: mvm_core::mailbox::frame::Refusal::NotAuthorized
            }),
            "a forged guest signature must not complete the lease"
        );
        drop(rejecting);
        let mut acknowledging = accept_guest(&listener);
        write_request(
            &mut acknowledging,
            &ReaderRequest::Ack {
                signed: Box::new(signed_ack.clone()),
            },
        )
        .expect("guest ACK");
        assert_eq!(
            read_response(&mut acknowledging),
            Ok(ReaderResponse::Acknowledged {
                ack: Box::new(signed_ack)
            }),
            "only the guest's exact signed ACK may complete the lease"
        );
        drop(acknowledging);
        drop(listener);
        let state_path = state.path().to_path_buf();
        let parked = home.path().join("paused-vm-state");
        std::fs::rename(&state_path, &parked).expect("stop helper without losing VM state");
        stopped_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("helper stopped after VM state moved");
        helper.join().expect("helper task").expect("clean stop");
        std::fs::rename(&parked, &state_path).expect("restore same VM identity");
        // Every production commit goes through the ledger's owner, a
        // compaction between restarts included.
        let (commit_key, _) = mvm_core::crypto::ed25519_keypair::load_or_init(
            &paths.commit_key,
            &paths.commit_key_pub,
        )
        .expect("commit key");
        let Coordinated { anchor, .. } = coordinate(
            FileJournalAnchor::open(&paths.anchor, address, retained.anchor_key())
                .expect("held local anchor"),
            std::sync::Arc::new(CoordinatorSocket(coordinator.clone())),
            Destination {
                id: paths.destination.clone(),
                workload: plan.workload.0.clone(),
                epoch: ExecutionEpoch::new(plan.execution_epoch).unwrap(),
                key: commit_key,
            },
        )
        .expect("coordinated anchor");
        let mut journal = MailboxJournal::open_local_with_custody(
            &paths.journal,
            retained.history_reference(),
            ed25519_dalek::VerifyingKey::from_bytes(&grant.authority_key).expect("authority"),
            LOCAL_JOURNAL_LIMITS,
            &retained,
            &anchor,
            grant.retention.expect("signed retention"),
        )
        .expect("recover signed guest ACK");
        journal
            .compact_local(now, &restart_keys.durable_material().0, &anchor)
            .expect("checkpoint ACK before helper restart");
        drop(journal);
        drop(anchor);

        std::fs::remove_file(&guest_port).expect("release old guest socket");
        let listener = std::sync::Arc::new(
            std::os::unix::net::UnixListener::bind(&guest_port).expect("restart guest port"),
        );
        listener
            .set_nonblocking(true)
            .expect("bounded guest accept");
        let config = MailboxProcessConfig {
            actor: None,
            keys: restart_keys,
            keys_dir: keys_dir.clone(),
            home: home.path().to_path_buf(),
            grant,
            socket,
            route: HostDialRoute::PortSocket(guest_port),
            posture: Some(posture.handoff(Some(restart_binding.boot))),
            reader_boot: Some(restart_binding),
            vm_state_dir: state_path,
            coordinator: Some(coordinator.clone()),
        };
        let (restarted_tx, restarted_rx) = sync_channel(1);
        let restarted = std::thread::spawn(move || {
            let outcome = serve_verified(config);
            let _ = restarted_tx.send(());
            outcome
        });
        mvm_agentd::mailbox_outbox::write_outbox(&retry_outbox, &message)
            .expect("replay same operation");
        let retry_listener = std::sync::Arc::clone(&listener);
        let retry = std::thread::spawn(move || {
            let mut stream = accept_guest(&retry_listener);
            mvm_agentd::mailbox_outbox::forward_local_outbox(
                &mut stream,
                &retry_outbox,
                &ed25519_dalek::VerifyingKey::from_bytes(&grant.authority_key).expect("authority"),
                grant.mailbox,
                grant.epoch,
            )
            .expect("recover exact signed receipt")
        })
        .join()
        .expect("retry guest");
        assert_eq!(retry, accepted, "checkpoint retained exact acceptance");
        let mut receiving = accept_guest(&listener);
        write_request(&mut receiving, &ReaderRequest::Receive).expect("Receive after restart");
        let ReaderResponse::Challenge {
            enrollment,
            challenge,
            ..
        } = read_response(&mut receiving).expect("restart challenge")
        else {
            panic!("guest reader enrollment was not restored");
        };
        let signature = sign_reader_possession(&enrollment, &challenge, &ack_key)
            .expect("same guest boot possession");
        write_request(
            &mut receiving,
            &ReaderRequest::Possession {
                signature: signature.to_vec(),
            },
        )
        .expect("answer restart challenge");
        assert_eq!(
            read_response(&mut receiving),
            Ok(ReaderResponse::Empty),
            "signed ACK must remain terminal after checkpoint and restart"
        );
        drop(receiving);
        drop(listener);
        drop(state);
        restarted_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("restarted helper stopped after VM teardown");
        restarted
            .join()
            .expect("restarted helper task")
            .expect("clean stop");
        assert!(
            paths.journal.is_dir(),
            "VM teardown cannot erase accepted history"
        );
    }

    /// What the helper's whole loop did when its workload was quarantined while
    /// it was parked waiting on the guest.
    struct QuarantinedLoop {
        outcome: Error,
        before: u64,
        after: u64,
    }

    /// A production helper's inputs with an in-process coordinator, before the
    /// helper runs. `env` keeps the isolated MVM home in force.
    struct ProductionLoop {
        _env: mvm_core::util::test_env::TestEnv,
        home: tempfile::TempDir,
        _state: tempfile::TempDir,
        state_path: PathBuf,
        grant: MailboxGrant,
        plan: ExecutionPlan,
        config: MailboxProcessConfig,
        listener: std::os::unix::net::UnixListener,
        coordinator: PathBuf,
        destination: String,
        expires_at_ms: i64,
    }

    /// The guest's messages are sealed under a template that expires them
    /// `expires_in_ms` after the keys are derived.
    fn production_loop(expires_in_ms: i64) -> ProductionLoop {
        use ed25519_dalek::SigningKey;

        let home = tempfile::tempdir_in("/tmp").expect("isolated host home");
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(home.path());
        let keys_dir = mvm_core::config::mvm_keys_dir();
        crate::audit::host_keypair::load_or_init_at(&keys_dir).expect("host signer");
        let state = tempfile::tempdir_in("/tmp").expect("VM state");
        let mut grant = grant(&keys_dir);
        grant.retention = Some(
            mvm_contract::protocol::mailbox::MailboxRetentionPolicy::new(10_000)
                .expect("signed retention"),
        );
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        plan.mailbox = Some(grant);
        plan.image.name = state
            .path()
            .file_name()
            .expect("VM name")
            .to_string_lossy()
            .into_owned();
        plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
        std::fs::write(
            state.path().join("plan.json"),
            serde_json::to_vec(&plan).expect("plan"),
        )
        .expect("admitted plan");
        let binding = MailboxReaderBootBinding::mint(
            &plan,
            SigningKey::from_bytes(&[45; 32]).verifying_key(),
            SigningKey::from_bytes(&[44; 32]).verifying_key().to_bytes(),
        )
        .expect("cold boot identity");
        binding.persist(state.path()).expect("persist guest boot");
        {
            use base64::Engine as _;
            mvm_vmm::host::flowmux_identity::InheritableIdentity {
                session_id: "production-guest".into(),
                guest_verifying_key_base64: base64::engine::general_purpose::STANDARD
                    .encode(SigningKey::from_bytes(&[45; 32]).verifying_key().as_bytes()),
            }
            .persist(state.path())
            .expect("persist pinned guest identity");
        }
        // An operator template that expires the guest's messages in seconds.
        let default_keys =
            derive_launch_keys(&keys_dir, &grant, &test_secret()).expect("default keys");
        let (_, sealer) = default_keys.trust(grant.epoch);
        let expires = crate::mailbox_launch::actor_template::current_time_ms().expect("clock")
            + expires_in_ms;
        let mut template = crate::mailbox_launch::MailboxTemplate {
            capability: sealer.capability,
            header: sealer.header,
            routing: sealer.routing,
        };
        template.capability.expires_at_unix_ms = expires;
        template.header.expires_at_unix_ms = expires;
        template.routing.expires_at_unix_ms = expires;
        std::fs::write(
            keys_dir.join("mailbox-template.json"),
            serde_json::to_vec(&template).expect("template"),
        )
        .expect("operator template");
        let posture = MailboxLaunchPosture::for_test(&plan, Variant::Prod);
        let keys =
            derive_launch_keys(&keys_dir, &grant, &test_secret()).expect("derived mailbox keys");
        let address = mvm_contract::protocol::mailbox::MailboxAddress {
            mailbox: grant.mailbox,
            ..keys.address()
        };
        let retained = RetainedMailboxKeys::provision_or_open(
            &keys_dir,
            &plan,
            &plan.image.name,
            &posture,
            Some(binding.boot),
            address,
        )
        .expect("signed custody");
        let paths = retained.storage_paths(&keys_dir).expect("persistent paths");
        let guest_port = home.path().join("guest-port.sock");
        let listener = std::os::unix::net::UnixListener::bind(&guest_port).expect("guest port");
        listener
            .set_nonblocking(true)
            .expect("bounded guest accept");
        let coordinator = crate::policy_generation::coordinator::serve_in_process(home.path())
            .expect("coordinator for the destination");
        let config = MailboxProcessConfig {
            actor: None,
            keys,
            keys_dir: keys_dir.clone(),
            home: home.path().to_path_buf(),
            grant,
            socket: home.path().join("mailbox.sock"),
            route: HostDialRoute::PortSocket(guest_port),
            posture: Some(posture.handoff(Some(binding.boot))),
            reader_boot: Some(binding),
            vm_state_dir: state.path().to_path_buf(),
            coordinator: Some(coordinator.clone()),
        };
        ProductionLoop {
            _env: env,
            home,
            state_path: state.path().to_path_buf(),
            _state: state,
            grant,
            plan,
            config,
            listener,
            coordinator,
            destination: paths.destination,
            expires_at_ms: expires,
        }
    }

    /// One message the guest sends to its own mailbox, as the helper answers it.
    fn guest_try_send(fixture: &ProductionLoop, text: &[u8]) -> std::result::Result<(), String> {
        use mvm_contract::protocol::mailbox::PrincipalId;
        use mvm_core::mailbox::frame::{OWN_MAILBOX_RECIPIENT, OutboxMessage};
        let outbox = fixture.home.path().join("outbox");
        let message = OutboxMessage::new(
            PrincipalId::from_bytes(OWN_MAILBOX_RECIPIENT),
            text.to_vec(),
        );
        mvm_agentd::mailbox_outbox::write_outbox(&outbox, &message).expect("outbox");
        guest_forward(fixture)
    }

    /// Send what the guest's outbox still holds, as after an unanswered send.
    fn guest_forward(fixture: &ProductionLoop) -> std::result::Result<(), String> {
        let outbox = fixture.home.path().join("outbox");
        let mut stream = accept_guest(&fixture.listener);
        mvm_agentd::mailbox_outbox::forward_local_outbox(
            &mut stream,
            &outbox,
            &ed25519_dalek::VerifyingKey::from_bytes(&fixture.grant.authority_key)
                .expect("authority"),
            fixture.grant.mailbox,
            fixture.grant.epoch,
        )
        .map(|_| ())
        .map_err(|error| format!("{error:?}"))
    }

    fn guest_sends(fixture: &ProductionLoop, text: &[u8]) {
        guest_try_send(fixture, text).expect("accepted");
    }

    fn destination_cursor(fixture: &ProductionLoop) -> u64 {
        let bytes = mvm_core::host_interface::workload::read_ledger_bytes_at(fixture.home.path())
            .expect("ledger readable")
            .expect("ledger exists");
        serde_json::from_slice::<mvm_core::host_interface::workload::CanonicalLedger>(&bytes)
            .expect("ledger parses")
            .destinations[fixture.destination.as_str()]
        .tip
        .cursor
    }

    /// With `overdue` the quarantine lands once the guest's message is past
    /// expiry, otherwise before. The helper is parked on its next guest
    /// connection; closing that connection wakes the loop after the
    /// quarantine.
    fn run_loop_through_a_quarantine(overdue: bool) -> QuarantinedLoop {
        quarantine_a_parked_helper(overdue, false)
    }

    /// As above; with `stop` the helper is woken by a stop request, as when
    /// its VM is stopped, instead of by a guest connection.
    fn quarantine_a_parked_helper(overdue: bool, stop: bool) -> QuarantinedLoop {
        let expires_in_ms: i64 = if overdue { 3_000 } else { 60_000 };
        let fixture = production_loop(expires_in_ms);
        let config = fixture.config.clone();
        let (stopped_tx, stopped_rx) = sync_channel(1);
        let stop_request: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let helper = std::thread::spawn(move || {
            let outcome = serve_restarting(config, restart::Backoff::default(), stop_request);
            let _ = stopped_tx.send(());
            outcome
        });
        guest_sends(&fixture, b"expires soon");
        let expires = crate::mailbox_launch::actor_template::current_time_ms().expect("clock")
            + expires_in_ms;
        // Past expiry, with the helper parked on its next guest connection.
        if overdue {
            let now = crate::mailbox_launch::actor_template::current_time_ms().expect("clock");
            std::thread::sleep(Duration::from_millis(
                u64::try_from(expires - now).unwrap_or(0) + 500,
            ));
        }
        let before = destination_cursor(&fixture);
        let workload = fixture.plan.workload.0.clone();
        crate::policy_generation::coordinator::commit_workload(
            &fixture.coordinator,
            &mvm_core::host_interface::workload::WorkloadChange::Quarantine { workload },
        )
        .expect("quarantine");
        assert!(
            !helper.is_finished(),
            "the helper does not stop on a ledger change alone"
        );
        if stop {
            stop_request.store(true, Ordering::SeqCst);
        } else {
            drop(accept_guest(&fixture.listener));
        }
        let stopped = stopped_rx.recv_timeout(Duration::from_secs(20));
        let outcome = if stopped.is_ok() {
            helper.join().expect("helper task")
        } else {
            panic!("the helper did not stop within the bound after the quarantine")
        };
        QuarantinedLoop {
            outcome: outcome.expect_err("a quarantined helper never ends cleanly"),
            before,
            after: destination_cursor(&fixture),
        }
    }

    #[test]
    fn a_quarantine_while_the_helper_serves_ends_it_with_the_retention_pass() {
        let run = run_loop_through_a_quarantine(false);
        assert_eq!(
            run.outcome.kind(),
            ErrorKind::PermissionDenied,
            "{:?}",
            run.outcome
        );
    }

    #[test]
    fn a_helper_stopped_after_a_quarantine_still_expires_an_overdue_message() {
        let run = quarantine_a_parked_helper(true, true);
        assert_eq!(
            run.outcome.kind(),
            ErrorKind::PermissionDenied,
            "{:?}",
            run.outcome
        );
        assert!(
            run.after > run.before,
            "the expiry reached the ledger after the stop request: {} -> {}",
            run.before,
            run.after
        );
    }

    /// A helper that served one message due in `expires_in_ms` and was then
    /// stopped, as when its VM is stopped; the fixture it ran against.
    fn stopped_helper_with_a_message(expires_in_ms: i64) -> ProductionLoop {
        let fixture = production_loop(expires_in_ms);
        let config = fixture.config.clone();
        let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let (done_tx, done_rx) = sync_channel(1);
        std::thread::spawn(move || {
            let _ = done_tx.send(serve_restarting(config, restart::Backoff::default(), stop));
        });
        guest_sends(&fixture, b"left behind");
        stop.store(true, Ordering::SeqCst);
        done_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the helper stops on request")
            .expect("a clean stop");
        fixture
    }

    fn offline_expiry(fixture: &ProductionLoop) -> Result<offline::MailboxExpiry> {
        offline_expiry_at(
            fixture,
            crate::mailbox_launch::actor_template::current_time_ms().expect("clock"),
        )
    }

    fn offline_expiry_at(fixture: &ProductionLoop, now_ms: i64) -> Result<offline::MailboxExpiry> {
        let keys_dir = mvm_core::config::mvm_keys_dir();
        offline::expire(&offline::Store {
            keys_dir: &keys_dir,
            home: fixture.home.path(),
            state_dir: &fixture.state_path,
            coordinator: fixture.coordinator.clone(),
            now_ms,
        })
    }

    fn quarantine(fixture: &ProductionLoop) {
        crate::policy_generation::coordinator::commit_workload(
            &fixture.coordinator,
            &mvm_core::host_interface::workload::WorkloadChange::Quarantine {
                workload: fixture.plan.workload.0.clone(),
            },
        )
        .expect("quarantine");
    }

    #[test]
    fn a_quarantined_store_with_no_helper_is_expired_offline() {
        // Inside the signed 10 s retention, so only the template expiry is due;
        // the expiry is judged at injected instants, not after a sleep.
        let fixture = stopped_helper_with_a_message(5_000);
        quarantine(&fixture);
        let early =
            offline_expiry_at(&fixture, fixture.expires_at_ms - 1).expect("nothing is due yet");
        assert_eq!((early.expired, early.complete), (0, true), "{early:?}");
        let before = destination_cursor(&fixture);
        let due = offline_expiry_at(&fixture, fixture.expires_at_ms + 1)
            .expect("the overdue message expires");
        assert_eq!((due.expired, due.complete), (1, true), "{due:?}");
        assert!(
            destination_cursor(&fixture) > before,
            "the expiry is ordered by the ledger"
        );
        let again = offline_expiry_at(&fixture, fixture.expires_at_ms + 1)
            .expect("a repeat finds nothing due");
        assert_eq!(again.expired, 0, "{again:?}");
    }

    #[test]
    fn offline_expiry_refuses_a_workload_that_is_not_quarantined() {
        let fixture = stopped_helper_with_a_message(60_000);
        let refused = offline_expiry(&fixture).expect_err("not quarantined");
        assert_eq!(refused.kind(), ErrorKind::PermissionDenied, "{refused:?}");
    }

    #[test]
    fn offline_expiry_refuses_while_the_mailbox_helper_is_alive() {
        let fixture = stopped_helper_with_a_message(60_000);
        quarantine(&fixture);
        std::fs::write(
            fixture
                .state_path
                .join(mvm_vmm::host::vm_helpers::MAILBOX_PID_FILE),
            std::process::id().to_string(),
        )
        .expect("a live helper's pid");
        let refused = offline_expiry(&fixture).expect_err("a live helper owns the store");
        assert_eq!(refused.kind(), ErrorKind::ResourceBusy, "{refused:?}");
    }

    #[test]
    fn a_stop_request_ends_an_unquarantined_helper_cleanly() {
        let fixture = production_loop(60_000);
        let config = fixture.config.clone();
        let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let (done_tx, done_rx) = sync_channel(1);
        std::thread::spawn(move || {
            let _ = done_tx.send(serve_restarting(config, restart::Backoff::default(), stop));
        });
        guest_sends(&fixture, b"served before the stop");
        stop.store(true, Ordering::SeqCst);
        done_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the helper stops on request")
            .expect("a stop request alone is a clean end");
    }

    #[test]
    fn an_overdue_message_at_quarantine_is_expired_by_the_retention_pass() {
        let run = run_loop_through_a_quarantine(true);
        assert_eq!(
            run.outcome.kind(),
            ErrorKind::PermissionDenied,
            "{:?}",
            run.outcome
        );
        assert!(
            run.after > run.before,
            "the expiry reached the ledger after the quarantine: {} -> {}",
            run.before,
            run.after
        );
    }

    struct Lossy {
        /// While set, a destination commit is forwarded and its reply dropped.
        lose: Arc<AtomicBool>,
        /// Enrollment requests that reached the proxy, whether or not the
        /// coordinator behind it could answer.
        enrolls: Arc<std::sync::atomic::AtomicUsize>,
    }

    /// Sits between the helper and the in-process coordinator. While the
    /// returned flag is set it forwards a destination commit and then drops the
    /// connection, so the coordinator commits and the helper never hears.
    fn lossy_coordinator(fixture: &mut ProductionLoop) -> Lossy {
        use std::io::Read as _;
        use std::os::unix::net::{UnixListener, UnixStream};

        fn frame(stream: &mut UnixStream) -> Option<Vec<u8>> {
            let mut length = [0u8; 4];
            stream.read_exact(&mut length).ok()?;
            let mut bytes = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut bytes).ok()?;
            Some([length.to_vec(), bytes].concat())
        }

        let path = fixture.home.path().join("lossy-coordinator.sock");
        let listener = UnixListener::bind(&path).expect("proxy socket");
        let lose = Arc::new(AtomicBool::new(false));
        let upstream = fixture.coordinator.clone();
        let lose_replies = Arc::clone(&lose);
        let enrolls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&enrolls);
        std::thread::spawn(move || {
            for mut client in listener.incoming().flatten() {
                let (upstream, lose) = (upstream.clone(), Arc::clone(&lose_replies));
                let counted = Arc::clone(&counted);
                std::thread::spawn(move || {
                    let Some(request) = frame(&mut client) else {
                        return;
                    };
                    if request.windows(18).any(|w| w == b"enroll_destination") {
                        counted.fetch_add(1, Ordering::SeqCst);
                    }
                    let Ok(mut owner) = UnixStream::connect(&upstream) else {
                        return;
                    };
                    if owner.write_all(&request).is_err() {
                        return;
                    }
                    let Some(reply) = frame(&mut owner) else {
                        return;
                    };
                    let commit = request.windows(18).any(|w| w == b"commit_destination");
                    if !(commit && lose.load(Ordering::SeqCst)) {
                        let _ = client.write_all(&reply);
                    }
                });
            }
        });
        fixture.config.coordinator = Some(path);
        Lossy { lose, enrolls }
    }

    type Helper = std::sync::mpsc::Receiver<Result<()>>;

    /// The helper's whole restarting loop on a thread, with a short backoff.
    fn run_restarting_helper(fixture: &ProductionLoop) -> Helper {
        let config = fixture.config.clone();
        let (done, helper) = sync_channel(1);
        std::thread::spawn(move || {
            let backoff = restart::Backoff {
                floor: Duration::from_millis(50),
                cap: Duration::from_millis(200),
            };
            let _ = done.send(serve_restarting(config, backoff, &STOP_REQUESTED));
        });
        helper
    }

    fn helper_ended(helper: &Helper, within: Duration) -> Option<Result<()>> {
        helper.recv_timeout(within).ok()
    }

    /// Tear the VM down; the helper must then stop cleanly.
    fn stop_helper(fixture: &ProductionLoop, helper: &Helper) {
        std::fs::remove_dir_all(&fixture.state_path).expect("tear the VM down");
        let ended = helper_ended(helper, Duration::from_secs(20)).expect("helper stops");
        assert!(ended.is_ok(), "{ended:?}");
    }

    #[test]
    fn a_commit_whose_reply_was_lost_is_reconciled_by_reopening() {
        let mut fixture = production_loop(60_000);
        let lose = lossy_coordinator(&mut fixture).lose;
        let helper = run_restarting_helper(&fixture);
        guest_sends(&fixture, b"one");
        let before = destination_cursor(&fixture);
        lose.store(true, Ordering::SeqCst);
        guest_try_send(&fixture, b"two").expect_err("the commit's outcome is unknown");
        lose.store(false, Ordering::SeqCst);
        assert!(
            destination_cursor(&fixture) > before,
            "the coordinator did take the commit whose reply was lost"
        );
        assert!(helper_ended(&helper, Duration::from_millis(500)).is_none());
        guest_forward(&fixture).expect("the unanswered message is accepted after the reopen");
        guest_sends(&fixture, b"three");
        assert!(destination_cursor(&fixture) > before);
        stop_helper(&fixture, &helper);
    }

    #[test]
    fn a_commit_the_coordinator_never_received_is_reconciled_by_reopening() {
        use std::sync::atomic::Ordering::SeqCst;
        let mut fixture = production_loop(60_000);
        let proxy = lossy_coordinator(&mut fixture);
        let helper = run_restarting_helper(&fixture);
        guest_sends(&fixture, b"one");
        let before = destination_cursor(&fixture);
        let socket = fixture.coordinator.clone();
        let away = socket.with_extension("away");
        std::fs::rename(&socket, &away).expect("coordinator unreachable");
        guest_try_send(&fixture, b"two").expect_err("the commit's outcome is unknown");
        assert_eq!(
            destination_cursor(&fixture),
            before,
            "nothing was committed"
        );
        // A reopen that lands while the coordinator is away must fail and be
        // retried, not end the helper.
        let enrolls_while_away = proxy.enrolls.load(SeqCst);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while proxy.enrolls.load(SeqCst) <= enrolls_while_away {
            assert!(std::time::Instant::now() < deadline, "no reopen attempt");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(helper_ended(&helper, Duration::from_millis(300)).is_none());
        std::fs::rename(&away, &socket).expect("coordinator reachable again");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while destination_cursor(&fixture) == before {
            assert!(std::time::Instant::now() < deadline, "no reconcile");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            destination_cursor(&fixture),
            before + 1,
            "reopening commits the one record that was written but not ordered"
        );
        assert!(helper_ended(&helper, Duration::from_millis(300)).is_none());
        // A message costs `before` records (the journal starts at zero). The
        // re-sent copy completes the one already written rather than adding a
        // second message, so the total for "two" is the same as for "one".
        guest_forward(&fixture).expect("the re-sent message is accepted");
        assert_eq!(destination_cursor(&fixture), before * 2);
        guest_sends(&fixture, b"three");
        assert_eq!(destination_cursor(&fixture), before * 3);
        stop_helper(&fixture, &helper);
    }

    #[test]
    fn a_quarantine_during_the_outage_ends_the_helper_after_it_reopens() {
        let fixture = production_loop(60_000);
        let helper = run_restarting_helper(&fixture);
        guest_sends(&fixture, b"one");
        let socket = fixture.coordinator.clone();
        let away = socket.with_extension("away");
        std::fs::rename(&socket, &away).expect("coordinator unreachable");
        guest_try_send(&fixture, b"two").expect_err("the commit's outcome is unknown");
        std::fs::rename(&away, &socket).expect("coordinator reachable again");
        crate::policy_generation::coordinator::commit_workload(
            &fixture.coordinator,
            &mvm_core::host_interface::workload::WorkloadChange::Quarantine {
                workload: fixture.plan.workload.0.clone(),
            },
        )
        .expect("quarantine");
        // Reopened before the quarantine it parks on the guest and needs waking;
        // reopened after, it refuses at once.
        let ended = helper_ended(&helper, Duration::from_millis(1_500)).or_else(|| {
            drop(accept_guest(&fixture.listener));
            helper_ended(&helper, Duration::from_secs(20))
        });
        let error = ended
            .expect("a quarantined helper stops rather than reopening for ever")
            .expect_err("a quarantined helper never ends cleanly");
        // The reopen is refused at the gate (a permission denial) or, when it
        // gets as far as enrolling, by the ledger's refusal of the destination.
        let refused_by_ledger = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<JournalError>())
            .is_some_and(|inner| matches!(inner, JournalError::WrongAuthority));
        assert!(
            error.kind() == ErrorKind::PermissionDenied || refused_by_ledger,
            "{error:?}"
        );
        assert!(!restart::is_restartable(&error), "{error:?}");
    }

    #[test]
    fn a_grant_that_cannot_be_served_fails_the_launch() {
        let dir = keys_dir();
        let granted = config_for(Some(grant(dir.path())));
        let error = serve_with(
            &granted,
            &Spawns::default(),
            Err(Error::other("no mvm-mailbox")),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("no mvm-mailbox"), "{error:#}");
    }

    #[test]
    fn a_grant_on_an_unwired_backend_is_refused_before_boot() {
        let dir = keys_dir();
        let granted = config_for(Some(grant(dir.path())));
        let posture = posture_for(&granted, Variant::Dev);
        for name in ["firecracker", "hvf", "apple-container", "libkrun", "qemu"] {
            let backend = backend_named(name);
            assert!(backend.capabilities().guest_mailbox, "{name}");
            assert!(
                require_servable(&granted, &backend, posture.as_ref()).is_ok(),
                "{name}"
            );
        }
        let name = "wasm";
        let backend = backend_named(name);
        assert!(!backend.capabilities().guest_mailbox, "{name}");
        assert!(
            require_servable(&granted, &backend, posture.as_ref()).is_err(),
            "{name}"
        );
        assert!(
            require_servable(&config_for(None), &backend, None).is_ok(),
            "{name}"
        );
    }

    #[test]
    fn mailbox_never_defaults_missing_or_production_posture_to_dev() {
        let dir = keys_dir();
        let config = config_for(Some(grant(dir.path())));
        let backend = backend_named("firecracker");
        assert!(require_servable(&config, &backend, None).is_err());
        let prod = posture_for(&config, Variant::Prod);
        assert!(require_servable(&config, &backend, prod.as_ref()).is_err());
        let dev = posture_for(&config, Variant::Dev);
        assert!(require_servable(&config, &backend, dev.as_ref()).is_ok());

        let mut retained = grant(dir.path());
        retained.retention = Some(
            mvm_contract::protocol::mailbox::MailboxRetentionPolicy::new(10_000)
                .expect("finite signed window"),
        );
        let prod_config = config_for(Some(retained));
        let prod = posture_for(&prod_config, Variant::Prod);
        assert!(
            require_servable(&prod_config, &backend, prod.as_ref()).is_ok(),
            "a verified production grant with explicit retention may reach the helper"
        );
        let unwired = backend_named("wasm");
        assert!(
            require_servable(&prod_config, &unwired, prod.as_ref()).is_err(),
            "a signed window cannot make an unwired backend serve"
        );

        let mut forged = serde_json::to_value(dev.unwrap().handoff(None)).unwrap();
        forged["plan_id"] = serde_json::json!("sha256:wrong");
        let forged: MailboxPostureHandoff = serde_json::from_value(forged).unwrap();
        let plan = granted_plan(&config).unwrap().unwrap();
        assert!(forged.verify(&plan, &config.name, None).is_err());
        let stale_boot = posture_for(&config, Variant::Dev).unwrap().handoff(Some(
            mvm_contract::protocol::mailbox::BootId::from_bytes([8; 32]),
        ));
        assert!(stale_boot.verify(&plan, &config.name, None).is_err());
    }

    #[test]
    fn helper_restart_without_admitted_posture_refuses_before_binding() {
        let dir = keys_dir();
        let state = tempfile::tempdir().unwrap();
        let grant = grant(dir.path());
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        plan.mailbox = Some(grant);
        plan.image.name = state
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
        std::fs::write(
            state.path().join("plan.json"),
            serde_json::to_vec(&plan).unwrap(),
        )
        .unwrap();
        let config = MailboxProcessConfig {
            keys: derive_launch_keys(dir.path(), &grant, &test_secret()).unwrap(),
            keys_dir: dir.path().to_path_buf(),
            home: dir.path().to_path_buf(),
            grant,
            socket: dir.path().join("mailbox.sock"),
            route: HostDialRoute::PortSocket(dir.path().join("absent-port")),
            posture: None,
            reader_boot: None,
            vm_state_dir: state.path().to_path_buf(),
            coordinator: None,
            actor: None,
        };
        assert_eq!(serve(config), 1);
        assert!(!dir.path().join("mailbox.sock").exists());
    }

    #[test]
    fn production_helper_without_guest_boot_refuses_before_custody_or_binding() {
        let keys = keys_dir();
        let mut grant = grant(keys.path());
        grant.retention = Some(
            mvm_contract::protocol::mailbox::MailboxRetentionPolicy::new(10_000)
                .expect("signed window"),
        );
        let start = config_for(Some(grant));
        let plan = granted_plan(&start).unwrap().expect("admitted plan");
        let state = tempfile::tempdir_in("/tmp").expect("VM state root");
        let vm_state_dir = state.path().join("vm-under-test");
        std::fs::create_dir(&vm_state_dir).expect("VM state");
        std::fs::write(
            vm_state_dir.join("plan.json"),
            start.plan_json.expect("plan JSON"),
        )
        .expect("persist admitted plan");
        let socket = state.path().join("mailbox.sock");
        let config = MailboxProcessConfig {
            grant,
            keys: derive_launch_keys(keys.path(), &grant, &test_secret()).expect("mailbox keys"),
            keys_dir: keys.path().to_path_buf(),
            home: keys.path().to_path_buf(),
            socket: socket.clone(),
            route: HostDialRoute::PortSocket(state.path().join("guest-port.sock")),
            posture: Some(MailboxLaunchPosture::for_test(&plan, Variant::Prod).handoff(None)),
            reader_boot: None,
            vm_state_dir,
            coordinator: None,
            actor: None,
        };
        let error = serve_verified(config).expect_err("no signed guest boot");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert!(
            !socket.exists(),
            "a refused helper cannot publish a listener"
        );
    }

    #[test]
    fn helper_refuses_oversized_or_symlinked_plan_state() {
        let state = tempfile::tempdir().unwrap();
        let path = state.path().join("plan.json");
        std::fs::write(&path, vec![b' '; MAX_HELPER_PLAN_BYTES as usize + 1]).unwrap();
        assert_eq!(
            load_admitted_plan(state.path()).err().unwrap().kind(),
            ErrorKind::InvalidData
        );
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(state.path().join("missing"), &path).unwrap();
        assert!(load_admitted_plan(state.path()).is_err());
    }
}

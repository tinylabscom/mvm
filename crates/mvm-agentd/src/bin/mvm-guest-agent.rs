//! Guest vsock agent — runs inside the microVM, listens on
//! `GUEST_AGENT_PORT` (5252).
//!
//! Handles host-to-guest requests (Ping, WorkerStatus, SleepPrep, Wake, etc.)
//! and reports real system metrics via a background monitoring thread.
//!
//! ## Usage
//!
//! ```text
//! mvm-guest-agent [OPTIONS]
//!
//! Options:
//!   --config <path>            JSON config file (default: /etc/mvm/agent.json)
//!   --port <port>              Vsock port to listen on (default: 5252)
//!   --busy-threshold <float>   Load average threshold for busy (default: 0.1)
//!   --sample-interval <secs>   Monitoring sample interval (default: 5)
//!   --help, -h                 Print usage
//! ```

use rand::TryRng;
#[path = "mvm-guest-agent/boot.rs"]
mod boot;
#[path = "mvm-guest-agent/config.rs"]
mod config;
#[path = "mvm-guest-agent/globals.rs"]
mod globals;
#[path = "mvm-guest-agent/handlers.rs"]
mod handlers;
#[path = "mvm-guest-agent/health.rs"]
mod health;
#[path = "mvm-guest-agent/init.rs"]
mod init;
#[path = "mvm-guest-agent/interactive.rs"]
mod interactive;
#[path = "mvm-guest-agent/mailbox.rs"]
mod mailbox;
#[path = "mvm-guest-agent/mailbox_reader.rs"]
mod mailbox_reader;
#[path = "mvm-guest-agent/monitoring.rs"]
mod monitoring;
#[path = "mvm-guest-agent/port_forward.rs"]
mod port_forward;
#[path = "mvm-guest-agent/probe.rs"]
mod probe;
#[path = "mvm-guest-agent/signals.rs"]
mod signals;
#[path = "mvm-guest-agent/socket.rs"]
mod socket;
#[path = "mvm-guest-agent/state.rs"]
mod state;
#[path = "mvm-guest-agent/telemetry.rs"]
mod telemetry;
#[path = "mvm-guest-agent/transport.rs"]
mod transport;

use ed25519_dalek::SigningKey;
use std::io::Write;
use std::os::fd::{FromRawFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use mvm_agentd::vsock::{
    AuthenticatedSession, GuestRequest, GuestResponse, HOST_SIGNER_PUBKEY_PATH, TrafficPlane,
    TrustDecision, VERB_TRUST_POLICY_PATH, current_uid, enforce_application_terminal_grant,
    enforce_drive_grant, enforce_verb_grant, is_verb_trust_baseline, launch_requires_grant,
    load_host_signer_verifying_key, load_pinned_verb_grant, load_verb_trust_policy, trust_decision,
    workload_privilege_refusal,
};

#[derive(Debug, Clone, Copy)]
struct ConnectionLimits {
    total: usize,
    data: usize,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            total: 64,
            data: 48,
        }
    }
}

static ACTIVE_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_DATA_REQUESTS: AtomicUsize = AtomicUsize::new(0);

struct CounterGuard {
    counter: &'static AtomicUsize,
}

impl Drop for CounterGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire(counter: &'static AtomicUsize, limit: usize) -> Option<CounterGuard> {
    let mut active = counter.load(Ordering::Acquire);
    loop {
        if active >= limit {
            return None;
        }
        match counter.compare_exchange_weak(active, active + 1, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return Some(CounterGuard { counter }),
            Err(observed) => active = observed,
        }
    }
}

/// Control-plane requests are never counted against the data-plane bound;
/// a data-plane request past `limit` is refused.
fn admit_traffic(
    plane: TrafficPlane,
    data_counter: &'static AtomicUsize,
    limit: usize,
) -> Result<Option<CounterGuard>, &'static str> {
    if plane != TrafficPlane::Data {
        return Ok(None);
    }
    try_acquire(data_counter, limit)
        .map(Some)
        .ok_or("guest data plane is at its concurrency limit")
}

use crate::boot::{init_entrypoint_validation, init_integrations, init_probes, init_warm_pool};
use crate::config::parse_config;
use crate::globals::{
    DEFAULT_SHUTDOWN_GRACE, HOT_BUSY_THRESHOLD_BITS, HOT_SAMPLE_INTERVAL_SECS, RELOAD_REQUESTED,
    SHUTDOWN_REQUESTED,
};
use crate::monitoring::monitoring_loop;
use crate::signals::{apply_reload, install_signal_handlers, shutdown_subsystems};
use crate::socket::{AuthenticatedWriter, close, write_response};
use crate::state::{ActivationState, AgentBootState, AgentState, IntegrationState, ProbeState};
use crate::transport::{AgentListener, accept_control, bind_listener};

use handlers::{
    PostRestoreInputs, handle_cancel_extension, handle_checkpoint_integrations,
    handle_close_stream_input, handle_display_input, handle_drive_file, handle_drive_open,
    handle_entrypoint_status, handle_fs_diff, handle_fs_list, handle_fs_mkdir, handle_fs_move,
    handle_fs_read, handle_fs_remove, handle_fs_stat, handle_fs_write, handle_integration_status,
    handle_mount_volume, handle_ping, handle_post_restore, handle_primed_status,
    handle_probe_status, handle_proc_kill, handle_proc_list, handle_proc_send_input,
    handle_proc_signal, handle_proc_start, handle_proc_wait, handle_readiness_status,
    handle_resource_usage, handle_run_entrypoint_request, handle_run_extension, handle_sleep_prep,
    handle_start_unix_socket_forward, handle_stream_input, handle_sync_filesystems,
    handle_unmount_volume, handle_update_idle_timeout, handle_wake, handle_worker_status,
};
use interactive::{
    handle_console_attach, handle_console_close, handle_console_detach, handle_console_list,
    handle_console_open, handle_console_resize, handle_exec, handle_exec_batch, handle_run_code,
    handle_run_detached,
};

/// Shared references every per-verb handler needs: the state Arcs
/// threaded through `accept`, plus the connection file itself. Most
/// handlers only touch one or two fields; the handful of streaming
/// verbs (`Exec`, `RunEntrypoint`, `RunCode`, `ProcWait`) write
/// intermediate frames to `file` before returning their terminal
/// response.
struct HandlerCtx<'a> {
    file: &'a mut dyn Write,
    state: &'a Arc<Mutex<AgentState>>,
    integration_state: &'a Arc<Mutex<IntegrationState>>,
    probe_state: &'a Arc<Mutex<ProbeState>>,
    boot_state: &'a Arc<AgentBootState>,
}

fn send_authenticated_response(
    file: &mut std::fs::File,
    session: &mut AuthenticatedSession,
    response: &GuestResponse,
) {
    let mut sink = AuthenticatedWriter::new(file, session);
    write_response(&mut sink, response);
}

/// Only activation may extend a one-shot connection, and only for one Exec
/// and one flush. Every request still passes the ordinary dispatch gates.
#[derive(Clone, Copy, PartialEq)]
enum ColdContinuation {
    OneShot,
    // Await exactly one workload; the original Exec lane remains supported.
    Exec,
    EntrypointTerminal,
    Flush,
}

impl ColdContinuation {
    fn next_request(self, request: &GuestRequest) -> Result<Option<Self>, ()> {
        match (self, request) {
            (Self::OneShot, GuestRequest::ActivateEnvironment(_)) => Ok(Some(Self::Exec)),
            (Self::OneShot, _) | (Self::Flush, GuestRequest::SyncFilesystems) => Ok(None),
            (Self::Exec, GuestRequest::Exec { .. }) => Ok(Some(Self::Flush)),
            (
                Self::Exec,
                GuestRequest::RunEntrypoint {
                    stream_input: false,
                    ..
                }
                | GuestRequest::AgentPrompt { .. },
            ) => Ok(Some(Self::EntrypointTerminal)),
            (Self::Exec | Self::EntrypointTerminal | Self::Flush, _) => Err(()),
        }
    }

    fn after_response(next: Option<Self>, response: &GuestResponse) -> Option<Self> {
        match (next, response) {
            (Some(Self::Exec), GuestResponse::ActivateEnvironmentAck) => Some(Self::Exec),
            (Some(Self::Flush), GuestResponse::ExecEvent(event)) if event.is_terminal() => {
                Some(Self::Flush)
            }
            (Some(Self::EntrypointTerminal), GuestResponse::EntrypointEvent(event))
                if event.is_terminal() =>
            {
                Some(Self::Flush)
            }
            _ => None,
        }
    }
}

fn complete_cold_response(
    file: &mut impl Write,
    session: &mut AuthenticatedSession,
    next: Option<ColdContinuation>,
    response: &GuestResponse,
) -> anyhow::Result<Option<ColdContinuation>> {
    session.write(file, response)?;
    file.flush()?;
    Ok(ColdContinuation::after_response(next, response))
}

/// Native side effects are kept behind this private adapter so the production
/// authenticated dispatcher can be exercised without mounts or subprocesses.
trait ControlOperations {
    fn requires_activation(&self) -> bool;
    fn uid(&self) -> Option<u32>;
    fn activate(
        &mut self,
        environment: &mvm_agentd::vsock::ActivateEnvironment,
        boot: &Arc<AgentBootState>,
    ) -> anyhow::Result<()>;
    fn exec(
        &mut self,
        context: &mut HandlerCtx<'_>,
        command: String,
        stdin: Option<String>,
        timeout_secs: Option<u64>,
    ) -> GuestResponse;
    fn sync_filesystems(&mut self) -> GuestResponse;
    fn entrypoint(
        &mut self,
        context: &mut HandlerCtx<'_>,
        stdin: Vec<u8>,
        timeout_secs: u64,
        env: Vec<(String, String)>,
        stream_input: bool,
    ) -> GuestResponse;
}

struct NativeControlOperations;

impl ControlOperations for NativeControlOperations {
    fn requires_activation(&self) -> bool {
        init::is_pid1()
    }
    fn uid(&self) -> Option<u32> {
        current_uid()
    }

    fn activate(
        &mut self,
        environment: &mvm_agentd::vsock::ActivateEnvironment,
        boot: &Arc<AgentBootState>,
    ) -> anyhow::Result<()> {
        init::apply_activation(environment, boot)?;
        if init::is_pid1() {
            let boot = Arc::clone(boot);
            let _ = mvm_agentd::detached::spawn_named("entrypoint-validation", move || {
                init_entrypoint_validation(&boot);
                init_warm_pool(&boot);
            });
        }
        Ok(())
    }

    fn exec(
        &mut self,
        context: &mut HandlerCtx<'_>,
        command: String,
        stdin: Option<String>,
        timeout_secs: Option<u64>,
    ) -> GuestResponse {
        handle_exec(context, command, stdin, timeout_secs)
    }

    fn sync_filesystems(&mut self) -> GuestResponse {
        handle_sync_filesystems()
    }

    fn entrypoint(
        &mut self,
        context: &mut HandlerCtx<'_>,
        stdin: Vec<u8>,
        timeout_secs: u64,
        env: Vec<(String, String)>,
        stream_input: bool,
    ) -> GuestResponse {
        handle_run_entrypoint_request(context, stdin, timeout_secs, env, stream_input)
    }
}

fn handle_client(
    fd: RawFd,
    state: &Arc<Mutex<AgentState>>,
    integration_state: &Arc<Mutex<IntegrationState>>,
    probe_state: &Arc<Mutex<ProbeState>>,
    boot_state: &Arc<AgentBootState>,
    guest_signing_key: &SigningKey,
) {
    // SAFETY: fd comes from accept and is a valid file descriptor owned by this function.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    handle_client_operations(
        file,
        state,
        integration_state,
        probe_state,
        boot_state,
        guest_signing_key,
        &mut NativeControlOperations,
    );
}

fn handle_client_operations(
    mut file: std::fs::File,
    state: &Arc<Mutex<AgentState>>,
    integration_state: &Arc<Mutex<IntegrationState>>,
    probe_state: &Arc<Mutex<ProbeState>>,
    boot_state: &Arc<AgentBootState>,
    guest_signing_key: &SigningKey,
    operations: &mut impl ControlOperations,
) {
    let Some(host_signer_key) = boot_state.host_signer_key() else {
        eprintln!("mvm-guest-agent: rejecting control connection without a pinned host key");
        return;
    };
    let mut session =
        match AuthenticatedSession::guest(&mut file, guest_signing_key.clone(), &host_signer_key) {
            Ok(session) => session,
            // A peer that hangs up part-way through the handshake did not fail
            // to authenticate — it produced no signature at all, and the read
            // hit end-of-stream. On this socket that is the host's readiness
            // poll, which connects on a backoff while the guest boots and drops
            // each probe once it has its answer. Reporting it as a failed
            // authentication put a security-relevant line on every healthy
            // boot, which is how a real one gets skipped. Nor is it worth a
            // line at all: the probe hangs up on every boot, and on
            // Firecracker each byte of stderr is a serial-port VM exit on the
            // launch path.
            Err(error) if error.is_peer_hangup() => return,
            Err(error) => {
                eprintln!("mvm-guest-agent: authenticated control handshake failed: {error}");
                return;
            }
        };

    // The authenticated session handshake is the mandatory prelude. A legacy
    // ProtocolHello may still be sent by an older helper for capability
    // negotiation, but it is no longer the security boundary.
    let mut hello_seen = true;
    let mut continuation = ColdContinuation::OneShot;
    loop {
        let req = loop {
            let req: GuestRequest = match session.read(&mut file) {
                Ok(req) => req,
                Err(error) => {
                    eprintln!("mvm-guest-agent: rejected control frame: {error}");
                    return;
                }
            };

            if continuation != ColdContinuation::OneShot {
                break req;
            }
            match req {
                GuestRequest::ProtocolHello {
                    host_protocol_version,
                    min_supported_version,
                    host_version,
                    requested_capabilities,
                } => {
                    let resp = mvm_agentd::vsock::protocol_hello_response(
                        host_protocol_version,
                        min_supported_version,
                        &host_version,
                        &requested_capabilities,
                    );
                    if matches!(resp, GuestResponse::ProtocolHelloAck { .. }) {
                        hello_seen = true;
                    }
                    send_authenticated_response(&mut file, &mut session, &resp);
                }
                other => {
                    if !hello_seen {
                        let resp = GuestResponse::ProtocolMismatch {
                            host_protocol_version: 0,
                            agent_protocol_version: mvm_agentd::vsock::PROTOCOL_VERSION,
                            required_action: mvm_agentd::vsock::ProtocolUpgradeAction::UpgradeHost,
                            message: "guest agent requires protocol_hello before any other request"
                                .to_string(),
                        };
                        send_authenticated_response(&mut file, &mut session, &resp);
                        return;
                    }
                    break other;
                }
            }
        };
        let next = match continuation.next_request(&req) {
            Ok(next) => next,
            Err(()) => {
                send_authenticated_response(
                    &mut file,
                    &mut session,
                    &GuestResponse::Error {
                        message: "request outside cold activation continuation".to_string(),
                    },
                );
                return;
            }
        };

        // Initramfs PID-1 activation gate.  Before `ActivateEnvironment`
        // is accepted and applied, only `ActivateEnvironment` may pass; every
        // other operational verb is refused with `NotActivated`.  After a
        // failure the agent stays in `Failed` and reports the reason.
        if operations.requires_activation() {
            match boot_state.activation_state() {
                // A stopping host needs a positive answer that nothing is left
                // unflushed, and `NotActivated` is not one: an older agent
                // said it while mounting too. Before activation nothing a
                // workload wrote is mounted, so sync and acknowledge. An agent
                // applying its activation, or one whose state cannot be read,
                // refuses the flush instead.
                Some(ActivationState::Awaiting)
                    if matches!(req, GuestRequest::SleepPrep { .. }) =>
                {
                    let synced = matches!(
                        operations.sync_filesystems(),
                        GuestResponse::FilesystemsSynced
                    );
                    let resp = GuestResponse::SleepPrepAck {
                        success: synced,
                        detail: Some("no environment was activated; filesystems synced".into()),
                    };
                    send_authenticated_response(&mut file, &mut session, &resp);
                    return;
                }
                activation @ (Some(ActivationState::Activating) | None)
                    if matches!(req, GuestRequest::SleepPrep { .. }) =>
                {
                    let detail = match activation {
                        Some(_) => "activation is in progress",
                        None => "the activation state is unreadable",
                    };
                    let resp = GuestResponse::SleepPrepAck {
                        success: false,
                        detail: Some(detail.to_string()),
                    };
                    send_authenticated_response(&mut file, &mut session, &resp);
                    return;
                }
                Some(ActivationState::Awaiting | ActivationState::Activating) | None
                    if !matches!(req, GuestRequest::ActivateEnvironment { .. }) =>
                {
                    let resp = GuestResponse::NotActivated;
                    send_authenticated_response(&mut file, &mut session, &resp);
                    return;
                }
                Some(ActivationState::Failed { ref message }) => {
                    let resp = GuestResponse::ActivateEnvironmentError {
                        message: message.clone(),
                    };
                    send_authenticated_response(&mut file, &mut session, &resp);
                    return;
                }
                _ => {}
            }
        }

        let active_profile = boot_state.profile;

        // Profile gate. Reject dev-only verbs in sealed-prod *before*
        // the per-variant handler runs. The gate returns a typed
        // `UnsupportedInProfile` response so an SDK can branch on
        // capability without parsing message text — this sits at the
        // protocol layer in addition to the per-handler policy checks
        // (dispatcher allowlists are not enough by themselves) and the
        // Runtime profile and signed-grant checks are the load-bearing boundary
        // for DevOnly verbs; handler code is shared by every guest artifact.
        if !req.allowed_in(active_profile) {
            let resp = GuestResponse::UnsupportedInProfile {
                profile: active_profile,
                verb: req.verb_name().to_string(),
            };
            send_authenticated_response(&mut file, &mut session, &resp);
            return;
        }

        // Fail-closed when the measured verb-trust policy required a grant that was
        // not validly pinned. Baseline verbs (protocol-hello, ping, readiness-status)
        // pass through so the host can still observe liveness; all other control RPCs
        // are refused with the same VerbNotAuthorized shape as the verb-grant gate.
        let (trust_denied, verb_grant) = boot_state.grant_state();
        if trust_denied && !is_verb_trust_baseline(req.kind_name()) {
            let resp = GuestResponse::VerbNotAuthorized {
                verb: req.kind_name().to_string(),
            };
            send_authenticated_response(&mut file, &mut session, &resp);
            return;
        }

        if let Some(resp) = enforce_verb_grant(&req, verb_grant.as_ref()) {
            send_authenticated_response(&mut file, &mut session, &resp);
            return;
        }
        if let Some(resp) = enforce_drive_grant(&req, verb_grant.as_ref()) {
            send_authenticated_response(&mut file, &mut session, &resp);
            return;
        }
        if let Some(resp) = enforce_application_terminal_grant(&req, verb_grant.as_ref()) {
            send_authenticated_response(&mut file, &mut session, &resp);
            return;
        }

        // No workload code runs as root. The privilege drop during activation is
        // the mechanism; this is the backstop that makes a boot path which never
        // reached that drop fail closed and name itself, rather than silently
        // running the workload with uid 0.
        if let Some(resp) = workload_privilege_refusal(&req, operations.uid()) {
            send_authenticated_response(&mut file, &mut session, &resp);
            return;
        }

        let limits = ConnectionLimits::default();
        let _data_guard = match admit_traffic(
            req.verb().traffic_plane(),
            &ACTIVE_DATA_REQUESTS,
            limits.data,
        ) {
            Ok(guard) => guard,
            Err(message) => {
                send_authenticated_response(
                    &mut file,
                    &mut session,
                    &GuestResponse::Error {
                        message: message.to_string(),
                    },
                );
                return;
            }
        };

        let resp = {
            let mut sink = AuthenticatedWriter::new(&mut file, &mut session);
            let mut ctx = HandlerCtx {
                file: &mut sink,
                state,
                integration_state,
                probe_state,
                boot_state,
            };

            match req {
                // The hello-prelude loop above guarantees `req` is not a
                // ProtocolHello, but keep an explicit, loud panic to catch
                // future loop refactors that would silently let a hello fall
                // through. Returning `Error` here would mask the bug.
                GuestRequest::ProtocolHello { .. } => {
                    unreachable!("protocol hello reached operational dispatch")
                }

                GuestRequest::ActivateEnvironment(env) => {
                    match operations.activate(&env, boot_state) {
                        Ok(()) => GuestResponse::ActivateEnvironmentAck,
                        Err(e) => {
                            let message = e.to_string();
                            boot_state.set_activation(ActivationState::Failed {
                                message: message.clone(),
                            });
                            GuestResponse::ActivateEnvironmentError { message }
                        }
                    }
                }

                GuestRequest::Ping => handle_ping(),
                GuestRequest::ResourceUsage => handle_resource_usage(),
                GuestRequest::WorkerStatus => handle_worker_status(&mut ctx),
                GuestRequest::SleepPrep { drain_timeout_secs } => {
                    handle_sleep_prep(drain_timeout_secs)
                }
                GuestRequest::Wake => handle_wake(&mut ctx),
                GuestRequest::IntegrationStatus => handle_integration_status(&mut ctx),
                GuestRequest::CheckpointIntegrations { integrations } => {
                    handle_checkpoint_integrations(integrations)
                }
                GuestRequest::ProbeStatus => handle_probe_status(&mut ctx),
                GuestRequest::PrimedStatus => handle_primed_status(),
                GuestRequest::PostRestore {
                    token,
                    hostname,
                    host_epoch_secs,
                    grant_envelope,
                    seccomp_tier,
                    volumes,
                } => handle_post_restore(
                    &mut ctx,
                    PostRestoreInputs {
                        token,
                        hostname,
                        host_epoch_secs,
                        grant_envelope,
                        seccomp_tier,
                        volumes,
                    },
                ),

                GuestRequest::Exec {
                    command,
                    stdin,
                    timeout_secs,
                } => operations.exec(&mut ctx, command, stdin, timeout_secs),

                GuestRequest::ExecBatch {
                    stages,
                    commands,
                    timeout_secs,
                } => handle_exec_batch(stages, commands, timeout_secs),

                GuestRequest::RunCode { code, timeout_secs } => {
                    handle_run_code(&mut ctx, code, timeout_secs)
                }

                GuestRequest::RunEntrypoint {
                    stdin,
                    timeout_secs,
                    env,
                    stream_input,
                } => operations.entrypoint(&mut ctx, stdin, timeout_secs, env, stream_input),

                // The resident agent is the boot-validated entrypoint, so a prompt
                // is served by the same handler, with the prompt as the agent's
                // complete stdin. Never streamed: a prompt is one bounded input.
                GuestRequest::AgentPrompt {
                    prompt,
                    timeout_secs,
                    env,
                } => operations.entrypoint(&mut ctx, prompt, timeout_secs, env, false),

                GuestRequest::DriveOpen {
                    program_id: _,
                    cwd,
                    env,
                } => handle_drive_open(
                    &mut ctx,
                    &cwd,
                    env,
                    verb_grant.as_ref().and_then(|grant| grant.drive.as_ref()),
                ),
                GuestRequest::DriveFile { operation } => handle_drive_file(
                    &operation,
                    verb_grant.as_ref().and_then(|grant| grant.drive.as_ref()),
                ),

                GuestRequest::RunExtension { dispatch } => handle_run_extension(ctx.file, dispatch),
                GuestRequest::CancelExtension { cancellation } => {
                    handle_cancel_extension(cancellation)
                }

                // The host→guest half of the stream plane. Admission happened on
                // the host, at the gate that holds the signed plan; what reaches
                // here is bytes it already cleared, in the order it cleared them.
                GuestRequest::StreamInput(frame) => handle_stream_input(frame),
                GuestRequest::CloseStreamInput(close) => handle_close_stream_input(close),
                // Display input reaches here only after the host's display input
                // gate admitted and recorded it, and the verb-grant check above.
                GuestRequest::DisplayInput(frame) => handle_display_input(&frame),

                GuestRequest::RunDetached { argv, env } => handle_run_detached(argv, env),

                GuestRequest::FsDiff => handle_fs_diff(),
                GuestRequest::SyncFilesystems => operations.sync_filesystems(),

                GuestRequest::StartUnixSocketForward {
                    guest_path,
                    host_vsock_port,
                    socket_mode,
                } => handle_start_unix_socket_forward(guest_path, host_vsock_port, socket_mode),

                // PTY-over-vsock console. The profile and signed-grant gates above
                // reject this DevOnly verb before the handler is reached when the
                // run is not eligible.
                GuestRequest::ConsoleOpen {
                    cols,
                    rows,
                    env,
                    argv,
                    detach_timeout_secs,
                } => handle_console_open(cols, rows, env, argv, detach_timeout_secs),

                GuestRequest::ConsoleAttach {
                    session_id,
                    cols,
                    rows,
                    take_over,
                } => handle_console_attach(session_id, cols, rows, take_over),

                GuestRequest::ConsoleDetach { session_id } => handle_console_detach(session_id),

                GuestRequest::ConsoleList => handle_console_list(),

                GuestRequest::ConsoleClose { session_id } => handle_console_close(session_id),

                GuestRequest::ConsoleResize {
                    session_id,
                    cols,
                    rows,
                } => handle_console_resize(session_id, cols, rows),

                // Report whether boot-time entrypoint validation succeeded.
                // Used by `mvmctl doctor` against a
                // running guest. Prod-safe — no inputs, no secrets in the
                // response (just a path + reason string).
                GuestRequest::EntrypointStatus => handle_entrypoint_status(),

                // Structured readiness snapshot. Cheap — a single mutex
                // lock + struct copy. Designed to be the
                // verb a host polls during `mvmctl wait <vm> --for ...`
                // without back-pressure on the rest of the agent.
                GuestRequest::ReadinessStatus => handle_readiness_status(&mut ctx),

                // FS RPC verbs. Production-safe surface backed by
                // `mvm_agentd::fs_rpc::handle_with_defaults`: every path
                // routes through `mvm_core::crypto::policy::PathPolicy` (deny
                // list + canonicalization), per-call caps gate read/write
                // sizes, and `FsResult::Error` carries a typed `kind` so
                // the host can branch without parsing message text.
                GuestRequest::FsRead {
                    path,
                    offset,
                    length,
                    ..
                } => handle_fs_read(path, offset, length),
                GuestRequest::FsWrite {
                    path,
                    content,
                    mode,
                    create_parents,
                    offset,
                    truncate,
                    ..
                } => handle_fs_write(
                    path,
                    content,
                    mode,
                    create_parents,
                    offset.unwrap_or(0),
                    truncate,
                ),
                GuestRequest::FsList { path, .. } => handle_fs_list(path),
                GuestRequest::FsStat {
                    path,
                    follow_symlinks,
                } => handle_fs_stat(path, follow_symlinks),
                GuestRequest::FsMkdir {
                    path,
                    mode,
                    parents,
                } => handle_fs_mkdir(path, mode, parents),
                GuestRequest::FsRemove {
                    path, recursive, ..
                } => handle_fs_remove(path, recursive),
                GuestRequest::FsMove { from, to, .. } => handle_fs_move(from, to),

                // Process control verbs. The profile and signed-grant gates above
                // enforce their DevOnly classification before dispatch.
                GuestRequest::ProcStart {
                    argv,
                    env,
                    cwd,
                    stdin,
                    timeout_secs: _, // applied during ProcWait
                } => handle_proc_start(argv, env, cwd, stdin),
                GuestRequest::ProcList => handle_proc_list(),
                GuestRequest::ProcSignal { pid_token, signum } => {
                    handle_proc_signal(pid_token, signum)
                }
                GuestRequest::ProcSendInput { pid_token, bytes } => {
                    handle_proc_send_input(pid_token, bytes)
                }
                GuestRequest::ProcKill { pid_token } => handle_proc_kill(pid_token),
                GuestRequest::ProcWait {
                    pid_token,
                    timeout_secs,
                } => handle_proc_wait(&mut ctx, pid_token, timeout_secs),

                // virtio-fs volume mount/unmount. Production-safe; every
                // host-supplied path runs through
                // `mvm_core::crypto::policy::MountPathPolicy` before any
                // mount(2) syscall. Real handler lives in `mvm_agentd::volume`.
                GuestRequest::MountVolume {
                    volume_name,
                    guest_path,
                    read_only,
                } => handle_mount_volume(volume_name, guest_path, read_only),
                GuestRequest::UnmountVolume { guest_path, force } => {
                    handle_unmount_volume(guest_path, force)
                }

                // Substrate-side mirror of `mvmctl session set-timeout`. If
                // the warm-process pool is active (tier-2 dispatch), the
                // agent updates its idle-recycle threshold and a recycler
                // thread reaps individual workers idle past the new
                // timeout — keeping the VM up while pruning waste. If no pool
                // is active, the verb is a no-op acknowledged with
                // `applied_secs = 0`; the host-side reaper remains the only
                // enforcement on cold-path-only builds.
                GuestRequest::UpdateIdleTimeout { secs } => handle_update_idle_timeout(secs),
            }
        };
        // A successful handler alone is insufficient: the actual protected
        // response must have been written before this session may continue.
        let Ok(Some(next)) = complete_cold_response(&mut file, &mut session, next, &resp) else {
            return;
        };
        continuation = next;
    }
}

#[derive(Clone)]
struct GuestServer {
    state: Arc<Mutex<AgentState>>,
    integration_state: Arc<Mutex<IntegrationState>>,
    probe_state: Arc<Mutex<ProbeState>>,
    boot_state: Arc<AgentBootState>,
    guest_signing_key: Arc<SigningKey>,
}

impl GuestServer {
    fn handle_inline(&self, fd: RawFd, connection_guard: CounterGuard) {
        let _connection_guard = connection_guard;
        handle_client(
            fd,
            &self.state,
            &self.integration_state,
            &self.probe_state,
            &self.boot_state,
            &self.guest_signing_key,
        );
    }

    fn spawn_handler(&self, fd: RawFd, connection_guard: CounterGuard) {
        let server = self.clone();
        std::thread::spawn(move || server.handle_inline(fd, connection_guard));
    }
}

fn acquire_connection_slot(fd: RawFd) -> Option<CounterGuard> {
    let limits = ConnectionLimits::default();
    let Some(connection_guard) = try_acquire(&ACTIVE_CONNECTIONS, limits.total) else {
        eprintln!("mvm-guest-agent: rejecting connection at concurrency limit");
        // SAFETY: fd was returned by accept and ownership has not been passed
        // to a File or another thread.
        unsafe {
            close(fd);
        }
        return None;
    };
    Some(connection_guard)
}

/// Serve PID-1 activation synchronously so the mount, identity, capability,
/// bounding-set, and `no_new_privs` transition occurs before any thread is
/// created. Linux credentials are per-thread; doing this in a worker would
/// harden only that worker and leave later handlers with different credentials.
fn serve_until_activated(listener: &AgentListener, server: &GuestServer) -> bool {
    loop {
        if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
            return false;
        }
        let Some(cfd) = accept_control(listener) else {
            continue;
        };
        server.boot_state.mark_first_accept();
        let Some(connection_guard) = acquire_connection_slot(cfd) else {
            continue;
        };
        server.handle_inline(cfd, connection_guard);
        if matches!(
            server.boot_state.activation_state(),
            Some(ActivationState::Activated)
        ) {
            return true;
        }
    }
}

/// The profile the host named on the kernel command line. A command line that
/// cannot be read names none, and the policy file still applies.
fn read_cmdline_profile() -> Result<Option<mvm_core::security::AgentProfile>, String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(cmdline) = std::fs::read_to_string("/proc/cmdline") {
            return mvm_agentd::profile::profile_from_cmdline(&cmdline);
        }
    }
    Ok(None)
}

fn main() {
    // The reseed helper is this binary started with one argument; it must not
    // parse agent configuration or touch any agent state.
    // So is the late-volume helper, which serves one request and exits.
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new(mvm_agentd::late_volumes::HELPER_ARG))
    {
        std::process::exit(mvm_agentd::late_volumes::run_helper());
    }
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new(mvm_agentd::crng_reseed::HELPER_ARG))
    {
        std::process::exit(mvm_agentd::crng_reseed::run_helper(
            std::env::args_os().skip(2),
        ));
    }

    let cfg = parse_config();

    // Resolve the active vsock profile. Two host-controlled sources can name
    // it: the `mvm.profile=` token on the kernel command line, and the
    // security policy file on the config drive (or a dm-verity rootfs for
    // sealed-prod images, where it cannot be widened at runtime). The
    // universal initramfs has no config drive, so there the command line is
    // the only source. The more restrictive one wins and an unreadable source
    // fails closed; see `mvm_agentd::profile::resolve`. With neither, the
    // image is unprovisioned and runs the dev profile.
    let profile_from_cmdline = read_cmdline_profile();
    if let Err(error) = &profile_from_cmdline {
        eprintln!("mvm-guest-agent: {error}; running the sealed-prod profile");
    }
    let profile_from_policy = mvm_agentd::builder_agent::load_security_policy()
        .map(|policy| policy.map(|policy| policy.profile));
    if let Err(error) = &profile_from_policy {
        eprintln!("mvm-guest-agent: {error:#}; running the sealed-prod profile");
    }
    let active_profile = mvm_agentd::profile::resolve(profile_from_cmdline, profile_from_policy);

    // PID-1 initramfs setup: mount early filesystems and install the
    // SIGCHLD reaper before the control plane comes up.  On non-PID-1
    // boots this is a no-op.
    init::early_setup();

    // Install signal handlers BEFORE vsock bind + background init.
    // Same handlers fire whether we're mid-warmup
    // or steady-state; better to wire them up before any work that
    // might want clean teardown.
    install_signal_handlers();

    // Bind the control-plane listener: AF_VSOCK on microVM backends,
    // AF_UNIX on the shared-kernel container tier (see transport.rs).
    let listener = match bind_listener(cfg.port) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!(
                "failed to bind control-plane listener (port {}): {e}",
                cfg.port
            );
            std::process::exit(1);
        }
    };

    // Record boot time for startup grace period tracking.
    let boot_at = std::time::Instant::now();

    // Shared readiness state. Created AFTER vsock bind+listen so
    // `mark_vsock_bound` stamps an accurate
    // `vsock_bound_ms`. Cloned into every handler thread via
    // `Arc::clone` — the inner Mutex serialises the few writes
    // (`set_entrypoint`, `set_warm_pool`, …) without measurable
    // contention because writes only fire at boot completion events.
    let pinned_verb_grant = match mvm_core::util::time::try_utc_timestamp_now() {
        Ok(now) => load_pinned_verb_grant(
            std::path::Path::new("/run/mvm/verb-grant.json"),
            std::path::Path::new(HOST_SIGNER_PUBKEY_PATH),
            now,
        ),
        Err(e) => {
            eprintln!("mvm-guest-agent: clock unusable ({e}), booting without grant");
            None
        }
    };
    // Resolve the host-signer trust anchor once at boot and hold it for the
    // agent's lifetime. PostRestore re-pin verifies incoming envelopes against
    // this anchor, never against the self-attested key inside the envelope.
    let boot_host_signer_key =
        match load_host_signer_verifying_key(std::path::Path::new(HOST_SIGNER_PUBKEY_PATH)) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("mvm-guest-agent: host-signer pubkey invalid, no re-pin anchor: {e}");
                None
            }
        };
    let boot_state_val = AgentBootState::new(active_profile, boot_at);
    // Initialise verb_grant + trust_denied under the inner lock so the
    // same path is used by both boot-time init and PostRestore re-pin.
    {
        if let Ok(mut s) = boot_state_val.inner.lock() {
            s.verb_grant = pinned_verb_grant.clone();
            s.host_signer_key = boot_host_signer_key;
        }
    }
    let policy = load_verb_trust_policy(std::path::Path::new(VERB_TRUST_POLICY_PATH));
    let launch_req = std::fs::read_to_string("/proc/cmdline")
        .map(|cmdline| launch_requires_grant(&cmdline))
        .unwrap_or(false);
    match trust_decision(policy.as_ref(), pinned_verb_grant.is_some(), launch_req) {
        TrustDecision::Serve => {}
        TrustDecision::ObserveGap => {
            eprintln!(
                "mvm-guest-agent: verb-trust policy present but no valid grant pinned (observe mode)"
            );
        }
        TrustDecision::FailClosed => {
            eprintln!(
                "mvm-guest-agent: verb-trust policy requires a grant but none pinned — refusing control RPCs"
            );
            if let Ok(mut s) = boot_state_val.inner.lock() {
                s.trust_denied = true;
            }
        }
    }
    let boot_state = Arc::new(boot_state_val);
    let mut guest_seed = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut guest_seed)
        .expect("SysRng entropy for guest signing key");
    let guest_signing_key = Arc::new(SigningKey::from_bytes(&guest_seed));
    boot_state.mark_vsock_bound();

    // Boot beacon: report agent liveness to the host once, on a
    // background thread with bounded retries. Fail-open by contract —
    // a missing host broker (dev images without an audit signer, a
    // boot-time race the retries don't cover) must never delay or
    // fail the workload's boot.
    let beacon_boot_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let _ = mvm_agentd::detached::spawn_named("boot-beacon", move || {
        mvm_agentd::host_beacon::report_boot_beacon(beacon_boot_unix_ms);
    });

    // On legacy per-rootfs boots the agent is not PID 1 and the workload
    // root is already in place, so validate the entrypoint and start the warm
    // pool now. On the universal initramfs path validation is deferred until
    // after `ActivateEnvironment` pivots into the workload rootfs; running it
    // here would validate the initramfs root, which has no
    // `/etc/mvm/entrypoint`.
    if !init::is_pid1() {
        let bs = Arc::clone(&boot_state);
        let _ = mvm_agentd::detached::spawn_named("entrypoint-validation", move || {
            init_entrypoint_validation(&bs);
            init_warm_pool(&bs);
        });
    }

    let state = Arc::new(Mutex::new(AgentState::new()));
    // Seed the hot-reloadable atomics from the boot-time config so
    // monitoring_loop picks up the same values it would have with
    // the prior captured-by-value shape.
    HOT_BUSY_THRESHOLD_BITS.store(cfg.busy_threshold.to_bits(), Ordering::Release);
    HOT_SAMPLE_INTERVAL_SECS.store(cfg.sample_interval_secs, Ordering::Release);

    let integration_state = Arc::new(Mutex::new(IntegrationState {
        integrations: Vec::new(),
    }));
    let probe_state = Arc::new(Mutex::new(ProbeState { probes: Vec::new() }));

    let server = GuestServer {
        state: Arc::clone(&state),
        integration_state: Arc::clone(&integration_state),
        probe_state: Arc::clone(&probe_state),
        boot_state: Arc::clone(&boot_state),
        guest_signing_key: Arc::clone(&guest_signing_key),
    };

    // PID 1 must activate synchronously. `apply_activation` changes Linux
    // credentials and capability sets, which are per-thread at the kernel
    // boundary; no background or request thread may exist before it returns.
    if init::is_pid1() && serve_until_activated(&listener, &server) {
        init::start_orphan_reaper();
    }

    if !SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
        let monitor_state = Arc::clone(&state);
        let _ =
            mvm_agentd::detached::spawn_named("monitoring", move || monitoring_loop(monitor_state));

        // Defer integration and probe scans to background threads, but only
        // after PID-1 activation has completed its privilege transition.
        {
            let bs = Arc::clone(&boot_state);
            let s = Arc::clone(&integration_state);
            let _ = mvm_agentd::detached::spawn_named("init-integrations", move || {
                init_integrations(&bs, &s)
            });
        }
        {
            let bs = Arc::clone(&boot_state);
            let s = Arc::clone(&probe_state);
            let _ = mvm_agentd::detached::spawn_named("init-probes", move || init_probes(&bs, &s));
        }

        // Telemetry initializes in this post-activation zone: the capture
        // subscriber installs and the listener thread spawns here, with boot
        // readiness already served by the control plane above and never
        // waiting on either.
        telemetry::init_telemetry();
        mailbox::init_mailbox();
    }

    // Port forwarders are started on-demand via StartPortForward requests
    // from the host (works with all backends, no config drive needed).

    // Every accepted connection gets its own bounded worker so a long-running
    // data stream cannot prevent Ping, readiness, sleep, or shutdown requests
    // from being accepted. Data dispatch has a lower cap than total dispatch,
    // reserving capacity for control traffic.
    //
    // Poll `SHUTDOWN_REQUESTED` between accepts and after each
    // `accept()` return (signals deliver `EINTR` so accept
    // returns < 0, which already triggers the bottom-of-loop check).
    // Once the flag flips, break out and drain via
    // `shutdown_subsystems`.
    loop {
        if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
            break;
        }
        // Apply pending SIGHUP-driven config reload.
        // Compare-and-swap to false so a concurrent SIGHUP between
        // the load and the apply isn't lost (it'll re-set the flag
        // and we'll pick it up on the next iteration).
        if RELOAD_REQUESTED
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            apply_reload();
        }
        // Accept one control connection; the transport applies its own
        // peer authorization (the vsock host-CID gate, or the unix socket
        // directory boundary — see transport.rs). `None` covers both EINTR
        // and a rejected peer: re-check the shutdown flag and retry.
        let Some(cfd) = accept_control(&listener) else {
            if SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
                break;
            }
            // Same fast-path for SIGHUP — apply the reload on the
            // next iteration's compare_exchange.
            continue;
        };
        // Stamp first-accept timing once. Idempotent inside
        // `AgentBootState` — subsequent calls are no-ops.
        boot_state.mark_first_accept();
        let Some(connection_guard) = acquire_connection_slot(cfd) else {
            continue;
        };
        server.spawn_handler(cfd, connection_guard);
    }

    // Close the listening socket so any in-flight accept on a
    // peer thread (warm-process accept-thread-per-conn mode) wakes.
    if let AgentListener::Vsock(fd) = listener {
        // SAFETY: fd was created by socket() and is owned by us. The AF_UNIX
        // variant closes on drop.
        unsafe {
            close(fd);
        }
    }
    shutdown_subsystems(DEFAULT_SHUTDOWN_GRACE);
}

#[cfg(test)]
#[path = "mvm-guest-agent/extension_dispatch_tests.rs"]
mod extension_dispatch_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use mvm_agentd::vsock::GuestCapability;
    use mvm_core::security::AgentProfile;
    use std::os::fd::IntoRawFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    /// Only side effects/OS observations are adapted. Authentication, dispatch,
    /// continuation, response writes and every request gate are production code.
    pub(crate) struct DispatchEffects {
        calls: Arc<Mutex<Vec<&'static str>>>,
        activation: Result<(), &'static str>,
        uid: Option<u32>,
        activation_pause: Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
    }

    impl ControlOperations for DispatchEffects {
        fn requires_activation(&self) -> bool {
            true
        }
        fn uid(&self) -> Option<u32> {
            self.uid
        }
        fn activate(
            &mut self,
            _environment: &mvm_agentd::vsock::ActivateEnvironment,
            boot: &Arc<AgentBootState>,
        ) -> anyhow::Result<()> {
            self.calls.lock().unwrap().push("activate");
            if let Some((entered, proceed)) = self.activation_pause.take() {
                entered.send(()).unwrap();
                proceed.recv_timeout(Duration::from_secs(5)).unwrap();
            }
            self.activation.map_err(anyhow::Error::msg)?;
            boot.set_activation(ActivationState::Activated);
            Ok(())
        }
        fn exec(
            &mut self,
            context: &mut HandlerCtx<'_>,
            _command: String,
            _stdin: Option<String>,
            _timeout_secs: Option<u64>,
        ) -> GuestResponse {
            self.calls.lock().unwrap().push("exec");
            write_response(
                context.file,
                &GuestResponse::ExecEvent(mvm_agentd::vsock::ExecEvent::Stdout {
                    chunk: b"protected-stream".to_vec(),
                }),
            );
            GuestResponse::ExecEvent(mvm_agentd::vsock::ExecEvent::Exit { code: 0 })
        }
        fn sync_filesystems(&mut self) -> GuestResponse {
            self.calls.lock().unwrap().push("sync");
            GuestResponse::FilesystemsSynced
        }

        fn entrypoint(
            &mut self,
            context: &mut HandlerCtx<'_>,
            stdin: Vec<u8>,
            _timeout_secs: u64,
            _env: Vec<(String, String)>,
            stream_input: bool,
        ) -> GuestResponse {
            assert!(!stream_input);
            self.calls.lock().unwrap().push("entrypoint");
            write_response(
                context.file,
                &GuestResponse::EntrypointEvent(mvm_agentd::vsock::EntrypointEvent::Stdout {
                    chunk: stdin,
                }),
            );
            GuestResponse::EntrypointEvent(mvm_agentd::vsock::EntrypointEvent::Exit { code: 0 })
        }
    }

    pub(crate) struct DispatchFixture {
        pub(crate) stream: UnixStream,
        pub(crate) session: AuthenticatedSession,
        thread: std::thread::JoinHandle<()>,
        calls: Arc<Mutex<Vec<&'static str>>>,
        pub(crate) boot: Arc<AgentBootState>,
    }

    impl DispatchFixture {
        pub(crate) fn start(profile: AgentProfile, effects: DispatchEffects) -> Self {
            let (mut stream, guest) = UnixStream::pair().unwrap();
            for socket in [&stream, &guest] {
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
            }
            let host_key = SigningKey::from_bytes(&[41; 32]);
            let anchor = host_key.verifying_key();
            let boot = Arc::new(AgentBootState::new(profile, std::time::Instant::now()));
            boot.inner.lock().unwrap().host_signer_key = Some(anchor);
            boot.set_activation(ActivationState::Awaiting);
            let server_boot = Arc::clone(&boot);
            let calls = Arc::clone(&effects.calls);
            let thread = std::thread::spawn(move || {
                let state = Arc::new(Mutex::new(AgentState::new()));
                let integrations = Arc::new(Mutex::new(IntegrationState {
                    integrations: vec![],
                }));
                let probes = Arc::new(Mutex::new(ProbeState { probes: vec![] }));
                let fd: std::os::fd::OwnedFd = guest.into();
                handle_client_operations(
                    std::fs::File::from(fd),
                    &state,
                    &integrations,
                    &probes,
                    &server_boot,
                    &SigningKey::from_bytes(&[42; 32]),
                    &mut { effects },
                );
            });
            let (session, key) = AuthenticatedSession::host_retaining_peer(
                &mut stream,
                "production-dispatch",
                host_key,
            )
            .unwrap();
            assert_eq!(key, SigningKey::from_bytes(&[42; 32]).verifying_key());
            Self {
                stream,
                session,
                thread,
                calls,
                boot,
            }
        }

        pub(crate) fn call(&mut self, request: &GuestRequest) -> GuestResponse {
            self.session.write(&mut self.stream, request).unwrap();
            self.session.read(&mut self.stream).unwrap()
        }

        pub(crate) fn finish(self) -> Vec<&'static str> {
            match self.stream.shutdown(std::net::Shutdown::Both) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotConnected => {}
                Err(error) => panic!("test stream shutdown failed: {error}"),
            }
            self.thread.join().unwrap();
            self.calls.lock().unwrap().clone()
        }
    }

    pub(crate) fn dispatch_effects() -> DispatchEffects {
        DispatchEffects {
            calls: Arc::new(Mutex::new(vec![])),
            activation: Ok(()),
            uid: Some(901),
            activation_pause: None,
        }
    }

    pub(crate) fn dispatch_activation() -> GuestRequest {
        GuestRequest::ActivateEnvironment(mvm_agentd::vsock::ActivateEnvironment {
            rootfs: mvm_agentd::vsock::RootfsConfig {
                data_dev: "/dev/vda".into(),
                hash_dev: None,
                roothash: None,
                virtiofs_tag: None,
                in_place: false,
            },
            runtime: None,
            volumes: vec![],
            extensions: vec![],
            verb_grant_envelope: None,
        })
    }

    fn dispatch_exec() -> GuestRequest {
        GuestRequest::Exec {
            command: "operation-adapter-never-executes-this".into(),
            stdin: None,
            timeout_secs: Some(1),
        }
    }

    fn stop_flush() -> GuestRequest {
        GuestRequest::SleepPrep {
            drain_timeout_secs: 1,
        }
    }

    fn refuses_the_flush(response: &GuestResponse) -> bool {
        matches!(response, GuestResponse::SleepPrepAck { success: false, .. })
    }

    fn refusal_detail(response: &GuestResponse) -> &str {
        match response {
            GuestResponse::SleepPrepAck {
                success: false,
                detail: Some(detail),
            } => detail,
            other => panic!("not a refused flush: {other:?}"),
        }
    }

    /// A host that stops a guest needs a positive, authenticated answer that
    /// nothing is left unflushed. An agent still awaiting activation gives
    /// one by syncing; `NotActivated` is never the answer to a flush, because
    /// an older agent also said it while it was mounting.
    #[test]
    fn a_flush_before_any_activation_is_synced_and_acknowledged() {
        let mut awaiting = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
        let response = awaiting.call(&stop_flush());
        assert!(
            matches!(response, GuestResponse::SleepPrepAck { success: true, .. }),
            "{response:?}"
        );
        assert_eq!(awaiting.finish(), ["sync"]);
    }

    /// Activation in progress and a failed activation each refuse the flush,
    /// and say which of the two it was.
    #[test]
    fn a_flush_during_or_after_a_failed_activation_is_refused_distinctly() {
        let mut activating = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
        activating.boot.set_activation(ActivationState::Activating);
        let response = activating.call(&stop_flush());
        assert!(refuses_the_flush(&response), "{response:?}");
        assert!(refusal_detail(&response).contains("in progress"));
        assert!(activating.finish().is_empty());

        let mut failed = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
        failed.boot.set_activation(ActivationState::Failed {
            message: "mount failed".into(),
        });
        assert!(matches!(
            failed.call(&stop_flush()),
            GuestResponse::ActivateEnvironmentError { message } if message == "mount failed"
        ));
        assert!(failed.finish().is_empty());
    }

    /// A poisoned boot state reads as unknown, never as "still awaiting": an
    /// activated guest whose state can no longer be read must not be stopped
    /// as though it had mounted nothing.
    #[test]
    fn a_flush_is_refused_when_the_activation_state_is_unreadable() {
        let mut fixture = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
        fixture.boot.set_activation(ActivationState::Activated);
        let boot = Arc::clone(&fixture.boot);
        std::thread::spawn(move || {
            let _held = boot.inner.lock().unwrap();
            panic!("poison the boot state");
        })
        .join()
        .unwrap_err();
        let response = fixture.call(&stop_flush());
        assert!(refuses_the_flush(&response), "{response:?}");
        assert!(refusal_detail(&response).contains("unreadable"));
        assert!(fixture.finish().is_empty());

        // Every other verb stays closed, as it is before activation.
        let mut fixture = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
        let boot = Arc::clone(&fixture.boot);
        std::thread::spawn(move || {
            let _held = boot.inner.lock().unwrap();
            panic!("poison the boot state");
        })
        .join()
        .unwrap_err();
        assert!(matches!(
            fixture.call(&dispatch_exec()),
            GuestResponse::NotActivated
        ));
        assert!(fixture.finish().is_empty());
    }

    #[test]
    fn production_dispatch_preserves_entrypoint_verbs_through_terminal_sync_and_close() {
        for request in [
            GuestRequest::RunEntrypoint {
                stdin: b"original-call".to_vec(),
                timeout_secs: 2,
                env: vec![],
                stream_input: false,
            },
            GuestRequest::AgentPrompt {
                prompt: b"original-call".to_vec(),
                timeout_secs: 2,
                env: vec![],
            },
        ] {
            let mut fixture = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
            assert!(matches!(
                fixture.call(&dispatch_activation()),
                GuestResponse::ActivateEnvironmentAck
            ));
            let mut events = Vec::new();
            let terminal = mvm_agentd::vsock::send_entrypoint_on_authenticated_session(
                &mut fixture.stream,
                &mut fixture.session,
                &request,
                |event| events.push(event.clone()),
            )
            .unwrap();
            assert!(matches!(
                terminal,
                mvm_agentd::vsock::EntrypointEvent::Exit { code: 0 }
            ));
            assert!(matches!(events.as_slice(),
                [mvm_agentd::vsock::EntrypointEvent::Stdout { chunk }] if chunk == b"original-call"));
            assert!(matches!(
                fixture.call(&GuestRequest::SyncFilesystems),
                GuestResponse::FilesystemsSynced
            ));
            assert!(
                fixture
                    .session
                    .read::<GuestResponse>(&mut fixture.stream)
                    .is_err()
            );
            assert_eq!(fixture.finish(), ["activate", "entrypoint", "sync"]);
        }
    }

    #[test]
    fn production_dispatch_entrypoint_and_sync_each_recheck_their_own_gate() {
        for refuse_sync in [false, true] {
            let request = GuestRequest::AgentPrompt {
                prompt: b"original-prompt".to_vec(),
                timeout_secs: 2,
                env: vec![],
            };
            let mut fixture = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
            assert!(matches!(
                fixture.call(&dispatch_activation()),
                GuestResponse::ActivateEnvironmentAck
            ));
            if !refuse_sync {
                fixture.boot.inner.lock().unwrap().trust_denied = true;
            }
            let result = mvm_agentd::vsock::send_entrypoint_on_authenticated_session(
                &mut fixture.stream,
                &mut fixture.session,
                &request,
                |_| {},
            );
            if refuse_sync {
                assert!(result.is_ok());
                fixture.boot.inner.lock().unwrap().trust_denied = true;
                assert!(matches!(fixture.call(&GuestRequest::SyncFilesystems),
                    GuestResponse::VerbNotAuthorized { verb } if verb == "sync-filesystems"));
                assert_eq!(fixture.finish(), ["activate", "entrypoint"]);
            } else {
                assert!(result.unwrap_err().is::<mvm_agentd::vsock::RpcError>());
                assert_eq!(fixture.finish(), ["activate"]);
            }
        }
    }

    #[test]
    fn production_dispatch_rejects_second_entrypoint_and_second_transport_stdin() {
        let request = GuestRequest::RunEntrypoint {
            stdin: vec![],
            timeout_secs: 2,
            env: vec![],
            stream_input: false,
        };
        let mut repeated = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
        assert!(matches!(
            repeated.call(&dispatch_activation()),
            GuestResponse::ActivateEnvironmentAck
        ));
        mvm_agentd::vsock::send_entrypoint_on_authenticated_session(
            &mut repeated.stream,
            &mut repeated.session,
            &request,
            |_| {},
        )
        .unwrap();
        assert!(matches!(
            repeated.call(&request),
            GuestResponse::Error { .. }
        ));
        assert_eq!(repeated.finish(), ["activate", "entrypoint"]);

        let mut streamed = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
        assert!(matches!(
            streamed.call(&dispatch_activation()),
            GuestResponse::ActivateEnvironmentAck
        ));
        assert!(matches!(
            streamed.call(&GuestRequest::RunEntrypoint {
                stdin: vec![],
                timeout_secs: 2,
                env: vec![],
                stream_input: true,
            }),
            GuestResponse::Error { .. }
        ));
        assert_eq!(streamed.finish(), ["activate"]);
    }

    #[test]
    fn production_dispatch_protects_activate_exec_sync_on_one_session() {
        let mut fixture = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
        assert!(matches!(
            fixture.call(&dispatch_activation()),
            GuestResponse::ActivateEnvironmentAck
        ));
        fixture
            .session
            .write(&mut fixture.stream, &dispatch_exec())
            .unwrap();
        assert!(matches!(
            fixture.session.read::<GuestResponse>(&mut fixture.stream).unwrap(),
            GuestResponse::ExecEvent(mvm_agentd::vsock::ExecEvent::Stdout { chunk })
                if chunk == b"protected-stream"
        ));
        assert!(matches!(
            fixture
                .session
                .read::<GuestResponse>(&mut fixture.stream)
                .unwrap(),
            GuestResponse::ExecEvent(mvm_agentd::vsock::ExecEvent::Exit { code: 0 })
        ));
        assert!(matches!(
            fixture.call(&GuestRequest::SyncFilesystems),
            GuestResponse::FilesystemsSynced
        ));
        assert!(
            fixture
                .session
                .read::<GuestResponse>(&mut fixture.stream)
                .is_err()
        );
        assert_eq!(fixture.finish(), ["activate", "exec", "sync"]);
    }

    #[test]
    fn production_dispatch_refuses_hello_repeat_activation_and_wrong_order() {
        let hello = GuestRequest::ProtocolHello {
            host_protocol_version: mvm_agentd::vsock::PROTOCOL_VERSION,
            min_supported_version: mvm_agentd::vsock::MIN_SUPPORTED_PROTOCOL_VERSION,
            host_version: "dispatch-test".into(),
            requested_capabilities: vec![],
        };
        for request in [
            hello,
            dispatch_activation(),
            GuestRequest::SyncFilesystems,
            GuestRequest::Ping,
        ] {
            let mut fixture = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
            assert!(matches!(
                fixture.call(&dispatch_activation()),
                GuestResponse::ActivateEnvironmentAck
            ));
            assert!(matches!(
                fixture.call(&request),
                GuestResponse::Error { .. }
            ));
            assert!(
                fixture
                    .session
                    .read::<GuestResponse>(&mut fixture.stream)
                    .is_err()
            );
            assert_eq!(fixture.finish(), ["activate"]);
        }
        let mut fixture = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
        assert!(matches!(
            fixture.call(&dispatch_exec()),
            GuestResponse::NotActivated
        ));
        assert!(fixture.finish().is_empty());
    }

    #[test]
    fn production_dispatch_rechecks_profile_trust_and_privilege_after_activation() {
        let mut sealed = DispatchFixture::start(AgentProfile::SealedProd, dispatch_effects());
        assert!(matches!(
            sealed.call(&dispatch_activation()),
            GuestResponse::ActivateEnvironmentAck
        ));
        assert!(matches!(
            sealed.call(&dispatch_exec()),
            GuestResponse::UnsupportedInProfile { .. }
        ));
        assert_eq!(sealed.finish(), ["activate"]);

        let mut untrusted = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
        assert!(matches!(
            untrusted.call(&dispatch_activation()),
            GuestResponse::ActivateEnvironmentAck
        ));
        untrusted.boot.inner.lock().unwrap().trust_denied = true;
        assert!(matches!(
            untrusted.call(&dispatch_exec()),
            GuestResponse::VerbNotAuthorized { .. }
        ));
        assert_eq!(untrusted.finish(), ["activate"]);

        let mut effects = dispatch_effects();
        effects.uid = Some(0);
        let mut root = DispatchFixture::start(AgentProfile::Dev, effects);
        assert!(matches!(
            root.call(&dispatch_activation()),
            GuestResponse::ActivateEnvironmentAck
        ));
        assert!(matches!(
            root.call(&dispatch_exec()),
            GuestResponse::WorkloadPrivilegeRefused { .. }
        ));
        assert_eq!(root.finish(), ["activate"]);
    }

    #[test]
    fn production_dispatch_rejects_replayed_protected_exec_without_resetting_counters() {
        let mut fixture = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
        assert!(matches!(
            fixture.call(&dispatch_activation()),
            GuestResponse::ActivateEnvironmentAck
        ));
        let mut original_frame = Vec::new();
        fixture
            .session
            .write(&mut original_frame, &dispatch_exec())
            .unwrap();
        fixture.stream.write_all(&original_frame).unwrap();
        assert!(matches!(
            fixture
                .session
                .read::<GuestResponse>(&mut fixture.stream)
                .unwrap(),
            GuestResponse::ExecEvent(mvm_agentd::vsock::ExecEvent::Stdout { .. })
        ));
        assert!(matches!(
            fixture
                .session
                .read::<GuestResponse>(&mut fixture.stream)
                .unwrap(),
            GuestResponse::ExecEvent(mvm_agentd::vsock::ExecEvent::Exit { .. })
        ));
        fixture.stream.write_all(&original_frame).unwrap();
        assert!(
            fixture
                .session
                .read::<GuestResponse>(&mut fixture.stream)
                .is_err()
        );
        assert_eq!(fixture.finish(), ["activate", "exec"]);
    }

    #[test]
    fn production_dispatch_ends_on_failed_activation_ack_write_and_eof() {
        let mut effects = dispatch_effects();
        effects.activation = Err("operation adapter refuses activation");
        let mut failed = DispatchFixture::start(AgentProfile::Dev, effects);
        assert!(matches!(
            failed.call(&dispatch_activation()),
            GuestResponse::ActivateEnvironmentError { .. }
        ));
        assert!(
            failed
                .session
                .read::<GuestResponse>(&mut failed.stream)
                .is_err()
        );
        assert_eq!(failed.finish(), ["activate"]);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (proceed_tx, proceed_rx) = std::sync::mpsc::channel();
        let mut effects = dispatch_effects();
        effects.activation_pause = Some((entered_tx, proceed_rx));
        let mut closed = DispatchFixture::start(AgentProfile::Dev, effects);
        closed
            .session
            .write(&mut closed.stream, &dispatch_activation())
            .unwrap();
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        closed.stream.shutdown(std::net::Shutdown::Both).unwrap();
        proceed_tx.send(()).unwrap();
        assert_eq!(closed.finish(), ["activate"]);

        let mut eof = DispatchFixture::start(AgentProfile::Dev, dispatch_effects());
        assert!(matches!(
            eof.call(&dispatch_activation()),
            GuestResponse::ActivateEnvironmentAck
        ));
        assert_eq!(eof.finish(), ["activate"]);
    }

    #[test]
    fn cold_ack_write_failure_cannot_enable_continuation() {
        struct RejectWrite;
        impl Write for RejectWrite {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let (mut host, mut guest) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        guest
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let host_key = SigningKey::from_bytes(&[31; 32]);
        let anchor = host_key.verifying_key();
        let peer = std::thread::spawn(move || {
            let _session =
                AuthenticatedSession::guest(&mut guest, SigningKey::from_bytes(&[32; 32]), &anchor)
                    .unwrap();
            guest.shutdown(std::net::Shutdown::Both).unwrap();
        });
        let (mut session, _) =
            AuthenticatedSession::host_retaining_peer(&mut host, "ack-failure", host_key).unwrap();
        peer.join().unwrap();
        // This tests the real protected write seam, not activation or native
        // ownership. A candidate ACK alone cannot create a continuation.
        let Err(error) = complete_cold_response(
            &mut RejectWrite,
            &mut session,
            Some(ColdContinuation::Exec),
            &GuestResponse::ActivateEnvironmentAck,
        ) else {
            panic!("the injected writer must fail before continuation");
        };
        assert!(
            format!("{error:#}").contains("control frame write failed"),
            "the injected writer must fail before continuation"
        );
    }

    #[test]
    fn cold_continuation_refuses_unrelated_repeated_and_out_of_order_requests() {
        let exec = GuestRequest::Exec {
            command: "unused-state-check".into(),
            stdin: None,
            timeout_secs: None,
        };
        assert!(
            ColdContinuation::Exec
                .next_request(&GuestRequest::Ping)
                .is_err()
        );
        assert!(
            ColdContinuation::Exec
                .next_request(&GuestRequest::SyncFilesystems)
                .is_err()
        );
        assert!(ColdContinuation::Flush.next_request(&exec).is_err());
        let activation =
            GuestRequest::ActivateEnvironment(mvm_agentd::vsock::ActivateEnvironment {
                rootfs: mvm_agentd::vsock::RootfsConfig {
                    data_dev: "/dev/vda".into(),
                    hash_dev: None,
                    roothash: None,
                    virtiofs_tag: None,
                    in_place: false,
                },
                runtime: None,
                volumes: vec![],
                extensions: vec![],
                verb_grant_envelope: None,
            });
        assert!(ColdContinuation::Exec.next_request(&activation).is_err());
        assert!(ColdContinuation::Flush.next_request(&activation).is_err());
        let hello = GuestRequest::ProtocolHello {
            host_protocol_version: mvm_agentd::vsock::PROTOCOL_VERSION,
            min_supported_version: mvm_agentd::vsock::MIN_SUPPORTED_PROTOCOL_VERSION,
            host_version: "state-check".into(),
            requested_capabilities: vec![],
        };
        assert!(ColdContinuation::Exec.next_request(&hello).is_err());
        assert!(ColdContinuation::Flush.next_request(&hello).is_err());
        assert!(
            ColdContinuation::OneShot
                .next_request(&GuestRequest::Ping)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            ColdContinuation::Exec.next_request(&exec),
            Ok(Some(ColdContinuation::Flush))
        ));
        assert!(
            ColdContinuation::Flush
                .next_request(&GuestRequest::SyncFilesystems)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn cold_continuation_requires_ack_and_terminal_exec_not_handler_intent() {
        for response in [
            GuestResponse::ActivateEnvironmentError {
                message: "refused".into(),
            },
            GuestResponse::NotActivated,
            GuestResponse::Error {
                message: "failed".into(),
            },
            GuestResponse::VerbNotAuthorized {
                verb: "activate-environment".into(),
            },
        ] {
            assert!(
                ColdContinuation::after_response(Some(ColdContinuation::Exec), &response).is_none()
            );
        }
        assert!(matches!(
            ColdContinuation::after_response(
                Some(ColdContinuation::Exec),
                &GuestResponse::ActivateEnvironmentAck
            ),
            Some(ColdContinuation::Exec)
        ));
        assert!(
            ColdContinuation::after_response(
                Some(ColdContinuation::Flush),
                &GuestResponse::ExecEvent(mvm_agentd::vsock::ExecEvent::Stdout { chunk: vec![1] }),
            )
            .is_none()
        );
        assert!(matches!(
            ColdContinuation::after_response(
                Some(ColdContinuation::Flush),
                &GuestResponse::ExecEvent(mvm_agentd::vsock::ExecEvent::Exit { code: 0 }),
            ),
            Some(ColdContinuation::Flush)
        ));
        assert!(
            ColdContinuation::after_response(None, &GuestResponse::ActivateEnvironmentAck)
                .is_none()
        );
    }

    #[test]
    fn data_plane_limit_reserves_control_plane_capacity() {
        let limits = ConnectionLimits::default();
        assert_eq!(limits.total, 64);
        assert_eq!(limits.data, 48);
        assert!(limits.total - limits.data >= 16);
    }

    #[test]
    fn a_saturated_data_plane_refuses_data_requests_and_still_admits_control() {
        static DATA: AtomicUsize = AtomicUsize::new(0);
        let held: Vec<_> = (0..2)
            .map(|_| {
                admit_traffic(TrafficPlane::Data, &DATA, 2)
                    .expect("slot")
                    .expect("data requests are counted")
            })
            .collect();
        assert!(matches!(
            admit_traffic(TrafficPlane::Data, &DATA, 2),
            Err(message) if message.contains("concurrency limit")
        ));
        assert!(
            matches!(admit_traffic(TrafficPlane::Control, &DATA, 2), Ok(None)),
            "control traffic must not queue behind a saturated data plane"
        );
        drop(held);
        assert!(matches!(
            admit_traffic(TrafficPlane::Data, &DATA, 2),
            Ok(Some(_))
        ));
    }

    #[test]
    fn counter_guard_enforces_and_releases_capacity() {
        static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);
        TEST_COUNTER.store(0, Ordering::Release);

        let first = try_acquire(&TEST_COUNTER, 2).expect("first slot");
        let second = try_acquire(&TEST_COUNTER, 2).expect("second slot");
        assert!(try_acquire(&TEST_COUNTER, 2).is_none());
        drop(first);
        let replacement = try_acquire(&TEST_COUNTER, 2).expect("released slot");
        drop(second);
        drop(replacement);
        assert_eq!(TEST_COUNTER.load(Ordering::Acquire), 0);
    }

    #[test]
    fn handle_client_requires_authenticated_control() {
        let (mut host, guest) = UnixStream::pair().expect("unix stream pair");
        host.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        host.set_write_timeout(Some(Duration::from_secs(5)))
            .expect("set write timeout");

        let state = Arc::new(Mutex::new(AgentState::new()));
        let integration_state = Arc::new(Mutex::new(IntegrationState {
            integrations: vec![],
        }));
        let probe_state = Arc::new(Mutex::new(ProbeState { probes: vec![] }));
        // handle_client takes `&Arc<AgentBootState>` (carrying
        // profile + boot_at + readiness) instead of a bare
        // boot_at + active_profile.
        let boot_state = Arc::new(AgentBootState::new(
            AgentProfile::Dev,
            std::time::Instant::now(),
        ));
        boot_state.mark_vsock_bound();
        let host_key = SigningKey::from_bytes(&[7u8; 32]);
        let guest_key = SigningKey::from_bytes(&[9u8; 32]);
        boot_state
            .inner
            .lock()
            .expect("boot state lock")
            .host_signer_key = Some(host_key.verifying_key());

        let handle = std::thread::spawn(move || {
            handle_client(
                guest.into_raw_fd(),
                &state,
                &integration_state,
                &probe_state,
                &boot_state,
                &guest_key,
            );
        });

        let mut session = AuthenticatedSession::host(&mut host, "test-control", host_key)
            .expect("authenticated host session");
        session
            .write(
                &mut host,
                &GuestRequest::ProtocolHello {
                    host_protocol_version: mvm_agentd::vsock::PROTOCOL_VERSION,
                    min_supported_version: mvm_agentd::vsock::MIN_SUPPORTED_PROTOCOL_VERSION,
                    host_version: "test-host".to_string(),
                    requested_capabilities: vec![GuestCapability::Ping],
                },
            )
            .expect("write protocol hello");

        let ack: GuestResponse = session.read(&mut host).expect("read protocol ack");
        assert!(matches!(
            ack,
            GuestResponse::ProtocolHelloAck {
                capabilities,
                ..
            } if capabilities == vec![GuestCapability::Ping]
        ));

        session
            .write(&mut host, &GuestRequest::Ping)
            .expect("write ping");
        let pong: GuestResponse = session.read(&mut host).expect("read pong");
        assert!(matches!(pong, GuestResponse::Pong));

        // An operational request owns the authenticated connection. The
        // agent closes it after replying, so a caller cannot carry a
        // pre-restore session (including its sequence numbers) into a later
        // request; the next request must perform a fresh handshake.
        let _ = session.write(&mut host, &GuestRequest::Ping);
        let reused = session.read::<GuestResponse>(&mut host);
        assert!(reused.is_err(), "operational sessions must not be reusable");

        handle.join().expect("handle_client thread");
    }

    /// A control connection without the pinned host identity must fail during
    /// the authenticated session handshake, before request dispatch begins.
    #[test]
    fn handle_client_rejects_control_without_pinned_host_key() {
        let (mut host, guest) = UnixStream::pair().expect("unix stream pair");
        host.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        host.set_write_timeout(Some(Duration::from_secs(5)))
            .expect("set write timeout");

        let state = Arc::new(Mutex::new(AgentState::new()));
        let integration_state = Arc::new(Mutex::new(IntegrationState {
            integrations: vec![],
        }));
        let probe_state = Arc::new(Mutex::new(ProbeState { probes: vec![] }));
        let boot_state = Arc::new(AgentBootState::new(
            AgentProfile::Dev,
            std::time::Instant::now(),
        ));
        boot_state.mark_vsock_bound();
        let host_key = SigningKey::from_bytes(&[7u8; 32]);
        let guest_key = SigningKey::from_bytes(&[9u8; 32]);

        let handle = std::thread::spawn(move || {
            handle_client(
                guest.into_raw_fd(),
                &state,
                &integration_state,
                &probe_state,
                &boot_state,
                &guest_key,
            );
        });

        let result = AuthenticatedSession::host(&mut host, "untrusted-control", host_key);
        assert!(
            result.is_err(),
            "agent must refuse an unpinned host identity"
        );

        handle.join().expect("handle_client thread");
    }
}

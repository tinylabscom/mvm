//! Asking the guest agent to flush its filesystems before an HVF stop.

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use mvm_agentd::vsock::{
    GuestRequest, GuestResponse, connect_unix_before, run_with_stream_deadline,
};

use super::HvfRunningVm;
use crate::driver::stop_flush::require_guest_filesystem_flush;
use crate::host::hvf_stop::{ConnectedInstance, instance_finalized};
use crate::host::uds_peer::connected_peer_pid;

/// Upper bound on the whole flush exchange, from connect to acknowledgement.
const GUEST_FLUSH_TIMEOUT: Duration = Duration::from_secs(10);

/// What the host can prove about the supervisor of the instance being stopped.
#[derive(Debug, PartialEq, Eq)]
enum Supervisor {
    /// This process just answered a fresh challenge as the instance.
    Serving(libc::pid_t),
    /// The instance's guest is provably gone.
    Gone,
}

impl HvfRunningVm {
    /// Ask the guest to write back its dirty pages so a stop loses nothing a
    /// workload wrote. A guest whose vCPUs are paused cannot answer and is
    /// stopped without a flush.
    pub(super) fn flush_guest_for_stop(&self) -> Result<()> {
        if self.state_dir.join("pause.state").exists() {
            tracing::warn!(
                vm = %self.id.0,
                "stopping a paused HVF VM without a guest flush; writes it had not flushed may be lost"
            );
            return Ok(());
        }
        let started = Instant::now();
        let result = flush_guest_before_stop(
            &self.agent_socket,
            GUEST_FLUSH_TIMEOUT,
            || self.supervisor_of_this_instance(),
            mvm_agentd::vsock::send_request_stream,
        );
        tracing::debug!(
            ms = started.elapsed().as_secs_f64() * 1000.0,
            ok = result.is_ok(),
            "hvf stop: guest filesystem flush"
        );
        result
    }

    /// Prove what became of this exact instance's supervisor. It is serving
    /// only when it answers instance-bound control. It is gone only when it
    /// signed its finalization, or when its control endpoint refuses
    /// connections and the process it recorded is dead; a pid file is never
    /// enough on its own, because it can outlive or misname its process.
    /// Anything else is unknown and refuses the stop.
    fn supervisor_of_this_instance(&self) -> Result<Supervisor> {
        if instance_finalized(&self.instance) {
            return Ok(Supervisor::Gone);
        }
        match ConnectedInstance::connect_instance(self.instance.clone()) {
            Ok(connected) => Ok(Supervisor::Serving(connected.peer_pid())),
            Err(error) if self.stop_found_nothing_running(&error) => Ok(Supervisor::Gone),
            Err(error) => Err(error.context(
                "cannot prove whether this instance's supervisor is still running; \
                 refusing to stop it and lose writes its guest has not flushed",
            )),
        }
    }
}

/// Send the stop-time flush request over `agent_socket` and require the
/// guest's acknowledgement within `timeout`, connect included.
///
/// The agent socket is a path any VM of the same name would bind, so an
/// acknowledgement counts only from the process `supervisor` proved to be this
/// instance, before and after the exchange. When `supervisor` proves the guest
/// gone there is nothing left to flush and the stop goes ahead with a warning.
/// Anything else that keeps this guest from acknowledging fails the stop.
fn flush_guest_before_stop(
    agent_socket: &Path,
    timeout: Duration,
    supervisor: impl Fn() -> Result<Supervisor>,
    exchange: impl FnOnce(&mut UnixStream, &GuestRequest) -> Result<GuestResponse>,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let serving = match supervisor()? {
        Supervisor::Serving(pid) => pid,
        Supervisor::Gone => {
            tracing::warn!(
                socket = %agent_socket.display(),
                "the HVF guest is already gone; stopping without a guest flush, and writes it had not flushed are lost"
            );
            return Ok(());
        }
    };
    let mut stream = connect_unix_before(agent_socket, deadline).context(
        "the guest agent did not accept the stop-time flush request while its \
         supervisor is still running; refusing to stop it and lose writes it has not flushed",
    )?;
    ensure!(
        connected_peer_pid(&stream)? == serving,
        "the guest agent socket is not served by this instance's supervisor; \
         refusing to stop it on another process's acknowledgement"
    );
    let request = GuestRequest::SleepPrep {
        drain_timeout_secs: timeout.as_secs(),
    };
    let response =
        run_with_stream_deadline(&mut stream, deadline, |stream| exchange(stream, &request))
            .with_context(|| {
                format!(
                    "the guest did not acknowledge the stop-time filesystem flush within {}s; \
                     refusing to stop it and lose writes it has not flushed",
                    timeout.as_secs()
                )
            })?;
    if let Supervisor::Serving(now) = supervisor()?
        && now != serving
    {
        bail!(
            "another process took over this instance while its guest was flushing; \
             refusing to stop it on that acknowledgement"
        );
    }
    require_guest_filesystem_flush(response)
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;
    use ed25519_dalek::SigningKey;
    use mvm_agentd::vsock::AuthenticatedSession;
    use mvm_core::protocol::broker_control::{self, ControlRequest, SignedControl};
    use mvm_core::protocol::hvf_control::HvfInstanceControl;
    use std::os::unix::net::UnixListener;

    const HOST_KEY: [u8; 32] = [71; 32];
    const GUEST_KEY: [u8; 32] = [72; 32];

    fn host_exchange(stream: &mut UnixStream, request: &GuestRequest) -> Result<GuestResponse> {
        let (mut session, _) = AuthenticatedSession::host_retaining_peer(
            stream,
            "hvf-flush-test",
            SigningKey::from_bytes(&HOST_KEY),
        )?;
        session.write(stream, request)?;
        session.read(stream)
    }

    /// The fake agents run in this process, as a guest's agent bridge runs in
    /// its supervisor.
    fn served_here() -> Result<Supervisor> {
        Ok(Supervisor::Serving(
            libc::pid_t::try_from(std::process::id()).unwrap(),
        ))
    }

    fn gone() -> Result<Supervisor> {
        Ok(Supervisor::Gone)
    }

    /// A fake guest agent on `socket` that answers one request with `answer`,
    /// or never answers when `answer` is `None`. Returns the request it read.
    fn fake_agent(
        socket: &Path,
        answer: Option<GuestResponse>,
    ) -> std::thread::JoinHandle<Option<GuestRequest>> {
        let listener = UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let anchor = SigningKey::from_bytes(&HOST_KEY).verifying_key();
            let mut session = AuthenticatedSession::guest(
                &mut stream,
                SigningKey::from_bytes(&GUEST_KEY),
                &anchor,
            )
            .ok()?;
            let request: GuestRequest = session.read(&mut stream).ok()?;
            match answer {
                Some(answer) => session.write(&mut stream, &answer).unwrap(),
                // Hold the connection open past the host's deadline.
                None => std::thread::sleep(Duration::from_secs(1)),
            }
            Some(request)
        })
    }

    fn flush_with(socket: &Path, timeout: Duration) -> Result<()> {
        flush_guest_before_stop(socket, timeout, served_here, host_exchange)
    }

    #[test]
    fn an_acknowledged_flush_lets_the_stop_proceed() {
        let dir = crate::driver::socket_tempdir();
        let socket = dir.path().join("agent.sock");
        let agent = fake_agent(
            &socket,
            Some(GuestResponse::SleepPrepAck {
                success: true,
                detail: None,
            }),
        );
        flush_with(&socket, Duration::from_secs(5)).unwrap();
        assert!(matches!(
            agent.join().unwrap(),
            Some(GuestRequest::SleepPrep { .. })
        ));
    }

    /// `NotActivated` is what an older guest runtime also said while it was
    /// mounting, so it is not an acknowledgement and the stop is refused.
    #[test]
    fn a_bare_not_activated_answer_fails_the_stop() {
        let dir = crate::driver::socket_tempdir();
        let socket = dir.path().join("agent.sock");
        let agent = fake_agent(&socket, Some(GuestResponse::NotActivated));
        let error = flush_with(&socket, Duration::from_secs(5)).unwrap_err();
        assert!(
            format!("{error:#}").contains("older guest runtime"),
            "{error:#}"
        );
        agent.join().unwrap();
    }

    #[test]
    fn a_refused_flush_fails_the_stop() {
        let dir = crate::driver::socket_tempdir();
        let socket = dir.path().join("agent.sock");
        let agent = fake_agent(
            &socket,
            Some(GuestResponse::SleepPrepAck {
                success: false,
                detail: Some("disk full".into()),
            }),
        );
        let error = flush_with(&socket, Duration::from_secs(5)).unwrap_err();
        assert!(format!("{error:#}").contains("refused"), "{error:#}");
        assert!(format!("{error:#}").contains("disk full"), "{error:#}");
        agent.join().unwrap();
    }

    #[test]
    fn an_unexpected_answer_fails_the_stop() {
        let dir = crate::driver::socket_tempdir();
        let socket = dir.path().join("agent.sock");
        let agent = fake_agent(&socket, Some(GuestResponse::FilesystemsSynced));
        let error = flush_with(&socket, Duration::from_secs(5)).unwrap_err();
        assert!(format!("{error:#}").contains("unexpected"), "{error:#}");
        agent.join().unwrap();
    }

    #[test]
    fn a_guest_that_does_not_answer_in_time_fails_the_stop() {
        let dir = crate::driver::socket_tempdir();
        let socket = dir.path().join("agent.sock");
        let agent = fake_agent(&socket, None);
        let started = Instant::now();
        let error = flush_with(&socket, Duration::from_millis(300)).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "the timeout did not bound the exchange: {:?}",
            started.elapsed()
        );
        assert!(
            format!("{error:#}").contains("did not acknowledge"),
            "{error:#}"
        );
        agent.join().unwrap();
    }

    #[test]
    fn a_guest_that_is_provably_gone_is_stopped_without_a_flush() {
        let dir = crate::driver::socket_tempdir();
        // An agent that would answer is never asked.
        let socket = dir.path().join("agent.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        flush_guest_before_stop(&socket, Duration::from_secs(1), gone, |_, _| {
            panic!("no exchange with a guest that is gone")
        })
        .unwrap();
    }

    #[test]
    fn an_unreachable_agent_with_a_live_supervisor_fails_the_stop() {
        let dir = crate::driver::socket_tempdir();
        let stale = dir.path().join("stale.sock");
        drop(UnixListener::bind(&stale).unwrap());
        for socket in [dir.path().join("missing.sock"), stale] {
            let error =
                flush_guest_before_stop(&socket, Duration::from_secs(1), served_here, |_, _| {
                    panic!("no exchange without a connection")
                })
                .unwrap_err();
            assert!(
                format!("{error:#}").contains("supervisor is still running"),
                "{error:#}"
            );
        }
    }

    /// Without proof either way the stop is refused, even though nothing
    /// answers on the agent socket.
    #[test]
    fn an_unprovable_supervisor_fails_the_stop() {
        let dir = crate::driver::socket_tempdir();
        let error = flush_guest_before_stop(
            &dir.path().join("missing.sock"),
            Duration::from_secs(1),
            || bail!("HVF ownership generation changed"),
            |_, _| panic!("no exchange without proof of the instance"),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("generation changed"));
    }

    /// A same-name replacement binds the same agent socket path. Its
    /// acknowledgement is not this instance's, and it is not even asked.
    #[test]
    fn an_acknowledgement_from_another_process_is_refused() {
        let dir = crate::driver::socket_tempdir();
        let socket = dir.path().join("agent.sock");
        let agent = fake_agent(
            &socket,
            Some(GuestResponse::SleepPrepAck {
                success: true,
                detail: None,
            }),
        );
        let error = flush_guest_before_stop(
            &socket,
            Duration::from_secs(5),
            // This process serves the socket; the instance's supervisor is another.
            || Ok(Supervisor::Serving(1)),
            |_, _| panic!("the other process must not be asked to flush"),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("not served by this instance's supervisor"),
            "{error:#}"
        );
        assert!(agent.join().unwrap().is_none());
    }

    /// The process that acknowledged must still be the instance afterwards.
    #[test]
    fn an_instance_taken_over_during_the_flush_fails_the_stop() {
        let dir = crate::driver::socket_tempdir();
        let socket = dir.path().join("agent.sock");
        let agent = fake_agent(
            &socket,
            Some(GuestResponse::SleepPrepAck {
                success: true,
                detail: None,
            }),
        );
        let asked = std::cell::Cell::new(0);
        let error = flush_guest_before_stop(
            &socket,
            Duration::from_secs(5),
            || {
                asked.set(asked.get() + 1);
                match asked.get() {
                    1 => served_here(),
                    _ => Ok(Supervisor::Serving(1)),
                }
            },
            host_exchange,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("took over"), "{error:#}");
        agent.join().unwrap();
    }

    /// An isolated home holding the operator key instance control is signed with.
    struct ControlHome {
        _env: mvm_core::util::test_env::TestEnv,
        _dir: tempfile::TempDir,
        key: SigningKey,
    }

    fn control_home() -> ControlHome {
        let mut env = mvm_core::util::test_env::TestEnv::new();
        let dir = crate::driver::socket_tempdir();
        env.isolate_mvm_home(dir.path());
        let (secret, public) = stop_wire::root_paths().unwrap();
        mvm_core::config::create_private_dir(secret.parent().unwrap()).unwrap();
        let (key, _) = mvm_core::crypto::ed25519_keypair::load_or_init(&secret, &public).unwrap();
        ControlHome {
            _env: env,
            _dir: dir,
            key,
        }
    }

    fn signed(home: &ControlHome, operation: HvfInstanceControl) -> SignedControl {
        broker_control::sign(
            ControlRequest::HvfInstanceV1(operation),
            &home.key.to_bytes(),
        )
        .unwrap()
    }

    /// What is left of the supervisor that provisioned an instance.
    enum Control {
        /// It still answers instance-bound control.
        Serving,
        /// Its endpoint is still on disk and nothing listens on it.
        Refusing,
        /// It published its signed finalization.
        Finalized,
        /// There is no endpoint and no finalization.
        Missing,
    }

    /// Record `vm`'s instance the way its supervisor does and attach to it,
    /// with a pid file naming `recorded_pid`.
    fn attached(
        home: &ControlHome,
        vm: &str,
        control: Control,
        recorded_pid: &str,
    ) -> HvfRunningVm {
        let state_dir = stop_wire::state_dir(vm).unwrap();
        mvm_core::config::create_private_dir(&state_dir).unwrap();
        let instance = HvfInstance {
            vm_id: vm.into(),
            boot_nonce: [4; 32],
        };
        match control {
            Control::Serving => {
                let listener = stop_wire::bind(vm).unwrap();
                listener.set_nonblocking(false).unwrap();
                let key = home.key.clone();
                let served = instance.clone();
                std::thread::spawn(move || {
                    for stream in listener.incoming() {
                        let mut stream = stream.unwrap();
                        let deadline = Instant::now() + stop_wire::CONNECTION_BUDGET;
                        let mut client_nonce = [0; 32];
                        if stop_wire::read_exact(&mut stream, &mut client_nonce, deadline).is_err()
                        {
                            continue;
                        }
                        let challenge = broker_control::sign(
                            ControlRequest::HvfInstanceV1(HvfInstanceControl::Challenge {
                                instance: served.clone(),
                                client_nonce,
                                connection_nonce: [6; 32],
                            }),
                            &key.to_bytes(),
                        )
                        .unwrap();
                        let _ = stop_wire::write_frame(&mut stream, &challenge, deadline);
                    }
                });
            }
            Control::Refusing => drop(stop_wire::bind(vm).unwrap()),
            Control::Finalized => std::fs::write(
                state_dir.join(stop_wire::FINALIZED_FILE),
                serde_json::to_vec(&signed(
                    home,
                    HvfInstanceControl::Finalized {
                        instance: instance.clone(),
                    },
                ))
                .unwrap(),
            )
            .unwrap(),
            Control::Missing => {}
        }
        std::fs::write(
            state_dir.join(stop_wire::INSTANCE_FILE),
            serde_json::to_vec(&instance).unwrap(),
        )
        .unwrap();
        let pid_file = state_dir.join(PID_FILE_NAME);
        std::fs::write(&pid_file, recorded_pid).unwrap();
        HvfRunningVm {
            id: VmId(vm.into()),
            instance,
            owned: None,
            agent_socket: hvf_agent_socket(&state_dir),
            state_dir,
            pid_file,
        }
    }

    fn dead_pid() -> String {
        super::super::stop_state::tests::reaped_child_pid()
    }

    /// A pid file can outlive the process it names. While this instance's
    /// supervisor still answers control, a dead recorded pid proves nothing
    /// and the flush is still required.
    #[test]
    fn a_stale_pid_file_does_not_excuse_a_live_instance_from_its_flush() {
        let home = control_home();
        let vm = attached(&home, "stale-pid", Control::Serving, &dead_pid());
        let error = RunningVm::prepare_stop(&vm).unwrap_err();
        assert!(
            format!("{error:#}").contains("refusing to stop it"),
            "{error:#}"
        );
    }

    /// With no control endpoint and no finalization there is no evidence about
    /// this instance at all; a dead recorded pid does not supply it.
    #[test]
    fn a_dead_recorded_pid_alone_does_not_prove_the_instance_ended() {
        let home = control_home();
        let vm = attached(&home, "no-evidence", Control::Missing, &dead_pid());
        let error = RunningVm::prepare_stop(&vm).unwrap_err();
        assert!(format!("{error:#}").contains("cannot prove"), "{error:#}");
    }

    #[test]
    fn a_refused_control_endpoint_with_a_dead_supervisor_is_stopped_without_a_flush() {
        let home = control_home();
        let vm = attached(&home, "crashed", Control::Refusing, &dead_pid());
        RunningVm::prepare_stop(&vm).unwrap();
    }

    /// The supervisor's signed finalization proves this instance's guest is
    /// gone, whatever process the pid file now happens to name.
    #[test]
    fn a_finalized_instance_is_stopped_without_a_flush() {
        let home = control_home();
        let live = std::process::id().to_string();
        let vm = attached(&home, "finalized", Control::Finalized, &live);
        RunningVm::prepare_stop(&vm).unwrap();
    }

    /// `prepare_stop` is wired to the flush: with a serving supervisor and an
    /// agent that hangs up without answering, the stop is refused. The default
    /// `prepare_stop` would have returned `Ok`.
    #[test]
    fn prepare_stop_asks_the_guest_to_flush() {
        let home = control_home();
        let live = std::process::id().to_string();
        let vm = attached(&home, "flush-vm", Control::Serving, &live);
        let listener = UnixListener::bind(&vm.agent_socket).unwrap();
        let agent = std::thread::spawn(move || drop(listener.accept().unwrap()));
        let error = RunningVm::prepare_stop(&vm).unwrap_err();
        assert!(
            format!("{error:#}").contains("did not acknowledge"),
            "{error:#}"
        );
        agent.join().unwrap();
    }

    #[test]
    fn prepare_stop_of_a_paused_vm_skips_the_flush() {
        let home = control_home();
        let live = std::process::id().to_string();
        let vm = attached(&home, "paused-vm", Control::Serving, &live);
        std::fs::write(vm.state_dir.join("pause.state"), b"paused").unwrap();
        // A serving supervisor and no agent would otherwise fail the stop.
        RunningVm::prepare_stop(&vm).unwrap();
    }
}

//! Asking the guest agent to flush its filesystems before an HVF stop.

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use mvm_agentd::vsock::{
    GuestRequest, GuestResponse, connect_unix_before, run_with_stream_deadline,
};

use super::HvfRunningVm;
use crate::driver::stop_flush::require_guest_filesystem_flush;

/// Upper bound on the whole flush exchange, from connect to acknowledgement.
const GUEST_FLUSH_TIMEOUT: Duration = Duration::from_secs(10);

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
            || self.supervisor_provably_gone(),
            mvm_agentd::vsock::send_request_stream,
        );
        tracing::debug!(
            ms = started.elapsed().as_secs_f64() * 1000.0,
            ok = result.is_ok(),
            "hvf stop: guest filesystem flush"
        );
        result
    }
}

/// Send the stop-time flush request over `agent_socket` and require the
/// guest's acknowledgement within `timeout`, connect included. When the agent
/// cannot be reached and the supervisor is provably gone, there is no guest
/// left to flush and the stop goes ahead with a warning. Anything else that
/// keeps the guest from acknowledging fails the stop.
fn flush_guest_before_stop(
    agent_socket: &Path,
    timeout: Duration,
    supervisor_gone: impl FnOnce() -> bool,
    exchange: impl FnOnce(&mut UnixStream, &GuestRequest) -> Result<GuestResponse>,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut stream = match connect_unix_before(agent_socket, deadline) {
        Ok(stream) => stream,
        Err(error) if supervisor_gone() => {
            tracing::warn!(
                socket = %agent_socket.display(),
                error = %format!("{error:#}"),
                "the HVF supervisor is gone; stopping without a guest flush, and writes it had not flushed may be lost"
            );
            return Ok(());
        }
        Err(error) => {
            return Err(error).context(
                "the guest agent did not accept the stop-time flush request while its \
                 supervisor is still running; refusing to stop it and lose writes it has not flushed",
            );
        }
    };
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
    require_guest_filesystem_flush(response)
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;
    use ed25519_dalek::SigningKey;
    use mvm_agentd::vsock::AuthenticatedSession;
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

    fn never_gone() -> bool {
        false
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
        flush_guest_before_stop(socket, timeout, never_gone, host_exchange)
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

    /// An agent whose activation never arrived has mounted nothing a workload
    /// wrote to, and answers every verb with `NotActivated`.
    #[test]
    fn a_guest_that_was_never_activated_lets_the_stop_proceed() {
        let dir = crate::driver::socket_tempdir();
        let socket = dir.path().join("agent.sock");
        let agent = fake_agent(&socket, Some(GuestResponse::NotActivated));
        flush_with(&socket, Duration::from_secs(5)).unwrap();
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
    fn an_unreachable_agent_with_a_dead_supervisor_is_stopped_without_a_flush() {
        let dir = crate::driver::socket_tempdir();
        // No socket at all.
        flush_guest_before_stop(
            &dir.path().join("missing.sock"),
            Duration::from_secs(1),
            || true,
            |_, _| panic!("no exchange without a connection"),
        )
        .unwrap();
        // A socket file nobody listens on.
        let stale = dir.path().join("stale.sock");
        drop(UnixListener::bind(&stale).unwrap());
        flush_guest_before_stop(
            &stale,
            Duration::from_secs(1),
            || true,
            |_, _| panic!("no exchange without a connection"),
        )
        .unwrap();
    }

    #[test]
    fn an_unreachable_agent_with_a_live_supervisor_fails_the_stop() {
        let dir = crate::driver::socket_tempdir();
        let stale = dir.path().join("stale.sock");
        drop(UnixListener::bind(&stale).unwrap());
        for socket in [dir.path().join("missing.sock"), stale] {
            let error =
                flush_guest_before_stop(&socket, Duration::from_secs(1), never_gone, |_, _| {
                    panic!("no exchange without a connection")
                })
                .unwrap_err();
            assert!(
                format!("{error:#}").contains("supervisor is still running"),
                "{error:#}"
            );
        }
    }

    fn vm_in(dir: &Path, supervisor_pid: u32) -> HvfRunningVm {
        let pid_file = dir.join(PID_FILE_NAME);
        std::fs::write(&pid_file, supervisor_pid.to_string()).unwrap();
        HvfRunningVm {
            id: VmId("flush-vm".into()),
            instance: HvfInstance {
                vm_id: "flush-vm".into(),
                boot_nonce: [4; 32],
            },
            owned: None,
            state_dir: dir.to_path_buf(),
            pid_file,
            agent_socket: dir.join("hvf-agent.sock"),
        }
    }

    /// `prepare_stop` is wired to the flush: with a live supervisor and an agent
    /// that hangs up without answering, the stop is refused. The default
    /// `prepare_stop` would have returned `Ok`.
    #[test]
    fn prepare_stop_asks_the_guest_to_flush() {
        let dir = crate::driver::socket_tempdir();
        let vm = vm_in(dir.path(), std::process::id());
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
        let dir = crate::driver::socket_tempdir();
        let vm = vm_in(dir.path(), std::process::id());
        std::fs::write(dir.path().join("pause.state"), b"paused").unwrap();
        // A live supervisor and no agent would otherwise fail the stop.
        RunningVm::prepare_stop(&vm).unwrap();
    }
}

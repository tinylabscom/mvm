//! Asking the guest agent to flush its filesystems before an HVF stop.

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mvm_agentd::vsock::{GuestRequest, GuestResponse, run_with_stream_deadline};

use super::HvfRunningVm;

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
        let result = flush_guest_before_stop(&self.agent_socket, GUEST_FLUSH_TIMEOUT, |s, r| {
            mvm_agentd::vsock::send_request_stream(s, r)
        });
        tracing::debug!(
            ms = started.elapsed().as_secs_f64() * 1000.0,
            ok = result.is_ok(),
            "hvf stop: guest filesystem flush"
        );
        result
    }
}

/// Send the stop-time flush request over `agent_socket` and require the
/// guest's acknowledgement within `timeout`. A socket nobody listens on means
/// the VM is already gone, so the stop goes ahead with a warning. A guest that
/// accepts the connection but refuses, stalls or answers anything else fails
/// the stop.
fn flush_guest_before_stop(
    agent_socket: &Path,
    timeout: Duration,
    exchange: impl FnOnce(&mut UnixStream, &GuestRequest) -> Result<GuestResponse>,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut stream = match UnixStream::connect(agent_socket) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            tracing::warn!(
                socket = %agent_socket.display(),
                %error,
                "the guest agent is unreachable; stopping without a guest flush, and writes it had not flushed may be lost"
            );
            return Ok(());
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "connect to the guest agent at {} for the stop-time flush",
                    agent_socket.display()
                )
            });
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
    match response {
        GuestResponse::SleepPrepAck { success: true, .. } => Ok(()),
        GuestResponse::SleepPrepAck {
            success: false,
            detail,
        } => bail!(
            "guest refused the stop-time filesystem flush: {}",
            detail.unwrap_or_else(|| "no detail supplied".to_string())
        ),
        other => bail!("guest returned an unexpected stop-time flush response: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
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
                None => std::thread::sleep(Duration::from_secs(2)),
            }
            Some(request)
        })
    }

    #[test]
    fn an_acknowledged_flush_lets_the_stop_proceed() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let agent = fake_agent(
            &socket,
            Some(GuestResponse::SleepPrepAck {
                success: true,
                detail: None,
            }),
        );
        flush_guest_before_stop(&socket, Duration::from_secs(5), host_exchange).unwrap();
        assert!(matches!(
            agent.join().unwrap(),
            Some(GuestRequest::SleepPrep { .. })
        ));
    }

    #[test]
    fn a_refused_flush_fails_the_stop() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let agent = fake_agent(
            &socket,
            Some(GuestResponse::SleepPrepAck {
                success: false,
                detail: Some("disk full".into()),
            }),
        );
        let error =
            flush_guest_before_stop(&socket, Duration::from_secs(5), host_exchange).unwrap_err();
        assert!(format!("{error:#}").contains("refused"), "{error:#}");
        assert!(format!("{error:#}").contains("disk full"), "{error:#}");
        agent.join().unwrap();
    }

    #[test]
    fn an_unexpected_answer_fails_the_stop() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let agent = fake_agent(&socket, Some(GuestResponse::FilesystemsSynced));
        let error =
            flush_guest_before_stop(&socket, Duration::from_secs(5), host_exchange).unwrap_err();
        assert!(format!("{error:#}").contains("unexpected"), "{error:#}");
        agent.join().unwrap();
    }

    #[test]
    fn a_guest_that_does_not_answer_in_time_fails_the_stop() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let agent = fake_agent(&socket, None);
        let started = Instant::now();
        let error = flush_guest_before_stop(&socket, Duration::from_millis(300), host_exchange)
            .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_millis(1500),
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
    fn an_unreachable_guest_is_stopped_without_a_flush() {
        let dir = tempfile::tempdir().unwrap();
        // No socket at all: the supervisor is gone.
        flush_guest_before_stop(
            &dir.path().join("missing.sock"),
            Duration::from_secs(1),
            |_, _| panic!("no exchange without a connection"),
        )
        .unwrap();
        // A socket file nobody listens on.
        let stale = dir.path().join("stale.sock");
        drop(UnixListener::bind(&stale).unwrap());
        flush_guest_before_stop(&stale, Duration::from_secs(1), |_, _| {
            panic!("no exchange without a connection")
        })
        .unwrap();
    }
}

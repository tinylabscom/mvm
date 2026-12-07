//! Reconnecting ownership for FlowMux client sessions.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{SigningKey, VerifyingKey};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::flowmux_drive::GuestIngressTarget;

use super::{FlowMuxClient, FlowMuxError, FlowMuxStream, FlowMuxUdpSocket, SessionState};

/// Default timeout for an individual call that waits through reconnect.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest one reconnect attempt may take, dial and handshake together. The
/// host speaks first on a new session, so a dial that lands on a host which
/// never answers would otherwise hold the reconnect loop — and with it every
/// caller — for good.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Reconnect policy: bounded exponential backoff with a small absolute cap.
#[derive(Debug, Clone, Copy)]
pub struct ReconnectPolicy {
    /// Initial delay before the first reconnect attempt.
    pub initial_delay: Duration,
    /// Maximum delay between attempts.
    pub max_delay: Duration,
    /// Maximum number of reconnect attempts before giving up.
    pub max_attempts: u32,
    /// Longest one attempt, dial and handshake together, may take.
    pub attempt_timeout: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(16),
            max_attempts: 10,
            attempt_timeout: ATTEMPT_TIMEOUT,
        }
    }
}

/// A reconnecting FlowMux client.
///
/// Wraps one active [`FlowMuxClient`] session and transparently re-creates it
/// on transport failure. Live handles from a lost session fail promptly; new
/// requests block until a fresh session is established or reconnect is
/// exhausted. No request body, datagram, or `Open` frame is replayed across
/// sessions.
#[derive(Debug, Clone)]
pub struct FlowMuxReconnectClient {
    current: watch::Receiver<Option<Arc<FlowMuxClient>>>,
}

impl FlowMuxReconnectClient {
    /// Connect to the host and start the reconnect owner.
    ///
    /// `connector` is called to obtain a new transport each time the current
    /// session dies. The initial connection uses `connector()`; subsequent
    /// attempts use the same factory under bounded exponential backoff.
    pub async fn connect<S, F, Fut>(
        connector: F,
        guest_signing_key: SigningKey,
        host_anchor: VerifyingKey,
    ) -> Result<Self, FlowMuxError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<S, FlowMuxError>> + Send,
    {
        Self::connect_ingress_targets(connector, guest_signing_key, host_anchor, Vec::new()).await
    }

    /// Connect and retain the signed ingress target set across reconnects.
    pub async fn connect_ingress_targets<S, F, Fut>(
        connector: F,
        guest_signing_key: SigningKey,
        host_anchor: VerifyingKey,
        ingress_targets: Vec<GuestIngressTarget>,
    ) -> Result<Self, FlowMuxError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<S, FlowMuxError>> + Send,
    {
        let ingress_targets = Arc::new(ingress_targets);
        let initial = connector().await?;
        let client = Arc::new(
            FlowMuxClient::connect_ingress_targets(
                initial,
                guest_signing_key.clone(),
                host_anchor,
                ingress_targets.as_ref().clone(),
            )
            .await?,
        );
        let (current_tx, current_rx) = watch::channel(Some(Arc::clone(&client)));

        tokio::spawn(async move {
            let mut state_rx = client.state();
            reconnect_loop(
                connector,
                guest_signing_key,
                host_anchor,
                ingress_targets,
                current_tx,
                &mut state_rx,
                ReconnectPolicy::default(),
            )
            .await;
        });

        Ok(Self {
            current: current_rx,
        })
    }

    /// Wait until there is a ready session and return a clone of it.
    ///
    /// Two watches move independently here: `current` names which client the
    /// reconnect loop owns, and the client's own state says whether that one
    /// has finished its handshake. Waiting on only the first parks forever on
    /// a client that is still connecting, since nothing replaces it.
    ///
    /// The snapshot is taken with `borrow_and_update`, which marks it seen.
    /// A plain `borrow` leaves every clone of the receiver reporting the
    /// reconnect loop's first replacement as unseen forever, so once any
    /// session had been replaced, a dead one sent this loop straight back to
    /// the same dead snapshot without ever awaiting: one guest CPU pinned, the
    /// runtime worker lost, and the caller's timeout unable to fire.
    async fn active_client(&self) -> Result<Arc<FlowMuxClient>, FlowMuxError> {
        let mut current = self.current.clone();
        loop {
            let snapshot = current.borrow_and_update().clone();
            let Some(client) = snapshot else {
                if current.changed().await.is_err() {
                    return Err(FlowMuxError::SessionClosed("reconnect owner gone".into()));
                }
                continue;
            };

            let mut state = client.state();
            let settled = loop {
                match state.borrow().clone() {
                    SessionState::Ready => break Some(client),
                    // Dead is the reconnect loop's cue; wait for the client it
                    // puts in place rather than re-reading this one.
                    SessionState::Dead(_) => break None,
                    SessionState::Connecting | SessionState::Reconnecting => {}
                }
                tokio::select! {
                    changed = state.changed() => {
                        if changed.is_err() {
                            break None;
                        }
                    }
                    changed = current.changed() => {
                        if changed.is_err() {
                            return Err(FlowMuxError::SessionClosed("reconnect owner gone".into()));
                        }
                        break None;
                    }
                }
            };
            if let Some(client) = settled {
                return Ok(client);
            }
            if current.has_changed().unwrap_or(false) {
                continue;
            }
            if current.changed().await.is_err() {
                return Err(FlowMuxError::SessionClosed("reconnect owner gone".into()));
            }
        }
    }

    /// Open a TCP flow to `target` (`host:port`).
    pub async fn open_tcp(&self, target: &str) -> Result<FlowMuxStream, FlowMuxError> {
        let client = tokio::time::timeout(CALL_TIMEOUT, self.active_client())
            .await
            .map_err(|_| FlowMuxError::SessionClosed("reconnect timed out".into()))??;
        client.open_tcp(target).await
    }

    /// Open a UDP association.
    pub async fn open_udp(&self) -> Result<FlowMuxUdpSocket, FlowMuxError> {
        let client = tokio::time::timeout(CALL_TIMEOUT, self.active_client())
            .await
            .map_err(|_| FlowMuxError::SessionClosed("reconnect timed out".into()))??;
        client.open_udp().await
    }

    /// Resolve a DNS name. Returns the raw DNS response bytes.
    pub async fn resolve(&self, name: &str, qtype: u16) -> Result<Vec<u8>, FlowMuxError> {
        let client = tokio::time::timeout(CALL_TIMEOUT, self.active_client())
            .await
            .map_err(|_| FlowMuxError::SessionClosed("reconnect timed out".into()))??;
        client.resolve(name, qtype).await
    }

    /// Resolve once the reconnect owner has given up: the session will not
    /// come back, and every call fails from here on. A process whose only job
    /// is this session should exit then, so what depends on it fails at once
    /// and says why, instead of waiting out a timeout per request.
    pub async fn gave_up(&self) {
        let mut current = self.current.clone();
        while current.changed().await.is_ok() {}
    }

    /// Build a reconnect client from an existing watch receiver.
    ///
    /// Test-only: lets in-crate tests stand up a client that is already
    /// connected to a mock host without going through the reconnect factory.
    #[cfg(test)]
    pub(crate) fn from_receiver(current: watch::Receiver<Option<Arc<FlowMuxClient>>>) -> Self {
        Self { current }
    }
}

async fn reconnect_loop<S, F, Fut>(
    connector: F,
    guest_signing_key: SigningKey,
    host_anchor: VerifyingKey,
    ingress_targets: Arc<Vec<GuestIngressTarget>>,
    current_tx: watch::Sender<Option<Arc<FlowMuxClient>>>,
    state_rx: &mut watch::Receiver<SessionState>,
    policy: ReconnectPolicy,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn() -> Fut + Send + Sync,
    Fut: std::future::Future<Output = Result<S, FlowMuxError>> + Send,
{
    let mut delay = policy.initial_delay;
    let mut attempts = 0_u32;

    loop {
        // Wait for the current session to die. Only one that became ready
        // restores the retry budget: a dial and handshake alone do not.
        loop {
            match *state_rx.borrow() {
                SessionState::Dead(_) => break,
                SessionState::Ready => {
                    attempts = 0;
                    delay = policy.initial_delay;
                }
                SessionState::Connecting | SessionState::Reconnecting => {}
            }
            if state_rx.changed().await.is_err() {
                // The session task dropped its state sender. That is the
                // strongest evidence the session is gone, not a signal to stop
                // watching — a session can end without ever publishing `Dead`.
                // Returning here drops `current_tx`, so every waiter fails with
                // "reconnect owner gone" and the guest never gets a second
                // session, which is indistinguishable from having no network.
                break;
            }
        }

        attempts += 1;
        if attempts > policy.max_attempts {
            error!(
                attempts = policy.max_attempts,
                "FlowMux session to the host lost and not re-established; guest egress is down"
            );
            let _ = current_tx.send(None);
            return;
        }

        let jitter = Duration::from_millis(u64::from(rand::random::<u16>()) % 100);
        tokio::time::sleep(delay + jitter).await;
        delay = (delay * 2).min(policy.max_delay);

        let attempt = async {
            let stream = connector().await?;
            FlowMuxClient::connect_ingress_targets(
                stream,
                guest_signing_key.clone(),
                host_anchor,
                ingress_targets.as_ref().clone(),
            )
            .await
        };
        match tokio::time::timeout(policy.attempt_timeout, attempt).await {
            Ok(Ok(client)) => {
                let new_client = Arc::new(client);
                let state = new_client.state();
                if current_tx.send(Some(new_client)).is_err() {
                    return;
                }
                *state_rx = state;
                info!("FlowMux session re-established");
            }
            Ok(Err(e)) => warn!(error = %e, attempt = attempts, "FlowMux reconnect failed"),
            Err(_) => warn!(
                attempt = attempts,
                timeout_secs = policy.attempt_timeout.as_secs(),
                "FlowMux reconnect timed out"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flowmux::tests::{host_handshake, recv_frame, send_frame};
    use mvm_contract::protocol::network_flow::Opcode;
    use mvm_contract::protocol::network_flow::hello::Handshake;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::sync::mpsc;

    fn client_in(state: SessionState) -> (Arc<FlowMuxClient>, watch::Sender<SessionState>) {
        let (tx, _requests) = mpsc::unbounded_channel();
        let (state_tx, state) = watch::channel(state);
        let client = FlowMuxClient {
            tx,
            state,
            next_stream_id: Arc::new(AtomicU32::new(1)),
        };
        (Arc::new(client), state_tx)
    }

    /// Run `active_client` on its own thread and report whether it returned
    /// within `wait`. A busy loop never yields, so no in-runtime timeout can
    /// catch it; only a thread the test is not blocked on can.
    fn settles_within(
        client: FlowMuxReconnectClient,
        wait: Duration,
    ) -> Option<Result<(), FlowMuxError>> {
        let (done, outcome) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("test runtime");
            let result = runtime.block_on(async {
                tokio::time::timeout(Duration::from_millis(200), client.active_client()).await
            });
            let _ = done.send(result.map(|r| r.map(|_| ())).unwrap_or(Ok(())));
        });
        outcome.recv_timeout(wait).ok()
    }

    /// The reconnect loop has already replaced the session once, and the
    /// replacement has died with no successor yet. A caller must wait for the
    /// next session rather than spin on the dead one.
    #[test]
    fn a_dead_session_after_a_reconnect_is_waited_on_not_spun_on() {
        let (first, _first_state) = client_in(SessionState::Ready);
        let (current_tx, current) = watch::channel(Some(first));
        let client = FlowMuxReconnectClient::from_receiver(current);
        let (dead, _dead_state) = client_in(SessionState::Dead(Arc::from("session closed")));
        current_tx.send(Some(dead)).expect("receiver alive");

        let outcome = settles_within(client, Duration::from_secs(5));

        assert!(
            outcome.is_some(),
            "active_client never yielded while the session was dead"
        );
        drop(current_tx);
    }

    /// A dial that lands on a host which never answers must cost one attempt,
    /// not the session: the loop gives up after its budget and says so.
    #[test]
    fn a_reconnect_that_never_completes_is_bounded_and_ends_in_giving_up() {
        let (dead, _dead_state) = client_in(SessionState::Dead(Arc::from("session closed")));
        let (current_tx, current) = watch::channel(Some(Arc::clone(&dead)));
        let client = FlowMuxReconnectClient::from_receiver(current);
        let policy = ReconnectPolicy {
            initial_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(1),
            max_attempts: 2,
            attempt_timeout: Duration::from_millis(50),
        };
        let seed: [u8; 32] = [7; 32];
        let key = SigningKey::from_bytes(&seed);
        let anchor = key.verifying_key();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("test runtime");
        runtime.block_on(async move {
            let mut state = dead.state();
            let hangs = || std::future::pending::<Result<tokio::io::DuplexStream, FlowMuxError>>();
            let owner = tokio::spawn(async move {
                reconnect_loop(
                    hangs,
                    key,
                    anchor,
                    Arc::new(Vec::new()),
                    current_tx,
                    &mut state,
                    policy,
                )
                .await;
            });
            tokio::time::timeout(Duration::from_secs(5), client.gave_up())
                .await
                .expect("the reconnect owner gave up instead of waiting forever");
            owner.await.expect("reconnect owner task");
        });
    }

    /// Run the reconnect owner against hosts that complete the session
    /// handshake and then either answer `Hello` or hang up, and report how
    /// many it dialled before giving up or reaching `enough`.
    fn dials_against_a_host(answers_hello: bool, enough: u32) -> u32 {
        let (dead, _dead_state) = client_in(SessionState::Dead(Arc::from("session closed")));
        let (current_tx, current) = watch::channel(Some(Arc::clone(&dead)));
        let client = FlowMuxReconnectClient::from_receiver(current);
        let policy = ReconnectPolicy {
            initial_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(1),
            max_attempts: 2,
            attempt_timeout: Duration::from_secs(10),
        };
        let guest_key = SigningKey::from_bytes(&[7; 32]);
        let host_key = SigningKey::from_bytes(&[9; 32]);
        let anchor = host_key.verifying_key();
        let dials = Arc::new(AtomicU32::new(0));
        let connector = {
            let dials = Arc::clone(&dials);
            move || {
                dials.fetch_add(1, Ordering::SeqCst);
                let (guest, host) = tokio::io::duplex(4096);
                let host_key = host_key.clone();
                tokio::spawn(async move {
                    let (mut stream, mut session) = host_handshake(host, host_key).await;
                    recv_frame(&mut stream, &mut session).await;
                    if answers_hello {
                        let ack = Handshake::local("test-host").encode();
                        send_frame(&mut stream, &mut session, Opcode::HelloAck, 0, &ack).await;
                        // Long enough for the owner to see the session ready.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                });
                std::future::ready(Ok::<_, FlowMuxError>(guest))
            }
        };

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("test runtime");
        runtime.block_on(async {
            let mut state = dead.state();
            let owner = reconnect_loop(
                connector,
                guest_key,
                anchor,
                Arc::new(Vec::new()),
                current_tx,
                &mut state,
                policy,
            );
            let enough_dials = async {
                while dials.load(Ordering::SeqCst) < enough {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(20), async {
                tokio::select! {
                    () = owner => {}
                    () = enough_dials => {}
                }
            })
            .await
            .expect("the owner either gave up or kept dialling");
        });
        drop(client);
        dials.load(Ordering::SeqCst)
    }

    /// A session that never becomes ready spends the attempt budget.
    #[test]
    fn a_host_that_always_fails_hello_exhausts_the_reconnect_budget() {
        assert_eq!(dials_against_a_host(false, 10), 2);
    }

    /// One that does become ready restores it.
    #[test]
    fn a_ready_session_restores_the_reconnect_budget() {
        assert_eq!(dials_against_a_host(true, 5), 5);
    }

    /// And when the next session does arrive, the waiting caller gets it.
    #[test]
    fn a_caller_waiting_through_a_dead_session_gets_its_replacement() {
        let (dead, _dead_state) = client_in(SessionState::Dead(Arc::from("session closed")));
        let (current_tx, current) = watch::channel(Some(dead));
        let client = FlowMuxReconnectClient::from_receiver(current);
        let (next, _next_state) = client_in(SessionState::Ready);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("test runtime");
        let got = runtime.block_on(async move {
            let waiter = tokio::spawn(async move { client.active_client().await });
            tokio::task::yield_now().await;
            current_tx
                .send(Some(Arc::clone(&next)))
                .expect("receiver alive");
            let got = waiter.await.expect("waiter task");
            (got, next)
        });
        let (got, next) = got;
        assert!(Arc::ptr_eq(&got.expect("the replacement session"), &next));
    }
}

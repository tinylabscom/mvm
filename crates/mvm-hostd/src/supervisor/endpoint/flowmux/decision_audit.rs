//! Synchronous decision writes; failure accounting belongs exclusively to the sink.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Mutex;

use mvm_core::audit_sink::AuditSink;

use super::{FlowMuxError, FlowMuxSession, registry::FlowClass};

#[cfg(all(feature = "hvf-denial-witness", not(debug_assertions)))]
compile_error!("hvf-denial-witness is only available in debug builds");

pub(super) fn record(
    sink: &dyn AuditSink,
    event: &str,
    mut labels: BTreeMap<String, String>,
) -> std::io::Result<()> {
    crate::supervisor::audit::denial_stage::stamp(event, &mut labels);
    #[cfg(feature = "hvf-denial-witness")]
    let target = labels.get("target").cloned();
    #[cfg(feature = "hvf-denial-witness")]
    let class = labels.get("class").cloned();
    let result = sink.record(event, labels).inspect_err(|error| {
        tracing::warn!(%error, event, "FlowMux audit write failed; epoch marked incomplete");
    });
    #[cfg(feature = "hvf-denial-witness")]
    if result.is_ok()
        && event == "host.flow.denied"
        && let Err(error) = denial_barrier(target.as_deref(), class.as_deref())
    {
        tracing::warn!(%error, "denial witness failed; no live proof");
    }
    result
}

/// Debug-only, bounded pause after the real sink has returned but before the
/// FlowMux handler can write the refusal onto the guest transport. The observer
/// must verify the signed chain and release this exact destination.
#[cfg(feature = "hvf-denial-witness")]
fn denial_barrier(target: Option<&str>, class: Option<&str>) -> std::io::Result<()> {
    let config = (
        std::env::var("MVM_HVF_DENIAL_WITNESS_SOCKET").ok(),
        std::env::var("MVM_HVF_DENIAL_WITNESS_TARGET").ok(),
        std::env::var("MVM_HVF_DENIAL_WITNESS_NONCE").ok(),
    );
    let (path, expected, nonce) = match config {
        (None, None, None) => return Ok(()),
        (Some(path), Some(expected), Some(nonce)) => (path, expected, nonce),
        _ => {
            return Err(std::io::Error::other(
                "incomplete denial witness configuration",
            ));
        }
    };
    if target != Some(expected.as_str()) || class != Some("tcp") {
        return Ok(());
    }
    static CONNECTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    denial_barrier_at(&path, &expected, &nonce, &CONNECTING)
}

#[cfg(feature = "hvf-denial-witness")]
fn denial_barrier_at(
    path: &str,
    expected: &str,
    nonce: &str,
    connecting: &'static std::sync::atomic::AtomicBool,
) -> std::io::Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::Ordering;
    use std::sync::mpsc;
    use std::time::Duration;

    // UnixStream has no connect_timeout. A stalled connect must not let a
    // compromised guest accumulate one detached connector per denied flow.
    if connecting.swap(true, Ordering::AcqRel) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "denial witness connector already active",
        ));
    }
    let path = path.to_owned();
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("mvm-denial-witness-connect".into())
        .spawn(move || {
            let _ = tx.send(UnixStream::connect(path));
            connecting.store(false, Ordering::Release);
        });
    if let Err(error) = spawned {
        connecting.store(false, Ordering::Release);
        return Err(error);
    }
    let mut socket = rx.recv_timeout(Duration::from_secs(2)).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "denial barrier connect")
    })??;
    socket.set_read_timeout(Some(Duration::from_secs(30)))?;
    socket.set_write_timeout(Some(Duration::from_secs(30)))?;
    writeln!(socket, "{nonce} {expected}")?;
    let mut release = [0];
    socket.read_exact(&mut release)?;
    if release != *b"1" {
        return Err(std::io::Error::other(
            "denial witness did not release the response",
        ));
    }
    socket.write_all(b"K")?;
    Ok(())
}

#[cfg(all(test, feature = "hvf-denial-witness"))]
mod barrier_tests {
    use super::denial_barrier_at;
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    fn accept_bounded(listener: &UnixListener) -> UnixStream {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match listener.accept() {
                Ok((peer, _)) => {
                    peer.set_nonblocking(false).unwrap();
                    return peer;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "witness connector never arrived");
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("witness listener failed: {error}"),
            }
        }
    }

    #[test]
    fn barrier_holds_the_handler_until_the_observer_releases_it() {
        static CONNECTING: AtomicBool = AtomicBool::new(false);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gate.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (tx, rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            tx.send(denial_barrier_at(
                path.to_str().unwrap(),
                "blocked.test:443",
                "nonce",
                &CONNECTING,
            ))
            .unwrap();
        });
        let mut peer = accept_bounded(&listener);
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut target = [0; 23];
        peer.read_exact(&mut target).unwrap();
        assert_eq!(&target, b"nonce blocked.test:443\n");
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        peer.write_all(b"1").unwrap();
        let mut ack = [0];
        peer.read_exact(&mut ack).unwrap();
        assert_eq!(ack, [b'K']);
        rx.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn barrier_rejects_a_non_release() {
        static CONNECTING: AtomicBool = AtomicBool::new(false);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gate.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let worker = std::thread::spawn(move || {
            denial_barrier_at(
                path.to_str().unwrap(),
                "blocked.test:443",
                "nonce",
                &CONNECTING,
            )
        });
        let mut peer = accept_bounded(&listener);
        let mut target = [0; 23];
        peer.read_exact(&mut target).unwrap();
        peer.write_all(b"0").unwrap();
        assert!(worker.join().unwrap().is_err());
    }

    #[test]
    fn barrier_refuses_an_unavailable_observer() {
        static CONNECTING: AtomicBool = AtomicBool::new(false);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.sock");
        assert!(
            denial_barrier_at(
                path.to_str().unwrap(),
                "blocked.test:443",
                "nonce",
                &CONNECTING
            )
            .is_err()
        );
    }
}

/// Shared by the session and its UDP relay; only successful writes enter the cache.
#[derive(Default)]
pub(super) struct UdpDenials(Mutex<BTreeSet<SocketAddr>>);

impl UdpDenials {
    pub(super) fn record(
        &self,
        sink: &dyn AuditSink,
        stream_id: u32,
        target: SocketAddr,
        reason: &str,
        capacity: usize,
    ) {
        let mut recorded = self.0.lock().expect("UDP denial cache poisoned");
        if recorded.contains(&target) {
            sink.suppress_denial();
            return;
        }
        let mut labels = udp_labels(stream_id, target);
        labels.insert("reason".into(), reason.into());
        if record(sink, "host.flow.denied", labels).is_ok() && recorded.len() < capacity {
            recorded.insert(target);
        }
    }
}

pub(super) fn udp_labels(stream_id: u32, target: SocketAddr) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("stream_id".into(), stream_id.to_string()),
        ("class".into(), "udp".into()),
        ("target".into(), target.to_string()),
    ])
}

impl FlowMuxSession {
    pub(super) fn record_protocol_refusal(&self, stream_id: u32, reason: &str) {
        self.record_denial(
            "host.flow.denied",
            BTreeMap::from([
                ("stream_id".into(), stream_id.to_string()),
                ("class".into(), "session".into()),
                ("reason".into(), reason.into()),
            ]),
        );
    }

    pub(super) fn record_handler_error(
        &self,
        stream_id: u32,
        class: FlowClass,
        error: &FlowMuxError,
    ) {
        if matches!(error, FlowMuxError::Audit(_)) {
            return;
        }
        let event = if class == FlowClass::Icmp {
            "icmp.refused"
        } else {
            "host.flow.denied"
        };
        self.record_denial(
            event,
            BTreeMap::from([
                ("stream_id".into(), stream_id.to_string()),
                ("class".into(), class.to_string()),
                ("reason".into(), "host_refused".into()),
            ]),
        );
    }

    pub(super) fn record_dns_refusal(&self, stream_id: u32, reason: &str) {
        self.record_denial(
            "dns.refused",
            BTreeMap::from([
                ("stream_id".into(), stream_id.to_string()),
                ("reason".into(), reason.into()),
            ]),
        );
    }

    pub(super) fn record_allow(
        &self,
        event: &str,
        labels: BTreeMap<String, String>,
    ) -> std::io::Result<()> {
        record(self.audit_sink.as_ref(), event, labels)
    }

    pub(super) fn record_denial(&self, event: &str, labels: BTreeMap<String, String>) {
        // A failed write has marked the epoch incomplete before returning.
        if record(self.audit_sink.as_ref(), event, labels).is_err() {
            tracing::debug!(event, "FlowMux preserves denial after audit failure");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::audit_tests::CapturingSink;
    use super::*;

    fn stage_recorded(event: &str, class: Option<&str>) -> Option<String> {
        let sink = CapturingSink::default();
        let labels = class
            .map(|c| BTreeMap::from([("class".to_string(), c.to_string())]))
            .unwrap_or_default();
        record(&sink, event, labels).unwrap();
        let records = sink.records.lock().unwrap();
        records[0].1.get("stage").cloned()
    }

    #[test]
    fn a_connect_a_datagram_and_a_lookup_refusal_each_record_their_stage() {
        assert_eq!(
            stage_recorded("host.flow.denied", Some("tcp")).as_deref(),
            Some("connect")
        );
        assert_eq!(
            stage_recorded("host.flow.denied", Some("udp")).as_deref(),
            Some("datagram")
        );
        assert_eq!(
            stage_recorded("dns.refused", None).as_deref(),
            Some("lookup")
        );
    }

    #[test]
    fn an_admitted_flow_records_no_stage() {
        assert_eq!(stage_recorded("host.flow.allowed", Some("tcp")), None);
        assert_eq!(stage_recorded("dns.resolved", None), None);
    }
}

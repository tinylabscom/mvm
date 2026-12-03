//! Builder VM vsock ports, the workload-forward handshake and the config-drive
//! security policy loader.

use std::path::Path;

use anyhow::{Context, Result};

/// Vsock port used by the persistent builder VM dispatch channel, speaking
/// the `mvm_build::builder_protocol` wire.
///
/// This port is added to the libkrun builder VM's vsock config; the
/// host opens the corresponding Unix-socket-proxy at
/// `<vm_state_dir>/vsock-21471.sock` to receive
/// `mvm_build::builder_protocol::HostVmResponse` frames from the
/// guest.
pub const BUILDER_DISPATCH_PORT: u32 = 21471;

/// AF_VSOCK port the in-host-VM workload forwarder listens on (the
/// nesting hop). Registered on the persistent host
/// VM's libkrun vsock config alongside [`BUILDER_DISPATCH_PORT`]; the
/// host opens `<vm_state_dir>/vsock-21472.sock` and the forwarder
/// multiplexes per workload (see
/// `mvm_host_vm_init::workload_proxy`). Must stay in lock-step with
/// the guest's hardcoded `WORKLOAD_FORWARD_PORT` (the guest init
/// deliberately doesn't depend on `mvm-guest`); the literal-pin tests
/// on each side catch divergence.
pub const WORKLOAD_FORWARD_PORT: u32 = 21472;

/// AF_VSOCK port the resident builder-VM control daemon (`mvm-builderd`)
/// listens on. Carries the typed `mvm_build::builderd_protocol`
/// `BuilderRequest`/`BuilderResponse` wire — the allowlisted control
/// plane, distinct from the controlled-shell-job
/// [`BUILDER_DISPATCH_PORT`] channel. The host opens the corresponding
/// per-port Unix-socket proxy at `<vm_state_dir>/vsock-21473.sock` and
/// speaks the typed protocol; the daemon's listener binds the guest end.
pub const BUILDERD_CONTROL_PORT: u32 = 21473;

/// Encode the workload-forward multiplex handshake the in-host-VM
/// forwarder reads before splicing: a u32-BE length prefix
/// followed by UTF-8 `"<workload_id> <port>"`. The host's
/// `NestingHopTransport` writes this on connect; the guest side
/// (`mvm_host_vm_init::workload_proxy::read_handshake`) parses it.
/// Both pin the exact byte layout by test (the guest can't reference
/// this crate), so this is the single host-side definition.
pub fn encode_workload_forward_handshake(workload_id: &str, port: u32) -> Vec<u8> {
    let body = format!("{workload_id} {port}");
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body.as_bytes());
    out
}

/// Path where SecurityPolicy is provisioned on the config drive.
pub const SECURITY_POLICY_PATH: &str = "/mnt/config/security-policy.json";

/// Load `SecurityPolicy` from the config drive.
///
/// Returns `Ok(None)` if the file does not exist (policy not provisioned).
pub fn load_security_policy() -> Result<Option<mvm_core::security::SecurityPolicy>> {
    let path = Path::new(SECURITY_POLICY_PATH);
    if !path.exists() {
        return Ok(None);
    }
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", SECURITY_POLICY_PATH))?;
    let policy: mvm_core::security::SecurityPolicy = serde_json::from_str(&contents)
        .with_context(|| format!("failed to parse {}", SECURITY_POLICY_PATH))?;
    Ok(Some(policy))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_control_port_literals_match_the_typed_services() {
        // `mvm_core::net::channel::GuestService::{BuilderDispatch,
        // BuilderdControl}` pin the same two literals. `mvm-core` sits below
        // this crate and cannot name
        // these constants, so the pin lives on both sides; divergence would
        // route a dispatch at a port nothing is listening on.
        assert_eq!(BUILDER_DISPATCH_PORT, 21471);
        assert_eq!(BUILDERD_CONTROL_PORT, 21473);
    }

    #[test]
    fn workload_forward_port_literal_is_21472() {
        // Pin the host-side port; the guest hardcodes the same literal
        // (it can't depend on this crate). Divergence breaks the hop.
        assert_eq!(WORKLOAD_FORWARD_PORT, 21472);
    }

    #[test]
    fn workload_forward_handshake_byte_layout_is_pinned() {
        // u32-BE length prefix + UTF-8 "<id> <port>". The guest's
        // `workload_proxy::encode_handshake` asserts the *same* bytes
        // for the same input, so the two implementations can't drift.
        let bytes = encode_workload_forward_handshake("ab", 5);
        // body "ab 5" = 4 bytes.
        assert_eq!(bytes, vec![0, 0, 0, 4, b'a', b'b', b' ', b'5']);
    }

    // -- load_security_policy tests --

    #[test]
    fn test_load_security_policy_missing_file() {
        // Config file doesn't exist — should return Ok(None)
        let result = load_security_policy();
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }
}

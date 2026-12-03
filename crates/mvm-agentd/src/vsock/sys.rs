//! AF_VSOCK socket primitives shared by the guest's synchronous vsock sites.
//!
//! One leaf backing two callers — the blocking FlowMux client dial and the
//! one-shot workload-exit reporter — so the `sockaddr_vm` layout and the
//! socket/connect syscalls live in exactly one place. Depends only
//! on `nix` and `std`: no framing, serde, or async runtime, so the minimal
//! one-shot bins that call it keep a lean closure.
//!
//! `nix::sys::socket::socket` hands back an [`OwnedFd`], so each caller wraps
//! the result in whatever stream type it already exposes (`UnixStream`,
//! `TcpStream`, `File`) with a safe `From<OwnedFd>` conversion — the manual
//! `close`-on-error and the raw-`libc` `unsafe` blocks disappear.

#![cfg(target_os = "linux")]

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use nix::sys::socket as sock;

fn socket_flags() -> sock::SockFlag {
    sock::SockFlag::SOCK_CLOEXEC
}

/// Create a blocking AF_VSOCK stream socket as an owned fd.
fn vsock_stream_socket() -> io::Result<OwnedFd> {
    // `socket()` infers the protocol slot from `None`; vsock has a single
    // stream protocol so an explicit protocol is neither needed nor accepted.
    let protocol: Option<sock::SockProtocol> = None;
    sock::socket(
        sock::AddressFamily::Vsock,
        sock::SockType::Stream,
        socket_flags(),
        protocol,
    )
    .map_err(io::Error::from)
}

/// Open a connected AF_VSOCK stream to `(cid, port)`.
///
/// The returned [`OwnedFd`] closes on drop, so a failure mid-dial (whether at
/// `socket()` or `connect()`) needs no manual cleanup.
pub fn dial(cid: u32, port: u32) -> io::Result<OwnedFd> {
    let fd = vsock_stream_socket()?;
    sock::connect(fd.as_raw_fd(), &sock::VsockAddr::new(cid, port)).map_err(io::Error::from)?;
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::socket::{AddressFamily, SockaddrLike, VsockAddr};

    #[test]
    fn every_vsock_is_created_close_on_exec() {
        assert!(socket_flags().contains(sock::SockFlag::SOCK_CLOEXEC));
    }

    #[test]
    fn vsock_addr_maps_family_cid_port() {
        let addr = VsockAddr::new(2, 5251);
        assert_eq!(addr.family(), Some(AddressFamily::Vsock));
        assert_eq!(addr.cid(), 2);
        assert_eq!(addr.port(), 5251);
    }

    #[test]
    fn dial_to_dead_port_surfaces_os_error() {
        // Nothing binds this (cid, port): the runner either lacks AF_VSOCK
        // (socket() fails) or refuses/resets the connect — both must surface
        // as an OS-level io::Error rather than panic, and the transient
        // classifier in `connection.rs` keys on exactly that io::Error.
        let err = dial(2, 9).expect_err("dial to an unbound vsock port must fail");
        assert!(
            err.raw_os_error().is_some(),
            "expected an OS error, got {err:?}"
        );
    }
}

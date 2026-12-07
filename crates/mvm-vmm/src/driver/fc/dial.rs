//! The two directions of a Firecracker host vsock channel.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use mvm_core::vm_backend::HostDialRoute;

/// The host UDS Firecracker connects *out* to when the guest dials
/// `CID_HOST:<port>`: the sibling `<runtime_dir>/v.sock_<port>` of the vsock mux
/// socket. The host must own a listener there before the guest dials.
pub(super) fn fc_guest_dial_socket(runtime_dir: &Path, port: u32) -> PathBuf {
    runtime_dir.join(format!("v.sock_{port}"))
}

/// A Firecracker VM's guest-dialled channels — egress, the broker and any
/// other the host bridges for it — moved out of its guest's reach: while held,
/// a dial of any of their ports finds no listener. Dropping this leaves them
/// held.
#[must_use]
#[derive(Debug)]
pub struct HeldGuestDials {
    runtime_dir: PathBuf,
}

/// Appended to a held link's name; no port's socket is spelled with it.
const HELD_SUFFIX: &str = ".held";

impl HeldGuestDials {
    /// Hold every bridged channel of the VM in `state_dir`. A VM with none has
    /// nothing to hold, and a channel an earlier attempt held stays held.
    pub fn hold(state_dir: &Path) -> Result<Self> {
        let runtime_dir = crate::fc::fc_vsock_runtime_dir(&state_dir.to_string_lossy());
        move_links(&runtime_dir, |name| {
            is_guest_dial_name(name).then(|| format!("{name}{HELD_SUFFIX}"))
        })
        .context("holding the guest's channels")?;
        Ok(Self { runtime_dir })
    }

    /// Give the guest its channels back.
    pub fn release(&self) -> Result<()> {
        move_links(&self.runtime_dir, |name| {
            name.strip_suffix(HELD_SUFFIX)
                .filter(|link| is_guest_dial_name(link))
                .map(str::to_string)
        })
        .context("restoring the guest's channels")
    }
}

/// Whether `name` is the socket a guest dial of some port arrives at.
fn is_guest_dial_name(name: &str) -> bool {
    name.strip_prefix("v.sock_")
        .is_some_and(|port| port.parse::<u32>().is_ok())
}

/// Rename, within `dir`, every symlink `rename` gives a new name. The bridged
/// channels are symlinks; sockets the driver binds itself are left alone.
fn move_links(dir: &Path, rename: impl Fn(&str) -> Option<String>) -> std::io::Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    // Collected first, so no entry is visited again under its new name.
    for entry in entries.collect::<std::io::Result<Vec<_>>>()? {
        if !entry.file_type()?.is_symlink() {
            continue;
        }
        if let Some(to) = entry.file_name().to_str().and_then(&rename) {
            std::fs::rename(entry.path(), dir.join(to))?;
        }
    }
    Ok(())
}

/// How the host dials a port the guest listens on: through the VM's vsock mux
/// with the `CONNECT <port>` handshake. Firecracker bridges no per-port socket.
pub(super) fn mux_route(state_dir: &Path) -> HostDialRoute {
    HostDialRoute::Mux(PathBuf::from(mvm_agentd::vsock::vsock_uds_path(
        &state_dir.to_string_lossy(),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_guest_dial_socket_is_the_mux_sibling_for_the_port() {
        assert_eq!(
            fc_guest_dial_socket(Path::new("/run/vm"), 7),
            Path::new("/run/vm/v.sock_7")
        );
    }

    #[test]
    fn the_host_reaches_the_guest_through_the_mux() {
        let state = Path::new("/var/mvm/vm-a");
        let HostDialRoute::Mux(mux) = mux_route(state) else {
            panic!("firecracker has no per-port socket");
        };
        assert_eq!(
            mux,
            Path::new(&mvm_agentd::vsock::vsock_uds_path("/var/mvm/vm-a"))
        );
    }
}

//! Firecracker-specific host mechanics: the API client, the VMM process
//! lifecycle, and the devices a forked child is pointed at.
//!
//! Implementation detail of the Firecracker backend. Items are `pub` only
//! where something outside this crate genuinely names them.

pub mod binary;
pub mod capabilities;
pub mod control;
pub mod daemon;
pub mod fc_api;
pub mod fetch;
pub mod fork_devices;
pub mod guards;
pub mod host;
pub mod idle_pool;
pub mod io;
pub mod lifecycle;
pub mod observe;
pub mod runtime_artifacts;
pub mod snapshot;
pub mod snapshot_decode;
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod stand_in;

pub use capabilities::{FcCapabilities, running_version};
pub use control::{balloon_set_target, balloon_state, pause_vm, resume_vm, stop_vm};
pub use daemon::{
    adopt_api_socket, api_put_session, api_put_socket, api_session, read_firecracker_pid,
    secure_restored_vsock_socket, secure_vsock_socket_for_caller, start_vm_firecracker,
    start_vm_firecracker_bounded, vm_console_log_path,
};
pub(crate) use daemon::{
    spawn_scope_prefix, start_idle_firecracker, start_vm_firecracker_scoped_with_handoff,
    validate_required_scope,
};
pub use fc_api::{FcResponse, FcSession, call};
pub use fork_devices::ForkDevices;
pub use guards::{FirecrackerGuard, SlotReservationGuard};
pub use host::{
    FC_VMSTATE_FILENAME, FcForkRestorer, FcVmFullControl, api_socket_answers, download_assets,
    has_base_assets, has_kernel, has_squashfs, install, is_firecracker_for_socket,
    is_firecracker_pid_running, is_installed, is_running, is_vm_running, prepare_rootfs,
    validate_rootfs_squashfs, write_state,
};
pub use io::{FirecrackerIO, RestoreBound};
pub use lifecycle::{start, stop};
pub use observe::allocate_slot;
pub use runtime_artifacts::ForkRuntimeEvidence;
pub use snapshot::{
    RestoredDeviceModel, assert_vsock_only_device_model, create_snapshot_files,
    warm_restore_instance, warm_restore_instance_from_path,
};
pub use snapshot_decode::UndecodableSnapshot;

use std::path::{Path, PathBuf};

use anyhow::Result;

/// Absolute root of the per-VM directories (`<mvm_home>/vms`) as a `String`
/// for shell interpolation. A host path, resolved on the host — never `echo`d
/// inside a VM (on macOS every `run_in_vm` shells into the dev VM,
/// auto-starting a heavyweight builder; on Linux the in-VM env is the host,
/// so host-side resolution is identical anyway).
pub fn abs_vms_dir() -> String {
    mvm_core::config::vms_dir().display().to_string()
}

/// Resolve the absolute directory path for a running VM by name:
/// `<mvm_home>/vms/<name>`. A host path the VMM reads, resolved on the host.
pub fn resolve_running_vm_dir(name: &str) -> Result<String> {
    Ok(mvm_core::config::running_vm_dir(name))
}

/// Return the host-side path to Firecracker's PID file for VM `name`:
/// `<mvm_home>/vms/<name>/fc.pid`. The Firecracker workspace shares the
/// per-VM directory with the host metadata every backend writes; the file
/// sets are disjoint (`fc.*`, `run-info.json` vs pid/console/socket files).
///
/// Returns `None` when the mvm root cannot be resolved (neither `MVM_HOME`
/// nor `$HOME` set — e.g. hermetic test environments that intentionally
/// omit them).
pub fn fc_pid_path(name: &str) -> Option<std::path::PathBuf> {
    mvm_core::config::mvm_home_strict().ok()?;
    Some(mvm_core::config::vm_state_dir(name).join("fc.pid"))
}

/// The directory Firecracker's host-side sockets live under for the VM whose
/// state dir is `dir`: the API socket, the vsock mux, and every
/// `v.sock_<port>` the guest dials.
///
/// That is the state dir itself unless it is too deep for a Unix socket path,
/// in which case it is the same short hashed namespace every other per-VM
/// socket falls back to. The kernel refuses an over-long `sun_path` outright,
/// so without the fallback a long `MVM_HOME` does not produce a slow
/// Firecracker, it produces one that exits before creating its API socket.
pub fn fc_socket_dir(dir: &str) -> PathBuf {
    mvm_core::config::vm_socket_dir_at(Path::new(dir))
}

/// Firecracker's API socket for the VM whose state dir is `dir`.
pub fn fc_api_socket_path(dir: &str) -> String {
    fc_socket_dir(dir).join(FC_API_SOCKET).display().to_string()
}

/// The directory holding the vsock mux and the `v.sock_<port>` sockets the
/// guest dials, for the VM whose state dir is `dir`.
pub fn fc_vsock_runtime_dir(dir: &str) -> PathBuf {
    fc_socket_dir(dir).join(FC_VSOCK_RUNTIME_DIR)
}

/// Path to the host-side UDS that proxies the guest agent's vsock port for a
/// Firecracker VM whose per-VM directory is `dir` (as returned by
/// [`resolve_running_vm_dir`]). `pub` so CLI-layer callers — e.g. the FC fork
/// path delivering a post-restore grant to a forked child — can locate the
/// same socket used by the verified snapshot restore paths, without
/// reimplementing the layout.
pub fn firecracker_vsock_uds_path(dir: &str) -> String {
    mvm_agentd::vsock::vsock_uds_path(dir)
}

/// Refuse a VM whose Firecracker sockets were moved out of its state dir,
/// for a path that records them relative to that dir.
///
/// A fork finds the parent's state dir as the vsock socket's grandparent and
/// points every drive under it at the child's copy. With the sockets relocated
/// those are two different directories, so the config and secrets drives would
/// be left pointing at the parent's copies. Refusing is the only safe answer there.
pub fn ensure_fc_sockets_in_state_dir(dir: &str, what: &str) -> Result<()> {
    let socket_dir = fc_socket_dir(dir);
    if socket_dir != Path::new(dir) {
        anyhow::bail!(
            "{what} needs Firecracker's sockets inside the VM state dir {dir}, but that path \
             is too long for a Unix socket (limit {} bytes), so they live in {} instead; \
             use a shorter MVM_HOME",
            mvm_core::config::UNIX_SOCKET_PATH_MAX_BYTES,
            socket_dir.display()
        );
    }
    Ok(())
}

/// Firecracker's API socket file name.
const FC_API_SOCKET: &str = "fc.socket";
/// The subdirectory holding the vsock mux and the guest-dialed sockets.
const FC_VSOCK_RUNTIME_DIR: &str = "runtime";

#[cfg(test)]
mod tests {
    use super::*;

    /// Firecracker derives each guest-dialed socket as `v.sock_<port>`.
    const FC_VSOCK_MUX: &str = "v.sock";

    /// The longest socket Firecracker creates under its socket dir.
    fn longest_fc_socket(dir: &str) -> PathBuf {
        fc_vsock_runtime_dir(dir).join(format!("{FC_VSOCK_MUX}_{}", u32::from(u16::MAX)))
    }

    #[test]
    fn agent_transport_and_driver_share_the_vsock_mux_path() {
        for dir in [
            "/srv/vms/vm",
            "/tmp/mvm-firecracker-bundle-wwnt4g18/recipient/mvm/vms/bundle-wwnt4g18-first",
            &format!("/tmp/{}/vm", "deep".repeat(40)),
        ] {
            assert_eq!(
                firecracker_vsock_uds_path(dir),
                mvm_agentd::vsock::vsock_uds_path(dir)
            );
            assert_eq!(
                PathBuf::from(firecracker_vsock_uds_path(dir)),
                fc_vsock_runtime_dir(dir).join(FC_VSOCK_MUX)
            );
        }
    }

    #[test]
    fn a_short_state_dir_keeps_every_firecracker_socket_in_place() {
        let dir = "/srv/state/vms/mvm-stage0-firecracker-26289-1789708959173633880";
        assert_eq!(fc_socket_dir(dir), Path::new(dir));
        assert_eq!(fc_api_socket_path(dir), format!("{dir}/fc.socket"));
        assert_eq!(
            firecracker_vsock_uds_path(dir),
            format!("{dir}/runtime/v.sock")
        );
        ensure_fc_sockets_in_state_dir(dir, "a fork").expect("a short dir keeps its sockets");
    }

    /// The hosted-runner cold bootstrap's state dir: 98 bytes, which put the
    /// API socket at 108 and made Firecracker exit with "path must be shorter
    /// than SUN_LEN" before it created anything.
    #[test]
    fn a_state_dir_too_deep_for_a_socket_moves_every_firecracker_socket() {
        let dir = "/home/runner/work/_temp/source-bootstrap-home/vms/\
                   mvm-stage0-firecracker-26289-1789708959173633880";
        assert!(
            !mvm_core::config::fits_unix_socket_path(Path::new(&format!("{dir}/fc.socket"))),
            "the fixture must reproduce an over-long API socket"
        );
        for socket in [
            PathBuf::from(fc_api_socket_path(dir)),
            PathBuf::from(firecracker_vsock_uds_path(dir)),
            longest_fc_socket(dir),
        ] {
            assert!(
                !socket.starts_with(dir),
                "{} must leave the state dir",
                socket.display()
            );
            assert!(
                mvm_core::config::fits_unix_socket_path(&socket),
                "{} must fit a Unix socket",
                socket.display()
            );
        }
        let err = ensure_fc_sockets_in_state_dir(dir, "a fork")
            .expect_err("relocated sockets must refuse a fork");
        assert!(err.to_string().contains("MVM_HOME"), "{err}");
    }

    /// Whenever the shared fallback keeps the state dir, every Firecracker
    /// socket must fit too — otherwise the fallback is measuring the wrong
    /// names and a dir at the threshold boots nothing.
    #[test]
    fn the_shared_fallback_threshold_covers_firecracker_socket_names() {
        let base = "/h/vms/";
        for len in 1..120 {
            let dir = format!("{base}{}", "a".repeat(len));
            if fc_socket_dir(&dir) != Path::new(&dir) {
                continue;
            }
            for socket in [
                PathBuf::from(fc_api_socket_path(&dir)),
                longest_fc_socket(&dir),
            ] {
                assert!(
                    mvm_core::config::fits_unix_socket_path(&socket),
                    "{} kept in place but does not fit",
                    socket.display()
                );
            }
        }
    }
}

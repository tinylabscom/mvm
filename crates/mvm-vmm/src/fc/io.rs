//! The Firecracker `SnapshotIO`: pause/create/load/resume over the VMM's
//! API socket, plus the pid-file plumbing the socket lifecycle needs.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use mvm_core::crypto::snapshot_hmac::{MEM_FILENAME, VMSTATE_FILENAME};

use crate::snapshot::SnapshotIO;

/// `SnapshotIO` impl that talks to a live Firecracker over its
/// Unix socket, speaking HTTP/1.1 to the API directly rather than
/// spawning a process per call. Pause issues `PATCH /vm` (state =
/// Paused) followed by `PUT /snapshot/create`; resume runs `PUT
/// /snapshot/load` then `PATCH /vm` (state = Resumed).
///
/// The socket path is taken from the running-VM lookup at call
/// time so a stale `mvmctl pause` against a vanished VM fails
/// cleanly with `socket does not exist` rather than mid-API.
pub struct FirecrackerIO {
    /// Absolute path to the live Firecracker control socket.
    pub socket_path: PathBuf,
    /// A captured/started writer requires verified termination on every exit.
    verified_stop_required: std::cell::Cell<bool>,
    /// Who the *fresh* VMM a snapshot load starts is scoped as, and the CPU
    /// share it is born under. `None` on a handle that only talks to an
    /// already-running Firecracker, and on a sealed resume, which scopes the
    /// VMM by its directory instead.
    restore_bound: Option<RestoreBound>,
    /// A forked child's own devices, which its snapshot load is pointed at in
    /// place of the parent's. `None` on every handle but a fork's.
    fork_devices: Option<super::ForkDevices>,
}

/// The admitted child a restore-launched Firecracker is scoped as, and the CPU
/// share its plan granted.
///
/// The machine id names the scope whether or not a share was granted: the
/// memory and task ceilings apply to every snapshot load, so a restored child
/// is scoped under its own name even when its plan grants no CPU.
#[derive(Clone, Debug)]
pub struct RestoreBound {
    pub machine_id: String,
    pub cpu_grant: Option<mvm_contract::grants::CpuGrant>,
}

#[derive(serde::Deserialize)]
struct RestoreConfig {
    drives: Vec<RestoreDrive>,
}

#[derive(serde::Deserialize)]
struct RestoreDrive {
    drive_id: String,
    path_on_host: PathBuf,
    is_read_only: bool,
}

fn paused_capture_needs_relock(handoff_present: bool, config: &RestoreConfig) -> bool {
    !handoff_present && config.drives.iter().any(|drive| !drive.is_read_only)
}

impl FirecrackerIO {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            verified_stop_required: std::cell::Cell::new(false),
            restore_bound: None,
            fork_devices: None,
        }
    }

    pub(super) fn fork_devices(&self) -> Option<&super::ForkDevices> {
        self.fork_devices.as_ref()
    }

    /// Point this handle's fork load at the child's own devices.
    #[must_use]
    pub fn forking_onto(mut self, devices: super::ForkDevices) -> Self {
        self.fork_devices = Some(devices);
        self
    }

    /// Carry the identity and CPU bound the restored child's plan was admitted
    /// under.
    #[must_use]
    pub fn bounded_by(mut self, bound: RestoreBound) -> Self {
        self.restore_bound = Some(bound);
        self
    }

    /// Verify the live writer against this launch's original locked objects.
    pub fn verify_writable_writer(
        &self,
        handoff: &crate::driver::prepared_disks::LaunchWritableHandoff,
    ) -> Result<()> {
        let vm_dir = self
            .socket_path
            .parent()
            .context("Firecracker socket path has no VM directory")?;
        super::daemon::verify_writable_writer(
            &vm_dir.to_string_lossy(),
            &self.socket_path.to_string_lossy(),
            handoff,
        )
    }

    /// Point the drive `drive_id` of a paused VMM at `path`.
    ///
    /// Firecracker reopens the file, takes its size, and raises a config
    /// change for the guest, so a restored guest sees the new capacity the
    /// moment it resumes. The drive keeps the read-only flag it booted with.
    pub fn repoint_drive(&self, drive_id: &str, path: &Path) -> Result<()> {
        self.ensure_socket()?;
        let body = serde_json::json!({
            "drive_id": drive_id,
            "path_on_host": path.to_string_lossy(),
        })
        .to_string();
        super::call(
            &self.socket_path,
            "PATCH",
            &format!("/drives/{drive_id}"),
            Some(&body),
        )
        .with_context(|| format!("PATCH /drives/{drive_id}"))?;
        Ok(())
    }

    /// Create the replacement scope record only after the old VMM has stopped.
    pub(crate) fn restore_scope_prefix(
        &self,
        state_dir: &Path,
        guest_memory_mib: u32,
    ) -> Result<String> {
        let (machine_id, bounds) = self.restore_scope_inputs(state_dir, guest_memory_mib);
        super::spawn_scope_prefix(&machine_id, state_dir, &bounds)
    }

    fn restore_scope_inputs(
        &self,
        state_dir: &Path,
        guest_memory_mib: u32,
    ) -> (String, mvm_core::spawn_scope::SpawnBounds) {
        let bounds = mvm_core::spawn_scope::SpawnBounds::for_guest_memory(guest_memory_mib);
        match &self.restore_bound {
            Some(bound) => (
                bound.machine_id.clone(),
                bounds.with_cpu_grant(bound.cpu_grant),
            ),
            None => {
                let machine_id = state_dir
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                (machine_id, bounds)
            }
        }
    }

    fn scope_after_stop(
        &self,
        vm_dir: &Path,
        memory_mib: u32,
        stop: impl FnOnce() -> Result<()>,
    ) -> Result<String> {
        stop().context("stopping paused Firecracker before snapshot restore")?;
        // The old writer is confirmed gone and nothing replaces it yet, so a
        // teardown from here has no process it must account for.
        self.verified_stop_required.set(false);
        // Preflight did not reserve the mechanism or authorize a new record.
        self.restore_scope_prefix(vm_dir, memory_mib)
    }

    /// Stop the Firecracker recorded in `vm_dir/fc.pid`, if it is the one
    /// serving this handle's API socket, and wait until it is gone.
    fn stop_own_vmm(&self, vm_dir: &Path) -> Result<()> {
        let name = vm_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| vm_dir.display().to_string());
        stop_restored_vmm(
            &name,
            &vm_dir.join("fc.pid"),
            |pid| super::is_firecracker_for_socket(pid, &self.socket_path),
            crate::driver::fc::terminate_firecracker_pid,
        )
    }

    /// Once a live config was captured, missing or mismatched pid identity is
    /// not evidence that the authenticated writer stopped.
    fn stop_own_vmm_after_live_config(&self, vm_dir: &Path) -> Result<()> {
        self.verified_stop_required.set(true);
        let name = vm_dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| vm_dir.display().to_string());
        stop_restored_vmm_strict(
            &name,
            &vm_dir.join("fc.pid"),
            |pid| super::is_firecracker_for_socket(pid, &self.socket_path),
            crate::driver::fc::terminate_firecracker_pid,
        )
    }

    fn ensure_socket(&self) -> Result<()> {
        if !self.socket_path.exists() {
            bail!(
                "Firecracker socket {} does not exist — VM is not running",
                self.socket_path.display()
            );
        }
        Ok(())
    }

    fn prepare_restore_handoff(
        &self,
        live_config: &str,
        fork: Option<&super::ForkDevices>,
    ) -> Result<Option<crate::driver::prepared_disks::LaunchWritableHandoff>> {
        let config: RestoreConfig = serde_json::from_str(live_config)
            .context("parsing the stopped writer's authenticated live configuration")?;
        let mut images = Vec::new();
        let mut blocks = Vec::new();
        for drive in config.drives {
            let slot = drive
                .drive_id
                .strip_prefix("blk")
                .context("restored drive lacks managed slot")?
                .parse::<u8>()?;
            let source = fork
                .and_then(|devices| devices.child_path_for(&drive.path_on_host))
                .unwrap_or(drive.path_on_host);
            blocks.push(crate::driver::spec::BlockDev {
                source: source.clone(),
                read_only: drive.is_read_only,
                ephemeral: false,
                slot,
            });
            if !drive.is_read_only {
                images.push((
                    slot,
                    mvm_core::util::writable_image::LockedWritableImage::open(
                        &source,
                        &mvm_core::util::writable_image::sidecar_lock_path(&source),
                    )?,
                ));
            }
        }
        let spec = crate::driver::spec::VmmSpec {
            name: "restore".into(),
            kernel: crate::driver::spec::KernelImage::Bundled,
            initramfs: None,
            cmdline: String::new(),
            vcpus: 1,
            cpu_grant: None,
            allowed_cpus: None,
            memory_mib: 64,
            mem_initial_mib: None,
            blocks,
            vsock: Vec::new(),
            console: crate::driver::spec::ConsoleCapture {
                log_path: "/unused".into(),
            },
            shares: Vec::new(),
            trusted_builder: false,
            builder_egress_endpoint: None,
            plan_binding: None,
        };
        let disks = crate::driver::prepared_disks::PreparedWritableDisks::bind_sources(
            &spec,
            images
                .into_iter()
                .map(|(slot, image)| {
                    let source = spec
                        .blocks
                        .iter()
                        .find(|block| block.slot == slot)
                        .with_context(|| format!("no block device declared for slot {slot:?}"))?
                        .source
                        .clone();
                    Ok((source, image))
                })
                .collect::<Result<Vec<_>>>()?,
        )?;
        if disks.is_empty() {
            return Ok(None);
        }
        Ok(Some(disks.into_launch_handoff(&spec)?))
    }

    /// Load a sealed snapshot into a fresh VMM, leaving vCPUs paused.
    ///
    /// `fork` carries a forked child's own devices: the load binds the
    /// child's vsock socket instead of the recorded one, and every drive the
    /// parent owned is reopened from the child's copy before this returns.
    fn load_snapshot_inner(&self, dir: &Path, fork: Option<&super::ForkDevices>) -> Result<()> {
        let vm_dir = self
            .socket_path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("Firecracker socket path has no parent directory"))?;
        let memory_mib = snapshot_guest_memory_mib(dir)?;
        let (machine_id, bounds) = self.restore_scope_inputs(vm_dir, memory_mib);
        super::daemon::validate_required_scope(&machine_id, &bounds)?;
        if let Some(devices) = fork {
            devices
                .ensure_recorded_drives_exist()
                .context("preparing the parent's recorded drive paths for a fork load")?;
        }

        // Between the old VMM's stop and the replacement's pid record, the
        // VM's helpers must not take the machine for stopped.
        let _swap = crate::host::process_liveness::lock_vmm_swap(vm_dir)?;

        // A live old VMM authenticates its recipe before a strict stop. With
        // no VMM at all, only a genuinely fresh restore may use the paused
        // capture/relock sequence below; an unexplained pid marker fails closed.
        let live_config = if self.socket_path.exists() {
            Some(
                super::call(&self.socket_path, "GET", "/vm/config", None)
                    .context("reading the old writer's live drive configuration")?,
            )
        } else {
            let marker = vm_dir.join("fc.pid");
            // A marker naming a process that is confirmed gone is a leftover.
            // Anything else, an unreadable one included, proves nothing.
            let leftover = std::fs::read_to_string(&marker)
                .is_ok_and(|text| text.trim().parse::<u32>().is_ok())
                && !crate::host::process_liveness::pid_file_has_live_process(&marker);
            if leftover {
                std::fs::remove_file(&marker)
                    .context("removing a dead Firecracker's pid marker")?;
            }
            anyhow::ensure!(
                !marker.exists(),
                "Firecracker pid marker exists without a live API; refusing to infer quiescence"
            );
            None
        };
        let scope = if live_config.is_some() {
            self.scope_after_stop(vm_dir, memory_mib, || {
                self.stop_own_vmm_after_live_config(vm_dir)
            })?
        } else {
            self.restore_scope_prefix(vm_dir, memory_mib)?
        };
        let handoff = live_config
            .as_deref()
            .map(|config| self.prepare_restore_handoff(config, fork))
            .transpose()?
            .flatten();
        self.load_paused_with_handoff(dir, fork, &scope, handoff.as_ref())?;

        if handoff.is_none() {
            // A blank/unconfigured outgoing VMM cannot attest the snapshot's
            // roles. Capture the paused restored recipe, positively stop that
            // temporary VMM, then lock and reload before anything can resume.
            let restored = super::call(&self.socket_path, "GET", "/vm/config", None)
                .context("capturing the paused restored drive configuration")?;
            let config: RestoreConfig = serde_json::from_str(&restored)?;
            if paused_capture_needs_relock(handoff.is_some(), &config) {
                self.stop_own_vmm_after_live_config(vm_dir)?;
                self.verified_stop_required.set(false);
                let handoff = self.prepare_restore_handoff(&restored, None)?;
                self.load_paused_with_handoff(dir, fork, &scope, handoff.as_ref())?;
            }
        }
        Ok(())
    }

    fn load_paused_with_handoff(
        &self,
        dir: &Path,
        fork: Option<&super::ForkDevices>,
        scope: &str,
        handoff: Option<&crate::driver::prepared_disks::LaunchWritableHandoff>,
    ) -> Result<()> {
        let vm_dir = self
            .socket_path
            .parent()
            .context("Firecracker socket path has no parent directory")?;
        let socket_str = self.socket_path.to_string_lossy();
        // Nothing is launched once cancellation was requested.
        mvm_core::util::cancel::check()?;
        self.verified_stop_required.set(true);
        super::start_vm_firecracker_scoped_with_handoff(
            &vm_dir.to_string_lossy(),
            &socket_str,
            scope,
            handoff,
        )
        .with_context(|| "starting fresh Firecracker for snapshot restore")?;
        super::adopt_api_socket(&socket_str)
            .context("adopting the restored Firecracker's API socket for the invoking user")?;

        // `resume_vm: false` — vCPUs stay paused throughout custody capture.
        let mut body = serde_json::json!({
            "snapshot_path": format!("{}/{}", dir.display(), VMSTATE_FILENAME),
            "mem_backend": {
                "backend_type": "File",
                "backend_path": format!("{}/{}", dir.display(), MEM_FILENAME),
            },
            "resume_vm": false,
        });
        if let (Some(devices), Some(fields)) = (fork, body.as_object_mut())
            && let serde_json::Value::Object(overrides) = devices.load_overrides()
        {
            fields.extend(overrides);
        }
        if let Err(e) = super::api_put_socket(&socket_str, "/snapshot/load", &body.to_string()) {
            let state_file = dir.join(VMSTATE_FILENAME);
            if let Some(undecodable) =
                super::snapshot_decode::explain_load_failure(&e, &self.socket_path, &state_file)
            {
                return Err(e.context(undecodable));
            }
            return Err(e).context("PUT /snapshot/load");
        }
        if let Some(devices) = fork {
            self.retarget_fork_drives(devices)?;
        }
        if let Some(handoff) = handoff {
            self.verify_writable_writer(handoff)?;
        }
        let vsock_uds = match fork {
            Some(devices) => devices.child_vsock_uds().to_path_buf(),
            None => PathBuf::from(super::firecracker_vsock_uds_path(&vm_dir.to_string_lossy())),
        };
        super::secure_restored_vsock_socket(&vsock_uds)
            .context("restrict the restored Firecracker vsock socket to the invoking user")?;
        Ok(())
    }

    /// Reopen every drive the parent owned from the child's copy. The vCPUs
    /// are still paused, so the child has done no I/O through the parent's.
    fn retarget_fork_drives(&self, devices: &super::ForkDevices) -> Result<()> {
        let config = super::call(&self.socket_path, "GET", "/vm/config", None)
            .context("GET /vm/config to find a fork's restored drives")?;
        for (drive_id, body) in devices.drive_patches(&config)? {
            super::call(
                &self.socket_path,
                "PATCH",
                &format!("/drives/{drive_id}"),
                Some(&body),
            )
            .with_context(|| format!("pointing forked drive '{drive_id}' at the child's copy"))?;
        }
        Ok(())
    }
}

/// The guest RAM a snapshot restores, in MiB, read off the size of its memory
/// file.
///
/// The memory file is the guest's RAM byte for byte, so its length is the
/// guest size the restored VMM will map — whatever any record says. Failure
/// refuses restore rather than silently omitting the required memory ceiling.
pub(crate) fn snapshot_guest_memory_mib(dir: &Path) -> Result<u32> {
    let meta = std::fs::metadata(dir.join(MEM_FILENAME))
        .context("reading snapshot memory size for required Firecracker scope")?;
    anyhow::ensure!(meta.is_file(), "snapshot memory must be a regular file");
    snapshot_memory_mib_from_bytes(meta.len())
}

fn snapshot_memory_mib_from_bytes(bytes: u64) -> Result<u32> {
    const BYTES_PER_MIB: u64 = 1024 * 1024;
    anyhow::ensure!(bytes > 0, "snapshot memory must be nonempty");
    u32::try_from(bytes.div_ceil(BYTES_PER_MIB))
        .context("snapshot memory size exceeds supported MiB range")
}

impl SnapshotIO for FirecrackerIO {
    fn runtime_artifacts(&self) -> Result<crate::runtime_artifacts::RuntimeArtifacts> {
        self.ensure_socket()?;
        super::runtime_artifacts::query(&self.socket_path)
    }

    fn create_snapshot(&self, dir: &Path) -> Result<()> {
        self.ensure_socket()?;
        // Pause vCPUs first (Firecracker requires a paused VM
        // before /snapshot/create). PATCH /vm.
        super::call(
            &self.socket_path,
            "PATCH",
            "/vm",
            Some(r#"{"state":"Paused"}"#),
        )
        .with_context(|| "PATCH /vm Paused")?;

        let payload = format!(
            r#"{{"snapshot_type":"Full","snapshot_path":"{}/{}","mem_file_path":"{}/{}"}}"#,
            dir.display(),
            VMSTATE_FILENAME,
            dir.display(),
            MEM_FILENAME,
        );
        super::call(&self.socket_path, "PUT", "/snapshot/create", Some(&payload))
            .with_context(|| "PUT /snapshot/create")?;
        Ok(())
    }

    fn load_snapshot_paused(&self, dir: &Path) -> Result<()> {
        self.load_snapshot_inner(dir, None)
    }

    fn load_snapshot_for_fork_paused(&self, dir: &Path) -> Result<()> {
        let devices = self
            .fork_devices
            .as_ref()
            .context("a fork load needs the child's own devices to point the snapshot at")?;
        self.load_snapshot_inner(dir, Some(devices))
    }

    fn restored_network_interface_count(&self) -> Result<usize> {
        self.ensure_socket()?;
        let body = super::call(&self.socket_path, "GET", "/vm/config", None)
            .with_context(|| "GET /vm/config")?;
        let model: super::RestoredDeviceModel =
            serde_json::from_str(&body).with_context(|| "parsing GET /vm/config response")?;
        Ok(model.network_interfaces.len())
    }

    fn resume(&self) -> Result<()> {
        self.ensure_socket()?;
        super::call(
            &self.socket_path,
            "PATCH",
            "/vm",
            Some(r#"{"state":"Resumed"}"#),
        )
        .with_context(|| "PATCH /vm Resumed")?;
        Ok(())
    }

    fn teardown_paused(&self) -> Result<()> {
        // This restore attempt's fresh Firecracker must not outlive a refusal:
        // a NIC-carrying VMM sitting paused is exactly the state the
        // device-model guard exists to prevent from ever resuming, and a
        // resumed guest that did not reseed must not keep running on its
        // snapshot's random state. The result is the stop's own, so a caller
        // that reports "stopped" has a stopped process behind it.
        let vm_dir = self
            .socket_path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("Firecracker socket path has no parent directory"))?;
        if self.verified_stop_required.get() {
            self.stop_own_vmm_after_live_config(vm_dir)?;
        } else {
            self.stop_own_vmm(vm_dir)?;
        }
        self.verified_stop_required.set(false);
        // The API socket is dead with its process; the next restore starts a
        // fresh VMM that binds a new one.
        let _ = std::fs::remove_file(&self.socket_path);
        Ok(())
    }
}

/// Stop the Firecracker a snapshot restore started, recorded in `pid_file`.
///
/// No marker means no VMM was started, so there is nothing to stop. A marker
/// that cannot be read is an error rather than a guess. A recorded pid that
/// `is_ours` does not confirm as this VM's Firecracker is never signalled: the
/// VMM is already gone and the pid may since have been reused, by an unrelated
/// process or by another VM's Firecracker, so only the stale marker is
/// removed. Otherwise `terminate` is the verified stop: it
/// succeeds only once that pid is gone, and removes the marker then.
fn stop_restored_vmm(
    name: &str,
    pid_file: &Path,
    is_ours: impl FnOnce(u32) -> Result<bool>,
    terminate: impl FnOnce(&str, u32, &Path) -> Result<()>,
) -> Result<()> {
    stop_restored_vmm_inner(name, pid_file, false, is_ours, terminate)
}

fn stop_restored_vmm_strict(
    name: &str,
    pid_file: &Path,
    is_ours: impl FnOnce(u32) -> Result<bool>,
    terminate: impl FnOnce(&str, u32, &Path) -> Result<()>,
) -> Result<()> {
    stop_restored_vmm_inner(name, pid_file, true, is_ours, terminate)
}

fn stop_restored_vmm_inner(
    name: &str,
    pid_file: &Path,
    live_config_captured: bool,
    is_ours: impl FnOnce(u32) -> Result<bool>,
    terminate: impl FnOnce(&str, u32, &Path) -> Result<()>,
) -> Result<()> {
    let recorded = match std::fs::read_to_string(pid_file) {
        Ok(recorded) => recorded,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !live_config_captured => {
            return Ok(());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(error)
                .context("live Firecracker config was captured but its pid is missing");
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", pid_file.display()));
        }
    };
    let pid = recorded
        .trim()
        .parse::<u32>()
        .with_context(|| format!("parsing the Firecracker pid in {}", pid_file.display()))?;
    if !is_ours(pid)
        .with_context(|| format!("checking whether pid {pid} is still this VM's Firecracker"))?
    {
        anyhow::ensure!(
            !live_config_captured,
            "live Firecracker config was captured but pid {pid} is not this socket's writer"
        );
        let _ = std::fs::remove_file(pid_file);
        return Ok(());
    }
    terminate(name, pid, pid_file)
        .with_context(|| format!("stopping the restored Firecracker for VM '{name}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_snapshot_memory_rejects_zero_and_overflow() {
        assert!(snapshot_memory_mib_from_bytes(0).is_err());
        assert!(snapshot_memory_mib_from_bytes(u64::MAX).is_err());
        assert_eq!(snapshot_memory_mib_from_bytes(1).unwrap(), 1);
        assert_eq!(
            snapshot_memory_mib_from_bytes(u64::from(u32::MAX) * 1024 * 1024).unwrap(),
            u32::MAX
        );
    }

    #[test]
    fn invalid_snapshot_bounds_refuse_before_stop_or_launch() {
        let scratch = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path()).unwrap();
        let vm = scratch.path().join("vm");
        std::fs::create_dir(&vm).unwrap();
        let marker = vm.join("fc.pid");
        std::fs::write(&marker, "do-not-read-or-stop").unwrap();
        let scope_record = vm.join("spawn-scope");
        std::fs::write(&scope_record, b"old-generation.scope").unwrap();
        let io = FirecrackerIO::new(vm.join("fc.socket"));
        let snapshot = scratch.path().join("snapshot");
        std::fs::create_dir(&snapshot).unwrap();
        let _guard = crate::host::shell::mock::install_handler(|_| {
            panic!("invalid snapshot bounds must not launch")
        });
        for empty_file in [false, true] {
            if empty_file {
                std::fs::write(snapshot.join(MEM_FILENAME), b"").unwrap();
            }
            let error = io.load_snapshot_inner(&snapshot, None).unwrap_err();
            assert!(
                format!("{error:#}").contains("snapshot memory"),
                "{error:#}"
            );
            assert_eq!(
                std::fs::read_to_string(&marker).unwrap(),
                "do-not-read-or-stop"
            );
        }
        std::fs::write(snapshot.join(MEM_FILENAME), b"x").unwrap();
        env.set("PATH", &snapshot);
        env.remove("XDG_RUNTIME_DIR");
        env.remove("DBUS_SESSION_BUS_ADDRESS");
        let error = io.load_snapshot_inner(&snapshot, None).unwrap_err();
        assert!(
            format!("{error:#}").contains("scope unavailable"),
            "{error:#}"
        );
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap(),
            "do-not-read-or-stop"
        );
        assert_eq!(
            std::fs::read(&scope_record).unwrap(),
            b"old-generation.scope"
        );
    }

    #[test]
    fn failed_old_stop_preserves_scope_record_and_never_launches_replacement() {
        use std::io::{Read, Write};
        let scratch = crate::driver::socket_tempdir();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path()).unwrap();
        let vm = scratch.path().join("vm");
        std::fs::create_dir(&vm).unwrap();
        std::fs::write(vm.join("fc.pid"), "invalid-old-pid").unwrap();
        let scope_record = vm.join("spawn-scope");
        std::fs::write(&scope_record, b"old-generation.scope").unwrap();
        let snapshot = scratch.path().join("snapshot");
        std::fs::create_dir(&snapshot).unwrap();
        std::fs::write(snapshot.join(MEM_FILENAME), b"x").unwrap();
        let socket = vm.join("fc.socket");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let old_config = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut request = [0u8; 1024];
            let _ = conn.read(&mut request);
            let body = r#"{"drives":[]}"#;
            conn.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .unwrap();
        });
        let io = FirecrackerIO::new(socket);
        let _guard = crate::host::shell::mock::install_handler(|_| {
            panic!("failed old stop must not launch a replacement")
        });

        let error = io.load_snapshot_inner(&snapshot, None).unwrap_err();
        old_config.join().unwrap();
        assert!(
            format!("{error:#}").contains("stopping paused Firecracker"),
            "{error:#}"
        );
        assert_eq!(
            std::fs::read(&scope_record).unwrap(),
            b"old-generation.scope"
        );
        assert_eq!(
            std::fs::read(vm.join("fc.pid")).unwrap(),
            b"invalid-old-pid"
        );
    }

    #[test]
    fn live_config_never_legalizes_missing_or_mismatched_writer_identity() {
        let scratch = tempfile::tempdir().unwrap();
        let marker = scratch.path().join("fc.pid");
        let error = stop_restored_vmm_strict(
            "vm",
            &marker,
            |_| Ok(true),
            |_, _, _| panic!("missing writer identity must not terminate or succeed"),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("pid is missing"));

        std::fs::write(&marker, "123").unwrap();
        let error = stop_restored_vmm_strict(
            "vm",
            &marker,
            |_| Ok(false),
            |_, _, _| panic!("mismatched writer identity must not terminate or succeed"),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("not this socket's writer"));
        assert_eq!(std::fs::read(&marker).unwrap(), b"123");
    }

    #[test]
    fn teardown_does_not_clear_a_live_writer_with_missing_identity() {
        let scratch = tempfile::tempdir().unwrap();
        let socket = scratch.path().join("fc.socket");
        std::fs::write(&socket, b"live API placeholder").unwrap();
        let io = FirecrackerIO::new(socket.clone());
        io.verified_stop_required.set(true);
        assert!(io.teardown_paused().is_err());
        assert!(socket.exists());
    }

    /// A cancellation that lands while the old writer is being stopped starts
    /// no replacement, and the teardown after it has nothing left to confirm.
    #[test]
    fn a_cancelled_restore_launches_nothing_after_the_old_stop() {
        let scratch = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path()).unwrap();
        let io = FirecrackerIO::new(scratch.path().join("fc.socket")).bounded_by(RestoreBound {
            machine_id: "restored-vm".into(),
            cpu_grant: None,
        });
        let _handler = crate::host::shell::mock::install_handler(|_| {
            panic!("nothing may launch after a cancellation");
        });
        let _owner = mvm_core::util::cancel::own();
        io.verified_stop_required.set(true);
        let scope = io
            .scope_after_stop(scratch.path(), 512, || {
                mvm_core::util::cancel::requester()(2);
                Ok(())
            })
            .unwrap();
        let error = io
            .load_paused_with_handoff(scratch.path(), None, &scope, None)
            .unwrap_err();
        assert!(error.is::<mvm_core::util::cancel::Cancelled>(), "{error:#}");
        io.teardown_paused().expect("nothing is left running");
    }

    /// A marker left by a restore that died is cleared once its process is
    /// confirmed gone; one naming a live process, or none readable, still refuses.
    #[test]
    fn a_dead_leftover_pid_marker_does_not_block_a_restore() {
        let scratch = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path()).unwrap();
        let vm = scratch.path().join("vm");
        std::fs::create_dir(&vm).unwrap();
        let snapshot = scratch.path().join("snapshot");
        std::fs::create_dir(&snapshot).unwrap();
        std::fs::write(snapshot.join(MEM_FILENAME), b"x").unwrap();
        let io = FirecrackerIO::new(vm.join("fc.socket"));
        let _guard = crate::host::shell::mock::install_handler(|_| {
            crate::host::shell::mock::MockResponse::empty()
        });
        for (marker, refused) in [
            (i32::MAX.to_string(), false),
            (std::process::id().to_string(), true),
            ("not-a-pid".to_string(), true),
        ] {
            std::fs::write(vm.join("fc.pid"), &marker).unwrap();
            let error = format!("{:#}", io.load_snapshot_inner(&snapshot, None).unwrap_err());
            assert_eq!(
                error.contains("refusing to infer quiescence"),
                refused,
                "{marker}: {error}"
            );
            assert_eq!(vm.join("fc.pid").exists(), refused, "{marker}");
        }
    }

    #[test]
    fn read_only_live_restore_config_needs_no_writable_handoff() {
        let scratch = tempfile::tempdir().unwrap();
        let io = FirecrackerIO::new(scratch.path().join("fc.socket"));
        let config = r#"{"drives":[{"drive_id":"blk0","path_on_host":"/missing/read-only","is_read_only":true}]}"#;
        assert!(io.prepare_restore_handoff(config, None).unwrap().is_none());
        let restored: RestoreConfig = serde_json::from_str(config).unwrap();
        assert!(!paused_capture_needs_relock(false, &restored));
        assert!(!paused_capture_needs_relock(true, &restored));

        let blank = r#"{"drives":[]}"#;
        assert!(io.prepare_restore_handoff(blank, None).unwrap().is_none());
        let writable: RestoreConfig = serde_json::from_str(
            r#"{"drives":[{"drive_id":"blk0","path_on_host":"/volume","is_read_only":false}]}"#,
        )
        .unwrap();
        assert!(paused_capture_needs_relock(false, &writable));
        assert!(!paused_capture_needs_relock(true, &writable));
    }

    #[test]
    fn stop_error_and_post_stop_mechanism_loss_never_prepare_a_replacement() {
        let scratch = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path()).unwrap();
        let scope = scratch.path().join("spawn-scope");
        std::fs::write(&scope, b"old.scope").unwrap();
        let io = FirecrackerIO::new(scratch.path().join("fc.socket")).bounded_by(RestoreBound {
            machine_id: "restored-vm".into(),
            cpu_grant: None,
        });
        let _handler = crate::host::shell::mock::install_handler(|_| {
            panic!("failed stop or lost scope must not launch");
        });
        let error = io
            .scope_after_stop(scratch.path(), 512, || anyhow::bail!("termination refused"))
            .unwrap_err();
        assert!(format!("{error:#}").contains("termination refused"));
        assert_eq!(std::fs::read(&scope).unwrap(), b"old.scope");

        let error = io
            .scope_after_stop(scratch.path(), 512, || {
                std::fs::remove_file(scratch.path().join("bin/systemd-run"))?;
                env.set("PATH", scratch.path().join("bin"));
                Ok(())
            })
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("scope unavailable"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(&scope).unwrap(), b"old.scope");
    }

    #[test]
    fn a_restore_holds_the_swap_lock_while_no_vmm_is_recorded() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let scratch = crate::driver::socket_tempdir();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path()).unwrap();
        // The shell mock intercepts launch; only executable resolution is real.
        env.set(crate::fc::binary::OVERRIDE_ENV, "/bin/sh");
        let vm = scratch.path().join("vm");
        std::fs::create_dir(&vm).unwrap();
        let snapshot = scratch.path().join("snapshot");
        std::fs::create_dir(&snapshot).unwrap();
        std::fs::write(snapshot.join(MEM_FILENAME), b"x").unwrap();
        let served = Arc::new(AtomicBool::new(false));
        let _guard = crate::host::shell::mock::install_handler({
            let (served, vm) = (Arc::clone(&served), vm.clone());
            move |_| {
                served.store(
                    crate::host::process_liveness::state_dir_has_vm_to_serve(&vm),
                    Ordering::SeqCst,
                );
                crate::host::shell::mock::MockResponse {
                    exit_code: 1,
                    stdout: String::new(),
                }
            }
        });

        FirecrackerIO::new(vm.join("fc.socket"))
            .load_snapshot_inner(&snapshot, None)
            .expect_err("the replacement never starts");

        assert!(
            served.load(Ordering::SeqCst),
            "helpers must keep serving while the replacement starts"
        );
        assert!(
            !crate::host::process_liveness::state_dir_has_vm_to_serve(&vm),
            "a restore that failed leaves nothing to serve"
        );
    }

    #[test]
    fn a_restore_that_started_no_vmm_has_nothing_to_stop() {
        let dir = tempfile::tempdir().expect("tempdir");
        stop_restored_vmm(
            "vm-a",
            &dir.path().join("fc.pid"),
            |_| panic!("no marker, nothing to probe"),
            |_, _, _| panic!("no marker, no process to stop"),
        )
        .expect("nothing to stop");
    }

    #[test]
    fn the_recorded_pid_is_the_one_stopped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pid_file = dir.path().join("fc.pid");
        std::fs::write(&pid_file, "4242\n").unwrap();
        let mut stopped = None;
        stop_restored_vmm(
            "vm-a",
            &pid_file,
            |_| Ok(true),
            |name, pid, _| {
                stopped = Some((name.to_string(), pid));
                Ok(())
            },
        )
        .expect("stopped");
        assert_eq!(stopped, Some(("vm-a".to_string(), 4242)));
    }

    #[test]
    fn a_stop_that_fails_is_reported_not_swallowed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pid_file = dir.path().join("fc.pid");
        std::fs::write(&pid_file, "4242").unwrap();
        let error = stop_restored_vmm(
            "vm-a",
            &pid_file,
            |_| Ok(true),
            |_, _, _| bail!("still running after SIGTERM and SIGKILL"),
        )
        .expect_err("a surviving process is an error");
        let message = format!("{error:#}");
        assert!(message.contains("still running"), "{message}");
        assert!(message.contains("vm-a"), "{message}");
    }

    #[test]
    fn an_unreadable_marker_is_an_error_not_a_guess() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pid_file = dir.path().join("fc.pid");
        std::fs::write(&pid_file, "not-a-pid").unwrap();
        stop_restored_vmm(
            "vm-a",
            &pid_file,
            |_| panic!("an unparsable pid is never probed"),
            |_, _, _| panic!("an unparsable pid is never signalled"),
        )
        .expect_err("refused");
    }

    /// A recorded pid that no longer names a Firecracker process may have
    /// been reused by an unrelated process, so it is never signalled; the
    /// stale marker is removed and the VMM counts as already stopped.
    #[test]
    fn a_recycled_pid_is_never_signalled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pid_file = dir.path().join("fc.pid");
        std::fs::write(&pid_file, "4242").unwrap();
        let mut probed = None;
        stop_restored_vmm(
            "vm-a",
            &pid_file,
            |pid| {
                probed = Some(pid);
                Ok(false)
            },
            |_, _, _| panic!("a pid that is not Firecracker must not be signalled"),
        )
        .expect("already stopped");
        assert_eq!(probed, Some(4242));
        assert!(!pid_file.exists(), "the stale marker is removed");
    }

    #[test]
    fn a_liveness_probe_that_fails_is_an_error_not_a_kill() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pid_file = dir.path().join("fc.pid");
        std::fs::write(&pid_file, "4242").unwrap();
        stop_restored_vmm(
            "vm-a",
            &pid_file,
            |_| bail!("cannot read /proc"),
            |_, _, _| panic!("an unknown pid is never signalled"),
        )
        .expect_err("refused");
        assert!(pid_file.exists(), "the marker is kept for a retry");
    }
}

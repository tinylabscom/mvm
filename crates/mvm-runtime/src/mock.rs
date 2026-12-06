//! Test-only in-memory backend.
//!
//! `MockBackend` records `start` / `stop` / `pause` / `resume` calls
//! against a `Mutex<HashMap>` and never touches the host. It exists so
//! the VM-lifecycle CLI verbs (`mvmctl machine run`, `stop`, `pause`, `resume`,
//! `set-ttl`, `fs`, `proc`, `volume mount`, `snapshot`) can be exercised
//! end-to-end in hermetic tests — `cargo test` on a CI runner with no
//! KVM, no VMM, and no Nix builder VM.
//!
//! Selected via `mvmctl machine run --hypervisor mock` (matches the
//! `AnyBackend::from_hypervisor` selector). Production callers don't
//! pick it explicitly — `AnyBackend::auto_select` never falls through
//! to it. Treat as test infrastructure; never trust it for anything
//! state-changing.
//!
//! ## Security profile
//!
//! Tier 3 / claims unknown. The mock satisfies none of the
//! seven CI-enforced security claims because it doesn't run a guest
//! at all — there's no isolation, no rootfs, no vsock. A loud
//! `--hypervisor mock` banner is expected (the CLI surfaces backend
//! tier on every boot).

use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use mvm_core::checkpoint::CheckpointId;
use mvm_core::vm_backend::{
    BackendKind, BackendSecurityProfile, GuestChannelInfo, SnapshotCapability, StandbyClaim,
    StandbyError, StandbyHandle, StandbySpec, StandbyState, StartMode, VmBackend, VmCapabilities,
    VmExitStatus, VmId, VmInfo, VmNetworkInfo, VmStartConfig, VmStatus,
};

use crate::checkpoint::{CaptureFsQuickParams, capture_fs_quick};
use crate::mock_guest_agent::MockGuestAgent;

#[cfg(feature = "test-support")]
pub(crate) struct MockActorExit {
    pub(crate) id: VmId,
    pub(crate) generation: uuid::Uuid,
}

/// Per-VM state held by [`MockBackend`].
#[derive(Debug, Clone)]
struct MockVm {
    name: String,
    generation: uuid::Uuid,
    cpus: u32,
    memory_mib: u32,
    profile: Option<String>,
    flake_ref: Option<String>,
    revision: Option<String>,
    paused: bool,
}

/// In-memory test backend. See module docs.
///
/// The interior `Mutex<HashMap>` is wrapped in an `Arc` so cloning the
/// backend (e.g. across an `AnyBackend::Mock(MockBackend)` enum copy)
/// shares state. The `Default` impl returns an empty registry.
///
/// `agents` holds one [`MockGuestAgent`] per VM — the agent listens
/// on `<vm_dir>/runtime/v.sock` so host-side `fs` and `proc` callers
/// find a working endpoint at the same path Firecracker exposes for
/// the real vsock UDS.
#[derive(Debug, Default, Clone)]
pub struct MockBackend {
    state: std::sync::Arc<Mutex<HashMap<String, MockVm>>>,
    agents: std::sync::Arc<Mutex<HashMap<String, MockGuestAgent>>>,
    /// Opt-in: report `supports_standby_pool()` and honor `claim_standby`.
    /// Off by default so existing tests keep the fail-closed `Unsupported`.
    supports_standby: bool,
    /// Test knob: make `stop` fail, to exercise error-surfacing paths.
    fail_stop: bool,
    /// Test knob: the guest cannot acknowledge a stop-time flush, so a stop
    /// that requires one is refused.
    unflushable_guest: bool,
    /// Test knob: make `spawn_standby` fail even when `supports_standby` is
    /// set, so a warm-pool caller's failure-counting path is exercisable
    /// against the same hermetic double the success path uses.
    fail_spawn_standby: bool,
    /// Test knob: lose a selected standby reservation without spending launch authority.
    lose_standby_reservation: bool,
    /// Test knob: retain a possibly-running child after an unconfirmed stop.
    uncertain_standby_stop: bool,
    /// Test knob: let host admission carry release evidence through cold mock dispatch.
    accept_verified_release: bool,
    /// Test knob: make `apply_grants` fail, the way a backend does when the
    /// control it reads back cannot be resolved for a VM it just started.
    fail_apply_grants: bool,
    /// Test knob: fail `start` with native custody of a child that may still run.
    uncertain_native_start: bool,
    /// Test knob: refuse start unless the original signed bridge plan is on disk.
    require_bridge_plan: bool,
    /// Test knob: preload a paused child at refill, with this live process
    /// standing in for its VMM.
    preloaded_child_pid: Option<u32>,
    /// Standby spawns attempted, live or not.
    standby_spawns: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Test knob: run this as each standby is spawned.
    standby_spawn_hook: Option<SpawnHook>,
}

/// Something a test runs as a standby is spawned.
#[derive(Clone)]
struct SpawnHook(std::sync::Arc<dyn Fn() + Send + Sync>);

impl std::fmt::Debug for SpawnHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SpawnHook")
    }
}

impl MockBackend {
    #[cfg(feature = "test-support")]
    pub(crate) fn actor_generation(&self, id: &VmId) -> Result<uuid::Uuid> {
        self.state
            .lock()
            .map_err(|_| anyhow::anyhow!("mock state poisoned"))?
            .get(&id.0)
            .map(|vm| vm.generation)
            .ok_or_else(|| anyhow::anyhow!("original mock actor missing"))
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn stop_actor(&self, id: &VmId, generation: uuid::Uuid) -> Result<MockActorExit> {
        self.stop_recorded(id, Some(generation))?;
        Ok(MockActorExit {
            id: id.clone(),
            generation,
        })
    }

    fn stop_recorded(&self, id: &VmId, generation: Option<uuid::Uuid>) -> Result<()> {
        if self.fail_stop {
            bail!("mock: forced stop failure (test knob) for '{}'", id.0);
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("mock backend state mutex poisoned"))?;
        if let Some(expected) = generation {
            anyhow::ensure!(
                state.get(&id.0).is_some_and(|vm| vm.generation == expected),
                "original mock actor generation changed"
            );
        }
        let mut agents = self
            .agents
            .lock()
            .map_err(|_| anyhow::anyhow!("mock agent custody poisoned"))?;
        if let Some(agent) = agents.remove(&id.0) {
            agent.stop();
        }
        let vm_dir = Self::vm_dir(&id.0);
        if vm_dir.exists() {
            std::fs::remove_dir_all(&vm_dir)?;
        }
        state.remove(&id.0);
        Ok(())
    }

    /// Construct a fresh empty mock backend.
    pub fn new() -> Self {
        Self::default()
    }

    /// Test builder: opt this mock into the standby-pool surface so
    /// `claim_standby` boots (records) the standby instead of failing closed.
    pub fn with_standby(mut self) -> Self {
        self.supports_standby = true;
        self
    }

    /// Test builder: preload a paused child for each standby, with the live
    /// process `pid` standing in for its VMM.
    pub fn with_preloaded_standby(mut self, pid: u32) -> Self {
        self.supports_standby = true;
        self.preloaded_child_pid = Some(pid);
        self
    }

    /// A live process standing in for a paused child's VMM, for
    /// [`with_preloaded_standby`](Self::with_preloaded_standby). The caller
    /// owns it and kills it.
    pub fn spawn_stand_in_vmm() -> std::io::Result<std::process::Child> {
        mvm_core::env_hygiene::helper_command("sleep")
            .arg("60")
            .spawn()
    }

    /// Whether this mock preloads paused children.
    pub fn supports_preloaded_standby(&self) -> bool {
        self.preloaded_child_pid.is_some()
    }

    /// Lay out a paused child the way a Firecracker preload does: a state dir
    /// carrying the owner marker and a pid marker, named on the handle.
    pub fn preload_standby(
        &self,
        handle: &mut StandbyHandle,
    ) -> std::result::Result<crate::vm::instance_snapshot::MachineLifecycleLock, StandbyError> {
        let pid = self
            .preloaded_child_pid
            .ok_or_else(|| StandbyError::Unsupported {
                backend: "mock".to_string(),
            })?;
        let child = format!("{}-child", handle.id);
        let lifecycle = crate::vm::instance_snapshot::MachineLifecycleLock::acquire(&child)
            .map_err(|e| StandbyError::SpawnFailed(format!("{e:#}")))?;
        let dir = mvm_core::config::vm_state_dir(&child);
        let laid_out = std::fs::create_dir_all(&dir)
            .and_then(|()| {
                std::fs::write(
                    dir.join(crate::standby_pool::PRELOADED_CHILD_RESERVATION_FILE),
                    &handle.id,
                )
            })
            .and_then(|()| std::fs::write(dir.join("fc.pid"), pid.to_string()));
        laid_out.map_err(|e| StandbyError::SpawnFailed(format!("mock preload: {e}")))?;
        handle.preloaded_child_vm_name = Some(child);
        handle.pid = pid;
        Ok(lifecycle)
    }

    /// Test builder: make every `stop` return an error.
    /// Test builder: run `hook` as each standby is spawned, before it exists.
    pub fn with_standby_spawn_hook(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.standby_spawn_hook = Some(SpawnHook(std::sync::Arc::new(hook)));
        self
    }

    /// Test helper: standby spawns attempted, whether or not they were kept.
    pub fn standby_spawns(&self) -> usize {
        self.standby_spawns
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn with_failing_stop(mut self) -> Self {
        self.fail_stop = true;
        self
    }

    /// Test builder: a guest whose agent cannot answer the stop-time flush.
    pub fn with_unflushable_guest(mut self) -> Self {
        self.unflushable_guest = true;
        self
    }

    /// Stop the instance `expected` names the way a runner does: a guest that
    /// cannot flush refuses a stop that requires its acknowledgement.
    #[cfg(feature = "test-support")]
    pub(crate) fn stop_instance(
        &self,
        expected: &mvm_core::protocol::hvf_control::HvfInstance,
        flush: crate::workload_runner::GuestFlush,
    ) -> Result<()> {
        let id = VmId(expected.vm_id.clone());
        match flush {
            crate::workload_runner::GuestFlush::Required => VmBackend::stop(self, &id),
            crate::workload_runner::GuestFlush::BestEffort
            | crate::workload_runner::GuestFlush::Skip => self.stop_recorded(&id, None),
        }
    }

    /// Test builder: make every `spawn_standby` return a `SpawnFailed` error
    /// (requires [`with_standby`](Self::with_standby) — otherwise
    /// `spawn_standby` already fails closed with `Unsupported`).
    pub fn with_failing_spawn_standby(mut self) -> Self {
        self.fail_spawn_standby = true;
        self
    }

    /// Test builder: report that another claimant won the selected standby.
    pub fn with_lost_standby_reservation(mut self) -> Self {
        self.lose_standby_reservation = true;
        self
    }

    /// Test builder: report an unconfirmed stop after the warm child may exist.
    pub fn with_uncertain_standby_stop(mut self) -> Self {
        self.uncertain_standby_stop = true;
        self
    }

    /// Test builder: accept launch-scoped verified release evidence.
    pub fn with_verified_release_runtime(mut self) -> Self {
        self.accept_verified_release = true;
        self
    }

    pub(crate) fn accepts_verified_release(&self) -> bool {
        self.accept_verified_release
    }

    /// Test builder: make every `apply_grants` return an error.
    ///
    /// Without it the mock answers `apply_grants` the way a host with no
    /// resource-control mechanism does — every dimension `Declared` — which is
    /// a successful answer. This knob is the other case: the backend was asked
    /// to bound the VM and could not say whether it did.
    pub fn with_failing_apply_grants(mut self) -> Self {
        self.fail_apply_grants = true;
        self
    }

    /// Test builder: fail `start` while the failure keeps a child that may
    /// still run. The caller reaps it with
    /// [`crate::backend::reap_uncertain_native_start_failure_for_test`].
    #[cfg(unix)]
    pub fn with_uncertain_native_start(mut self) -> Self {
        self.uncertain_native_start = true;
        self
    }

    /// Test builder: require the signed bridge plan before backend start.
    pub fn with_required_bridge_plan(mut self) -> Self {
        self.require_bridge_plan = true;
        self
    }

    /// Test-only counterpart of the runner-backed spawn-and-capture path.
    ///
    /// The mock has no VMM process, but pool bookkeeping still needs the same
    /// captured checkpoint that a real runner returns so audit and claim tests
    /// exercise the production contract rather than a bare, unclaimable handle.
    pub(crate) fn spawn_standby_captured(
        &self,
        ctx: &crate::workload_runner::SpawnContext<'_>,
        spec: &StandbySpec,
    ) -> std::result::Result<StandbyHandle, StandbyError> {
        self.standby_spawns
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(SpawnHook(hook)) = &self.standby_spawn_hook {
            hook();
        }
        let mut handle = self.spawn_standby(spec)?;
        let rootfs = spec.image_path.as_deref().ok_or_else(|| {
            StandbyError::SpawnFailed(
                "mock standby capture requires a launch rootfs image".to_string(),
            )
        })?;
        let checkpoint_id = CheckpointId::new(format!("standby-parent-{}", spec.id));
        capture_fs_quick(
            ctx.checkpoints,
            CaptureFsQuickParams {
                id: checkpoint_id.clone(),
                vm_name: spec.id.clone(),
                rootfs: rootfs.into(),
                supervisor_config_digest: String::new(),
                runtime_overlay_version: None,
                tag: None,
                created_unix: mvm_core::time::now_unix_secs(),
                quiesced: true,
                grants: None,
                key_domain: mvm_core::checkpoint::CheckpointKeyDomain::host(),
            },
        )
        .map_err(|e| StandbyError::SpawnFailed(format!("capture mock standby parent: {e}")))?;
        handle.parent_checkpoint = Some(checkpoint_id.to_string());
        Ok(handle)
    }

    /// Test helper: count VMs currently recorded.
    pub fn count(&self) -> usize {
        self.state.lock().map(|s| s.len()).unwrap_or(0)
    }

    /// Host-side per-VM directory for a mock VM. Lives under
    /// `<mvm_home>/mock-vms/<name>/` so it never collides with
    /// the real per-VM `<mvm_home>/vms/<name>` workspace that
    /// `resolve_running_vm_dir` expects for real Firecracker VMs.
    /// `pause.rs` and `resume.rs` read the snapshot directory through
    /// here when `--hypervisor mock` is set.
    pub fn vm_dir(name: &str) -> std::path::PathBuf {
        mvm_core::config::mock_vms_dir().join(name)
    }
}

impl VmBackend for MockBackend {
    fn name(&self) -> &str {
        "mock"
    }

    fn kind(&self) -> BackendKind {
        BackendKind::Mock
    }

    fn capabilities(&self) -> VmCapabilities {
        VmCapabilities {
            pause_resume: true,
            snapshots: true,
            snapshot_capability: SnapshotCapability::LiveMemory,
            standby_pool: self.supports_standby,
            vsock: false,
            tap_networking: false,
            balloon: false,
            fs_quick_checkpoint: false,
            ..VmCapabilities::default()
        }
    }

    fn start_in_mode(&self, config: &VmStartConfig, _mode: StartMode) -> Result<VmId> {
        #[cfg(unix)]
        if self.uncertain_native_start {
            return Err(crate::backend::uncertain_native_start_failure_for_test());
        }
        if self.require_bridge_plan {
            let persisted = std::fs::read_to_string(
                mvm_core::config::vm_state_dir(&config.name).join("plan.json"),
            )
            .context("bridge plan must be stashed before mock start")?;
            anyhow::ensure!(
                config.plan_json.as_deref() == Some(persisted.as_str()),
                "bridge plan differs from the admitted start config"
            );
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("mock backend state mutex poisoned"))?;
        if state.contains_key(&config.name) {
            bail!("mock: VM '{}' already running", config.name);
        }
        // Create a host-side per-VM directory so the verbs that probe
        // `<vm_dir>/...` paths (pause/resume's snapshot dir; future
        // fs/proc/volume work) find something real. Best-effort — a
        // failure here doesn't abort start because not every consumer
        // needs the directory.
        let vm_dir = Self::vm_dir(&config.name);
        let _ = std::fs::create_dir_all(&vm_dir);
        // Spawn the mock vsock guest-agent on
        // `<vm_dir>/runtime/v.sock`. Failure to start the agent is
        // *not* fatal — the audit-emit tests that don't touch
        // fs/proc still want the VM to come up. The fs/proc tests
        // will see a clearer "connect failed" error than they
        // would from a missing agent.
        match MockGuestAgent::start(&vm_dir, None) {
            Ok(agent) => {
                if let Ok(mut agents) = self.agents.lock() {
                    agents.insert(config.name.clone(), agent);
                }
            }
            Err(e) => {
                tracing::warn!(
                    "mock: failed to start MockGuestAgent for '{}': {e}",
                    config.name
                );
            }
        }
        state.insert(
            config.name.clone(),
            MockVm {
                name: config.name.clone(),
                generation: uuid::Uuid::new_v4(),
                cpus: config.cpus,
                memory_mib: config.memory_mib,
                profile: config.profile.clone(),
                flake_ref: Some(config.flake_ref.clone()),
                revision: Some(config.revision_hash.clone()),
                paused: false,
            },
        );
        Ok(VmId(config.name.clone()))
    }

    fn apply_grants(
        &self,
        id: &VmId,
        _grants: &mvm_contract::grants::Grants,
    ) -> Result<mvm_contract::protocol::resource_controls::EnforcedGrants> {
        if self.fail_apply_grants {
            bail!(
                "mock: forced apply_grants failure (test knob) for '{}'",
                id.0
            );
        }
        Ok(mvm_contract::protocol::resource_controls::EnforcedGrants::all_declared())
    }

    fn wait(&self, _id: &VmId) -> Result<VmExitStatus> {
        // Mock VMs run forever and never exit. Wait would block
        // indefinitely; bailing matches the behavior of other
        // backends that don't support wait.
        bail!("mock: wait is not supported (mock VMs do not exit)")
    }

    fn supports_standby_pool(&self) -> bool {
        self.supports_standby
    }

    fn spawn_standby(
        &self,
        spec: &StandbySpec,
    ) -> std::result::Result<StandbyHandle, StandbyError> {
        if !self.supports_standby {
            return Err(StandbyError::Unsupported {
                backend: "mock".to_string(),
            });
        }
        if self.fail_spawn_standby {
            return Err(StandbyError::SpawnFailed(
                "injected spawn failure (mock test knob)".to_string(),
            ));
        }
        // Echo the spec's compat fields into a handle — no live process backs
        // it, so the pool's later idle/compat bookkeeping (recorded by the
        // caller, not here) sees exactly what it asked to spawn.
        Ok(StandbyHandle {
            id: spec.id.clone(),
            template_id: spec.template_id.clone(),
            control_socket: spec.control_socket.clone(),
            pid: std::process::id(),
            kernel_sha256: spec.kernel_sha256.clone(),
            vcpus: spec.vcpus,
            mem_mib: spec.mem_mib,
            binding_nonce: spec.binding_nonce.clone(),
            spawned_unix_secs: 1,
            state: StandbyState::Idle,
            image_sha256: spec.image_sha256.clone(),
            root_strategy: spec.root_strategy,
            vsock_egress: spec.vsock_egress,
            parent_checkpoint: None,
            preloaded_child_vm_name: None,
        })
    }

    fn claim_standby(
        &self,
        handle: &StandbyHandle,
        _claim: &StandbyClaim,
    ) -> std::result::Result<VmId, StandbyError> {
        if !self.supports_standby {
            return Err(StandbyError::Unsupported {
                backend: "mock".to_string(),
            });
        }
        if self.lose_standby_reservation {
            return Err(StandbyError::ReservationLost);
        }
        // A claimed standby becomes a running VM; record it under the
        // standby id so `count()` / `stop` behave like a normal boot.
        let mut state = self
            .state
            .lock()
            .map_err(|_| StandbyError::ClaimFailed("mock state mutex poisoned".to_string()))?;
        state.insert(
            handle.id.clone(),
            MockVm {
                name: handle.id.clone(),
                generation: uuid::Uuid::new_v4(),
                cpus: u32::from(handle.vcpus),
                memory_mib: handle.mem_mib,
                profile: None,
                flake_ref: None,
                revision: None,
                paused: false,
            },
        );
        if self.uncertain_standby_stop {
            return Err(StandbyError::StopUnconfirmed(
                "injected mock warm child stop uncertainty".into(),
            ));
        }
        Ok(VmId(
            handle
                .preloaded_child_vm_name
                .clone()
                .unwrap_or_else(|| handle.id.clone()),
        ))
    }

    fn stop(&self, id: &VmId) -> Result<()> {
        if self.unflushable_guest {
            bail!("mock guest did not acknowledge the stop-time filesystem flush");
        }
        self.stop_recorded(id, None)
    }

    fn abort_start(&self, id: &VmId) -> Result<()> {
        self.stop_recorded(id, None)
    }

    fn stop_all(&self) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("mock backend state mutex poisoned"))?;
        let names: Vec<String> = state.keys().cloned().collect();
        state.clear();
        if let Ok(mut agents) = self.agents.lock() {
            for (_, agent) in agents.drain() {
                agent.stop();
            }
        }
        for name in names {
            let vm_dir = Self::vm_dir(&name);
            if vm_dir.exists() {
                let _ = std::fs::remove_dir_all(&vm_dir);
            }
        }
        Ok(())
    }

    fn pause(&self, id: &VmId) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("mock backend state mutex poisoned"))?;
        match state.get_mut(&id.0) {
            Some(vm) => {
                vm.paused = true;
                Ok(())
            }
            None => bail!("mock: VM '{}' is not running", id.0),
        }
    }

    fn resume(&self, id: &VmId) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("mock backend state mutex poisoned"))?;
        match state.get_mut(&id.0) {
            Some(vm) => {
                vm.paused = false;
                Ok(())
            }
            None => bail!("mock: VM '{}' is not running", id.0),
        }
    }

    fn status(&self, id: &VmId) -> Result<VmStatus> {
        let state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("mock backend state mutex poisoned"))?;
        match state.get(&id.0) {
            Some(vm) if vm.paused => Ok(VmStatus::Paused),
            Some(_) => Ok(VmStatus::Running),
            None => Ok(VmStatus::Stopped),
        }
    }

    fn list(&self) -> Result<Vec<VmInfo>> {
        let state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("mock backend state mutex poisoned"))?;
        Ok(state
            .values()
            .map(|vm| VmInfo {
                id: VmId(vm.name.clone()),
                name: vm.name.clone(),
                status: if vm.paused {
                    VmStatus::Paused
                } else {
                    VmStatus::Running
                },
                guest_ip: None,
                cpus: vm.cpus,
                memory_mib: vm.memory_mib,
                profile: vm.profile.clone(),
                revision: vm.revision.clone(),
                flake_ref: vm.flake_ref.clone(),
                ports: Vec::new(),
            })
            .collect())
    }

    fn logs(&self, id: &VmId, _lines: u32, _hypervisor: bool) -> Result<String> {
        let state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("mock backend state mutex poisoned"))?;
        if state.contains_key(&id.0) {
            Ok(format!("[mock] no logs for '{}' (mock backend)", id.0))
        } else {
            bail!("mock: VM '{}' is not running", id.0)
        }
    }

    fn is_available(&self) -> Result<bool> {
        Ok(true)
    }

    fn install(&self) -> Result<()> {
        Ok(())
    }

    fn network_info(&self, _id: &VmId) -> Result<VmNetworkInfo> {
        bail!("mock backend does not provide network info")
    }

    fn guest_channel_info(&self, _id: &VmId) -> Result<GuestChannelInfo> {
        bail!("mock backend does not provide guest channel info")
    }

    fn security_profile(&self) -> BackendSecurityProfile {
        // The mock satisfies none of the seven security claims because
        // it doesn't run a guest at all. Operators selecting it via
        // `--hypervisor mock` get a loud Tier-3 banner so they
        // can't accidentally land production traffic on it. The canonical
        // table entry lives in mvm-contract, shared with the driver-level
        // mock so the two test doubles cannot drift apart.
        BackendSecurityProfile::for_kind(BackendKind::Mock).clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mvm_core::vm_backend::{ClaimStatus, VmStartConfig};

    fn cfg(name: &str) -> VmStartConfig {
        VmStartConfig {
            name: name.to_string(),
            template_id: None,
            kernel_path: None,
            kernel_read_sha256: None,
            initrd_path: None,
            initrd_sha256: None,
            rootfs_path: "/tmp/stub.ext4".to_string(),
            verity_path: None,
            roothash: None,
            runtime_overlay_path: None,
            runtime_overlay_verity_path: None,
            runtime_overlay_roothash: None,
            runtime_overlay_version: None,
            runtime_release_proof: None,
            legacy_bundle_runtime: None,
            legacy_portable_runtime: None,
            source_runtime_archive_sha256: None,
            unsigned_runtime_development: false,
            bundle_boot_assets: None,
            canonical_kernel: None,
            revision_hash: "abc".to_string(),
            flake_ref: ".".to_string(),
            profile: Some("default".to_string()),
            cpus: 2,
            cpu_grant: None,
            allowed_cpus: None,
            memory_mib: 512,
            mem_initial_mib: None,
            volumes: Vec::new(),
            extensions: Vec::new(),
            extension_plan_id: None,
            service_proxies: Vec::new(),
            config_files: Vec::new(),
            secret_files: Vec::new(),
            ports: Vec::new(),
            runner_dir: None,
            tenant_id: None,
            plan_json: None,
            audit_context: None,
            mailbox_conversation: None,
            caller_registration: None,
            warm_pool_size: 0,
            network_policy: Default::default(),
            dev_console: false,
            gpu: false,
            gpu_device: None,
            admission_durability: None,
        }
    }

    #[test]
    fn start_records_vm_and_returns_id() {
        let _env = mvm_core::util::test_env::TestEnv::new();
        let b = MockBackend::new();
        let id = b.start(&cfg("vm-a")).unwrap();
        assert_eq!(id.0, "vm-a");
        assert_eq!(b.count(), 1);
    }

    #[test]
    fn double_start_fails() {
        let _env = mvm_core::util::test_env::TestEnv::new();
        let b = MockBackend::new();
        b.start(&cfg("vm-a")).unwrap();
        let err = b.start(&cfg("vm-a")).unwrap_err();
        assert!(err.to_string().contains("already running"));
    }

    #[test]
    fn stop_removes_from_registry() {
        let _env = mvm_core::util::test_env::TestEnv::new();
        let b = MockBackend::new();
        b.start(&cfg("vm-a")).unwrap();
        b.stop(&VmId("vm-a".to_string())).unwrap();
        assert_eq!(b.count(), 0);
    }

    #[test]
    fn pause_resume_round_trip() {
        let _env = mvm_core::util::test_env::TestEnv::new();
        let b = MockBackend::new();
        b.start(&cfg("vm-a")).unwrap();
        let id = VmId("vm-a".to_string());
        assert_eq!(b.status(&id).unwrap(), VmStatus::Running);
        b.pause(&id).unwrap();
        assert_eq!(b.status(&id).unwrap(), VmStatus::Paused);
        b.resume(&id).unwrap();
        assert_eq!(b.status(&id).unwrap(), VmStatus::Running);
    }

    #[test]
    fn list_returns_recorded_vms() {
        let _env = mvm_core::util::test_env::TestEnv::new();
        let b = MockBackend::new();
        b.start(&cfg("vm-a")).unwrap();
        b.start(&cfg("vm-b")).unwrap();
        let listed = b.list().unwrap();
        assert_eq!(listed.len(), 2);
    }

    #[test]
    fn status_of_unknown_vm_is_stopped() {
        let b = MockBackend::new();
        let status = b.status(&VmId("nonexistent".to_string())).unwrap();
        assert_eq!(status, VmStatus::Stopped);
    }

    #[test]
    fn capabilities_advertises_pause_resume_and_snapshots() {
        let b = MockBackend::new();
        let caps = b.capabilities();
        assert!(caps.pause_resume);
        assert!(caps.snapshots);
        // No vsock / tap-networking — mock has no guest channel.
        assert!(!caps.vsock);
        assert!(!caps.tap_networking);
    }

    #[test]
    fn security_profile_is_tier_3_test_only() {
        let b = MockBackend::new();
        let profile = b.security_profile();
        assert_eq!(profile.tier, "Tier 3 (test-only)");
        assert!(
            profile
                .claims
                .iter()
                .all(|c| matches!(c, ClaimStatus::DoesNotHold)),
            "mock backend must not claim any ADR-001 guarantees"
        );
    }

    #[test]
    fn stop_all_clears_the_registry() {
        let _env = mvm_core::util::test_env::TestEnv::new();
        let b = MockBackend::new();
        b.start(&cfg("vm-a")).unwrap();
        b.start(&cfg("vm-b")).unwrap();
        b.start(&cfg("vm-c")).unwrap();
        b.stop_all().unwrap();
        assert_eq!(b.count(), 0);
    }

    #[test]
    fn shared_state_across_clones() {
        let _env = mvm_core::util::test_env::TestEnv::new();
        // The `Arc` lets `AnyBackend::Mock(MockBackend)` clone the
        // outer wrapper without losing track of in-flight VMs.
        let b1 = MockBackend::new();
        let b2 = b1.clone();
        b1.start(&cfg("vm-a")).unwrap();
        assert_eq!(b2.count(), 1, "cloned mock must see vm-a started via b1");
    }

    fn sample_standby_spec() -> StandbySpec {
        StandbySpec {
            id: "standby-a".into(),
            template_id: None,
            kernel_path: "/img/kernel".into(),
            kernel_sha256: "a".repeat(64),
            vcpus: 2,
            mem_mib: 512,
            signing_key_path: "/keys/host-signer.ed25519".into(),
            signer_id: "host:test".into(),
            binding_nonce: "b".repeat(64),
            control_socket: "/tmp/does-not-exist.sock".into(),
            vm_state_dir: "/tmp/does-not-exist".into(),
            image_path: None,
            image_sha256: None,
            root_strategy: Default::default(),
            vsock_egress: false,
        }
    }

    #[test]
    fn spawn_standby_fails_closed_without_standby_support() {
        let b = MockBackend::new();
        let err = b.spawn_standby(&sample_standby_spec()).unwrap_err();
        assert!(matches!(err, StandbyError::Unsupported { .. }));
    }

    #[test]
    fn spawn_standby_echoes_spec_into_the_handle_when_enabled() {
        let b = MockBackend::new().with_standby();
        let spec = sample_standby_spec();
        let handle = b.spawn_standby(&spec).unwrap();
        assert_eq!(handle.id, spec.id);
        assert_eq!(handle.kernel_sha256, spec.kernel_sha256);
        assert_eq!(handle.vcpus, spec.vcpus);
        assert_eq!(handle.mem_mib, spec.mem_mib);
        assert_eq!(
            handle.parent_checkpoint, None,
            "a bare spawn (no capture) carries no checkpoint yet"
        );
    }

    #[test]
    fn spawn_standby_honors_the_failing_test_knob() {
        let b = MockBackend::new()
            .with_standby()
            .with_failing_spawn_standby();
        let err = b.spawn_standby(&sample_standby_spec()).unwrap_err();
        assert!(matches!(err, StandbyError::SpawnFailed(_)));
    }

    #[test]
    fn apply_grants_reports_declared_unless_told_to_fail() {
        let grants = mvm_contract::grants::Grants::default();
        let id = VmId("vm-grants".into());
        assert_eq!(
            MockBackend::new().apply_grants(&id, &grants).unwrap(),
            mvm_contract::protocol::resource_controls::EnforcedGrants::all_declared()
        );
        let err = MockBackend::new()
            .with_failing_apply_grants()
            .apply_grants(&id, &grants)
            .unwrap_err();
        assert!(err.to_string().contains("apply_grants"), "{err:#}");
    }
}

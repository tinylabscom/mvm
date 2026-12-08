//! What standbys may cost the host, and how long they may sit unclaimed.
//!
//! An unnamed run leaves one standby of the image it booted so the next run of
//! that image starts warm. Those standbys are bounded twice:
//!
//! - **memory** — their guest RAM, summed across every image, stays within the
//!   configured standby budget and within whatever headroom the host budget
//!   leaves after the live machines' admitted charge. The oldest standbys are
//!   released to make room; one that cannot fit is not prepared.
//! - **time** — a standby nobody claims is released after the residency idle
//!   timeout. One process per host stays behind as the watcher that does it,
//!   and exits once there is nothing left to release.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use mvm_core::vm_backend::{StandbyHandle, StandbyState};
pub use mvm_runtime::backend::OwnedWarmClaim;
pub use mvm_runtime::standby_pool::{STANDBY_POOL_TTL, SupervisorStandbyPool};

mod claim;
mod prepared;
pub use claim::{CliWarmClaimOutcome, claim_selected_cli_warm};
pub use prepared::{
    PlanlessWarmParentAnchor, PreparedWarmParent, WarmRefillResult,
    is_warm_parent_ownership_uncertain, standby_compat,
};
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub use prepared::{
    refill_borrowed_for_test, warm_parent_cleanup_uncertain_for_test,
    warm_parent_native_custody_for_test,
};

/// A standby whose paused child a launch reserved before admission. The launch
/// is admitted under the child's name, and `lifecycle` is that child's gate,
/// held from selection through the claim, or through the release when the
/// launch cannot use the child.
pub struct PreloadedReservation {
    /// The reserved standby, as recorded when it was selected.
    pub handle: StandbyHandle,
    /// The preloaded child's lifecycle gate.
    pub lifecycle: mvm_runtime::vm::instance_snapshot::MachineLifecycleLock,
}

/// A GPU channel or device selection is a boot-time shape absent from the
/// standby compatibility key; neither may reuse or replenish a shared parent.
#[must_use]
pub fn gpu_warm_eligible(gpu: bool, gpu_device: Option<u32>) -> bool {
    !gpu && gpu_device.is_none()
}

/// Reserve a compatible standby with a paused child before admission and name
/// the launch after that child, so the plan is admitted under the name of the
/// VM that will run.
///
/// Only a launch with no host shares, disks or GPU request qualifies: nothing
/// derived from its name exists yet, and a GPU shape cannot use a shared parent.
/// What is already known to rule the child out is checked here, so such a launch
/// never takes and then destroys one (see [`preload_known_unservable`]).
/// Everything else is checked again after admission, which releases the
/// reservation when the child cannot serve it.
///
/// # Errors
///
/// If the launch's compatibility key cannot be computed or the pool cannot be
/// read.
pub fn reserve_preloaded_for_launch(
    backend: &mvm_runtime::AnyBackend,
    config: &mut mvm_core::vm_backend::VmStartConfig,
    has_host_volumes: bool,
) -> Result<Option<PreloadedReservation>> {
    if has_host_volumes
        || config.warm_pool_size == 0
        || !gpu_warm_eligible(config.gpu, config.gpu_device)
        || !backend.supports_preloaded_standby()
        || preload_known_unservable(
            config,
            mvm_core::user_config::load(None).default_cpu_millicores,
        )
    {
        return Ok(None);
    }
    let want = standby_compat(config)?;
    let reserved = SupervisorStandbyPool::open()?.reserve_preloaded_compatible(&want)?;
    mvm_core::launch_trace::lap("select.preloaded_standby");
    let Some((handle, lifecycle)) = reserved else {
        return Ok(None);
    };
    config.name = lifecycle.name().to_string();
    Ok(Some(PreloadedReservation { handle, lifecycle }))
}

/// Whether a launch is known before admission to be one a preloaded child
/// cannot serve: a host default CPU share puts a CPU grant on every plan, and a
/// launch that terminates TLS, carries a mailbox, or pins bundle boot assets is
/// never warm-eligible at all. A CPU grant from a flag or a policy layer is
/// known only once admission resolves the plan.
fn preload_known_unservable(
    config: &mvm_core::vm_backend::VmStartConfig,
    host_default_cpu_millicores: Option<u32>,
) -> bool {
    host_default_cpu_millicores.is_some()
        || config.bundle_boot_assets.is_some()
        || mvm_vmm::host::egress_shared::launch_terminates_egress_tls(config)
        || mvm_vmm::host::egress_bridge::mailbox_cmdline_token(config).is_some()
}

/// Whether the child reserved before admission can serve the admitted launch,
/// judged from the signed plan itself: its name must be the child's, and it
/// must grant no CPU share, which only a claim that starts the child's VMM
/// inside a scope can bind. Admission may also have changed the shape the
/// reservation matched — a clamped vCPU count, say — so the key is compared
/// again.
fn preloaded_child_serves(
    handle: &StandbyHandle,
    plan: &mvm_core::plan::ExecutionPlan,
    want: &mvm_core::vm_backend::StandbyCompat,
) -> bool {
    plan.grants
        .as_ref()
        .is_none_or(|grants| grants.cpu.is_none())
        && handle.is_compatible(want)
        && handle.preloaded_child_vm_name.as_deref() == Some(plan.image.name.as_str())
}

/// Spend an admitted launch on a warm standby: the child it reserved before
/// admission when that child can serve it, otherwise an ordinary standby.
/// `Ok(None)` means no standby is ready.
///
/// A child that cannot serve the launch is left exactly as it was for the
/// next launch, and this one forks an ordinary standby under a fresh name.
/// Only when none is ready is the reserved standby released, because the cold
/// boot needs the admitted name the child holds.
///
/// # Errors
///
/// If the pool cannot be read or the reservation cannot be released.
pub fn claim_for_admitted_launch(
    admission: &std::cell::RefCell<Option<crate::admission::CliAdmission>>,
    backend: &mvm_runtime::AnyBackend,
    pool: &SupervisorStandbyPool,
    want: &mvm_core::vm_backend::StandbyCompat,
    preloaded: Option<&PreloadedReservation>,
) -> Result<Option<CliWarmClaimOutcome>> {
    if let Some(reserved) = preloaded {
        let serves = admission
            .borrow()
            .as_ref()
            .is_some_and(|owner| preloaded_child_serves(&reserved.handle, owner.plan(), want));
        if serves {
            return Ok(Some(
                match claim_selected_cli_warm(
                    admission,
                    backend,
                    pool,
                    &reserved.handle,
                    Some(&reserved.lifecycle),
                ) {
                    CliWarmClaimOutcome::ReservationLost => {
                        CliWarmClaimOutcome::PreloadedChildUnusable
                    }
                    other => other,
                },
            ));
        }
    }
    let Some(handle) = pool.select_idle_compatible(want)? else {
        if let Some(reserved) = preloaded {
            pool.release_reserved_preload(&reserved.handle, &reserved.lifecycle)?;
        }
        return Ok(None);
    };
    Ok(Some(claim_selected_cli_warm(
        admission, backend, pool, &handle, None,
    )))
}

/// How often the idle watcher looks at the pool.
const WATCH_TICK: Duration = Duration::from_secs(5);

/// The lock the one idle watcher per host holds, beside the pool.
const WATCH_LOCK: &str = "idle-watch";

/// The memory standbys may hold: the standby budget, and the host budget when
/// one is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StandbyBudget {
    /// Guest RAM, in MiB, idle standbys may hold in total.
    pub standby_mib: u64,
    /// The host-wide headroom for guest RAM, if the operator set one.
    pub host_mib: Option<u64>,
}

/// Release standbys idle past `idle_timeout`, then make room for `needed_mib`
/// more by releasing the oldest. Returns whether the new standby fits; when it
/// does not, nothing is released for it.
///
/// # Errors
///
/// If the pool cannot be read or a released standby cannot be removed.
pub fn make_room(budget: StandbyBudget, needed_mib: u64, idle_timeout: Duration) -> Result<bool> {
    let pool = SupervisorStandbyPool::open()?;
    release_idle(&pool, idle_timeout);
    let host = budget.host_mib.map(|budget_mib| HostRoom {
        budget_mib,
        committed_mib: mvm_hostd::admission_budget::committed().memory_mib,
    });
    let Some(keep_mib) = standby_room(budget.standby_mib, host, needed_mib) else {
        return Ok(false);
    };
    let released = pool.evict_to_total_memory(keep_mib)?;
    if !released.is_empty() {
        tracing::info!(
            count = released.len(),
            "released older standbys to make room"
        );
    }
    Ok(true)
}

/// Stay behind and release idle standbys on time, unless another process
/// already is. Returns once no live standby is left to release.
///
/// Also the backstop for a pool whose home is deleted out from under it — a
/// test harness's temporary home, say: the standbys' processes would otherwise
/// outlive every record of them, so the watcher stops the ones it last saw.
pub fn watch_idle(idle_timeout: Duration) {
    match SupervisorStandbyPool::open() {
        Ok(pool) => watch_idle_in(&pool, idle_timeout, WATCH_TICK, |_| {}),
        Err(error) => tracing::debug!(%error, "cannot open the standby pool to watch it"),
    }
}

/// Release everything this host keeps for launches that have not happened
/// yet: every unclaimed standby and every idle Firecracker process.
///
/// Each standby VM goes through the teardown a machine gets
/// ([`crate::LocalBackend::stop_machine_in_lifecycle`]); one with nothing
/// running is left with no state, the way that teardown ends. A preloaded
/// child goes through the teardown expiry and eviction give it
/// ([`SupervisorStandbyPool::release_preloaded_child`]). What a
/// launch owns is left alone: a claimed standby, one whose preloaded child a
/// claim holds, and an idle process a refill is still starting. Records go
/// before their VMs, so a failed teardown leaves a standby VM with no record
/// for the next `machine stop --all` to stop.
///
/// # Errors
///
/// If the pool cannot be read, a standby VM could not be released, or an idle
/// entry was kept because its live process is not the one its identity record
/// confirms or did not stop; everything else is still released.
pub fn drain(client: &crate::LocalBackend) -> Result<DrainReport> {
    let mut report = DrainReport::default();
    let pool = SupervisorStandbyPool::open()?;
    for taken in pool.take_unclaimed()? {
        let id = &taken.handle.id;
        if let Err(error) = crate::lifecycle::MachineLifecycleLock::acquire(id)
            .and_then(|gate| release_standby_vm(client, &gate))
        {
            report.failed.push(format!(
                "standby {id}: {error:#}; run `mvmctl machine stop --all` again"
            ));
        }
        if let Some(child) = &taken.child_gate
            && !pool.release_preloaded_child(child)
        {
            report.failed.push(format!(
                "preloaded child {} not released (something its fc.pid does not name still \
                 answers on its socket, or its Firecracker did not stop): {}",
                child.name(),
                mvm_runtime::vm::reconcile::unnamed_vmm_advice(&mvm_core::config::vm_state_dir(
                    child.name()
                ))
            ));
            report.kept_vms.push(child.name().to_string());
        }
    }
    for kept in mvm_vmm::fc::idle_pool::drain() {
        report.failed.push(format!(
            "idle Firecracker entry {0} kept: a live process may still be its Firecracker, \
             and its fc.pid may name another process. Find what listens on {1} with \
             `ss -xlp | grep {1}` or `lsof {1}`; a Firecracker also shows it as --api-sock in \
             `ps -o pid,args -C firecracker`. Stop that process. The entry is retired only once \
             no process serves {1} and the pid in {0}/fc.pid is no longer a live process; then \
             run the same mvmctl command again. Remove {0} by hand only as a last resort, and \
             never while a Firecracker serves {1}: its reaper will not stop it then",
            kept.dir.display(),
            kept.api_socket.display()
        ));
    }
    Ok(report)
}

/// What a [`drain`] could not release, each with what to do about it. The
/// VMs it kept are named so a caller that stops every VM next leaves them.
#[derive(Debug, Default)]
pub struct DrainReport {
    pub kept_vms: Vec<String>,
    failed: Vec<String>,
}

impl DrainReport {
    /// `Ok` when everything was released, else this report as the error.
    pub fn into_result(self) -> Result<()> {
        if self.failed.is_empty() {
            Ok(())
        } else {
            Err(self.into())
        }
    }
}

impl std::fmt::Display for DrainReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "could not release standby VM(s): {}",
            self.failed.join("; ")
        )
    }
}

impl std::error::Error for DrainReport {}

/// Whether [`drain`] would find anything: an unclaimed standby or an entry in
/// the Firecracker idle pool.
#[must_use]
pub fn has_anything_to_drain() -> bool {
    !unclaimed_standby_vms().is_empty()
        || std::fs::read_dir(mvm_core::config::fc_idle_pool_dir())
            .is_ok_and(|mut entries| entries.next().is_some())
}

/// The VM names unclaimed standbys hold, parents and preloaded children: what
/// [`drain`] would release. Empty when the pool cannot be read.
#[must_use]
pub fn unclaimed_standby_vms() -> Vec<String> {
    SupervisorStandbyPool::open()
        .and_then(|pool| pool.list())
        .unwrap_or_default()
        .into_iter()
        .filter(|h| matches!(h.state, StandbyState::Idle | StandbyState::Parked))
        .flat_map(|h| std::iter::once(h.id).chain(h.preloaded_child_vm_name))
        .collect()
}

/// Stop the standby VM `lifecycle` names, then remove what it left. A saved-state
/// standby has no VM to stop; its state goes as a stopped machine's does, and
/// the stop's error matters only while something still runs out of it.
fn release_standby_vm(
    client: &crate::LocalBackend,
    lifecycle: &crate::lifecycle::MachineLifecycleLock,
) -> Result<()> {
    let id = crate::dto::MachineId(lifecycle.name().to_string());
    let stopped = client.stop_machine_in_lifecycle(&id, lifecycle, None);
    if lifecycle.reap_unowned_state()? {
        return Ok(());
    }
    stopped.map_err(|error| anyhow::anyhow!(error))
}

/// What the host budget leaves for standbys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostRoom {
    budget_mib: u64,
    committed_mib: u64,
}

/// How much guest memory the standbys already held may keep so that
/// `needed_mib` more fits, or `None` when it cannot fit at all.
///
/// The bound is the smaller of the standby budget and the host budget's
/// headroom after the live machines' admitted charge. Standbys carry no
/// admitted charge of their own, so they are bounded here rather than counted
/// by admission.
fn standby_room(standby_budget_mib: u64, host: Option<HostRoom>, needed_mib: u64) -> Option<u64> {
    let bound = match host {
        Some(room) => standby_budget_mib.min(room.budget_mib.saturating_sub(room.committed_mib)),
        None => standby_budget_mib,
    };
    bound.checked_sub(needed_mib)
}

/// Release every standby that has sat unclaimed past the idle timeout.
fn release_idle(pool: &SupervisorStandbyPool, idle_timeout: Duration) {
    match pool.reap_stale(idle_timeout, mvm_core::time::now_unix_secs()) {
        Ok(released) if !released.is_empty() => {
            tracing::info!(count = released.len(), "released idle standbys");
        }
        Ok(_) => {}
        Err(error) => tracing::debug!(%error, "releasing idle standbys failed"),
    }
}

/// Standbys holding a live process, by id, with that process's pid.
fn live_standbys(pool: &SupervisorStandbyPool) -> BTreeMap<String, u32> {
    pool.list()
        .unwrap_or_default()
        .into_iter()
        .filter(|h| {
            matches!(h.state, StandbyState::Idle | StandbyState::Parked)
                && !h.is_saved_state()
                && SupervisorStandbyPool::is_live_or_saved(h)
        })
        .map(|h| (h.id, h.pid))
        .collect()
}

fn watch_idle_in(
    pool: &SupervisorStandbyPool,
    idle_timeout: Duration,
    tick: Duration,
    mut observed: impl FnMut(&BTreeMap<String, u32>),
) {
    let lock_path = pool.root().join(WATCH_LOCK);
    loop {
        let Ok(Some(guard)) = mvm_core::atomic_io::FileLock::try_acquire(&lock_path) else {
            return;
        };
        let mut seen = live_standbys(pool);
        observed(&seen);
        while !seen.is_empty() {
            std::thread::sleep(tick);
            if !pool_root_exists(pool.root()) {
                stop_orphaned(&seen);
                return;
            }
            release_idle(pool, idle_timeout);
            let now = live_standbys(pool);
            reap_exited_children(&seen, &now);
            // The home can also vanish mid-sweep, after the check above; an
            // empty listing then means the standbys seen last tick are
            // orphaned, not released.
            if now.is_empty() && !pool_root_exists(pool.root()) {
                stop_orphaned(&seen);
                return;
            }
            seen = now;
        }
        drop(guard);
        // A refill that recorded its standby while this watcher held the lock
        // gave up watching; look once more after letting go, and take the
        // watch back if one appeared.
        if live_standbys(pool).is_empty() {
            return;
        }
    }
}

/// Collect the exit of every standby supervisor that stopped since the last
/// sweep. A refill is the parent of the supervisors it spawned and never waits
/// on them, so a stopped one would stay a zombie until the refill exits. A pid
/// that is not this process's child, or was already collected, is a no-op.
fn reap_exited_children(before: &BTreeMap<String, u32>, now: &BTreeMap<String, u32>) {
    for (id, pid) in before {
        if now.contains_key(id) {
            continue;
        }
        mvm_runtime::standby_pool::reap_standby_child(*pid);
    }
}

fn pool_root_exists(root: &Path) -> bool {
    root.is_dir()
}

/// The standby pool's occupancy, for `mvmctl pool status` and SDK callers.
#[derive(Debug, serde::Serialize)]
pub struct PoolStatus {
    /// Standbys ready to be claimed.
    pub idle: usize,
    /// Standbys serving a launch.
    pub claimed: usize,
    /// Aged out of the warm set but kept as a claimable saved-state snapshot.
    pub parked: usize,
    /// Recorded standbys whose process is gone and that hold no saved state.
    pub dead: usize,
    /// Every recorded standby, live or not.
    pub standbys: Vec<PoolStatusEntry>,
}

/// One recorded standby as the pool knows it.
#[derive(Debug, serde::Serialize)]
pub struct PoolStatusEntry {
    /// The standby's id — the name a claiming VM runs under.
    pub id: String,
    /// `idle`, `claimed`, `parked`, or `dead`.
    pub state: &'static str,
    /// The supervisor process; 0 for a saved-state standby.
    pub pid: u32,
    /// The compat key's kernel half: sha256 of the kernel the parent booted.
    pub kernel_sha256: String,
    pub vcpus: u8,
    /// Guest RAM the standby holds, in MiB.
    pub mem_mib: u32,
    /// The image half of the compat key: sha256 of the rootfs the parent
    /// booted. Every standby carries one, since a parent is only ever spawned
    /// for a resolved launch shape; absent marks a record predating that.
    pub image_sha256: Option<String>,
}

/// Read the pool and build its status report.
///
/// # Errors
///
/// If the pool cannot be opened or listed.
pub fn pool_status() -> Result<PoolStatus> {
    let pool = SupervisorStandbyPool::open()?;
    let standbys = pool.list()?;
    Ok(build_pool_status(&standbys))
}

fn build_pool_status(standbys: &[StandbyHandle]) -> PoolStatus {
    let idle = standbys
        .iter()
        .filter(|h| h.state == StandbyState::Idle && SupervisorStandbyPool::is_live_or_saved(h))
        .count();
    let parked = standbys
        .iter()
        .filter(|h| h.state == StandbyState::Parked && SupervisorStandbyPool::is_live_or_saved(h))
        .count();
    let claimed = standbys
        .iter()
        .filter(|h| h.state == StandbyState::Claimed && SupervisorStandbyPool::is_live_or_saved(h))
        .count();
    let dead = standbys
        .iter()
        .filter(|h| !SupervisorStandbyPool::is_live_or_saved(h))
        .count();
    PoolStatus {
        idle,
        claimed,
        parked,
        dead,
        standbys: standbys
            .iter()
            .map(|h| PoolStatusEntry {
                id: h.id.clone(),
                state: if SupervisorStandbyPool::is_live_or_saved(h) {
                    match h.state {
                        StandbyState::Idle => "idle",
                        StandbyState::Claimed => "claimed",
                        StandbyState::Parked => "parked",
                    }
                } else {
                    "dead"
                },
                pid: h.pid,
                kernel_sha256: h.kernel_sha256.clone(),
                vcpus: h.vcpus,
                mem_mib: h.mem_mib,
                image_sha256: h.image_sha256.clone(),
            })
            .collect(),
    }
}

fn stop_orphaned(seen: &BTreeMap<String, u32>) {
    for (id, pid) in seen {
        tracing::info!(standby = %id, pid, "stopping a standby whose pool was removed");
        mvm_runtime::standby_pool::terminate_standby_process(*pid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn idle_handle(id: &str, pid: u32) -> StandbyHandle {
        StandbyHandle {
            id: id.into(),
            template_id: None,
            control_socket: format!("/p/{id}.sock"),
            pid,
            kernel_sha256: "aa".into(),
            vcpus: 2,
            mem_mib: 1024,
            binding_nonce: "ab".repeat(32),
            spawned_unix_secs: 1,
            state: StandbyState::Idle,
            image_sha256: None,
            root_strategy: Default::default(),
            parent_checkpoint: None,
            preloaded_child_vm_name: None,
            vsock_egress: false,
        }
    }

    /// What `machine stop --all` / `rm --all` drain: every unclaimed standby,
    /// with its state dir and the separate `/tmp` socket dir a deep home puts
    /// its sockets in, and every idle-pool entry nobody is adopting. A claimed
    /// standby and its state belong to the launcher consuming it.
    #[test]
    fn drain_leaves_nothing_but_what_a_live_launcher_owns() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("d".repeat(60));
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(&home);
        let pool = SupervisorStandbyPool::open().unwrap();
        let mut claimed = idle_handle("standby-claimed", 0);
        claimed.state = StandbyState::Claimed;
        let mut parked = idle_handle("standby-parked", 0);
        parked.state = StandbyState::Parked;
        for handle in [idle_handle("standby-idle", 0), parked, claimed] {
            pool.record(&handle).unwrap();
            let state_dir = mvm_core::config::vm_state_dir(&handle.id);
            std::fs::create_dir_all(&state_dir).unwrap();
            mvm_core::config::secure_fallback_socket_dir_at(&state_dir).unwrap();
        }
        let idle_entry = mvm_core::config::fc_idle_pool_dir().join("idle-left");
        std::fs::create_dir_all(&idle_entry).unwrap();
        std::fs::File::open(&idle_entry)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        let socket_dir =
            |id: &str| mvm_core::config::vm_socket_dir_at(&mvm_core::config::vm_state_dir(id));
        assert_ne!(
            socket_dir("standby-idle"),
            mvm_core::config::vm_state_dir("standby-idle")
        );

        let drained =
            drain(&crate::LocalBackend::with_hypervisor("mock")).and_then(DrainReport::into_result);

        let left: Vec<_> = pool.list().unwrap().into_iter().map(|h| h.id).collect();
        let leaked: Vec<_> = ["standby-idle", "standby-parked"]
            .into_iter()
            .filter(|id| mvm_core::config::vm_state_dir(id).exists() || socket_dir(id).exists())
            .collect();
        let claimed_kept = mvm_core::config::vm_state_dir("standby-claimed").is_dir();
        for id in ["standby-idle", "standby-parked", "standby-claimed"] {
            let _ = std::fs::remove_dir_all(socket_dir(id));
        }
        assert!(drained.is_ok(), "{drained:?}");
        assert_eq!(left, ["standby-claimed"]);
        assert!(leaked.is_empty(), "left behind: {leaked:?}");
        assert!(claimed_kept, "a claimed standby's state is its launcher's");
        assert_eq!(
            std::fs::read_dir(mvm_core::config::fc_idle_pool_dir())
                .unwrap()
                .count(),
            0
        );
    }

    /// A drain releases a standby with a preloaded child, the child's state
    /// dir included, and keeps an idle entry whose pid marker names a live
    /// process its identity record does not confirm: that process is not
    /// signalled, its entry keeps its files, and the drain reports it.
    #[test]
    fn drain_releases_a_preloaded_child_and_reports_an_unconfirmed_idle_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path());
        let mut parent = idle_handle("standby-pre", 0);
        parent.preloaded_child_vm_name = Some("standby-pre-child".into());
        SupervisorStandbyPool::open()
            .unwrap()
            .record(&parent)
            .unwrap();
        let child_state = mvm_core::config::vm_state_dir("standby-pre-child");
        std::fs::create_dir_all(&child_state).unwrap();
        std::fs::write(child_state.join("mem.snap"), b"plaintext").unwrap();
        let mut live = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn a live process");
        let entry = mvm_core::config::fc_idle_pool_dir().join("idle-unconfirmed");
        std::fs::create_dir_all(&entry).unwrap();
        std::fs::write(entry.join("fc.pid"), live.id().to_string()).unwrap();
        std::fs::write(entry.join("fc.identity"), live.id().to_string()).unwrap();
        std::fs::File::open(&entry)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .unwrap();

        let drained =
            drain(&crate::LocalBackend::with_hypervisor("mock")).and_then(DrainReport::into_result);

        let still_running = live.try_wait().unwrap().is_none();
        let _ = live.kill();
        let _ = live.wait();
        let error = format!("{:#}", drained.expect_err("the kept entry is reported"));
        assert!(error.contains("idle-unconfirmed"), "{error}");
        assert!(still_running, "an unconfirmed pid was signalled");
        assert!(
            entry.join("fc.pid").is_file(),
            "the kept entry lost its files"
        );
        assert!(
            SupervisorStandbyPool::open()
                .unwrap()
                .list()
                .unwrap()
                .is_empty()
        );
        assert!(
            !child_state.exists(),
            "the preloaded child's state was left"
        );
    }

    /// A preloaded child whose `fc.pid` is lost while something still answers
    /// on its API socket keeps its state dir, the only trace of that VMM, and
    /// the drain reports it rather than claiming it released the child.
    #[test]
    fn drain_keeps_a_preloaded_child_whose_socket_still_answers() {
        let tmp = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path());
        let mut parent = idle_handle("standby-pre", 0);
        parent.preloaded_child_vm_name = Some("pre-child".into());
        SupervisorStandbyPool::open()
            .unwrap()
            .record(&parent)
            .unwrap();
        let child_state = mvm_core::config::vm_state_dir("pre-child");
        std::fs::create_dir_all(&child_state).unwrap();
        std::fs::write(child_state.join("mem.snap"), b"plaintext").unwrap();
        std::fs::write(
            child_state.join(mvm_runtime::standby_pool::PRELOADED_CHILD_RESERVATION_FILE),
            "standby-pre",
        )
        .unwrap();
        let _still_served =
            std::os::unix::net::UnixListener::bind(child_state.join("fc.socket")).unwrap();

        let drained =
            drain(&crate::LocalBackend::with_hypervisor("mock")).and_then(DrainReport::into_result);
        // The next lifecycle command's reconcile, whose orphan sweep finds a
        // child no record names any more.
        mvm_runtime::vm::reconcile::converge(&mvm_runtime::vm::reconcile::ConvergeOpts::default());

        let error = format!("{:#}", drained.expect_err("the kept child is reported"));
        assert!(
            error.contains("preloaded child pre-child not released"),
            "{error}"
        );
        assert!(
            child_state.join("fc.socket").exists(),
            "its socket was unlinked"
        );
        assert!(
            child_state.join("mem.snap").is_file(),
            "the live child's state was removed"
        );
        assert!(
            SupervisorStandbyPool::open()
                .unwrap()
                .list()
                .unwrap()
                .is_empty()
        );
    }

    /// A standby whose VM is running is stopped by the drain through the
    /// machine teardown, not only a saved-state one whose state is removed.
    #[tokio::test]
    async fn drain_stops_a_running_standby_vm() {
        use mvm_core::client::MvmClient as _;
        let tmp = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(tmp.path());
        let rootfs = tmp.path().join("rootfs.ext4");
        std::fs::write(&rootfs, b"hashable-rootfs-bytes\n").unwrap();
        let client = crate::LocalBackend::with_hypervisor("mock");
        let launched = client
            .launch(
                crate::launch::LaunchRequest::builder(
                    crate::launch::LifecycleMode::Persistent,
                    rootfs
                        .to_string_lossy()
                        .parse::<mvm_core::rootfs_source::RootfsSource>()
                        .expect("test image parses"),
                )
                .name("standby-live")
                .build()
                .expect("request"),
            )
            .await
            .expect("launch");
        SupervisorStandbyPool::open()
            .unwrap()
            .record(&idle_handle(&launched.machine.name, 0))
            .unwrap();

        drain(&client)
            .and_then(DrainReport::into_result)
            .expect("drain");

        let running = client
            .list_machines(mvm_core::client::dto::MachineFilter::all())
            .await
            .expect("list")
            .into_iter()
            .any(|m| {
                m.name == "standby-live"
                    && m.status == mvm_core::client::dto::MachineStatus::Running
            });
        assert!(!running, "the running standby VM was not stopped");
        assert!(!mvm_core::config::vm_state_dir("standby-live").exists());
    }

    #[test]
    fn a_preloaded_child_serves_only_its_own_grant_free_compatible_launch() {
        let mut handle = idle_handle("standby-pre", 4242);
        handle.preloaded_child_vm_name = Some("calm-otter-01".into());
        let want = handle.compat();
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        plan.image.name = "calm-otter-01".into();
        assert!(preloaded_child_serves(&handle, &plan, &want));

        let mut granted = plan.clone();
        granted.grants = Some(mvm_contract::grants::Grants {
            cpu: Some(mvm_contract::grants::CpuGrant::Share { millicores: 500 }),
            ..Default::default()
        });
        assert!(
            !preloaded_child_serves(&handle, &granted, &want),
            "a CPU grant on the signed plan takes the fork path"
        );

        let mut renamed = plan.clone();
        renamed.image.name = "another-run".into();
        assert!(!preloaded_child_serves(&handle, &renamed, &want));

        let mut clamped = want.clone();
        clamped.vcpus = 1;
        assert!(
            !preloaded_child_serves(&handle, &plan, &clamped),
            "a shape admission changed no longer matches"
        );
    }

    #[test]
    fn pool_status_reports_dead_standbys_separately() {
        let live = idle_handle("live", std::process::id());
        let dead = idle_handle("dead", 999_999_999);
        let mut saved = idle_handle("saved", 0);
        saved.image_sha256 = Some("img".into());

        let report = build_pool_status(&[live, dead, saved]);

        assert_eq!(report.idle, 2, "live process + saved-state are idle");
        assert_eq!(report.claimed, 0);
        assert_eq!(report.parked, 0);
        assert_eq!(report.dead, 1);
        assert_eq!(report.standbys[0].state, "idle");
        assert_eq!(report.standbys[1].state, "dead");
        assert_eq!(report.standbys[2].state, "idle");
    }

    #[test]
    fn a_standby_fits_the_standby_budget_after_what_is_already_held() {
        assert_eq!(standby_room(2048, None, 512), Some(1536));
        assert_eq!(standby_room(512, None, 512), Some(0));
        assert_eq!(standby_room(256, None, 512), None);
        assert_eq!(standby_room(0, None, 512), None);
    }

    #[test]
    fn the_host_budget_bounds_standbys_after_live_machines() {
        let room = HostRoom {
            budget_mib: 4096,
            committed_mib: 3072,
        };
        // The host leaves 1024; the standby budget would allow 2048.
        assert_eq!(standby_room(2048, Some(room), 512), Some(512));
        let full = HostRoom {
            budget_mib: 4096,
            committed_mib: 4000,
        };
        assert_eq!(standby_room(2048, Some(full), 512), None);
        let over = HostRoom {
            budget_mib: 1024,
            committed_mib: 2048,
        };
        assert_eq!(standby_room(2048, Some(over), 512), None);
    }

    #[test]
    fn the_watcher_lets_go_when_nothing_is_left_to_release() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = SupervisorStandbyPool::at(tmp.path());
        // An empty pool: the watcher takes the lock, finds nothing, and
        // returns without sleeping, leaving the lock free for the next one.
        watch_idle_in(
            &pool,
            Duration::from_secs(60),
            Duration::from_secs(60),
            |_| {},
        );
        assert!(
            mvm_core::atomic_io::FileLock::try_acquire(&tmp.path().join(WATCH_LOCK))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_second_watcher_does_not_wait_on_the_first() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = SupervisorStandbyPool::at(tmp.path());
        let _held = mvm_core::atomic_io::FileLock::acquire(&tmp.path().join(WATCH_LOCK)).unwrap();
        let started = std::time::Instant::now();
        watch_idle_in(
            &pool,
            Duration::from_secs(60),
            Duration::from_secs(60),
            |_| {},
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// A pool whose home was deleted leaves its standbys' processes running
    /// with no record of them; the watcher stops the ones it last saw.
    #[test]
    fn the_watcher_stops_standbys_whose_pool_was_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("pool");
        let pool = SupervisorStandbyPool::at(&root);
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("spawning a stand-in standby process");
        let handle = mvm_core::vm_backend::StandbyHandle {
            id: "s1".into(),
            template_id: None,
            control_socket: String::new(),
            pid: child.id(),
            kernel_sha256: "k".into(),
            vcpus: 1,
            mem_mib: 256,
            binding_nonce: "ab".repeat(32),
            spawned_unix_secs: mvm_core::time::now_unix_secs(),
            state: StandbyState::Idle,
            image_sha256: None,
            root_strategy: Default::default(),
            parent_checkpoint: None,
            preloaded_child_vm_name: None,
            vsock_egress: false,
        };
        pool.record(&handle).unwrap();
        let tick = Duration::from_millis(100);
        let (observed, ready) = std::sync::mpsc::sync_channel(1);
        let watcher = std::thread::spawn(move || {
            watch_idle_in(&pool, Duration::from_secs(3600), tick, |seen| {
                observed.send(seen.get("s1").copied()).unwrap();
            })
        });
        assert_eq!(
            ready.recv_timeout(Duration::from_secs(10)).unwrap(),
            Some(child.id()),
            "the watcher observed the original child before its pool is removed"
        );
        std::fs::remove_dir_all(&root).unwrap();
        watcher.join().unwrap();
        let status = child.wait().expect("waiting for the stand-in");
        assert!(!status.success(), "the orphaned standby was stopped");
    }

    /// Stopping a standby the refill spawned leaves its supervisor a zombie
    /// until the refill collects it; the watcher collects it on its next sweep.
    #[test]
    fn the_watcher_collects_a_stopped_standby_it_spawned() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = SupervisorStandbyPool::at(tmp.path());
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("spawning a stand-in standby process");
        let pid = child.id();
        let mut handle = idle_handle("s1", pid);
        handle.spawned_unix_secs = mvm_core::time::now_unix_secs();
        pool.record(&handle).unwrap();
        let tick = Duration::from_millis(50);
        let (observed, ready) = std::sync::mpsc::sync_channel(1);
        let watcher = std::thread::spawn(move || {
            watch_idle_in(&pool, Duration::from_secs(3600), tick, |seen| {
                observed.send(seen.get("s1").copied()).unwrap();
            })
        });
        assert_eq!(
            ready.recv_timeout(Duration::from_secs(10)).unwrap(),
            Some(pid),
            "the watcher observed the original child before it is stopped"
        );
        child.kill().unwrap();
        watcher.join().unwrap();
        // ECHILD from the std handle means the watcher already collected it.
        assert!(
            child.try_wait().is_err(),
            "the watcher collected the stopped standby"
        );
    }
}

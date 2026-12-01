//! The machines already running on this host, and the cores each may use.
//!
//! A machine is running when its state dir carries a pid marker naming a live
//! process, the same probe the admission budget counts by. Its cores are the
//! set its scope was born confined to, or every online core when it was not
//! confined. Which unit it runs is the owner record written when its placement
//! read back as admitted, bound to the pid of the process that boot started.
//! A machine without a record belongs to no unit. A record that names another
//! pid was left by an earlier boot, so the machine reads as unconfined with no
//! owner: it may run on every online core. A record that cannot be read or
//! decoded makes the whole listing fail: what that machine holds is unknown.

use std::path::Path;

use anyhow::{Context, Result};
use mvm_contract::protocol::cpu_set::CpuSet;
use mvm_core::plan::{TenantId, WorkloadId};
use serde::{Deserialize, Serialize};

use mvm_core::spawn_scope::PLACEMENT_OWNER_FILE as OWNER_FILE;

/// The owner record on disk: the owner, and the pid of the boot it belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerRecord {
    pid: i32,
    owner: PlacementOwner,
}

/// What a running machine's state dir says about its owner.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OwnerReading {
    /// No record: the machine runs no unit.
    Absent,
    /// A record written by this boot.
    Owner(PlacementOwner),
    /// A record that belongs to another boot.
    Untrusted,
}

/// The unit a placed machine runs, and whether its cores are exclusive or
/// the cores left over by exclusive placements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementOwner {
    pub tenant: TenantId,
    pub workload: WorkloadId,
    pub exclusive: bool,
}

/// One running machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveMachine {
    /// The machine's name, which is its state dir's name.
    pub name: String,
    /// The cores its scope was confined to, or `None` when unconfined.
    pub cpus: Option<CpuSet>,
    /// The unit it runs, when its placement was recorded.
    pub owner: Option<PlacementOwner>,
    /// Why it runs no tenant's workload, when it runs none.
    pub runs_no_workload: Option<NoWorkload>,
}

/// A running machine that runs no tenant's workload, by evidence only the
/// path that started it writes; a name alone proves nothing. Each has no
/// owner record and no plan file. Every check that looks at running machines
/// reads this one classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoWorkload {
    /// A builder VM: a builder-reserved name and the marker only the builder
    /// launch path writes. It executes builds, so it may use any core.
    Builder,
    /// An idle warm standby, by the pool's own record at this process: a
    /// parent under its standby id, or a Firecracker preloaded child, whose
    /// reservation names the standby whose record names it back. It is paused
    /// before the pool records it and executes nothing until claimed, and a
    /// launch placed on host cores never claims it.
    IdleStandby,
    /// A second dir for the process of a machine with a plan (a warm parent
    /// after its claim): that machine's own entry is what is judged.
    SameProcessAsPlanned,
}

impl NoWorkload {
    /// Whether the machine may run code on a core: a builder does, a paused
    /// standby does not, and a second dir of a planned machine's process is
    /// judged through that machine.
    #[must_use]
    pub fn executes(self) -> bool {
        matches!(self, Self::Builder)
    }
}

/// Every machine running under `home`. A host with no machines dir has none.
///
/// # Errors
///
/// The machines dir or one of its entries cannot be read, or a running
/// machine's dir has a name that is not UTF-8: nothing then shows which
/// machines run.
pub(in crate::topology_admission) fn live_machines(home: &Path) -> Result<Vec<LiveMachine>> {
    let vms = mvm_core::config::vms_dir_at(home);
    let entries = match std::fs::read_dir(&vms) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("listing {}", vms.display())),
    };
    let mut live = Vec::new();
    for entry in entries {
        let dir = entry
            .with_context(|| format!("listing {}", vms.display()))?
            .path();
        if mvm_vmm::host::process_liveness::state_dir_has_live_process(&dir) {
            live.push(machine_at(&dir)?);
        }
    }
    live.sort_by(|a, b| a.name.cmp(&b.name));
    classify(home, &mut live);
    Ok(live)
}

/// Set [`LiveMachine::runs_no_workload`] on every machine in `live`.
fn classify(home: &Path, live: &mut [LiveMachine]) {
    let plan_path = |name: &str| {
        mvm_core::config::vm_state_dir_at(home, name)
            .join(crate::audit::plan_persist::PLAN_FILENAME)
    };
    let pid_of = |name: &str| live_pid(&mvm_core::config::vm_state_dir_at(home, name));
    // The processes some machine with a readable plan runs.
    let planned: std::collections::BTreeSet<i32> = live
        .iter()
        .filter(|machine| {
            crate::audit::plan_persist::read_plan_at(&plan_path(&machine.name)).is_ok()
        })
        .filter_map(|machine| pid_of(&machine.name))
        .collect();
    for machine in live.iter_mut() {
        if machine.owner.is_some() || !plan_absent(&plan_path(&machine.name)) {
            continue;
        }
        machine.runs_no_workload = if is_builder(home, &machine.name) {
            Some(NoWorkload::Builder)
        } else {
            match pid_of(&machine.name) {
                Some(pid) if planned.contains(&pid) => Some(NoWorkload::SameProcessAsPlanned),
                Some(pid) if is_idle_standby(home, &machine.name, pid) => {
                    Some(NoWorkload::IdleStandby)
                }
                _ => None,
            }
        };
    }
}

fn plan_absent(plan_path: &Path) -> bool {
    matches!(std::fs::symlink_metadata(plan_path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

fn is_builder(home: &Path, name: &str) -> bool {
    mvm_core::naming::is_builder_owned_vm_name(name)
        && mvm_core::config::vm_state_dir_at(home, name)
            .join(mvm_core::naming::BUILDER_STATE_MARKER)
            .is_file()
}

/// An idle warm standby, by the pool's own record, at this process and not
/// claimed (a claimed standby becomes a workload with a plan). A standby
/// parent runs under its standby id. A Firecracker preloaded child runs under
/// a random name; its reservation file names the standby whose record names
/// it back.
fn is_idle_standby(home: &Path, name: &str, pid: i32) -> bool {
    let reservation = mvm_core::config::vm_state_dir_at(home, name)
        .join(mvm_runtime::standby_pool::PRELOADED_CHILD_RESERVATION_FILE);
    let reserved_by = crate::audit::witness::read_regular(&reservation, 256)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok());
    let id = reserved_by.as_deref().unwrap_or(name);
    // The reservation is read from disk: it must name one path component.
    if crate::audit::prune_pins::validate_tenant(id).is_err() {
        return false;
    }
    crate::audit::witness::read_regular(
        &mvm_core::config::pool_standby_dir_at(home, id)
            .join(mvm_runtime::standby_pool::HANDLE_FILE),
        64 * 1024,
    )
    .ok()
    .and_then(|bytes| {
        serde_json::from_slice::<mvm_contract::protocol::vm_backend::StandbyHandle>(&bytes).ok()
    })
    .is_some_and(|record| {
        record.id == id
            && i64::from(record.pid) == i64::from(pid)
            && record.state == mvm_contract::protocol::vm_backend::StandbyState::Idle
            && (reserved_by.is_none() || record.preloaded_child_vm_name.as_deref() == Some(name))
    })
}

fn machine_at(dir: &Path) -> Result<LiveMachine> {
    let name = dir
        .file_name()
        .and_then(|name| name.to_str())
        .with_context(|| {
            format!(
                "running machine dir {} is not named in UTF-8",
                dir.display()
            )
        })?
        .to_string();
    let (cpus, owner) = match read_owner(dir, live_pid(dir))? {
        OwnerReading::Absent => (mvm_core::spawn_scope::recorded_cpus(dir), None),
        OwnerReading::Owner(owner) => (mvm_core::spawn_scope::recorded_cpus(dir), Some(owner)),
        OwnerReading::Untrusted => (None, None),
    };
    Ok(LiveMachine {
        name,
        cpus,
        owner,
        runs_no_workload: None,
    })
}

/// The pid the state dir's live marker names, if any.
fn live_pid(dir: &Path) -> Option<i32> {
    use mvm_vmm::host::process_liveness::{live_process_pid_file, read_pid_file};
    read_pid_file(&live_process_pid_file(dir)?)
}

fn read_owner(dir: &Path, live_pid: Option<i32>) -> Result<OwnerReading> {
    let path = dir.join(OWNER_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(OwnerReading::Absent),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let record = serde_json::from_slice::<OwnerRecord>(&bytes)
        .with_context(|| format!("decoding the placement owner record {}", path.display()))?;
    Ok(if Some(record.pid) == live_pid {
        OwnerReading::Owner(record.owner)
    } else {
        OwnerReading::Untrusted
    })
}

/// Record which unit the machine in `state_dir` runs, bound to the pid its
/// live marker names now.
///
/// # Errors
///
/// No live marker, or the record cannot be written. The caller treats either
/// as a failed placement, since a running machine with no owner would refuse
/// its own unit's next generation.
pub(crate) fn record_owner(state_dir: &Path, owner: &PlacementOwner) -> Result<()> {
    let pid = live_pid(state_dir).with_context(|| {
        format!(
            "no live process marker in {} to bind the placement owner to",
            state_dir.display()
        )
    })?;
    let record = OwnerRecord {
        pid,
        owner: owner.clone(),
    };
    let bytes = serde_json::to_vec(&record).context("serializing the placement owner")?;
    mvm_core::util::atomic_io::atomic_write(&state_dir.join(OWNER_FILE), &bytes)
        .with_context(|| format!("recording the placement owner in {}", state_dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> PlacementOwner {
        PlacementOwner {
            tenant: TenantId("t".into()),
            workload: WorkloadId("w".into()),
            exclusive: true,
        }
    }

    /// A state dir whose live marker names this test process.
    fn running_dir(home: &Path, name: &str) -> std::path::PathBuf {
        let dir = mvm_core::config::vm_state_dir_at(home, name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("libkrun.pid"), std::process::id().to_string()).unwrap();
        dir
    }

    #[test]
    fn only_a_machine_with_a_live_pid_marker_is_listed() {
        let home = tempfile::tempdir().unwrap();
        let running = running_dir(home.path(), "running");
        std::fs::create_dir_all(mvm_core::config::vm_state_dir_at(home.path(), "stopped")).unwrap();
        record_owner(&running, &owner()).unwrap();
        std::fs::write(running.join("spawn-scope-cpus"), "2-3").unwrap();

        assert_eq!(
            live_machines(home.path()).unwrap(),
            vec![LiveMachine {
                name: "running".into(),
                cpus: Some(CpuSet::parse("2-3").unwrap()),
                owner: Some(owner()),
                runs_no_workload: None,
            }]
        );
    }

    #[test]
    fn a_host_without_machines_has_none_running() {
        let home = tempfile::tempdir().unwrap();
        assert!(live_machines(home.path()).unwrap().is_empty());
    }

    #[test]
    fn a_record_without_a_live_marker_cannot_be_written() {
        let dir = tempfile::tempdir().unwrap();
        assert!(record_owner(dir.path(), &owner()).is_err());
    }

    #[test]
    fn a_record_for_another_pid_is_not_trusted_and_reads_as_unconfined() {
        let home = tempfile::tempdir().unwrap();
        let dir = running_dir(home.path(), "reused");
        let stale = OwnerRecord {
            pid: i32::MAX,
            owner: owner(),
        };
        std::fs::write(dir.join(OWNER_FILE), serde_json::to_vec(&stale).unwrap()).unwrap();
        std::fs::write(dir.join("spawn-scope-cpus"), "2-3").unwrap();
        assert_eq!(
            read_owner(&dir, live_pid(&dir)).unwrap(),
            OwnerReading::Untrusted
        );
        assert_eq!(
            live_machines(home.path()).unwrap(),
            vec![LiveMachine {
                name: "reused".into(),
                cpus: None,
                owner: None,
                runs_no_workload: None,
            }]
        );
    }

    #[test]
    fn a_malformed_record_on_a_running_machine_fails_the_listing() {
        let home = tempfile::tempdir().unwrap();
        let dir = running_dir(home.path(), "garbled");
        std::fs::write(dir.join(OWNER_FILE), "not json").unwrap();
        let err = live_machines(home.path()).unwrap_err();
        assert!(
            format!("{err:#}").contains("placement owner record"),
            "{err:#}"
        );
    }

    #[test]
    fn a_reused_state_dir_after_an_unconfined_boot_has_no_owner() {
        let home = tempfile::tempdir().unwrap();
        let dir = running_dir(home.path(), "reboot");
        record_owner(&dir, &owner()).unwrap();
        // The next boot of this machine is unconfined; the scope helper clears
        // the previous boot's records as it prepares the scope.
        let scratch = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path()).unwrap();
        let _ = mvm_core::spawn_scope::bind_spawn(
            std::process::Command::new("/bin/true"),
            "reboot",
            &dir,
            &mvm_core::spawn_scope::SpawnBounds::for_guest_memory(256),
        );
        assert_eq!(
            read_owner(&dir, live_pid(&dir)).unwrap(),
            OwnerReading::Absent
        );
        assert_eq!(live_machines(home.path()).unwrap()[0].owner, None);
    }
}

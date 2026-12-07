use std::num::{NonZeroU32, NonZeroU64};
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mvm_contract::assurance::Sha256Digest;
use mvm_contract::plan::topology::{
    CorePlacement, CryptoSuite, SealedTransitions, StateCell, TOPOLOGY_SCHEMA_VERSION, Unit,
    UnitResources, UnitRole,
};
use mvm_contract::protocol::vm_backend::BackendKind;
use mvm_contract::timestamp::UtcTimestamp;
use mvm_core::host_interface::workload::{
    CanonicalLedger, LEDGER_FILE, MAX_LEDGER_BYTES, WorkloadEntry, WorkloadLedger, canonical_dir_at,
};
use mvm_core::util::test_env::TestEnv;

use super::*;
use crate::audit::host_keypair::HostSigner;
use crate::policy_generation::workload_store::{OwnedWorkloadStore, QUARANTINE_RESERVE_BYTES};
use crate::state_cells::{CellCaller, CellRefusal, StateCells};
use crate::topology_admission::{
    HostCpus, RefusalStage, TopologyAdmission, TopologyAdmissionRequest, TopologyRefused,
    admit_topology, sign_topology_as_host,
};

const TENANT: &str = "acme";
const PERIOD_MS: u32 = 2_000;

/// A clock the test moves by hand.
struct TestClock(Mutex<UtcTimestamp>);

impl TestClock {
    fn advance_ms(&self, ms: i64) {
        let mut now = self.0.lock().unwrap();
        let by = Duration::from_millis(ms.unsigned_abs());
        *now = if ms < 0 {
            now.checked_sub(by)
        } else {
            now.checked_add(by)
        }
        .unwrap();
    }
}

impl Clock for TestClock {
    fn now(&self) -> UtcTimestamp {
        *self.0.lock().unwrap()
    }
}

fn t0() -> UtcTimestamp {
    "2026-11-01T00:00:00Z".parse::<UtcTimestamp>().unwrap()
}

fn id(name: &str) -> WorkloadId {
    WorkloadId(name.to_string())
}

fn epoch(n: u64) -> ExecutionEpoch {
    ExecutionEpoch::new(n).unwrap()
}

fn tenant() -> TenantId {
    TenantId(TENANT.to_string())
}

fn unit(name: &str, period_ms: Option<u32>) -> Unit {
    Unit {
        workload: id(name),
        role: UnitRole::Worker,
        recipe: Sha256Digest::from_bytes(&[7; 32]),
        resources: UnitResources {
            cpus: 1,
            mem_mib: 64,
            disk_mib: 64,
        },
        placement: CorePlacement::Floating,
        min_isolation: None,
        permits: SealedTransitions::default(),
        liveness_period_ms: period_ms.and_then(NonZeroU32::new),
        require_isolated_cores: false,
    }
}

/// `controller` declares a liveness period and writes cell `setpoint`;
/// `reader` declares none.
fn topology(generation: u64, period_ms: u32) -> Topology {
    Topology {
        schema_version: TOPOLOGY_SCHEMA_VERSION,
        tenant: tenant(),
        generation,
        valid_from: t0(),
        valid_until: t0()
            .checked_add(std::time::Duration::from_secs(2_592_000))
            .unwrap(),
        suite: CryptoSuite::CLASSICAL,
        units: vec![unit("controller", Some(period_ms)), unit("reader", None)],
        standby_pairs: Vec::new(),
        cells: vec![StateCell {
            name: "setpoint".to_string(),
            writer: id("controller"),
            readers: Vec::new(),
            size_bytes: NonZeroU64::new(16).unwrap(),
            update: Default::default(),
            per_write_audit: false,
        }],
        edges: Vec::new(),
        succession: Vec::new(),
    }
}

/// A host with its own `MVM_HOME`, signer, chain and clock. One per test: the
/// test environment lock is not reentrant.
struct Host {
    _env: TestEnv,
    home: tempfile::TempDir,
    _signer: HostSigner,
    emitter: AuditEmitter,
    clock: Arc<TestClock>,
}

impl Host {
    fn new() -> Self {
        let (env, home) = crate::test_fixtures::isolated_mvm_home();
        let signer = crate::audit::host_keypair::load_or_init_at(&keys_dir(home.path()))
            .expect("host signer");
        let emitter = AuditEmitter::with_dir(signer.signing.clone(), &home.path().join("audit"))
            .expect("emitter");
        Self {
            _env: env,
            home,
            _signer: signer,
            emitter,
            clock: Arc::new(TestClock(Mutex::new(
                t0().checked_add(std::time::Duration::from_secs(86_400))
                    .unwrap(),
            ))),
        }
    }

    /// A host with [`topology`] admitted on the mock backend.
    fn admitted() -> Self {
        let host = Self::new();
        host.admit(&topology(1, PERIOD_MS), BackendKind::Mock)
            .expect("admits");
        host
    }

    fn admit(&self, topology: &Topology, backend: BackendKind) -> Result<TopologyAdmission> {
        let keys = keys_dir(self.home.path());
        admit_topology(&TopologyAdmissionRequest {
            tenant: &tenant(),
            signed: &sign_topology_as_host(topology, Some(&keys)).unwrap(),
            backend,
            measured_failover: None,
            host_cpus: &HostCpus {
                scope_cpuset: false,
                online: None,
                isolated: None,
                live: Vec::new(),
            },
            clock: self.clock.as_ref(),
            host_signer_keys_dir: Some(&keys),
            emitter: &self.emitter,
            witness: Some(&crate::audit::witness::FileWitnessSink::new(
                self.emitter.audit_dir().join("witness.jsonl"),
            )),
        })
    }

    fn deadlines(&self) -> LivenessDeadlines<'_> {
        LivenessDeadlines {
            host_signer_keys_dir: None,
            emitter: &self.emitter,
            clock: self.clock.as_ref(),
        }
    }

    fn store(&self) -> OwnedWorkloadStore {
        OwnedWorkloadStore::open(self.home.path()).unwrap()
    }

    fn signal(&self, unit: &str, at: u64) -> Result<()> {
        let (t, u) = (tenant(), id(unit));
        self.deadlines().signal(&LivenessCaller {
            tenant: &t,
            unit: &u,
            epoch: epoch(at),
        })
    }

    fn expire(&self) -> Vec<Expiry> {
        let pass = self
            .deadlines()
            .expire(&self.store())
            .expect("the pass runs");
        assert!(pass.failures.is_empty(), "{:?}", pass.failures);
        pass.expired
    }

    fn current(&self, unit: &str) -> ExecutionEpoch {
        WorkloadLedger::load_at(self.home.path())
            .unwrap()
            .entry(unit)
            .epoch
    }

    fn events(&self, event: &str) -> Vec<serde_json::Value> {
        let path = self
            .home
            .path()
            .join("audit")
            .join(format!("{TENANT}.jsonl"));
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["entry"].clone())
            .filter(|entry| entry["event"] == event)
            .collect()
    }

    fn path(&self) -> PathBuf {
        tenant_path(self.home.path(), &tenant())
    }
}

fn keys_dir(home: &Path) -> PathBuf {
    mvm_core::config::mvm_keys_dir_at(home)
}

fn refusal(err: &anyhow::Error) -> &LivenessRefusal {
    err.downcast_ref::<LivenessRefusal>()
        .unwrap_or_else(|| panic!("expected a liveness refusal, got {err:#}"))
}

#[test]
fn an_initial_deadline_survives_rearming_and_fences_without_a_signal() {
    let host = Host::admitted();
    admit_standby(&host);
    let store = host.store();
    let (tenant, unit) = (tenant(), id("controller"));
    let caller = LivenessCaller {
        tenant: &tenant,
        unit: &unit,
        epoch: epoch(1),
    };
    let topology = topology(1, PERIOD_MS);
    let deadlines = host.deadlines();
    let armed_at = host.clock.now();
    deadlines.arm(&caller, &topology, &store).unwrap();
    let before = load(&host.path()).unwrap();

    host.clock.advance_ms(i64::from(PERIOD_MS) - 1);
    host.deadlines().arm(&caller, &topology, &store).unwrap();
    assert_eq!(
        load(&host.path()).unwrap(),
        before,
        "re-arm keeps the deadline"
    );
    assert!(
        host.deadlines()
            .expire_unit(&caller, &store)
            .unwrap()
            .expired
            .is_none()
    );

    host.clock.advance_ms(1);
    let err = host
        .deadlines()
        .arm(&caller, &topology, &store)
        .unwrap_err();
    assert!(err.to_string().contains("before the unit could start"));
    let entry = entry(&host);
    assert!(entry.fenced);
    assert_eq!(entry.epoch, epoch(1));
    assert_eq!(entry.standby.unwrap().epoch, epoch(2));
    let events = host.events(LIVENESS_EPOCH_REPLACED_EVENT);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0]["labels"]["armed_at"],
        armed_at.to_rfc3339_offset()
    );
    assert!(events[0]["labels"].get("last_signal").is_none());
}

#[test]
fn the_first_signal_extends_the_initial_deadline() {
    let host = Host::admitted();
    let store = host.store();
    let (tenant, unit) = (tenant(), id("controller"));
    let caller = LivenessCaller {
        tenant: &tenant,
        unit: &unit,
        epoch: epoch(1),
    };
    host.deadlines()
        .arm(&caller, &topology(1, PERIOD_MS), &store)
        .unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS) - 1);
    host.deadlines().signal(&caller).unwrap();
    host.clock.advance_ms(1);
    let pass = host.deadlines().expire_unit(&caller, &store).unwrap();
    assert!(pass.expired.is_none(), "the initial deadline was reset");
    assert!(!load(&host.path()).unwrap()["controller"].awaiting_first_signal);

    host.clock.advance_ms(i64::from(PERIOD_MS) - 1);
    assert!(
        host.deadlines()
            .expire_unit(&caller, &store)
            .unwrap()
            .expired
            .is_some()
    );
    let events = host.events(LIVENESS_EPOCH_REPLACED_EVENT);
    assert_eq!(events.len(), 1);
    assert!(events[0]["labels"].get("last_signal").is_some());
    assert!(events[0]["labels"].get("armed_at").is_none());
}

#[test]
fn an_old_owner_cannot_expire_the_replacements_deadline() {
    let host = Host::admitted();
    let store = host.store();
    store
        .commit(&WorkloadChange::Replace {
            workload: "controller".into(),
            from_epoch: epoch(1),
        })
        .unwrap();
    host.signal("controller", 2).unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS));

    let (tenant, unit) = (tenant(), id("controller"));
    let stale = LivenessCaller {
        tenant: &tenant,
        unit: &unit,
        epoch: epoch(1),
    };
    let before = load(&host.path()).unwrap();
    assert!(
        host.deadlines()
            .arm(&stale, &topology(1, PERIOD_MS), &store)
            .is_err(),
        "an old owner cannot arm a deadline"
    );
    assert_eq!(
        host.deadlines().expire_unit(&stale, &store).unwrap(),
        UnitPass {
            retired: true,
            ..UnitPass::default()
        }
    );
    assert_eq!(host.current("controller"), epoch(2));
    assert_eq!(load(&host.path()).unwrap(), before);
    assert!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).is_empty());
}

#[test]
fn arming_a_replacement_finishes_the_predecessors_pending_report() {
    let host = Host::admitted();
    let store = host.store();
    let (tenant, unit) = (tenant(), id("controller"));
    let topology = topology(1, PERIOD_MS);
    let original = LivenessCaller {
        tenant: &tenant,
        unit: &unit,
        epoch: epoch(1),
    };
    host.deadlines().arm(&original, &topology, &store).unwrap();
    let mut records = load(&host.path()).unwrap();
    records.get_mut("controller").unwrap().state = State::Fencing;
    super::store(&host.path(), &records).unwrap();
    store
        .commit(&WorkloadChange::Replace {
            workload: "controller".into(),
            from_epoch: epoch(1),
        })
        .unwrap();

    let replacement = LivenessCaller {
        epoch: epoch(2),
        ..original
    };
    let error = host.deadlines().signal(&replacement).unwrap_err();
    assert!(matches!(
        refusal(&error),
        LivenessRefusal::DeadlinePassed { .. }
    ));
    assert_eq!(load(&host.path()).unwrap(), records);
    host.deadlines()
        .arm(&replacement, &topology, &store)
        .unwrap();
    let events = host.events(LIVENESS_EPOCH_REPLACED_EVENT);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["labels"]["fenced_epoch"], "1");
    let records = load(&host.path()).unwrap();
    assert_eq!(records["controller"].epoch, epoch(2));
    assert_eq!(records["controller"].state, State::Watching);
}

#[test]
fn rearming_a_fenced_epoch_reports_the_pending_expiry_and_refuses_to_boot() {
    let host = Host::admitted();
    admit_standby(&host);
    let store = host.store();
    let (tenant, unit) = (tenant(), id("controller"));
    let topology = topology(1, PERIOD_MS);
    let caller = LivenessCaller {
        tenant: &tenant,
        unit: &unit,
        epoch: epoch(1),
    };
    let deadlines = host.deadlines();
    deadlines.arm(&caller, &topology, &store).unwrap();
    let mut records = load(&host.path()).unwrap();
    records.get_mut("controller").unwrap().state = State::Fencing;
    super::store(&host.path(), &records).unwrap();
    store
        .commit(&WorkloadChange::Fence {
            workload: "controller".into(),
            from_epoch: epoch(1),
        })
        .unwrap();

    assert!(deadlines.arm(&caller, &topology, &store).is_err());
    assert!(deadlines.arm(&caller, &topology, &store).is_err());
    assert!(load(&host.path()).unwrap().is_empty());
    assert!(entry(&host).fenced);
    assert_eq!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).len(), 1);
}

#[test]
fn each_signal_moves_the_deadline_a_period_on() {
    let host = Host::admitted();
    host.signal("controller", 1).unwrap();
    for _ in 0..3 {
        host.clock.advance_ms(i64::from(PERIOD_MS) - 1);
        assert!(host.expire().is_empty(), "the deadline has not passed");
        host.signal("controller", 1).unwrap();
    }
    assert_eq!(host.current("controller"), epoch(1));
    assert!(host.events(LIVENESS_SIGNAL_REFUSED_EVENT).is_empty());
    let dir = mvm_core::config::liveness_dir_at(host.home.path());
    assert_eq!(
        std::fs::metadata(dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn a_missed_deadline_fences_the_epoch_for_every_gate_and_is_audited_once() {
    let host = Host::admitted();
    host.signal("controller", 1).unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS));

    let expired = host.expire();
    assert_eq!(
        expired,
        vec![Expiry {
            tenant: tenant(),
            unit: id("controller"),
            fenced: epoch(1),
            current: epoch(2),
        }]
    );
    assert_eq!(host.current("controller"), epoch(2));
    assert_eq!(host.current("reader"), epoch(1), "a bystander is untouched");

    let err = host.signal("controller", 1).unwrap_err();
    assert!(matches!(
        refusal(&err),
        LivenessRefusal::Epoch {
            denial: Denial::StaleEpoch { got: 1, current: 2 },
            ..
        }
    ));
    let (t, controller) = (tenant(), id("controller"));
    let cells = StateCells {
        host_signer_keys_dir: None,
        audit: &host.emitter,
    };
    let err = cells
        .write(
            &CellCaller {
                tenant: &t,
                unit: &controller,
                epoch: epoch(1),
                cell: "setpoint",
            },
            1,
            b"x",
        )
        .unwrap_err();
    assert!(matches!(
        err.downcast_ref::<CellRefusal>(),
        Some(CellRefusal::Epoch {
            denial: Denial::StaleEpoch { got: 1, current: 2 },
            ..
        })
    ));

    let events = host.events(LIVENESS_EPOCH_REPLACED_EVENT);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["labels"]["unit"], "controller");
    assert_eq!(events[0]["labels"]["fenced_epoch"], "1");
    assert_eq!(events[0]["labels"]["epoch"], "2");
}

#[test]
fn repeated_passes_and_a_restart_commit_the_expiry_once() {
    let host = Host::admitted();
    host.signal("controller", 1).unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS) * 5);
    assert_eq!(host.expire().len(), 1);
    assert!(host.expire().is_empty());

    // A restarted host process holds nothing in memory.
    let signer = crate::audit::host_keypair::load_or_init_at(&keys_dir(host.home.path())).unwrap();
    let emitter = AuditEmitter::with_dir(signer.signing, &host.home.path().join("audit")).unwrap();
    let restarted = LivenessDeadlines {
        host_signer_keys_dir: None,
        emitter: &emitter,
        clock: host.clock.as_ref(),
    };
    let pass = restarted.expire(&host.store()).unwrap();
    assert!(pass.expired.is_empty() && pass.failures.is_empty());
    assert_eq!(host.current("controller"), epoch(2));
    assert_eq!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).len(), 1);
}

#[test]
fn a_restarted_host_keeps_a_running_deadline_rather_than_restarting_it() {
    let host = Host::admitted();
    host.signal("controller", 1).unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS) / 2);

    let signer = crate::audit::host_keypair::load_or_init_at(&keys_dir(host.home.path())).unwrap();
    let emitter = AuditEmitter::with_dir(signer.signing, &host.home.path().join("audit")).unwrap();
    let restarted = LivenessDeadlines {
        host_signer_keys_dir: None,
        emitter: &emitter,
        clock: host.clock.as_ref(),
    };
    assert!(restarted.expire(&host.store()).unwrap().expired.is_empty());
    host.clock.advance_ms(i64::from(PERIOD_MS) / 2);
    assert_eq!(restarted.expire(&host.store()).unwrap().expired.len(), 1);
}

#[test]
fn a_pass_interrupted_after_its_commit_reports_on_the_next_pass_without_committing_again() {
    let host = Host::admitted();
    host.signal("controller", 1).unwrap();
    // What a pass leaves when it stops between the commit and the chain entry.
    let mut deadlines = load(&host.path()).unwrap();
    deadlines.get_mut("controller").unwrap().state = State::Fencing;
    store(&host.path(), &deadlines).unwrap();
    host.store()
        .commit(&WorkloadChange::Replace {
            workload: "controller".to_string(),
            from_epoch: epoch(1),
        })
        .unwrap();

    let expired = host.expire();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].current, epoch(2));
    assert_eq!(
        host.current("controller"),
        epoch(2),
        "no second replacement"
    );
    assert_eq!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).len(), 1);
    assert!(load(&host.path()).unwrap().is_empty());
}

#[test]
fn a_late_signal_is_refused_and_the_next_pass_still_fences() {
    let host = Host::admitted();
    host.signal("controller", 1).unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS));
    let err = host.signal("controller", 1).unwrap_err();
    assert_eq!(
        refusal(&err),
        &LivenessRefusal::DeadlinePassed {
            unit: id("controller")
        }
    );
    assert_eq!(host.expire().len(), 1);
    assert_eq!(host.events(LIVENESS_SIGNAL_REFUSED_EVENT).len(), 1);
}

#[test]
fn a_clock_found_behind_the_last_signal_counts_as_expired() {
    let host = Host::admitted();
    host.signal("controller", 1).unwrap();
    host.clock.advance_ms(-1);
    assert_eq!(host.expire().len(), 1);
}

#[test]
fn the_replacement_epoch_is_armed_by_its_own_first_signal() {
    let host = Host::admitted();
    host.signal("controller", 1).unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS));
    assert_eq!(host.expire().len(), 1);

    host.signal("controller", 2).unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS));
    let expired = host.expire();
    assert_eq!(expired.len(), 1);
    assert_eq!(
        (expired[0].fenced, expired[0].current),
        (epoch(2), epoch(3))
    );
}

fn admit_standby(host: &Host) {
    host.store()
        .commit(&WorkloadChange::AdmitStandby {
            workload: "controller".to_string(),
            from_epoch: epoch(1),
            self_promotes: true,
        })
        .unwrap();
}

fn entry(host: &Host) -> WorkloadEntry {
    WorkloadLedger::load_at(host.home.path())
        .unwrap()
        .entry("controller")
}

#[test]
fn expiry_fences_a_unit_with_a_standby_and_promotes_nobody() {
    let host = Host::admitted();
    admit_standby(&host);
    host.signal("controller", 1).unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS));

    assert_eq!(
        host.expire(),
        vec![Expiry {
            tenant: tenant(),
            unit: id("controller"),
            fenced: epoch(1),
            current: epoch(1),
        }]
    );
    let after = entry(&host);
    assert_eq!(after.epoch, epoch(1));
    assert!(after.fenced);
    assert_eq!(after.standby.map(|s| s.epoch), Some(epoch(2)));

    let err = host.signal("controller", 1).unwrap_err();
    assert!(matches!(
        refusal(&err),
        LivenessRefusal::Epoch {
            denial: Denial::EpochFenced(1),
            ..
        }
    ));
    assert!(host.expire().is_empty());
    assert!(load(&host.path()).unwrap().is_empty());
    let events = host.events(LIVENESS_EPOCH_REPLACED_EVENT);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["labels"]["fenced_epoch"], "1");
    assert_eq!(events[0]["labels"]["epoch"], "1", "no new epoch is current");
}

#[test]
fn a_pass_interrupted_after_its_fence_reports_on_the_next_pass() {
    let host = Host::admitted();
    admit_standby(&host);
    host.signal("controller", 1).unwrap();
    let mut deadlines = load(&host.path()).unwrap();
    deadlines.get_mut("controller").unwrap().state = State::Fencing;
    store(&host.path(), &deadlines).unwrap();
    host.store()
        .commit(&WorkloadChange::Fence {
            workload: "controller".to_string(),
            from_epoch: epoch(1),
        })
        .unwrap();

    let expired = host.expire();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].current, epoch(1));
    assert!(entry(&host).fenced);
    assert_eq!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).len(), 1);
    assert!(load(&host.path()).unwrap().is_empty());
}

#[test]
fn a_fence_the_full_ledger_refuses_falls_back_to_a_replacement() {
    let host = Host::admitted();
    admit_standby(&host);
    host.signal("controller", 1).unwrap();
    // Fill the ledger past the limit a fence is held to.
    let path = canonical_dir_at(host.home.path()).join(LEDGER_FILE);
    let mut canonical: CanonicalLedger =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let mut n = 0;
    while serde_json::to_vec(&canonical).unwrap().len() as u64
        <= MAX_LEDGER_BYTES - QUARANTINE_RESERVE_BYTES
    {
        for _ in 0..500 {
            canonical.workloads.replace(&format!("{n:0>256}")).unwrap();
            n += 1;
        }
    }
    std::fs::write(&path, serde_json::to_vec(&canonical).unwrap()).unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS));

    let expired = host.expire();
    assert_eq!(expired.len(), 1);
    assert_eq!(
        (expired[0].fenced, expired[0].current),
        (epoch(1), epoch(3))
    );
    let after = entry(&host);
    assert_eq!(after.epoch, epoch(3));
    assert!(!after.fenced && after.standby.is_none());
    let gate = CommandGate::load_at(host.home.path()).unwrap();
    assert!(gate.admit("controller", epoch(1)).is_err());
    assert_eq!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).len(), 1);
}

/// An owner that can be read and takes no change.
struct ReadOnly(OwnedWorkloadStore);

impl WorkloadAuthority for ReadOnly {
    fn ledger(&self) -> Result<WorkloadLedger> {
        self.0.ledger()
    }

    fn commit(
        &self,
        _: &WorkloadChange,
    ) -> Result<mvm_core::host_interface::workload::WorkloadCommit> {
        anyhow::bail!("no commits")
    }
}

#[test]
fn quarantine_wins_if_it_lands_after_the_expiry_read() {
    struct QuarantineBeforeReplace(OwnedWorkloadStore);

    impl WorkloadAuthority for QuarantineBeforeReplace {
        fn ledger(&self) -> Result<WorkloadLedger> {
            self.0.ledger()
        }

        fn commit(
            &self,
            change: &WorkloadChange,
        ) -> Result<mvm_core::host_interface::workload::WorkloadCommit> {
            if matches!(change, WorkloadChange::Fence { .. }) {
                anyhow::bail!("fence refused");
            }
            self.0.commit(&WorkloadChange::Quarantine {
                workload: "controller".into(),
            })?;
            self.0.commit(change)
        }
    }

    for has_standby in [false, true] {
        let host = Host::admitted();
        if has_standby {
            admit_standby(&host);
        }
        host.signal("controller", 1).unwrap();
        host.clock.advance_ms(i64::from(PERIOD_MS));

        let pass = host
            .deadlines()
            .expire(&QuarantineBeforeReplace(host.store()))
            .unwrap();
        let after = entry(&host);
        assert!(after.quarantined, "standby: {has_standby}");
        assert_eq!(after.epoch, epoch(1));
        assert_eq!(after.standby.is_some(), has_standby);
        assert!(pass.expired.is_empty());
        assert!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).is_empty());
    }
}

#[test]
fn a_unit_with_a_standby_that_takes_neither_commit_stays_due() {
    let host = Host::admitted();
    admit_standby(&host);
    host.signal("controller", 1).unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS));

    let pass = host.deadlines().expire(&ReadOnly(host.store())).unwrap();
    assert!(pass.expired.is_empty());
    assert_eq!(pass.failures.len(), 1);
    assert!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).is_empty());
    assert_eq!(
        load(&host.path()).unwrap()["controller"].state,
        State::Fencing
    );

    assert_eq!(host.expire().len(), 1, "the next pass retries");
    assert!(entry(&host).fenced);
}

/// An owner whose fence commits and whose reply is then lost.
struct LostFenceReply(OwnedWorkloadStore);

impl WorkloadAuthority for LostFenceReply {
    fn ledger(&self) -> Result<WorkloadLedger> {
        self.0.ledger()
    }

    fn commit(
        &self,
        change: &WorkloadChange,
    ) -> Result<mvm_core::host_interface::workload::WorkloadCommit> {
        let commit = self.0.commit(change)?;
        anyhow::ensure!(
            !matches!(change, WorkloadChange::Fence { .. }),
            "reply lost"
        );
        Ok(commit)
    }
}

#[test]
fn a_fence_whose_reply_is_lost_keeps_the_standby() {
    let host = Host::admitted();
    admit_standby(&host);
    host.signal("controller", 1).unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS));

    let pass = host
        .deadlines()
        .expire(&LostFenceReply(host.store()))
        .unwrap();
    assert!(pass.failures.is_empty(), "{:?}", pass.failures);
    assert_eq!(pass.expired.len(), 1);
    assert_eq!(pass.expired[0].current, epoch(1));
    let after = entry(&host);
    assert_eq!(after.epoch, epoch(1));
    assert!(after.fenced);
    assert_eq!(after.standby.map(|s| s.epoch), Some(epoch(2)));
    assert_eq!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).len(), 1);
}

#[test]
fn a_recorded_standby_the_gate_does_not_admit_leaves_expiry_replacing() {
    let host = Host::admitted();
    admit_standby(&host);
    let path = canonical_dir_at(host.home.path()).join(LEDGER_FILE);
    let mut file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    file["workloads"]["controller"]["epoch"] = 3.into();
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    host.signal("controller", 3).unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS));

    let expired = host.expire();
    assert_eq!(expired.len(), 1);
    assert_eq!(
        (expired[0].fenced, expired[0].current),
        (epoch(3), epoch(4))
    );
    let after = entry(&host);
    assert!(!after.fenced && after.standby.is_none());
}

#[test]
fn stale_standby_and_undeclared_signals_are_refused_and_audited() {
    let host = Host::admitted();
    let err = host.signal("controller", 2).unwrap_err();
    assert!(matches!(
        refusal(&err),
        LivenessRefusal::Epoch {
            denial: Denial::EpochNotPromoted { got: 2, current: 1 },
            ..
        }
    ));
    let err = host.signal("reader", 1).unwrap_err();
    assert_eq!(
        refusal(&err),
        &LivenessRefusal::NoPeriod { unit: id("reader") }
    );
    let err = host.signal("stranger", 1).unwrap_err();
    assert!(matches!(refusal(&err), LivenessRefusal::NoPeriod { .. }));

    let events = host.events(LIVENESS_SIGNAL_REFUSED_EVENT);
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["labels"]["unit"], "controller");
    assert_eq!(events[0]["labels"]["epoch"], "2");
    assert!(!host.path().exists(), "no refused signal arms a deadline");
}

#[test]
fn a_quarantined_unit_cannot_signal_and_its_expiry_does_not_lift_the_quarantine() {
    let host = Host::admitted();
    host.signal("controller", 1).unwrap();
    host.store()
        .commit(&WorkloadChange::Quarantine {
            workload: "controller".to_string(),
        })
        .unwrap();
    let err = host.signal("controller", 1).unwrap_err();
    assert!(matches!(
        refusal(&err),
        LivenessRefusal::Epoch {
            denial: Denial::WorkloadQuarantined(_),
            ..
        }
    ));
    assert_eq!(host.events(LIVENESS_SIGNAL_REFUSED_EVENT).len(), 1);

    host.clock.advance_ms(i64::from(PERIOD_MS) * 2);
    assert!(host.expire().is_empty());
    let entry = WorkloadLedger::load_at(host.home.path())
        .unwrap()
        .entry("controller");
    assert!(entry.quarantined);
    assert_eq!(entry.epoch, epoch(1));
}

#[test]
fn a_unit_replaced_by_someone_else_is_not_reported_as_expired() {
    let host = Host::admitted();
    host.signal("controller", 1).unwrap();
    host.store()
        .commit(&WorkloadChange::Replace {
            workload: "controller".to_string(),
            from_epoch: epoch(1),
        })
        .unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS) * 2);
    assert!(host.expire().is_empty());
    assert_eq!(host.current("controller"), epoch(2));
    assert!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).is_empty());
}

#[test]
fn a_generation_that_drops_the_period_stops_watching_the_unit() {
    let host = Host::admitted();
    host.signal("controller", 1).unwrap();
    let mut next = topology(2, PERIOD_MS);
    next.units[0].liveness_period_ms = None;
    host.admit(&next, BackendKind::Mock).unwrap();
    host.clock.advance_ms(i64::from(PERIOD_MS) * 2);
    assert!(host.expire().is_empty());
    assert_eq!(host.current("controller"), epoch(1));
    assert!(load(&host.path()).unwrap().is_empty());
}

#[test]
fn admission_refuses_a_period_no_backend_deadline_or_host_range_serves() {
    let host = Host::new();
    let stage_and_reason = |result: Result<TopologyAdmission>| {
        let err = result.unwrap_err();
        let refused = err
            .downcast_ref::<TopologyRefused>()
            .unwrap_or_else(|| panic!("expected a refusal, got {err:#}"));
        (refused.stage, refused.detail.clone())
    };
    let (stage, reason) =
        stage_and_reason(host.admit(&topology(1, PERIOD_MS), BackendKind::Firecracker));
    assert_eq!(stage, RefusalStage::Requirements);
    assert!(reason.contains("holds no liveness deadline"), "{reason}");

    let (stage, reason) = stage_and_reason(host.admit(&topology(1, 99), BackendKind::Mock));
    assert_eq!(stage, RefusalStage::Requirements);
    assert!(reason.contains("99 ms liveness period"), "{reason}");

    assert!(matches!(
        host.admit(&topology(1, PERIOD_MS), BackendKind::Mock),
        Ok(TopologyAdmission::Admitted(_))
    ));
}

mod cell_digest;

/// A monotonic clock the test moves by hand.
#[derive(Default)]
struct TestMonotonic(Mutex<std::time::Duration>);

impl TestMonotonic {
    fn advance(&self, by: std::time::Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl crate::supervisor::lifecycle::liveness_expiry::Monotonic for TestMonotonic {
    fn elapsed(&self) -> std::time::Duration {
        *self.0.lock().unwrap()
    }
}

mod owner {
    use std::time::Duration as StdDuration;

    use super::*;
    use crate::supervisor::lifecycle::liveness_expiry::{
        LivenessWatch, SUSPEND_TOLERANCE, UnitTimer, arm_for_supervisor,
    };
    use crate::supervisor::lifecycle::wall_clock::SupervisorTimerInputs;

    const PERIOD: StdDuration = StdDuration::from_millis(PERIOD_MS as u64);

    /// One ledger owner shared by every racer, as the coordinator is.
    #[derive(Clone)]
    struct Shared(Arc<OwnedWorkloadStore>);

    impl WorkloadAuthority for Shared {
        fn ledger(&self) -> Result<WorkloadLedger> {
            self.0.ledger()
        }

        fn commit(
            &self,
            change: &WorkloadChange,
        ) -> Result<mvm_core::host_interface::workload::WorkloadCommit> {
            self.0.as_ref().commit(change)
        }
    }

    struct LedgerUnavailableAfterCommit {
        inner: OwnedWorkloadStore,
        ledger_path: PathBuf,
    }

    impl WorkloadAuthority for LedgerUnavailableAfterCommit {
        fn ledger(&self) -> Result<WorkloadLedger> {
            self.inner.ledger()
        }

        fn commit(
            &self,
            change: &WorkloadChange,
        ) -> Result<mvm_core::host_interface::workload::WorkloadCommit> {
            let commit = self.inner.commit(change)?;
            std::fs::rename(&self.ledger_path, self.ledger_path.with_extension("saved"))?;
            std::fs::create_dir(&self.ledger_path)?;
            Ok(commit)
        }
    }

    fn watch(host: &Host, epoch_n: u64) -> LivenessWatch {
        watch_with(host, epoch_n, Box::new(host.store()))
    }

    fn watch_with(
        host: &Host,
        epoch_n: u64,
        authority: Box<dyn WorkloadAuthority + Send + Sync>,
    ) -> LivenessWatch {
        let signer =
            crate::audit::host_keypair::load_or_init_at(&keys_dir(host.home.path())).unwrap();
        LivenessWatch {
            home: host.home.path().to_path_buf(),
            tenant: tenant(),
            unit: id("controller"),
            epoch: epoch(epoch_n),
            period: PERIOD,
            host_signer_keys_dir: None,
            emitter: Arc::new(
                AuditEmitter::with_dir(signer.signing, &host.home.path().join("audit")).unwrap(),
            ),
            clock: host.clock.clone(),
            authority,
            stop_on_retirement: None,
        }
    }

    /// Run `watch` with a wait that moves the test clocks instead of sleeping,
    /// for at most `waits` waits. Returns the pauses it asked for.
    fn run(host: &Host, watch: LivenessWatch, waits: usize) -> Vec<StdDuration> {
        run_sleeping(host, watch, waits, StdDuration::ZERO)
    }

    /// As [`run`], with the wall clock moving `slept` further than the
    /// monotonic one across each wait, as across a host suspend.
    fn run_sleeping(
        host: &Host,
        watch: LivenessWatch,
        waits: usize,
        slept: StdDuration,
    ) -> Vec<StdDuration> {
        let monotonic = Arc::new(TestMonotonic::default());
        let timer = UnitTimer {
            liveness: Some(watch),
            digest: None,
            monotonic: monotonic.clone(),
        };
        let mut pauses = Vec::new();
        timer.run(|pause| {
            pauses.push(pause);
            monotonic.advance(pause);
            host.clock
                .advance_ms(i64::try_from((pause + slept).as_millis()).unwrap());
            pauses.len() < waits
        });
        pauses
    }

    #[test]
    fn the_owner_sleeps_to_the_deadline_then_fences_once_and_stops() {
        let host = Host::admitted();
        host.signal("controller", 1).unwrap();
        let pauses = run(&host, watch(&host, 1), 5);
        assert_eq!(pauses, vec![PERIOD], "one wake, at the deadline");
        assert_eq!(host.current("controller"), epoch(2));
        assert_eq!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).len(), 1);
        assert_eq!(host.current("reader"), epoch(1));
    }

    #[test]
    fn hvf_stop_waits_for_the_expiry_audit_even_if_the_fence_already_committed() {
        use std::sync::atomic::{AtomicBool, Ordering};

        static STOP: AtomicBool = AtomicBool::new(false);
        let host = Host::admitted();
        admit_standby(&host);
        host.signal("controller", 1).unwrap();
        let mut watch = watch_with(&host, 1, Box::new(LostFenceReply(host.store())));
        watch.stop_on_retirement = Some(&STOP);
        assert!(watch.pass().unwrap().is_some());
        assert!(!STOP.load(Ordering::Acquire), "deadline still live");

        host.clock.advance_ms(i64::from(PERIOD_MS));
        let chain = host.emitter.audit_dir().join(format!("{TENANT}.jsonl"));
        let saved = chain.with_extension("saved");
        std::fs::rename(&chain, &saved).unwrap();
        std::fs::create_dir(&chain).unwrap();
        assert!(watch.pass().is_err(), "cannot append the expiry audit");
        assert!(
            entry(&host).fenced,
            "the fence committed despite the lost reply"
        );
        assert!(!STOP.load(Ordering::Acquire), "audit not committed");

        std::fs::remove_dir(&chain).unwrap();
        std::fs::rename(&saved, &chain).unwrap();
        assert_eq!(watch.pass().unwrap(), None);
        assert!(STOP.load(Ordering::Acquire), "owner requests teardown");
        assert_eq!(watch.pass().unwrap(), None);
        let after = entry(&host);
        assert!(after.fenced);
        assert_eq!(after.epoch, epoch(1));
        assert_eq!(after.standby.map(|s| s.epoch), Some(epoch(2)));
        assert_eq!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).len(), 1);
    }

    #[test]
    fn hvf_stop_does_not_depend_on_a_ledger_read_after_the_expiry_commit() {
        use std::sync::atomic::{AtomicBool, Ordering};

        static STOP: AtomicBool = AtomicBool::new(false);
        let host = Host::admitted();
        host.signal("controller", 1).unwrap();
        host.clock.advance_ms(i64::from(PERIOD_MS));
        let mut original = watch_with(
            &host,
            1,
            Box::new(LedgerUnavailableAfterCommit {
                inner: host.store(),
                ledger_path: canonical_dir_at(host.home.path()).join(LEDGER_FILE),
            }),
        );
        original.stop_on_retirement = Some(&STOP);

        assert_eq!(original.pass().unwrap(), None);
        assert!(STOP.load(Ordering::Acquire));
        assert_eq!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).len(), 1);
    }

    #[test]
    fn hvf_stops_only_the_predecessor_of_an_audited_expiry() {
        use std::sync::atomic::{AtomicBool, Ordering};

        static ORIGINAL_STOP: AtomicBool = AtomicBool::new(false);
        static REPLACEMENT_STOP: AtomicBool = AtomicBool::new(false);
        for recover_expiry in [false, true] {
            let host = Host::admitted();
            let store = Shared(Arc::new(host.store()));
            host.signal("controller", 1).unwrap();
            let mut original = watch_with(&host, 1, Box::new(store.clone()));
            original.stop_on_retirement = Some(&ORIGINAL_STOP);
            let mut replacement = watch_with(&host, 2, Box::new(store.clone()));
            replacement.stop_on_retirement = Some(&REPLACEMENT_STOP);

            // In the expiry case the old owner reached the fence, but the
            // new owner has to finish the signed report before it arms.
            if recover_expiry {
                let mut records = load(&host.path()).unwrap();
                records.get_mut("controller").unwrap().state = State::Fencing;
                crate::liveness::store(&host.path(), &records).unwrap();
            }
            store
                .commit(&WorkloadChange::ReplaceObserved {
                    workload: "controller".into(),
                    expected: entry(&host),
                })
                .unwrap();
            host.deadlines()
                .arm(
                    &LivenessCaller {
                        tenant: &replacement.tenant,
                        unit: &replacement.unit,
                        epoch: replacement.epoch,
                    },
                    &topology(1, PERIOD_MS),
                    &store,
                )
                .unwrap();

            assert!(replacement.pass().unwrap().is_some());
            assert_eq!(original.pass().unwrap(), None);
            assert_eq!(ORIGINAL_STOP.load(Ordering::Acquire), recover_expiry);
            assert!(!REPLACEMENT_STOP.load(Ordering::Acquire));
            assert_eq!(
                host.events(LIVENESS_EPOCH_REPLACED_EVENT).len(),
                usize::from(recover_expiry)
            );
        }
    }

    #[test]
    fn an_expiry_without_a_suspend_records_none() {
        let host = Host::admitted();
        host.signal("controller", 1).unwrap();
        run(&host, watch(&host, 1), 5);
        let events = host.events(LIVENESS_EPOCH_REPLACED_EVENT);
        assert_eq!(events.len(), 1);
        assert!(events[0]["labels"][HOST_SUSPENDED_MS_LABEL].is_null());
    }

    #[test]
    fn a_suspend_across_the_wait_still_fences_and_is_recorded() {
        let host = Host::admitted();
        host.signal("controller", 1).unwrap();
        let hour = StdDuration::from_secs(3600);
        let pauses = run_sleeping(&host, watch(&host, 1), 5, hour);
        assert_eq!(pauses, vec![PERIOD], "the deadline is not extended");
        assert_eq!(host.current("controller"), epoch(2));
        let events = host.events(LIVENESS_EPOCH_REPLACED_EVENT);
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0]["labels"][HOST_SUSPENDED_MS_LABEL],
            hour.as_millis().to_string()
        );
    }

    #[test]
    fn a_small_wall_clock_step_is_not_taken_for_a_suspend() {
        let host = Host::admitted();
        host.signal("controller", 1).unwrap();
        run_sleeping(&host, watch(&host, 1), 5, SUSPEND_TOLERANCE);
        let events = host.events(LIVENESS_EPOCH_REPLACED_EVENT);
        assert_eq!(events.len(), 1);
        assert!(events[0]["labels"][HOST_SUSPENDED_MS_LABEL].is_null());
    }

    #[test]
    fn a_signal_before_the_deadline_moves_the_wake_and_fences_nothing() {
        let host = Host::admitted();
        host.signal("controller", 1).unwrap();
        let watch = watch(&host, 1);
        let first = watch.pass().unwrap().unwrap();
        host.clock.advance_ms(i64::from(PERIOD_MS) / 2);
        host.signal("controller", 1).unwrap();
        host.clock.advance_ms(i64::from(PERIOD_MS) / 2);
        let second = watch.pass().unwrap().unwrap();
        assert_eq!(
            second.duration_since(first),
            Some(Duration::from_millis(u64::from(PERIOD_MS) / 2))
        );
        assert_eq!(host.current("controller"), epoch(1));
        assert!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).is_empty());
    }

    #[test]
    fn an_unarmed_deadline_is_looked_at_again_a_period_on() {
        let host = Host::admitted();
        let watch = watch(&host, 1);
        assert_eq!(
            watch.pass().unwrap(),
            host.clock
                .now()
                .checked_add(Duration::from_millis(u64::from(PERIOD_MS)))
        );
        assert_eq!(host.current("controller"), epoch(1));
    }

    #[test]
    fn a_restarted_owner_fences_an_overdue_stored_deadline_before_it_waits() {
        let host = Host::admitted();
        host.signal("controller", 1).unwrap();
        host.clock.advance_ms(i64::from(PERIOD_MS) * 5);
        assert!(run(&host, watch(&host, 1), 5).is_empty());
        assert_eq!(host.current("controller"), epoch(2));
        assert_eq!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).len(), 1);
    }

    #[test]
    fn a_quarantined_epoch_is_not_watched_or_stopped_by_the_timer() {
        use std::sync::atomic::{AtomicBool, Ordering};

        static STOP: AtomicBool = AtomicBool::new(false);
        let host = Host::admitted();
        host.signal("controller", 1).unwrap();
        host.store()
            .commit(&WorkloadChange::Quarantine {
                workload: "controller".to_string(),
            })
            .unwrap();
        let mut watch = watch(&host, 1);
        watch.stop_on_retirement = Some(&STOP);
        assert_eq!(watch.pass().unwrap(), None);
        assert!(!STOP.load(Ordering::Acquire), "no audited expiry");
        assert!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).is_empty());
    }

    #[test]
    fn owners_and_the_host_walk_racing_commit_the_expiry_once() {
        let host = Host::admitted();
        host.signal("controller", 1).unwrap();
        host.clock.advance_ms(i64::from(PERIOD_MS));
        let store = Shared(Arc::new(host.store()));
        let (a, b) = (
            watch_with(&host, 1, Box::new(store.clone())),
            watch_with(&host, 1, Box::new(store.clone())),
        );
        let expired = std::thread::scope(|s| {
            let owners = [&a, &b].map(|w| {
                s.spawn(move || {
                    w.pass().unwrap();
                })
            });
            let walk = s.spawn(|| {
                let pass = host.deadlines().expire(&store).unwrap();
                assert!(pass.failures.is_empty(), "{:?}", pass.failures);
                pass.expired.len()
            });
            for owner in owners {
                owner.join().unwrap();
            }
            walk.join().unwrap()
        });
        assert!(expired <= 1);
        assert_eq!(host.current("controller"), epoch(2), "one replacement");
        assert_eq!(host.events(LIVENESS_EPOCH_REPLACED_EVENT).len(), 1);
    }

    #[test]
    fn a_supervisor_whose_unit_declares_no_period_arms_nothing() {
        let host = Host::admitted();
        let keys = keys_dir(host.home.path());
        let key_path = keys.join("host-signer.ed25519");
        let audit = host.home.path().join("audit");
        let state = tempfile::tempdir().unwrap();
        let pid = state.path().join("vm.pid");
        let arm = |plan: &serde_json::Value| {
            arm_for_supervisor(&SupervisorTimerInputs {
                plan_json: Some(plan),
                audit_dir: Some(&audit),
                signing_key_path: Some(&key_path),
                vm_state_dir: state.path(),
                pid_file: &pid,
            })
            .unwrap()
            .is_none()
        };
        let mut plan = mvm_core::plan::test_support::PlanFixture::new()
            .tenant(TENANT)
            .workload("reader")
            .build();
        assert!(arm(&serde_json::to_value(&plan).unwrap()), "no topology");
        plan.topology = Some(mvm_contract::plan::topology::TopologyBinding {
            topology: Sha256Digest::from_bytes(&[1; 32]),
            unit: id("reader"),
        });
        assert!(
            arm(&serde_json::to_value(&plan).unwrap()),
            "no period and no written cell"
        );
        assert!(!host.path().exists(), "nothing was read or armed");
    }

    /// Wait until a timer armed in this test has made its first pass. The
    /// pass resolves the mvm home when it starts, so the test must not hand
    /// the environment back before then.
    fn wait_for_first_pass(host: &Host) {
        let dir = mvm_core::config::liveness_dir_at(host.home.path());
        let started = std::time::Instant::now();
        while !dir.exists() {
            assert!(
                started.elapsed() < StdDuration::from_secs(30),
                "the armed timer never made a pass"
            );
            std::thread::sleep(StdDuration::from_millis(5));
        }
    }

    /// The controller's plan, bound to the admitted topology.
    fn controller_plan(host: &Host) -> mvm_core::plan::ExecutionPlan {
        let mut plan = mvm_core::plan::test_support::PlanFixture::new()
            .tenant(TENANT)
            .workload("controller")
            .build();
        let admitted = crate::topology_admission::last_admitted_topology(
            host.home.path(),
            &tenant(),
            Some(&keys_dir(host.home.path())),
        )
        .unwrap()
        .expect("a topology is admitted");
        plan.topology = Some(mvm_contract::plan::topology::TopologyBinding {
            topology: admitted.digest(),
            unit: id("controller"),
        });
        plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
        plan
    }

    #[test]
    fn a_cold_booted_supervisor_arms_the_timer_for_a_unit_with_a_period_or_refuses_to_boot() {
        let host = Host::admitted();
        let key_path = keys_dir(host.home.path()).join("host-signer.ed25519");
        let audit = host.home.path().join("audit");
        let state = tempfile::tempdir().unwrap();
        let pid = state.path().join("vm.pid");
        let plan = serde_json::to_value(controller_plan(&host)).unwrap();
        let inputs = |audit_dir| SupervisorTimerInputs {
            plan_json: Some(&plan),
            audit_dir,
            signing_key_path: Some(&key_path),
            vm_state_dir: state.path(),
            pid_file: &pid,
        };
        let guard = arm_for_supervisor(&inputs(Some(&audit))).unwrap();
        assert!(guard.is_some(), "the unit's deadline has an owner");
        wait_for_first_pass(&host);
        let error = arm_for_supervisor(&inputs(None))
            .err()
            .expect("an expiry nobody could record is refused");
        assert!(format!("{error:#}").contains("audit chain"), "{error:#}");
    }

    #[test]
    fn a_restored_childs_supervisor_arms_the_timer_from_its_verified_plan() {
        let host = Host::admitted();
        let keys = keys_dir(host.home.path());
        let key_path = keys.join("host-signer.ed25519");
        let audit = host.home.path().join("audit");
        let state = tempfile::tempdir().unwrap();
        let pid = state.path().join("vm.pid");
        let signer = crate::audit::host_keypair::load_or_init_at(&keys).unwrap();
        let signed = serde_json::to_value(mvm_core::plan::sign_plan(
            &controller_plan(&host),
            &signer.signing,
            "host:t",
        ))
        .unwrap();
        let armed = crate::supervisor::admission::restored_plan::plan_to_arm(
            Some(&signed),
            true,
            "controller",
            Some(&key_path),
        )
        .expect("the child's own plan verifies")
        .expect("a plan to arm from");
        let guard = arm_for_supervisor(&SupervisorTimerInputs {
            plan_json: Some(&armed),
            audit_dir: Some(&audit),
            signing_key_path: Some(&key_path),
            vm_state_dir: state.path(),
            pid_file: &pid,
        })
        .unwrap();
        assert!(guard.is_some(), "the restored unit's deadline has an owner");
        wait_for_first_pass(&host);
    }
}

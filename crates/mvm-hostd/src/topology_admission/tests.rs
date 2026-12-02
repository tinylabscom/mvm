use std::num::{NonZeroU32, NonZeroU64};
use std::os::unix::fs::PermissionsExt;

use ed25519_dalek::SigningKey;
use mvm_contract::plan::topology::{
    CoreId, CorePlacement, CryptoSuite, IsolationTier, KeyEstablishmentSuite, SealedTransitions,
    StandbyClass, StandbyPair, StateCell, TOPOLOGY_SCHEMA_VERSION, Unit, UnitResources, UnitRole,
    UnmetRequirement, sign_topology,
};
use mvm_contract::timestamp::UtcTimestamp;
use mvm_core::plan::{ExecutionPlan, WorkloadId};
use mvm_core::util::test_env::TestEnv;

use super::*;
use crate::audit::audit_file::verify_audit_chain;
use crate::audit::host_keypair::HostSigner;
use crate::audit::witness::FileWitnessSink;

const TENANT: &str = "acme";

fn t0() -> UtcTimestamp {
    "2026-11-01T00:00:00Z".parse::<UtcTimestamp>().unwrap()
}

struct FixedClock(UtcTimestamp);

impl Clock for FixedClock {
    fn now(&self) -> UtcTimestamp {
        self.0
    }
}

/// A host with its own `MVM_HOME`, host signer and audit chain. Every test
/// holds one, so nothing here reaches the real home.
struct Host {
    _env: TestEnv,
    home: tempfile::TempDir,
    signer: HostSigner,
    emitter: AuditEmitter,
    host_cpus: HostCpus,
    witness: FileWitnessSink,
}

/// A host whose spawn scope cannot carry a CPU set, whatever the machine
/// running the test can do.
fn no_scope_cpuset() -> HostCpus {
    HostCpus {
        scope_cpuset: false,
        online: None,
        isolated: None,
        live: Vec::new(),
    }
}

impl Host {
    fn new() -> Self {
        let (env, home) = crate::test_fixtures::isolated_mvm_home();
        let signer = crate::audit::host_keypair::load_or_init_at(&self::keys_dir(home.path()))
            .expect("host signer");
        let emitter = AuditEmitter::with_dir(signer.signing.clone(), &home.path().join("audit"))
            .expect("emitter");
        let witness = FileWitnessSink::new(home.path().join("witness.jsonl"));
        Self {
            _env: env,
            home,
            signer,
            emitter,
            host_cpus: no_scope_cpuset(),
            witness,
        }
    }

    /// A host whose scope carries a CPU set and that has `online` CPUs.
    fn with_cpus(online: &str) -> Self {
        Self {
            host_cpus: HostCpus {
                scope_cpuset: true,
                online: Some(mvm_contract::protocol::cpu_set::CpuSet::parse(online).unwrap()),
                isolated: None,
                live: Vec::new(),
            },
            ..Self::new()
        }
    }

    fn admit_for(&self, tenant: &str, topology: &Topology) -> Result<TopologyAdmission> {
        let keys = self.keys();
        let mut topology = topology.clone();
        topology.tenant = TenantId(tenant.to_string());
        admit_topology(&TopologyAdmissionRequest {
            tenant: &topology.tenant,
            signed: &self.sign(&topology),
            backend: BackendKind::Firecracker,
            measured_failover: None,
            host_cpus: &self.host_cpus,
            clock: &FixedClock(
                t0().checked_add(std::time::Duration::from_secs(86_400))
                    .unwrap(),
            ),
            host_signer_keys_dir: Some(&keys),
            emitter: &self.emitter,
            witness: Some(&self.witness),
        })
    }

    fn with_memory_budget(memory_mib: u64) -> Self {
        let host = Self::new();
        let cfg = mvm_core::user_config::MvmConfig {
            host_budget_memory_mib: Some(memory_mib),
            ..mvm_core::user_config::MvmConfig::default()
        };
        mvm_core::user_config::save(&cfg, None).expect("writing the host config");
        host
    }

    fn keys(&self) -> PathBuf {
        keys_dir(self.home.path())
    }

    fn sign(&self, topology: &Topology) -> SignedTopology {
        sign_topology_as_host(topology, Some(&self.keys())).expect("signing as the host")
    }

    fn admit_with(
        &self,
        signed: &SignedTopology,
        backend: BackendKind,
        measured: Option<MeasuredFailoverMs>,
        now: UtcTimestamp,
    ) -> Result<TopologyAdmission> {
        let keys = self.keys();
        admit_topology(&TopologyAdmissionRequest {
            tenant: &TenantId(TENANT.to_string()),
            signed,
            backend,
            measured_failover: measured,
            host_cpus: &self.host_cpus,
            clock: &FixedClock(now),
            host_signer_keys_dir: Some(&keys),
            emitter: &self.emitter,
            witness: Some(&self.witness),
        })
    }

    fn admit(&self, signed: &SignedTopology) -> Result<TopologyAdmission> {
        self.admit_with(
            signed,
            BackendKind::Firecracker,
            None,
            t0().checked_add(std::time::Duration::from_secs(86_400))
                .unwrap(),
        )
    }

    fn tenant_dir(&self) -> PathBuf {
        record::tenant_dir(self.home.path(), TENANT)
    }

    fn records(&self) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(self.tenant_dir()) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn witness_path(&self) -> PathBuf {
        self.home.path().join("witness.jsonl")
    }

    fn chain_path(&self) -> PathBuf {
        self.home
            .path()
            .join("audit")
            .join(format!("{TENANT}.jsonl"))
    }

    fn entries(&self) -> Vec<serde_json::Value> {
        let Ok(content) = std::fs::read_to_string(self.chain_path()) else {
            return Vec::new();
        };
        content
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["entry"].clone())
            .collect()
    }

    fn last_entry(&self) -> serde_json::Value {
        self.entries().pop().expect("an audit entry")
    }
}

fn keys_dir(home: &Path) -> PathBuf {
    mvm_core::config::mvm_keys_dir_at(home)
}

fn unit(name: &str, role: UnitRole) -> Unit {
    Unit {
        workload: WorkloadId(name.to_string()),
        role,
        recipe: Sha256Digest::from_bytes(&[name.len() as u8; 32]),
        resources: UnitResources {
            cpus: 1,
            mem_mib: 256,
            disk_mib: 512,
        },
        placement: CorePlacement::Floating,
        min_isolation: None,
        liveness_period_ms: None,
        require_isolated_cores: false,
        permits: SealedTransitions::default(),
    }
}

pub(crate) fn topology(generation: u64) -> Topology {
    Topology {
        schema_version: TOPOLOGY_SCHEMA_VERSION,
        tenant: TenantId(TENANT.to_string()),
        generation,
        valid_from: t0(),
        valid_until: t0()
            .checked_add(std::time::Duration::from_secs(2_592_000))
            .unwrap(),
        suite: CryptoSuite::CLASSICAL,
        units: vec![
            unit("controller", UnitRole::Controller),
            unit("worker", UnitRole::Worker),
        ],
        standby_pairs: Vec::new(),
        cells: Vec::new(),
        edges: Vec::new(),
        succession: Vec::new(),
    }
}

fn warm_pair(bound_ms: u32) -> StandbyPair {
    StandbyPair {
        active: WorkloadId("controller".to_string()),
        standby: WorkloadId("worker".to_string()),
        class: StandbyClass::Warm,
        recovery_bound_ms: NonZeroU32::new(bound_ms),
    }
}

fn refusal(err: &anyhow::Error) -> &TopologyRefused {
    err.downcast_ref::<TopologyRefused>()
        .unwrap_or_else(|| panic!("expected a topology refusal, got {err:#}"))
}

fn admitted(outcome: TopologyAdmission) -> AdmittedTopology {
    match outcome {
        TopologyAdmission::Admitted(a) => a,
        TopologyAdmission::AlreadyAdmitted(_) => panic!("expected a new admission"),
    }
}

#[test]
fn a_host_signed_topology_is_admitted_sealed_and_audited() {
    let host = Host::new();
    let topology = topology(3);
    let signed = host.sign(&topology);

    let admitted = admitted(host.admit(&signed).expect("admits"));

    assert_eq!(admitted.digest, topology.digest());
    assert_eq!(admitted.topology, topology);
    let record: AdmittedTopologyRecord =
        serde_json::from_slice(&std::fs::read(&admitted.record_path).unwrap()).unwrap();
    assert_eq!(record.generation, 3);
    assert_eq!(record.digest, topology.digest());
    assert_eq!(
        record.admitted_at,
        t0().checked_add(std::time::Duration::from_secs(86_400))
            .unwrap()
    );
    let trusted = trusted_topology_signers(Some(&host.keys())).unwrap();
    let refs: Vec<(&str, &VerifyingKey)> = trusted.iter().map(|(i, k)| (i.as_str(), k)).collect();
    assert_eq!(verify_topology(&record.signed, &refs).unwrap(), topology);
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&admitted.record_path), 0o600);
    assert_eq!(mode(&host.tenant_dir()), 0o700);

    let entry = host.last_entry();
    assert_eq!(entry["event"], TOPOLOGY_ADMITTED_EVENT);
    assert_eq!(entry["tenant"], TENANT);
    assert_eq!(
        entry["labels"]["topology_digest"],
        topology.digest().as_str()
    );
    assert_eq!(entry["labels"]["generation"], "3");
    assert_eq!(entry["labels"]["signer_id"], host_signer_id());
}

#[test]
fn a_topology_from_an_unknown_signer_is_refused_with_only_the_payload_hash() {
    let host = Host::new();
    let stranger = SigningKey::from_bytes(&[9; 32]);
    let signed = sign_topology(&topology(1), &stranger, "fleet:stranger").unwrap();

    let err = host
        .admit(&signed)
        .expect_err("an unknown signer is refused");

    assert_eq!(refusal(&err).stage, RefusalStage::Signature);
    assert!(host.records().is_empty());
    let entry = host.last_entry();
    assert_eq!(entry["event"], TOPOLOGY_ADMISSION_REFUSED_EVENT);
    assert_eq!(entry["labels"]["stage"], "signature");
    assert_eq!(
        entry["labels"]["payload_sha256"],
        Sha256Digest::from_bytes(&sha256(&signed.signed.payload)).as_str()
    );
    assert!(entry["labels"].get("topology_digest").is_none());
    assert!(entry["labels"].get("generation").is_none());
}

#[test]
fn a_tampered_topology_is_refused_at_the_signature() {
    let host = Host::new();
    let mut signed = host.sign(&topology(1));
    signed.signed.payload = serde_json::to_vec(&topology(2)).unwrap();

    let err = host.admit(&signed).expect_err("a tampered body is refused");

    assert_eq!(refusal(&err).stage, RefusalStage::Signature);
    assert!(host.records().is_empty());
    assert_eq!(host.last_entry()["labels"]["stage"], "signature");
}

#[test]
fn a_topology_is_refused_before_and_after_its_validity_window() {
    let host = Host::new();
    let topology = topology(1);
    let signed = host.sign(&topology);

    for now in [
        t0().checked_sub(std::time::Duration::from_secs(1)).unwrap(),
        topology.valid_until,
    ] {
        let err = host
            .admit_with(&signed, BackendKind::Firecracker, None, now)
            .expect_err("outside the window");
        assert_eq!(refusal(&err).stage, RefusalStage::Window, "at {now}");
        let entry = host.last_entry();
        assert_eq!(entry["labels"]["stage"], "validity_window");
        assert_eq!(entry["labels"]["generation"], "1");
    }
    assert!(host.records().is_empty());
}

#[test]
fn a_generation_lower_than_the_last_admitted_is_refused() {
    let host = Host::new();
    admitted(host.admit(&host.sign(&topology(5))).unwrap());

    let err = host
        .admit(&host.sign(&topology(4)))
        .expect_err("lower generation");

    assert_eq!(refusal(&err).stage, RefusalStage::Generation);
    assert_eq!(host.records().len(), 1);
    let entry = host.last_entry();
    assert_eq!(entry["labels"]["stage"], "generation");
    assert_eq!(entry["labels"]["generation"], "4");
}

#[test]
fn readmitting_the_same_generation_and_digest_writes_nothing() {
    let host = Host::new();
    let signed = host.sign(&topology(2));
    let first = admitted(host.admit(&signed).unwrap());
    let sealed = std::fs::read(&first.record_path).unwrap();
    let entries = host.entries().len();

    let again = host
        .admit_with(
            &signed,
            BackendKind::Firecracker,
            None,
            t0().checked_add(std::time::Duration::from_secs(172_800))
                .unwrap(),
        )
        .unwrap();

    let TopologyAdmission::AlreadyAdmitted(again) = again else {
        panic!("expected the generation on record");
    };
    assert_eq!(again.record_path, first.record_path);
    assert_eq!(std::fs::read(&first.record_path).unwrap(), sealed);
    assert_eq!(host.entries().len(), entries, "no second entry");
}

#[test]
fn the_same_generation_with_another_digest_is_refused() {
    let host = Host::new();
    admitted(host.admit(&host.sign(&topology(2))).unwrap());
    let mut other = topology(2);
    other.units[1].resources.mem_mib = 512;

    let err = host
        .admit(&host.sign(&other))
        .expect_err("conflicting digest");

    assert_eq!(refusal(&err).stage, RefusalStage::Generation);
    assert_eq!(host.records().len(), 1);
    assert_eq!(
        host.last_entry()["labels"]["topology_digest"],
        other.digest().as_str()
    );
}

#[test]
fn a_higher_generation_is_a_new_record_beside_the_earlier_one() {
    let host = Host::new();
    let first = admitted(host.admit(&host.sign(&topology(1))).unwrap());
    let sealed = std::fs::read(&first.record_path).unwrap();

    let second = admitted(host.admit(&host.sign(&topology(2))).unwrap());

    assert_ne!(first.record_path, second.record_path);
    assert_eq!(std::fs::read(&first.record_path).unwrap(), sealed);
    assert_eq!(host.records().len(), 2);
}

#[test]
fn each_unmet_requirement_is_refused_named_and_persists_nothing() {
    let host = Host::new();
    let fifty = MeasuredFailoverMs(NonZeroU32::new(50).unwrap());
    let two_hundred = MeasuredFailoverMs(NonZeroU32::new(200).unwrap());
    let mut cases: Vec<(Topology, BackendKind, Option<MeasuredFailoverMs>)> = Vec::new();

    let mut exclusive = topology(1);
    exclusive.units[0].placement = CorePlacement::Exclusive(vec![CoreId(0)]);
    cases.push((exclusive, BackendKind::Qemu, None));

    let mut isolation = topology(1);
    isolation.units[0].min_isolation = Some(IsolationTier::Vm);
    cases.push((isolation, BackendKind::Qemu, None));

    let mut unmeasured = topology(1);
    unmeasured.standby_pairs = vec![warm_pair(100)];
    cases.push((unmeasured.clone(), BackendKind::Firecracker, None));
    cases.push((
        unmeasured.clone(),
        BackendKind::Firecracker,
        Some(two_hundred),
    ));
    cases.push((unmeasured, BackendKind::Firecracker, Some(fifty)));

    let mut cell = topology(1);
    cell.cells = vec![StateCell {
        name: "setpoint".to_string(),
        writer: WorkloadId("controller".to_string()),
        readers: Vec::new(),
        size_bytes: NonZeroU64::new(64).unwrap(),
        update: Default::default(),
        per_write_audit: false,
    }];
    cases.push((cell.clone(), BackendKind::Wasm, None));
    let mut follow = cell.clone();
    follow.cells[0].update = mvm_contract::plan::topology::CellUpdate::Follow;
    cases.push((follow, BackendKind::Firecracker, None));
    let mut per_write = cell;
    per_write.cells[0].per_write_audit = true;
    cases.push((per_write, BackendKind::Firecracker, None));

    let mut liveness = topology(1);
    liveness.units[0].liveness_period_ms = NonZeroU32::new(50);
    cases.push((liveness, BackendKind::Firecracker, None));

    let mut suite = topology(1);
    suite.suite.key_establishment = KeyEstablishmentSuite::X25519MlKem768;
    cases.push((suite, BackendKind::Firecracker, None));

    let mut kinds = Vec::new();
    for (topology, backend, measured) in cases {
        let unmet: UnmetRequirement =
            check_requirements(&topology, ResourceControls::for_backend(backend), measured)
                .expect_err("the case states an unmet requirement");
        kinds.push(std::mem::discriminant(&unmet));

        let err = host
            .admit_with(
                &host.sign(&topology),
                backend,
                measured,
                t0().checked_add(std::time::Duration::from_secs(86_400))
                    .unwrap(),
            )
            .expect_err("an unmet requirement is refused");

        let refused = refusal(&err);
        assert_eq!(refused.stage, RefusalStage::Requirements);
        assert_eq!(refused.detail, unmet.to_string());
        assert!(host.records().is_empty(), "{unmet} persisted a record");
        let entry = host.last_entry();
        assert_eq!(entry["labels"]["stage"], "requirements");
        assert_eq!(
            entry["labels"]["reason"],
            "the backend does not enforce a stated requirement"
        );
        assert_eq!(
            entry["labels"]["topology_digest"],
            topology.digest().as_str()
        );
    }
    kinds.dedup();
    assert_eq!(kinds.len(), 10, "every requirement kind is covered once");
}

#[test]
fn a_liveness_period_is_admitted_where_a_supervisor_holds_the_deadline() {
    use mvm_contract::plan::topology::requirements::{
        MAX_LIVENESS_PERIOD_MS, MIN_LIVENESS_PERIOD_MS,
    };
    let host = Host::new();
    let now = t0()
        .checked_add(std::time::Duration::from_secs(86_400))
        .unwrap();
    let watched = |period_ms: u32| {
        let mut topology = topology(1);
        topology.units[0].liveness_period_ms = NonZeroU32::new(period_ms);
        topology
    };
    let unit = topology(1).units[0].workload.clone();

    // No owner for the deadline: refused, whatever the period.
    for backend in [
        BackendKind::Firecracker,
        BackendKind::Qemu,
        BackendKind::Wasm,
        BackendKind::WebLinux,
    ] {
        let topology = watched(5_000);
        let err = host
            .admit_with(&host.sign(&topology), backend, None, now)
            .expect_err("no process holds a deadline on this backend");
        assert_eq!(
            refusal(&err).detail,
            UnmetRequirement::LivenessPeriod {
                unit: unit.clone(),
                period_ms: NonZeroU32::new(5_000).unwrap(),
            }
            .to_string(),
            "{backend:?}"
        );
    }

    // An owner, and the range still applies.
    for backend in [
        BackendKind::Libkrun,
        BackendKind::Hvf,
        BackendKind::AppleContainer,
    ] {
        for period_ms in [MIN_LIVENESS_PERIOD_MS - 1, MAX_LIVENESS_PERIOD_MS + 1] {
            let topology = watched(period_ms);
            let err = host
                .admit_with(&host.sign(&topology), backend, None, now)
                .expect_err("outside the range the host holds");
            assert_eq!(
                refusal(&err).detail,
                UnmetRequirement::LivenessPeriodOutOfRange {
                    unit: unit.clone(),
                    period_ms: NonZeroU32::new(period_ms).unwrap(),
                }
                .to_string(),
                "{backend:?} {period_ms}"
            );
        }
    }
    assert!(host.records().is_empty(), "no refusal persisted a record");

    // The same generation presented on each: admitted once, then recognised.
    let topology = watched(MIN_LIVENESS_PERIOD_MS);
    for backend in [
        BackendKind::Libkrun,
        BackendKind::Hvf,
        BackendKind::AppleContainer,
    ] {
        host.admit_with(&host.sign(&topology), backend, None, now)
            .unwrap_or_else(|e| panic!("{backend:?} holds the deadline: {e:#}"));
    }
    assert_eq!(host.records().len(), 1);
}

#[test]
fn a_topology_over_the_host_budget_is_refused() {
    let host = Host::with_memory_budget(300);

    let err = host
        .admit(&host.sign(&topology(1)))
        .expect_err("512 MiB of units over a 300 MiB budget");

    assert_eq!(refusal(&err).stage, RefusalStage::Budget);
    assert!(host.records().is_empty());
    assert_eq!(host.last_entry()["labels"]["stage"], "budget");
}

#[test]
fn a_topology_within_the_host_budget_leaves_no_hold_behind() {
    let host = Host::with_memory_budget(600);

    admitted(host.admit(&host.sign(&topology(1))).unwrap());
    // A held probe would charge 512 MiB and refuse the next generation.
    admitted(host.admit(&host.sign(&topology(2))).unwrap());
}

#[test]
fn a_topology_naming_another_tenant_is_refused() {
    let host = Host::new();
    let mut other = topology(1);
    other.tenant = TenantId("globex".to_string());

    let err = host.admit(&host.sign(&other)).expect_err("tenant mismatch");

    assert_eq!(refusal(&err).stage, RefusalStage::Tenant);
    assert!(host.records().is_empty());
    assert_eq!(host.last_entry()["labels"]["stage"], "tenant");
}

#[test]
fn a_tenant_that_is_not_one_path_component_is_refused_before_anything_is_written() {
    let host = Host::new();
    let signed = host.sign(&topology(1));
    let keys = host.keys();

    let err = admit_topology(&TopologyAdmissionRequest {
        tenant: &TenantId("../acme".to_string()),
        signed: &signed,
        backend: BackendKind::Firecracker,
        measured_failover: None,
        host_cpus: &no_scope_cpuset(),
        clock: &FixedClock(
            t0().checked_add(std::time::Duration::from_secs(86_400))
                .unwrap(),
        ),
        host_signer_keys_dir: Some(&keys),
        emitter: &host.emitter,
        witness: Some(&host.witness),
    })
    .expect_err("a path is not a tenant");

    assert_eq!(refusal(&err).stage, RefusalStage::Tenant);
    assert!(!mvm_core::config::topologies_dir_at(host.home.path()).exists());
}

#[test]
fn the_topology_audit_chain_verifies_after_admissions_and_refusals() {
    let host = Host::new();
    admitted(host.admit(&host.sign(&topology(1))).unwrap());
    let stranger = SigningKey::from_bytes(&[7; 32]);
    host.admit(&sign_topology(&topology(2), &stranger, "fleet:x").unwrap())
        .unwrap_err();
    host.admit(&host.sign(&topology(1))).unwrap();
    host.admit(&host.sign(&topology(0))).unwrap_err();
    admitted(host.admit(&host.sign(&topology(2))).unwrap());

    let events: Vec<String> = host
        .entries()
        .iter()
        .map(|e| e["event"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        events,
        [
            TOPOLOGY_ADMITTED_EVENT,
            TOPOLOGY_ADMISSION_REFUSED_EVENT,
            TOPOLOGY_ADMISSION_REFUSED_EVENT,
            TOPOLOGY_ADMITTED_EVENT,
        ]
    );
    assert_eq!(
        verify_audit_chain(&host.chain_path(), &host.signer.verifying).expect("chain verifies"),
        4
    );
}

fn placed(generation: u64, cores: &[u32]) -> Topology {
    let mut topology = topology(generation);
    topology.units[1].placement =
        CorePlacement::Exclusive(cores.iter().map(|c| CoreId(*c)).collect());
    topology
}

#[test]
fn exclusive_placement_is_admitted_where_the_scope_carries_a_cpu_set() {
    let host = Host::with_cpus("0-7");
    admitted(host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap());
}

#[test]
fn exclusive_placement_on_a_core_the_host_lacks_is_refused_and_persists_nothing() {
    let host = Host::with_cpus("0-3");
    let err = host.admit_for(TENANT, &placed(1, &[3, 4])).unwrap_err();
    let refused = refusal(&err);
    assert_eq!(refused.stage, RefusalStage::Requirements);
    assert!(
        refused.detail.contains("no such core"),
        "{}",
        refused.detail
    );
    assert!(host.records().is_empty());
}

#[test]
fn exclusive_placement_another_tenant_holds_is_refused() {
    let host = Host::with_cpus("0-7");
    admitted(host.admit_for("other", &placed(1, &[3, 4])).unwrap());
    let err = host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap_err();
    let refused = refusal(&err);
    assert_eq!(refused.stage, RefusalStage::Requirements);
    assert!(
        refused.detail.contains("tenant other"),
        "{}",
        refused.detail
    );
    // A disjoint set beside it is fine.
    admitted(host.admit_for(TENANT, &placed(1, &[5])).unwrap());
}

#[test]
fn exclusive_placement_without_a_scope_cpu_set_is_refused_by_requirement() {
    // A host whose scopes are not confined to the cores they ask for (the
    // probe said so): an exclusive core is refused with a fixed reason, and a
    // topology of floating units only is still admitted.
    let host = Host::new();
    let err = host.admit_for(TENANT, &placed(1, &[0])).unwrap_err();
    let refused = refusal(&err);
    assert_eq!(refused.stage, RefusalStage::Requirements);
    assert_eq!(refused.reason, CANNOT_CONFINE);
    assert_eq!(host.last_entry()["labels"]["reason"], CANNOT_CONFINE);
    admitted(host.admit_for(TENANT, &topology(1)).unwrap());
}

const WITNESS_REQUIRED: &str = "topology admission refused at witness: the critical-systems \
     profile requires an off-host audit witness; set MVM_AUDIT_WITNESS to an http(s) URL or a \
     path the host cannot rewrite";

#[test]
fn without_a_witness_admission_is_refused_first_and_persists_nothing() {
    let host = Host::new();
    let keys = host.keys();
    // Signed by a stranger: the witness stage runs before the signature.
    let stranger = SigningKey::from_bytes(&[9; 32]);
    let signed = sign_topology(&topology(1), &stranger, "fleet:stranger").unwrap();

    let err = admit_topology(&TopologyAdmissionRequest {
        tenant: &TenantId(TENANT.to_string()),
        signed: &signed,
        backend: BackendKind::Firecracker,
        measured_failover: None,
        host_cpus: &no_scope_cpuset(),
        clock: &FixedClock(t0()),
        host_signer_keys_dir: Some(&keys),
        emitter: &host.emitter,
        witness: None,
    })
    .expect_err("no witness is configured");

    assert_eq!(refusal(&err).stage, RefusalStage::Witness);
    assert_eq!(err.to_string(), WITNESS_REQUIRED);
    assert!(host.records().is_empty());
    let entry = host.last_entry();
    assert_eq!(entry["event"], TOPOLOGY_ADMISSION_REFUSED_EVENT);
    assert_eq!(entry["labels"]["stage"], "witness");
    assert!(entry["labels"].get("topology_digest").is_none());
}

#[test]
fn an_admission_sends_a_root_covering_its_entry_to_the_witness() {
    let host = Host::new();
    admitted(host.admit(&host.sign(&topology(1))).unwrap());

    let witnessed = std::fs::read_to_string(host.witness_path()).expect("the witness was written");
    let root: mvm_contract::merkle::SignedAuditRoot =
        serde_json::from_str(witnessed.lines().last().unwrap()).unwrap();
    assert_eq!(root.tree_size, host.entries().len() as u64);

    admitted(host.admit(&host.sign(&topology(2))).unwrap());
    let witnessed = std::fs::read_to_string(host.witness_path()).unwrap();
    assert_eq!(
        witnessed.lines().count(),
        2,
        "the next generation is witnessed too"
    );
}

/// A machine under the host's home whose live marker names this test process.
fn running(host: &Host, name: &str) -> PathBuf {
    let dir = mvm_core::config::vm_state_dir_at(host.home.path(), name);
    mvm_core::config::create_private_dir(&dir).unwrap();
    std::fs::write(dir.join("libkrun.pid"), std::process::id().to_string()).unwrap();
    dir
}

/// A running machine whose persisted plan runs `workload` for `tenant`.
fn running_plan(host: &Host, name: &str, plan: &ExecutionPlan) {
    let path = running(host, name).join(crate::audit::plan_persist::PLAN_FILENAME);
    std::fs::write(&path, serde_json::to_vec(plan).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn plan_for(tenant: &str, workload: &str) -> ExecutionPlan {
    mvm_core::plan::test_support::PlanFixture::new()
        .tenant(tenant)
        .workload(workload)
        .build()
}

/// A plan that boots `topology`'s unit `workload` exactly, bound to it.
fn bound_plan(topology: &Topology, workload: &str) -> ExecutionPlan {
    let unit = topology
        .units
        .iter()
        .find(|unit| unit.workload.0 == workload)
        .unwrap();
    let mut plan = plan_for(&topology.tenant.0, workload);
    plan.image.sha256 = unit
        .recipe
        .as_str()
        .trim_start_matches("sha256:")
        .to_string();
    plan.resources.cpus = unit.resources.cpus;
    plan.resources.mem_mib = unit.resources.mem_mib;
    plan.resources.disk_mib = unit.resources.disk_mib;
    plan.topology = Some(mvm_contract::plan::topology::TopologyBinding {
        topology: topology.digest(),
        unit: unit.workload.clone(),
    });
    plan
}

/// The machine names a running-units refusal lists.
fn strays(host: &Host, topology: &Topology) -> Vec<String> {
    let err = host.admit(&host.sign(topology)).unwrap_err();
    let refused = refusal(&err);
    assert_eq!(
        refused.stage,
        RefusalStage::RunningUnits,
        "{}",
        refused.detail
    );
    assert_eq!(host.last_entry()["labels"]["stage"], "running_units");
    refused
        .detail
        .trim_start_matches("stop them first: ")
        .split(", ")
        .map(str::to_string)
        .collect()
}

#[test]
fn a_first_admission_refuses_every_running_machine_of_the_tenant() {
    let host = Host::new();
    // Even one that shares a unit's name: nothing could have bound it yet.
    running_plan(&host, "worker-vm", &plan_for(TENANT, "worker"));
    running_plan(&host, "stray-vm", &plan_for(TENANT, "stray"));
    // A process of its own: one the planned machines' does not explain.
    let mut other_process = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .unwrap();
    let mystery = running(&host, "mystery-vm");
    std::fs::write(mystery.join("libkrun.pid"), other_process.id().to_string()).unwrap();
    running_plan(&host, "globex-vm", &plan_for("globex", "stray"));

    let mut listed = strays(&host, &topology(1));
    other_process.kill().unwrap();
    other_process.wait().unwrap();
    listed.sort();
    assert_eq!(
        listed,
        [
            "mystery-vm (its plan cannot be read)",
            "stray-vm",
            "worker-vm"
        ]
    );
    assert!(host.records().is_empty());
}

#[test]
fn a_running_unit_bound_to_the_admitted_generation_lets_the_next_one_admit() {
    let host = Host::new();
    let first = topology(1);
    admitted(host.admit(&host.sign(&first)).unwrap());
    // Floating units stay launchable: a bound, running one does not block
    // the next generation that still names it.
    running_plan(&host, "worker-vm", &bound_plan(&first, "worker"));
    running_plan(&host, "globex-vm", &plan_for("globex", "stray"));

    admitted(host.admit(&host.sign(&topology(2))).unwrap());
}

#[test]
fn a_running_unit_not_bound_exactly_to_the_admitted_generation_is_a_stray() {
    let first = topology(1);
    let other_image = {
        let mut plan = bound_plan(&first, "worker");
        plan.image.sha256 = "ab".repeat(32);
        plan
    };
    let other_generation = bound_plan(&topology(9), "worker");
    let dropped = {
        let mut next = topology(2);
        next.units.retain(|unit| unit.workload.0 != "worker");
        next
    };
    for (plan, next) in [
        (plan_for(TENANT, "worker"), topology(2)),
        (other_image, topology(2)),
        (other_generation, topology(2)),
        (bound_plan(&first, "worker"), dropped),
    ] {
        let host = Host::new();
        admitted(host.admit(&host.sign(&first)).unwrap());
        running_plan(&host, "worker-vm", &plan);
        assert_eq!(strays(&host, &next), ["worker-vm"]);
        assert_eq!(host.records().len(), 1);
    }
}

#[test]
fn a_running_unit_whose_placement_or_isolation_changes_is_a_stray() {
    let first = topology(1);
    let mut placed = topology(2);
    placed.units[1].placement = CorePlacement::Exclusive(vec![CoreId(1)]);
    let mut isolated = topology(2);
    isolated.units[1].min_isolation = Some(IsolationTier::Task);
    for next in [placed, isolated] {
        let host = Host::with_cpus("0-7");
        admitted(host.admit(&host.sign(&first)).unwrap());
        running_plan(&host, "worker-vm", &bound_plan(&first, "worker"));
        assert_eq!(strays(&host, &next), ["worker-vm"]);
    }
}

#[test]
fn a_placement_record_naming_another_unit_than_the_plan_makes_a_stray() {
    let host = Host::new();
    let first = topology(1);
    admitted(host.admit(&host.sign(&first)).unwrap());
    running_plan(&host, "worker-vm", &bound_plan(&first, "worker"));
    let dir = mvm_core::config::vm_state_dir_at(host.home.path(), "worker-vm");
    let owner = PlacementOwner {
        tenant: TenantId(TENANT.to_string()),
        workload: WorkloadId("controller".to_string()),
        exclusive: false,
    };
    placement::record_owner(&dir, &owner).unwrap();

    assert_eq!(
        strays(&host, &topology(2)),
        ["worker-vm (its placement record names another unit)"]
    );
}

#[test]
fn an_unreadable_machines_dir_refuses_admission() {
    let host = Host::new();
    // A file where the dir goes: unlistable whoever runs the test.
    let vms = mvm_core::config::vms_dir_at(host.home.path());
    std::fs::write(&vms, b"not a directory").unwrap();

    let err = host.admit(&host.sign(&topology(1))).unwrap_err();

    let refused = refusal(&err);
    assert_eq!(refused.stage, RefusalStage::RunningUnits);
    assert_eq!(refused.reason, MACHINES_UNREADABLE, "{refused}");
    assert!(host.records().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn a_running_machine_dir_not_named_in_utf8_refuses_admission() {
    use std::os::unix::ffi::OsStrExt;
    let host = Host::new();
    let vms = mvm_core::config::vms_dir_at(host.home.path());
    let dir = vms.join(std::ffi::OsStr::from_bytes(b"vm-\xff"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("libkrun.pid"), std::process::id().to_string()).unwrap();

    let err = host.admit(&host.sign(&topology(1))).unwrap_err();
    assert_eq!(refusal(&err).stage, RefusalStage::RunningUnits);
}

#[test]
fn a_refusal_for_a_tenant_that_names_no_chain_writes_nothing() {
    let host = Host::new();
    let long = "t".repeat(300);
    for tenant in ["../x", "a/b", "", "a\0b", long.as_str(), ".", ".."] {
        let err = refuse_before_admission(
            &host.emitter,
            &TenantId(tenant.to_string()),
            b"{}",
            BackendKind::Firecracker,
            RefusalStage::Document,
            "unreadable",
            "",
        );
        assert_eq!(refusal(&err).stage, RefusalStage::Tenant, "{tenant:?}");
    }
    let written: Vec<_> = std::fs::read_dir(host.home.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|name| name.to_string_lossy().ends_with(".jsonl"))
        .collect();
    assert!(written.is_empty(), "{written:?}");
    assert!(host.entries().is_empty());
}

/// Neither a signer ID nor anything out of the payload reaches the chain: the
/// audited reason is one of a fixed set.
#[test]
fn a_signature_refusal_audits_none_of_the_signer_or_payload() {
    let host = Host::new();
    let stranger = SigningKey::from_bytes(&[9; 32]);
    let unknown = sign_topology(&topology(1), &stranger, "fleet:SECRETSIGNER").unwrap();
    let mut unparseable = host.sign(&topology(1));
    let payload = br#"{"schema_version":1,"tenant":"SECRETPAYLOAD"}"#.to_vec();
    unparseable.signed.signature = ed25519_dalek::Signer::sign(&host.signer.signing, &payload)
        .to_bytes()
        .to_vec();
    unparseable.signed.payload = payload;
    for (signed, reason) in [
        (unknown, "unknown signer"),
        (unparseable, "payload is not a topology"),
    ] {
        let err = host.admit(&signed).unwrap_err();
        assert_eq!(refusal(&err).reason, reason, "{err:#}");
        let entry = host.last_entry();
        assert_eq!(entry["labels"]["reason"], reason);
        let entry = entry.to_string();
        assert!(!entry.contains("SECRET"), "{entry}");
    }
}

/// The caller's probe is older than the signature; a machine that started
/// since, holding the cores this topology wants, is seen under the lock.
#[test]
fn placement_sees_a_machine_started_after_the_callers_probe() {
    let host = Host::with_cpus("0-7");
    assert!(
        host.host_cpus.live.is_empty(),
        "the stale probe saw nothing"
    );
    let dir = running(&host, "late-vm");
    std::fs::write(dir.join("spawn-scope-cpus"), "2-3").unwrap();
    let owner = PlacementOwner {
        tenant: TenantId("other".to_string()),
        workload: WorkloadId("late".to_string()),
        exclusive: true,
    };
    placement::record_owner(&dir, &owner).unwrap();

    let err = host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap_err();
    let refused = refusal(&err);
    assert_eq!(refused.stage, RefusalStage::Requirements);
    assert!(refused.detail.contains("late-vm"), "{}", refused.detail);
}

/// A builder VM has no plan; it does not hold back any tenant's admission. A
/// workload given a builder-like name still has a plan, and is checked.
#[test]
fn a_running_builder_vm_does_not_block_admission() {
    let builder =
        mvm_core::naming::persistent_builder_vm_name(mvm_core::naming::BuilderVmSlot::Hvf, "demo");
    let unreadable = format!("{builder} (its plan cannot be read)");
    {
        let host = Host::new();
        let dir = running(&host, &builder);
        // Without the marker only the builder launch path writes, a name proves nothing.
        assert_eq!(
            strays(&host, &topology(1)),
            std::slice::from_ref(&unreadable)
        );
        mvm_core::naming::mark_builder_state_dir(&dir).unwrap();
        admitted(host.admit(&host.sign(&topology(1))).unwrap());
    }
    {
        // A marked dir that a placement owner record claims is no builder.
        let host = Host::new();
        let dir = running(&host, &builder);
        mvm_core::naming::mark_builder_state_dir(&dir).unwrap();
        placement::record_owner(
            &dir,
            &PlacementOwner {
                tenant: TenantId(TENANT.to_string()),
                workload: WorkloadId("worker".to_string()),
                exclusive: false,
            },
        )
        .unwrap();
        assert_eq!(strays(&host, &topology(1)), [unreadable]);
    }
    // A workload given a builder-like name has a plan, and is checked.
    let host = Host::new();
    let impostor = mvm_core::naming::builder_shell_vm_name("impostor");
    let dir = running(&host, &impostor);
    mvm_core::naming::mark_builder_state_dir(&dir).unwrap();
    running_plan(&host, &impostor, &plan_for(TENANT, "stray"));
    assert_eq!(strays(&host, &topology(1)), [impostor]);
}

#[test]
fn a_witness_that_cannot_keep_roots_is_refused() {
    for target in ["relative/roots.jsonl", "/dev/null", "/dev/stdout"] {
        let host = Host::new();
        let keys = host.keys();
        let sink = FileWitnessSink::new(target);
        let err = admit_topology(&TopologyAdmissionRequest {
            tenant: &TenantId(TENANT.to_string()),
            signed: &host.sign(&topology(1)),
            backend: BackendKind::Firecracker,
            measured_failover: None,
            host_cpus: &no_scope_cpuset(),
            clock: &FixedClock(
                t0().checked_add(std::time::Duration::from_secs(86_400))
                    .unwrap(),
            ),
            host_signer_keys_dir: Some(&keys),
            emitter: &host.emitter,
            witness: Some(&sink),
        })
        .expect_err("refused");
        assert_eq!(refusal(&err).stage, RefusalStage::Witness, "{target}");
        assert!(host.records().is_empty());
    }
}

/// Each failed delivery says what happens next, and says it truly: a refused
/// send or an unreadable history goes out with the next admission, a
/// disagreeing mark is reported until it is resolved.
#[test]
fn a_failed_delivery_says_what_happens_next() {
    use crate::audit::witness::RootDelivery;
    let said = |outcome| match witness_delivery(outcome, "the sink") {
        WitnessDelivery::Failed(message) => message,
        other => panic!("{other:?}"),
    };
    for outcome in [Ok(RootDelivery::Diverged), Ok(RootDelivery::MarkAhead)] {
        assert!(said(outcome).ends_with(UNTIL_RESOLVED));
    }
    for outcome in [
        Ok(RootDelivery::HistoryUnreadable),
        Err(anyhow::anyhow!("refused")),
    ] {
        assert!(said(outcome).ends_with("the next admission sends it"));
    }
    let unrecorded = said(Err(
        anyhow::anyhow!("disk full").context(crate::audit::witness::MarkNotRecorded)
    ));
    assert!(unrecorded.contains("reached the sink"), "{unrecorded}");
    assert!(!unrecorded.contains("did not accept"), "{unrecorded}");
}

/// A send that fails after the admission is reported, not hidden: the
/// generation stays admitted.
#[test]
fn a_failed_witness_send_is_reported_with_the_admission() {
    let host = Host::new();
    let keys = host.keys();
    let sink = FailingSink;
    let outcome = admit_topology(&TopologyAdmissionRequest {
        tenant: &TenantId(TENANT.to_string()),
        signed: &host.sign(&topology(1)),
        backend: BackendKind::Firecracker,
        measured_failover: None,
        host_cpus: &no_scope_cpuset(),
        clock: &FixedClock(
            t0().checked_add(std::time::Duration::from_secs(86_400))
                .unwrap(),
        ),
        host_signer_keys_dir: Some(&keys),
        emitter: &host.emitter,
        witness: Some(&sink),
    })
    .expect("admitted");
    assert!(matches!(
        admitted(outcome).witness,
        WitnessDelivery::Failed(_)
    ));
    assert_eq!(host.records().len(), 1);
}

/// Signatures carry no domain tag: plans, verb grants and topologies are kept
/// apart by their strict, disjoint shapes. Neither direction may verify.
#[test]
fn a_signed_plan_and_a_signed_topology_never_verify_as_each_other() {
    let host = Host::new();
    let trusted = trusted_topology_signers(Some(&host.keys())).unwrap();
    let refs: Vec<(&str, &VerifyingKey)> = trusted.iter().map(|(i, k)| (i.as_str(), k)).collect();
    let plan = plan_for(TENANT, "worker");
    let signed_plan = mvm_core::plan::sign_plan(&plan, &host.signer.signing, &host_signer_id());

    let as_topology = SignedTopology {
        sig_alg: mvm_contract::plan::topology::SignatureSuite::Ed25519,
        signed: signed_plan.0.clone(),
    };
    assert!(verify_topology(&as_topology, &refs).is_err());

    let signed_topology = host.sign(&topology(1));
    let as_plan = mvm_core::plan::SignedExecutionPlan(signed_topology.signed);
    assert!(mvm_core::plan::verify_plan(&as_plan, &refs).is_err());
    // The plan itself still verifies, so the refusal above is about shape.
    assert!(mvm_core::plan::verify_plan(&signed_plan, &refs).is_ok());
}

/// A sink that reports whether the admission lock was free when it was called.
struct LockProbeSink {
    lock_path: PathBuf,
    witness: FileWitnessSink,
    lock_was_free: std::sync::Mutex<Option<bool>>,
}

impl crate::audit::witness::WitnessSink for LockProbeSink {
    fn keeps_roots(&self) -> bool {
        true
    }
    fn name(&self) -> String {
        self.witness.name()
    }
    fn witness(&self, roots: &[mvm_contract::merkle::SignedAuditRoot]) -> Result<()> {
        let free = mvm_core::atomic_io::FileLock::try_acquire(&self.lock_path)?.is_some();
        *self.lock_was_free.lock().unwrap() = Some(free);
        self.witness.witness(roots)
    }
}

fn admit_to(host: &Host, sink: &dyn crate::audit::witness::WitnessSink) -> AdmittedTopology {
    let keys = host.keys();
    admitted(
        admit_topology(&TopologyAdmissionRequest {
            tenant: &TenantId(TENANT.to_string()),
            signed: &host.sign(&topology(1)),
            backend: BackendKind::Firecracker,
            measured_failover: None,
            host_cpus: &no_scope_cpuset(),
            clock: &FixedClock(
                t0().checked_add(std::time::Duration::from_secs(86_400))
                    .unwrap(),
            ),
            host_signer_keys_dir: Some(&keys),
            emitter: &host.emitter,
            witness: Some(sink),
        })
        .expect("admitted"),
    )
}

/// The witness is contacted after the admission lock is released, so a slow
/// witness never holds back the launches whose recheck takes that lock.
#[test]
fn the_witness_is_contacted_with_the_admission_lock_released() {
    let host = Host::new();
    let sink = LockProbeSink {
        lock_path: mvm_core::config::topologies_dir_at(host.home.path()).join("admission"),
        witness: FileWitnessSink::new(host.witness_path()),
        lock_was_free: std::sync::Mutex::new(None),
    };
    assert_eq!(admit_to(&host, &sink).witness, WitnessDelivery::Sent);
    assert_eq!(*sink.lock_was_free.lock().unwrap(), Some(true));
}

/// A witness that never answers costs one bounded POST, and its URL's
/// credentials and query reach neither the outcome nor the sink's name.
#[test]
fn a_stalled_witness_times_out_and_its_url_secrets_stay_out_of_the_outcome() {
    let host = Host::new();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let Ok(Some(crate::audit::witness::WitnessTarget::Http(url))) =
        crate::audit::witness::WitnessTarget::parse(&format!(
            "http://user:hunter2@127.0.0.1:{port}/roots?token=SECRETTOKEN"
        ))
    else {
        panic!("an HTTP witness");
    };
    let sink = crate::audit::witness::HttpWitnessSink::from_url(url)
        .with_timeout(std::time::Duration::from_millis(300));
    assert!(!sink.name().contains("hunter2") && !sink.name().contains("SECRETTOKEN"));
    let started = std::time::Instant::now();
    let delivery = admit_to(&host, &sink).witness;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(30),
        "bounded"
    );
    let WitnessDelivery::Failed(reason) = delivery else {
        panic!("a witness that never answers did not take the root: {delivery:?}");
    };
    assert!(
        !reason.contains("hunter2") && !reason.contains("SECRETTOKEN"),
        "{reason}"
    );
    assert!(
        !host
            .entries()
            .iter()
            .any(|e| e.to_string().contains("SECRETTOKEN"))
    );
    drop(listener);
}

/// A flush that sends nothing is not a delivery.
#[test]
fn a_witness_mark_already_past_the_root_is_not_reported_as_sent() {
    let host = Host::new();
    let sink = FileWitnessSink::new(host.witness_path());
    let mark = crate::audit::witness::mark_path(&host.home.path().join("audit"), TENANT, &sink);
    std::fs::write(&mark, u64::MAX.to_string()).unwrap();
    assert!(matches!(
        admit_to(&host, &sink).witness,
        WitnessDelivery::Failed(_)
    ));
}

/// The post-start recheck refuses an unbound launch once its tenant has a
/// topology, waits only a bounded time for the lock, and stops a launch whose
/// cores another tenant's topology now holds exclusively.
#[test]
fn the_post_start_recheck_sees_topologies_admitted_after_the_launch() {
    let host = Host::with_cpus("0-7");
    let home = host.home.path().to_path_buf();
    let wait = std::time::Duration::from_millis(100);
    let ours = plan_for(TENANT, "worker");
    let theirs = plan_for("globex", "launch");
    recheck_admission(&home, &ours, None, wait).expect("no topology yet");

    admitted(host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap());
    let err = recheck_admission(&home, &ours, None, wait).unwrap_err();
    assert!(
        err.downcast_ref::<mvm_contract::plan::topology::TopologyBindingRefusal>()
            .is_some(),
        "{err:#}"
    );

    // Another tenant's unconfined launch, or one on the held cores, is refused;
    // one confined to the free cores is not.
    assert!(recheck_admission(&home, &theirs, None, wait).is_err());
    let held = mvm_contract::protocol::cpu_set::CpuSet::parse("2-5").unwrap();
    assert!(recheck_admission(&home, &theirs, Some(&held), wait).is_err());
    let free = mvm_contract::protocol::cpu_set::CpuSet::parse("4-7").unwrap();
    recheck_admission(&home, &theirs, Some(&free), wait).expect("confined to free cores");

    // The cores come from the index the admission wrote; without it, the
    // verified records decide the same way.
    assert_eq!(
        record::read_held(&home).unwrap().tenants[TENANT]
            .cores()
            .unwrap()
            .to_string(),
        "2-3"
    );
    record::remove_held(&home).unwrap();
    assert!(recheck_admission(&home, &theirs, None, wait).is_err());
    recheck_admission(&home, &theirs, Some(&free), wait).expect("confined to free cores");

    // Rechecks share the lock; only an admission excludes them.
    let _another_recheck = record::lock_within(&home, wait).unwrap();
    recheck_admission(&home, &theirs, Some(&free), wait).expect("not excluded by a recheck");
    drop(_another_recheck);

    let _held_by_an_admission = record::lock(&home).unwrap();
    let started = std::time::Instant::now();
    let err = recheck_admission(&home, &theirs, Some(&free), wait).unwrap_err();
    assert!(
        format!("{err:#}").contains("held the topology record"),
        "{err:#}"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}

/// Record `name` in the warm pool, as its launcher does, at this process.
fn pool_record(
    host: &Host,
    name: &str,
    preloaded_child: Option<&str>,
    state: mvm_contract::protocol::vm_backend::StandbyState,
) {
    let dir = mvm_core::config::pool_standby_dir_at(host.home.path(), name);
    std::fs::create_dir_all(&dir).unwrap();
    let record = serde_json::json!({
        "id": name,
        "control_socket": dir.join("control.sock"),
        "pid": std::process::id(),
        "kernel_sha256": "00",
        "vcpus": 1,
        "mem_mib": 256,
        "binding_nonce": "n",
        "spawned_unix_secs": 0,
        "state": state,
        "preloaded_child_vm_name": preloaded_child,
    });
    std::fs::write(dir.join("standby.json"), record.to_string()).unwrap();
}

/// An idle implicit standby holds no plan and runs no workload: it does not
/// hold back admission. Its pool record is the evidence, not its name.
#[test]
fn an_idle_warm_standby_does_not_block_admission_but_its_name_alone_proves_nothing() {
    use mvm_contract::protocol::vm_backend::StandbyState;
    let standby = "standby-0123456789abcdef";
    {
        let host = Host::new();
        running(&host, standby);
        // No pool record: a forged name.
        assert_eq!(
            strays(&host, &topology(1)),
            [format!("{standby} (its plan cannot be read)")]
        );
        pool_record(&host, standby, None, StandbyState::Idle);
        admitted(host.admit(&host.sign(&topology(1))).unwrap());
    }
    {
        // Claimed, with no plan yet beside it: not exempt.
        let host = Host::new();
        running(&host, standby);
        pool_record(&host, standby, None, StandbyState::Claimed);
        assert_eq!(
            strays(&host, &topology(1)),
            [format!("{standby} (its plan cannot be read)")]
        );
    }
    {
        // A standby-named machine with a plan is judged on its plan.
        let host = Host::new();
        running_plan(&host, standby, &plan_for(TENANT, "stray"));
        pool_record(&host, standby, None, StandbyState::Idle);
        assert_eq!(strays(&host, &topology(1)), [standby]);
    }
}

/// A Firecracker preloaded standby child, laid out as a refill leaves it: a
/// random name, its VMM's pid file, the reservation naming its standby, no
/// plan and no owner. The standby's idle record naming the child back exempts
/// it; the reservation alone, a record naming another child, or a claimed
/// record does not.
#[test]
fn an_idle_preloaded_standby_child_does_not_block_admission() {
    use mvm_contract::protocol::vm_backend::StandbyState;
    let (standby, child) = ("standby-00000000000000bb", "calm-otter-01");
    let refused = [format!("{child} (its plan cannot be read)")];
    let preloaded = |host: &Host| {
        let dir = mvm_core::config::vm_state_dir_at(host.home.path(), child);
        mvm_core::config::create_private_dir(&dir).unwrap();
        std::fs::write(dir.join("fc.pid"), std::process::id().to_string()).unwrap();
        std::fs::write(
            dir.join(mvm_runtime::standby_pool::PRELOADED_CHILD_RESERVATION_FILE),
            standby,
        )
        .unwrap();
    };
    let other_pid = std::process::id() + 1;
    for (record, admits) in [
        (None, false),
        (
            Some((Some("other-child-02"), StandbyState::Idle, None)),
            false,
        ),
        (Some((Some(child), StandbyState::Claimed, None)), false),
        (
            Some((Some(child), StandbyState::Idle, Some(other_pid))),
            false,
        ),
        (Some((Some(child), StandbyState::Idle, None)), true),
    ] {
        let host = Host::new();
        preloaded(&host);
        if let Some((names, state, pid)) = record {
            pool_record(&host, standby, names, state);
            if let Some(pid) = pid {
                // The record names the child, idle, but another process.
                let path = mvm_core::config::pool_standby_dir_at(host.home.path(), standby)
                    .join(mvm_runtime::standby_pool::HANDLE_FILE);
                let mut json: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                json["pid"] = pid.into();
                std::fs::write(&path, json.to_string()).unwrap();
            }
        }
        if admits {
            admitted(host.admit(&host.sign(&topology(1))).unwrap());
        } else {
            assert_eq!(strays(&host, &topology(1)), refused, "{record:?}");
        }
    }
}

/// After a warm claim the parent's dir names the process that now runs the
/// claimed child; the child's plan decides, so a stray child is still refused.
#[test]
fn a_claimed_standby_is_judged_by_the_childs_plan() {
    let host = Host::new();
    running(&host, "standby-00000000000000aa");
    running_plan(&host, "child-vm", &plan_for(TENANT, "stray"));
    assert_eq!(strays(&host, &topology(1)), ["child-vm"]);
}

/// A FIFO or a link is no witness: it is refused before anything persists,
/// and writing to one fails at once rather than blocking.
#[test]
fn a_witness_that_is_a_fifo_or_a_link_is_refused_and_never_blocks() {
    let host = Host::new();
    let fifo = host.home.path().join("witness.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success());
    let link = host.home.path().join("witness.link");
    std::os::unix::fs::symlink("/dev/null", &link).unwrap();
    for target in [&fifo, &link] {
        let sink = FileWitnessSink::new(target);
        assert!(check_witness(Some(&sink)).is_err(), "{}", target.display());
        let started = std::time::Instant::now();
        assert!(
            crate::audit::witness::WitnessSink::witness(
                &sink,
                &[crate::audit::witness::tests::root(1)]
            )
            .is_err()
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
    assert!(host.records().is_empty());
}

/// Signatures carry no domain tag: a signed verb grant never verifies as a
/// topology, nor a topology as a verb grant.
#[test]
fn a_signed_verb_grant_and_a_signed_topology_never_verify_as_each_other() {
    let host = Host::new();
    let trusted = trusted_topology_signers(Some(&host.keys())).unwrap();
    let refs: Vec<(&str, &VerifyingKey)> = trusted.iter().map(|(i, k)| (i.as_str(), k)).collect();
    let grant = br#"{"session_id":"s","verbs":["Exec"]}"#.to_vec();
    let signature = ed25519_dalek::Signer::sign(&host.signer.signing, &grant)
        .to_bytes()
        .to_vec();
    let as_topology = SignedTopology {
        sig_alg: mvm_contract::plan::topology::SignatureSuite::Ed25519,
        signed: mvm_contract::protocol::signing::SignedPayload {
            payload: grant,
            signature,
            signer_id: host_signer_id(),
        },
    };
    assert!(verify_topology(&as_topology, &refs).is_err());

    let signed_topology = host.sign(&topology(1));
    assert!(
        serde_json::from_slice::<mvm_contract::plan::verb_grant::VerbGrant>(
            &signed_topology.signed.payload
        )
        .is_err()
    );
}

/// A refused witness value is never echoed: it may carry credentials.
#[test]
fn a_refused_witness_value_is_never_echoed() {
    for value in [
        "relative/SECRETVALUE",
        "https://user:SECRETVALUE@[bad",
        "/tmp/../dev/SECRETVALUE",
    ] {
        let sink = crate::audit::witness::sink_for(value).expect("a configured sink");
        let refusal = check_witness(Some(&*sink)).unwrap_err();
        assert_eq!(refusal.stage, RefusalStage::Witness);
        let shown = format!("{refusal} {refusal:?} {}", sink.name());
        assert!(!shown.contains("SECRETVALUE"), "{shown}");
    }
}

/// A sink that accepts the configuration and refuses every root.
struct FailingSink;

impl crate::audit::witness::WitnessSink for FailingSink {
    fn name(&self) -> String {
        "test:failing".to_string()
    }
    fn keeps_roots(&self) -> bool {
        true
    }
    fn witness(&self, _roots: &[mvm_contract::merkle::SignedAuditRoot]) -> Result<()> {
        anyhow::bail!("unreachable")
    }
}

/// The held-cores index is a cache of the records: a launch never trusts one
/// that is missing, truncated, stale or edited, reads the records instead,
/// and never writes the index itself.
#[test]
fn the_held_cores_index_is_only_a_cache_of_the_records() {
    let host = Host::with_cpus("0-7");
    let home = host.home.path().to_path_buf();
    admitted(host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap());
    admitted(host.admit_for("globex", &topology(1)).unwrap());
    let held = || placement::admitted_cores(&home, None).unwrap().to_string();
    let index = mvm_core::config::held_cores_index_at(&home);
    assert_eq!(held(), "2-3");
    assert!(record::read_held(&home).is_some(), "an admission writes it");

    let original = std::fs::read(&index).unwrap();
    let edited = {
        let mut entries = record::read_held(&home).unwrap();
        entries.tenants.remove(TENANT);
        serde_json::to_vec(&entries).unwrap()
    };
    let stale = {
        let mut entries = record::read_held(&home).unwrap();
        let globex = entries.tenants["globex"].clone();
        entries.tenants.insert(TENANT.to_string(), globex);
        serde_json::to_vec(&entries).unwrap()
    };
    for (what, bytes) in [
        ("truncated", original[..original.len() / 2].to_vec()),
        ("not json", b"garbage".to_vec()),
        ("a held tenant removed by hand", edited),
        ("an entry with another record's stamp", stale),
    ] {
        std::fs::write(&index, &bytes).unwrap();
        let before = std::fs::metadata(&index).unwrap().modified().unwrap();
        assert_eq!(held(), "2-3", "{what}");
        // A reader never writes the index, stale or not.
        assert_eq!(std::fs::read(&index).unwrap(), bytes, "{what}");
        assert_eq!(
            std::fs::metadata(&index).unwrap().modified().unwrap(),
            before,
            "{what}"
        );
    }
    std::fs::remove_file(&index).unwrap();
    assert_eq!(held(), "2-3", "deleted");
    assert!(!index.exists(), "a reader does not recreate it");
}

/// An entry is bound to the record itself: a record rewritten in place with
/// its modification time set back, or a newer generation rolled back, breaks
/// the binding, and the records decide.
#[test]
fn a_held_cores_entry_is_bound_to_its_record() {
    let host = Host::with_cpus("0-7");
    let home = host.home.path().to_path_buf();
    admitted(host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap());
    admitted(host.admit_for(TENANT, &placed(2, &[4, 5])).unwrap());
    let entry = || record::read_held(&home).unwrap().tenants[TENANT].clone();
    assert!(record::stamp_holds(&home, TENANT, &entry().stamp));
    assert_eq!(
        placement::admitted_cores(&home, None).unwrap().to_string(),
        "4-5"
    );

    // The same bytes written in place, modification time restored.
    let latest = record::record_path(&home, TENANT, 2);
    let bytes = std::fs::read(&latest).unwrap();
    let modified = std::fs::metadata(&latest).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(&latest, &bytes).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&latest)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    assert_eq!(
        std::fs::metadata(&latest).unwrap().modified().unwrap(),
        modified
    );
    assert!(!record::stamp_holds(&home, TENANT, &entry().stamp));

    // The newer generation rolled back: the earlier one's cores are held.
    std::fs::remove_file(&latest).unwrap();
    assert!(!record::stamp_holds(&home, TENANT, &entry().stamp));
    assert_eq!(
        placement::admitted_cores(&home, None).unwrap().to_string(),
        "2-3"
    );
}

/// A generation that releases cores, whose audit write fails, never comes into
/// force: the previous generation's cores stay held for every launch, and no
/// index says otherwise. The entry may have been written, so the pending
/// record stays, reserved for that document: another document for the same
/// generation is refused, and the same document completes it.
#[test]
fn a_generation_whose_audit_write_fails_stays_pending_and_reserved() {
    let host = Host::with_cpus("0-7");
    let home = host.home.path().to_path_buf();
    admitted(host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap());

    // An emitter whose directory has become a file: the audit write fails.
    let dead = home.join("dead-audit");
    let emitter = AuditEmitter::with_dir(host.signer.signing.clone(), &dead).unwrap();
    std::fs::remove_dir_all(&dead).unwrap();
    std::fs::write(&dead, b"").unwrap();
    let keys = host.keys();
    let releasing = topology(2);
    let err = admit_topology(&TopologyAdmissionRequest {
        tenant: &TenantId(TENANT.to_string()),
        signed: &host.sign(&releasing),
        backend: BackendKind::Firecracker,
        measured_failover: None,
        host_cpus: &host.host_cpus,
        clock: &FixedClock(
            t0().checked_add(std::time::Duration::from_secs(86_400))
                .unwrap(),
        ),
        host_signer_keys_dir: Some(&keys),
        emitter: &emitter,
        witness: Some(&host.witness),
    })
    .expect_err("the audit write fails");
    assert!(
        format!("{err:#}").contains("may have been written"),
        "{err:#}"
    );
    assert_eq!(
        host.records(),
        [
            "generation-00000000000000000001.json",
            "generation-00000000000000000002.json.pending"
        ],
        "the pending record stays"
    );

    assert_eq!(
        placement::admitted_cores(&home, None).unwrap().to_string(),
        "2-3"
    );
    let theirs = plan_for("globex", "launch");
    let wait = std::time::Duration::from_millis(100);
    assert!(recheck_admission(&home, &theirs, None, wait).is_err());

    let mut other = topology(2);
    other.units.pop();
    let err = host
        .admit(&host.sign(&other))
        .expect_err("another document");
    assert_eq!(refusal(&err).stage, RefusalStage::Generation);
    admitted(host.admit(&host.sign(&releasing)).unwrap());
    assert_eq!(
        placement::admitted_cores(&home, None).unwrap().to_string(),
        ""
    );
}

/// The directory half of a cache entry: a generation written beside the
/// stamped one outside an admission breaks the binding, though the stamped
/// record is untouched, and the records decide.
#[test]
fn a_generation_added_outside_an_admission_breaks_the_cache() {
    let host = Host::with_cpus("0-7");
    let home = host.home.path().to_path_buf();
    admitted(host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap());
    let entry = record::read_held(&home).unwrap().tenants[TENANT].clone();
    assert!(record::stamp_holds(&home, TENANT, &entry.stamp));
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(record::record_path(&home, TENANT, 2), b"{}").unwrap();
    assert!(!record::stamp_holds(&home, TENANT, &entry.stamp));
    // The records decide: the hand-written generation does not verify.
    assert!(placement::admitted_cores(&home, None).is_err());
}

/// A tenant directory with no record neither wedges the cache nor holds a
/// core; a record written there later breaks its entry.
#[test]
fn a_tenant_directory_with_no_record_does_not_disable_the_cache() {
    let host = Host::with_cpus("0-7");
    let home = host.home.path().to_path_buf();
    let empty = record::tenant_dir(&home, "emptyt");
    mvm_core::config::create_private_dir(&empty).unwrap();
    admitted(host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap());
    let index = record::read_held(&home).expect("the cache is written");
    assert_eq!(index.tenants.len(), 2);
    assert_eq!(
        placement::admitted_cores(&home, None).unwrap().to_string(),
        "2-3"
    );
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(record::record_path(&home, "emptyt", 1), b"{}").unwrap();
    assert!(!record::stamp_holds(
        &home,
        "emptyt",
        &index.tenants["emptyt"].stamp
    ));
}

/// A first generation whose record cannot be written leaves no tenant
/// directory behind.
#[test]
fn a_failed_first_record_leaves_no_tenant_directory() {
    let host = Host::new();
    record::FAIL_PERSIST.set(Some(record::PersistFailure::Write));
    let err = host
        .admit(&host.sign(&topology(1)))
        .expect_err("the record write fails");
    record::FAIL_PERSIST.set(None);
    assert_eq!(refusal(&err).stage, RefusalStage::Record);
    assert!(!host.tenant_dir().exists());
}

/// A lock held past the wait is refused with its own reason, not as
/// unreadable records, and the refusal is audited with that reason.
#[test]
fn a_held_lock_is_refused_as_held() {
    let host = Host::new();
    let _held = record::lock(host.home.path()).unwrap();
    record::LOCK_WAIT.set(Some(std::time::Duration::from_millis(50)));
    let err = host
        .admit(&host.sign(&topology(1)))
        .expect_err("the lock is held");
    record::LOCK_WAIT.set(None);
    let refusal = refusal(&err);
    assert_eq!(refusal.stage, RefusalStage::Record);
    assert_eq!(refusal.reason, LOCK_HELD, "{err:#}");
    let chain = std::fs::read_to_string(
        host.home
            .path()
            .join("audit")
            .join(format!("{TENANT}.jsonl")),
    )
    .unwrap();
    assert!(chain.contains(LOCK_HELD), "{chain}");
    assert!(!chain.contains(RECORDS_UNREADABLE), "{chain}");
}

/// The generation in force for `TENANT`, read as launches read it.
fn in_force(host: &Host) -> Option<u64> {
    last_admitted_topology(
        host.home.path(),
        &TenantId(TENANT.to_string()),
        Some(&host.keys()),
    )
    .unwrap()
    .map(|topology| topology.generation)
}

fn chain_count(host: &Host, event: &str) -> usize {
    std::fs::read_to_string(
        host.home
            .path()
            .join("audit")
            .join(format!("{TENANT}.jsonl")),
    )
    .unwrap()
    .matches(&format!("\"{event}\""))
    .count()
}

/// A new generation is written pending and put in force by a rename only
/// after `topology.admitted` is written. A failure before the audit write
/// leaves the previous generation in force and nothing pending.
#[test]
fn a_generation_is_in_force_only_after_its_audit_and_rename() {
    for failure in [record::PersistFailure::Write, record::PersistFailure::Sync] {
        let host = Host::new();
        admitted(host.admit(&host.sign(&topology(1))).unwrap());
        record::FAIL_PERSIST.set(Some(failure));
        let err = host
            .admit(&host.sign(&topology(2)))
            .expect_err("the step fails");
        record::FAIL_PERSIST.set(None);
        assert_eq!(in_force(&host), Some(1), "{failure:?}: {err:#}");
        assert_eq!(
            host.records(),
            ["generation-00000000000000000001.json"],
            "{failure:?}"
        );
        assert_eq!(
            chain_count(&host, TOPOLOGY_ADMITTED_EVENT),
            1,
            "{failure:?}"
        );
        admitted(host.admit(&host.sign(&topology(2))).unwrap());
        assert_eq!(in_force(&host), Some(2), "{failure:?}");
    }
}

/// Audited, then the rename fails: the pending record stays and reserves its
/// generation. The same document completes it; another document for that
/// generation, or a lower one, is refused; a higher one abandons it in the
/// chain first.
#[test]
fn an_audited_pending_generation_is_reserved_for_its_digest() {
    let failed_rename = |host: &Host, generation: u64| {
        record::FAIL_PERSIST.set(Some(record::PersistFailure::Activate));
        let err = host
            .admit(&host.sign(&topology(generation)))
            .expect_err("the rename fails");
        record::FAIL_PERSIST.set(None);
        assert!(format!("{err:#}").contains("in force"), "{err:#}");
    };
    // (a) The same document completes it.
    {
        let host = Host::new();
        admitted(host.admit(&host.sign(&topology(1))).unwrap());
        failed_rename(&host, 2);
        assert_eq!(in_force(&host), Some(1));
        assert_eq!(
            chain_count(&host, TOPOLOGY_ADMITTED_EVENT),
            2,
            "generation 2 is audited"
        );
        assert_eq!(pending_records(host.home.path()).unwrap().len(), 1);
        admitted(host.admit(&host.sign(&topology(2))).unwrap());
        assert_eq!(in_force(&host), Some(2));
        assert!(pending_records(host.home.path()).unwrap().is_empty());
    }

    // (b) Another document for the pending generation, (c) a lower one.
    let host = Host::new();
    admitted(host.admit(&host.sign(&topology(1))).unwrap());
    failed_rename(&host, 3);
    let mut other = topology(3);
    other.units.pop();
    let err = host.admit(&host.sign(&other)).expect_err("another digest");
    assert_eq!(refusal(&err).stage, RefusalStage::Generation);
    let err = host
        .admit(&host.sign(&topology(2)))
        .expect_err("below the pending one");
    assert_eq!(refusal(&err).stage, RefusalStage::Generation);
    assert_eq!(in_force(&host), Some(1));

    // (d) A higher one is admitted, the pending one abandoned in the chain.
    admitted(host.admit(&host.sign(&topology(4))).unwrap());
    assert_eq!(in_force(&host), Some(4));
    assert_eq!(chain_count(&host, TOPOLOGY_ADMISSION_ABANDONED_EVENT), 1);
    assert!(pending_records(host.home.path()).unwrap().is_empty());
}

/// An abandonment whose higher generation then fails leaves the abandoned
/// generation admissible again: the chain then reads admitted, abandoned,
/// admitted for it, and the last entry for a generation is what holds.
#[test]
fn the_last_entry_for_a_generation_is_what_holds() {
    let host = Host::new();
    admitted(host.admit(&host.sign(&topology(1))).unwrap());
    record::FAIL_PERSIST.set(Some(record::PersistFailure::Activate));
    host.admit(&host.sign(&topology(2)))
        .expect_err("the rename fails");
    record::FAIL_PERSIST.set(None);
    record::FAIL_PERSIST.set(Some(record::PersistFailure::Write));
    host.admit(&host.sign(&topology(3)))
        .expect_err("the record write fails after the abandonment");
    record::FAIL_PERSIST.set(None);
    assert_eq!(chain_count(&host, TOPOLOGY_ADMISSION_ABANDONED_EVENT), 1);
    admitted(host.admit(&host.sign(&topology(2))).unwrap());
    assert_eq!(in_force(&host), Some(2));
    let chain = std::fs::read_to_string(
        host.home
            .path()
            .join("audit")
            .join(format!("{TENANT}.jsonl")),
    )
    .unwrap();
    let abandoned = chain.find(TOPOLOGY_ADMISSION_ABANDONED_EVENT).unwrap();
    assert!(
        chain[abandoned..].contains(&format!("\"{TOPOLOGY_ADMITTED_EVENT}\"")),
        "generation 2 is admitted after its abandonment"
    );
}

/// A cell no generation in force declares, left by an interrupted
/// abandonment, never blocks a later generation that declares it at another
/// size: every new admission removes undeclared cells first.
#[test]
fn a_leftover_undeclared_cell_does_not_block_a_later_generation() {
    let host = Host::new();
    admitted(host.admit(&host.sign(&topology(1))).unwrap());
    let cells = mvm_core::config::state_cells_dir_at(host.home.path()).join(TENANT);
    std::fs::create_dir_all(&cells).unwrap();
    let leftover = cells.join(format!(
        "{}.cell",
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest("setpoint"))
    ));
    std::fs::write(&leftover, b"short").unwrap();
    let mut second = topology(2);
    second.cells.push(mvm_contract::plan::topology::StateCell {
        name: "setpoint".to_string(),
        writer: WorkloadId("controller".to_string()),
        readers: Vec::new(),
        size_bytes: std::num::NonZeroU64::new(16).unwrap(),
        update: Default::default(),
        per_write_audit: false,
    });
    admitted(host.admit(&host.sign(&second)).unwrap());
    assert_ne!(std::fs::metadata(&leftover).unwrap().len(), 5);
}

/// A pending generation completes only with the document it was written
/// from: the same topology, so the same digest, signed by another trusted
/// key is refused.
#[test]
fn a_pending_generation_completes_only_with_its_own_signed_document() {
    let host = Host::new();
    admitted(host.admit(&host.sign(&topology(1))).unwrap());
    let fleet = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
    let mut config = mvm_core::user_config::load(None);
    config.trusted_plan_signers = vec![mvm_core::user_config::TrustedPlanSigner {
        signer_id: "fleet".into(),
        ed25519_pubkey_hex: hex::encode(fleet.verifying_key().as_bytes()),
    }];
    mvm_core::user_config::save(&config, None).unwrap();
    record::FAIL_PERSIST.set(Some(record::PersistFailure::Activate));
    host.admit(&host.sign(&topology(2)))
        .expect_err("the rename fails");
    record::FAIL_PERSIST.set(None);
    let other = mvm_contract::plan::topology::sign_topology(&topology(2), &fleet, "fleet").unwrap();
    let err = host.admit(&other).expect_err("another signed document");
    assert_eq!(refusal(&err).stage, RefusalStage::Generation, "{err:#}");
    admitted(host.admit(&host.sign(&topology(2))).unwrap());
}

/// Renamed but the directory cannot be synced: the admission is reported not
/// durable, and nothing the previous generation declared is removed.
#[test]
fn a_rename_that_is_not_durable_removes_nothing() {
    let host = Host::new();
    let mut first = topology(1);
    first.cells.push(mvm_contract::plan::topology::StateCell {
        name: "setpoint".to_string(),
        writer: WorkloadId("controller".to_string()),
        readers: Vec::new(),
        size_bytes: std::num::NonZeroU64::new(16).unwrap(),
        update: Default::default(),
        per_write_audit: false,
    });
    admitted(host.admit(&host.sign(&first)).unwrap());
    let cells = mvm_core::config::state_cells_dir_at(host.home.path()).join(TENANT);
    let count = || std::fs::read_dir(&cells).map_or(0, Iterator::count);
    assert_eq!(count(), 1);
    record::FAIL_PERSIST.set(Some(record::PersistFailure::SyncAfterRename));
    let err = host
        .admit(&host.sign(&topology(2)))
        .expect_err("not durable");
    record::FAIL_PERSIST.set(None);
    assert!(format!("{err:#}").contains("power loss"), "{err:#}");
    assert_eq!(count(), 1, "the dropped cell is kept");

    // Completing it with a sync that fails again removes nothing either;
    // completing it durably removes the dropped cell.
    record::FAIL_PERSIST.set(Some(record::PersistFailure::SyncAfterRename));
    let err = host
        .admit(&host.sign(&topology(2)))
        .expect_err("still not durable");
    record::FAIL_PERSIST.set(None);
    assert!(format!("{err:#}").contains("power loss"), "{err:#}");
    assert_eq!(cell_files(&host), 1, "the dropped cell is kept");
    assert!(matches!(
        host.admit(&host.sign(&topology(2))).unwrap(),
        TopologyAdmission::AlreadyAdmitted(_)
    ));
    assert_eq!(cell_files(&host), 0, "removed once durable");
}

/// The state cells of `TENANT` on disk.
fn cell_files(host: &Host) -> usize {
    std::fs::read_dir(mvm_core::config::state_cells_dir_at(host.home.path()).join(TENANT)).map_or(
        0,
        |entries| {
            entries
                .flatten()
                .filter(|entry| entry.path().extension().is_some_and(|e| e == "cell"))
                .count()
        },
    )
}

fn cell(name: &str, size: u64) -> StateCell {
    StateCell {
        name: name.to_string(),
        writer: WorkloadId("controller".to_string()),
        readers: Vec::new(),
        size_bytes: NonZeroU64::new(size).unwrap(),
        update: Default::default(),
        per_write_audit: false,
    }
}

/// Abandoning a pending generation removes the cells only it declared, and a
/// higher generation refused for its cells abandons and removes nothing.
#[test]
fn abandoning_a_pending_generation_removes_its_cells_only_after_every_check() {
    let host = Host::new();
    let mut first = topology(1);
    first.cells.push(cell("held", 16));
    admitted(host.admit(&host.sign(&first)).unwrap());
    let mut second = first.clone();
    second.generation = 2;
    second.cells.push(cell("pending-only", 16));
    record::FAIL_PERSIST.set(Some(record::PersistFailure::Activate));
    host.admit(&host.sign(&second))
        .expect_err("the rename fails");
    record::FAIL_PERSIST.set(None);
    assert_eq!(cell_files(&host), 2, "the pending generation's cells stay");

    // The in-force cell redeclared at another size: refused at its cells,
    // nothing abandoned, nothing removed.
    let mut conflicting = topology(3);
    conflicting.cells.push(cell("held", 32));
    let err = host
        .admit(&host.sign(&conflicting))
        .expect_err("another size");
    assert_eq!(refusal(&err).stage, RefusalStage::StateCells);
    assert_eq!(chain_count(&host, TOPOLOGY_ADMISSION_ABANDONED_EVENT), 0);
    assert_eq!(cell_files(&host), 2);
    assert_eq!(pending_records(host.home.path()).unwrap().len(), 1);

    // A cell only the abandoned generation declared is removed before this
    // one's cells are reserved, so it may declare that name at another size.
    let mut third = first.clone();
    third.generation = 3;
    third.cells.push(cell("pending-only", 32));
    admitted(host.admit(&host.sign(&third)).unwrap());
    assert_eq!(chain_count(&host, TOPOLOGY_ADMISSION_ABANDONED_EVENT), 1);
    assert_eq!(cell_files(&host), 2, "the in-force cell and the new one");
}

/// A record that no longer verifies when the cache is rebuilt leaves no
/// cache: the tenant's cores are never read as free.
#[test]
fn an_unverifiable_record_at_rebuild_leaves_no_cache() {
    let host = Host::with_cpus("0-7");
    let home = host.home.path().to_path_buf();
    admitted(host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap());
    // Signed by a key the host does not trust.
    let path = record::record_path(&home, TENANT, 1);
    let mut record: record::AdmittedTopologyRecord =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let stranger = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let mut forged = placed(1, &[2, 3]);
    forged.tenant = TenantId(TENANT.to_string());
    record.signed =
        mvm_contract::plan::topology::sign_topology(&forged, &stranger, "stranger").unwrap();
    std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
    admitted(host.admit_for("globex", &topology(1)).unwrap());
    assert!(record::read_held(&home).is_none(), "no cache is written");
    assert!(placement::admitted_cores(&home, None).is_err());
}

/// The cache and a preloaded child's reservation are read without following
/// a link or blocking on a FIFO: neither hangs a launch or an admission.
#[test]
fn a_fifo_or_a_link_in_place_of_the_cache_or_a_reservation_hangs_nothing() {
    let host = Host::with_cpus("0-7");
    let home = host.home.path().to_path_buf();
    admitted(host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap());
    let index = mvm_core::config::held_cores_index_at(&home);
    let mkfifo = |path: &std::path::Path| {
        let _ = std::fs::remove_file(path);
        assert!(
            std::process::Command::new("mkfifo")
                .arg(path)
                .status()
                .unwrap()
                .success()
        );
    };
    mkfifo(&index);
    let started = std::time::Instant::now();
    assert_eq!(
        placement::admitted_cores(&home, None).unwrap().to_string(),
        "2-3"
    );
    std::fs::remove_file(&index).unwrap();
    std::os::unix::fs::symlink("/dev/zero", &index).unwrap();
    assert_eq!(
        placement::admitted_cores(&home, None).unwrap().to_string(),
        "2-3"
    );

    let child = "fifo-child-01";
    let dir = mvm_core::config::vm_state_dir_at(&home, child);
    mvm_core::config::create_private_dir(&dir).unwrap();
    std::fs::write(dir.join("fc.pid"), std::process::id().to_string()).unwrap();
    mkfifo(&dir.join(mvm_runtime::standby_pool::PRELOADED_CHILD_RESERVATION_FILE));
    assert_eq!(
        strays(&host, &placed(2, &[2, 3])),
        [format!("{child} (its plan cannot be read)")]
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
}

/// Every stage that looks at running machines reads one classification: an
/// idle preloaded standby child, unconfined but paused, holds back neither
/// `running_units` nor the exclusive-core check at `requirements`; a builder
/// VM, which executes, still holds back an exclusive core it may use.
#[test]
fn an_idle_preloaded_child_does_not_hold_back_an_exclusive_core_but_a_builder_does() {
    use mvm_contract::protocol::vm_backend::StandbyState;
    let (standby, child) = ("standby-00000000000000cc", "vm-51959d49");
    {
        let host = Host::with_cpus("0-7");
        let dir = mvm_core::config::vm_state_dir_at(host.home.path(), child);
        mvm_core::config::create_private_dir(&dir).unwrap();
        std::fs::write(dir.join("fc.pid"), std::process::id().to_string()).unwrap();
        std::fs::write(
            dir.join(mvm_runtime::standby_pool::PRELOADED_CHILD_RESERVATION_FILE),
            standby,
        )
        .unwrap();
        pool_record(&host, standby, Some(child), StandbyState::Idle);
        admitted(host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap());
    }
    {
        let host = Host::with_cpus("0-7");
        let builder = mvm_core::naming::builder_shell_vm_name("build");
        let dir = running(&host, &builder);
        mvm_core::naming::mark_builder_state_dir(&dir).unwrap();
        let err = host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap_err();
        let refused = refusal(&err);
        assert_eq!(
            refused.stage,
            RefusalStage::Requirements,
            "{}",
            refused.detail
        );
        assert!(refused.detail.contains(&builder), "{}", refused.detail);
    }
}

/// While a standby is being prepared, no topology admission runs: the
/// preparer holds the admission lock shared until it publishes the standby.
#[test]
fn preparing_a_standby_holds_off_admissions() {
    let host = Host::new();
    admitted(host.admit(&host.sign(&topology(1))).unwrap());
    let lock = mvm_core::config::topologies_dir_at(host.home.path()).join("admission");
    let (held_off, held) = hold_off_admissions(host.home.path()).unwrap();
    assert!(!held, "topology(1) holds no core");
    assert!(
        mvm_core::atomic_io::FileLock::try_acquire(&lock)
            .unwrap()
            .is_none(),
        "an admission's exclusive lock waits"
    );
    drop(held_off);
    assert!(
        mvm_core::atomic_io::FileLock::try_acquire(&lock)
            .unwrap()
            .is_some()
    );
}

/// Completing a pending generation reuses the pending record as it is, so a
/// completion whose own audit write fails still leaves it reserved: another
/// document for that generation is refused.
#[test]
fn a_failed_completion_keeps_the_pending_record() {
    let host = Host::new();
    admitted(host.admit(&host.sign(&topology(1))).unwrap());
    let signed = host.sign(&topology(2));
    record::FAIL_PERSIST.set(Some(record::PersistFailure::Activate));
    host.admit(&signed).expect_err("the rename fails");
    record::FAIL_PERSIST.set(None);
    let pending = host
        .tenant_dir()
        .join("generation-00000000000000000002.json.pending");
    let before = std::fs::read(&pending).unwrap();

    // The completion's audit write fails.
    let dead = host.home.path().join("dead-audit");
    let emitter = AuditEmitter::with_dir(host.signer.signing.clone(), &dead).unwrap();
    std::fs::remove_dir_all(&dead).unwrap();
    std::fs::write(&dead, b"").unwrap();
    let keys = host.keys();
    admit_topology(&TopologyAdmissionRequest {
        tenant: &TenantId(TENANT.to_string()),
        signed: &signed,
        backend: BackendKind::Firecracker,
        measured_failover: None,
        host_cpus: &host.host_cpus,
        clock: &FixedClock(
            t0().checked_add(std::time::Duration::from_secs(86_400))
                .unwrap(),
        ),
        host_signer_keys_dir: Some(&keys),
        emitter: &emitter,
        witness: Some(&host.witness),
    })
    .expect_err("the completion's audit write fails");
    assert_eq!(
        std::fs::read(&pending).unwrap(),
        before,
        "reused, not rewritten"
    );

    let mut other = topology(2);
    other.units.pop();
    let err = host
        .admit(&host.sign(&other))
        .expect_err("another document");
    assert_eq!(refusal(&err).stage, RefusalStage::Generation);
    assert_eq!(chain_count(&host, TOPOLOGY_ADMISSION_ABANDONED_EVENT), 0);

    // A completion writes no record of its own, so a record write that would
    // fail cannot cost it the audited pending record.
    record::FAIL_PERSIST.set(Some(record::PersistFailure::Write));
    let completed = host.admit(&signed);
    record::FAIL_PERSIST.set(None);
    admitted(completed.unwrap());
    assert_eq!(in_force(&host), Some(2));
}

/// A higher generation abandons a pending one only once it passes every
/// check: one refused at requirements leaves the pending record as it was.
#[test]
fn a_refused_higher_generation_abandons_nothing() {
    let host = Host::new();
    admitted(host.admit(&host.sign(&topology(1))).unwrap());
    record::FAIL_PERSIST.set(Some(record::PersistFailure::Activate));
    host.admit(&host.sign(&topology(2)))
        .expect_err("the rename fails");
    record::FAIL_PERSIST.set(None);
    // Exclusive cores on a host whose scope carries no CPU set.
    let err = host
        .admit(&host.sign(&placed(3, &[2, 3])))
        .expect_err("refused at requirements");
    assert_eq!(refusal(&err).stage, RefusalStage::Requirements);
    assert_eq!(chain_count(&host, TOPOLOGY_ADMISSION_ABANDONED_EVENT), 0);
    assert_eq!(pending_records(host.home.path()).unwrap().len(), 1);
}

/// Admitting the document in force again completes what an earlier admission
/// left undone: the held-cores cache is rebuilt.
#[test]
fn admitting_the_same_document_again_completes_it() {
    let host = Host::with_cpus("0-7");
    let home = host.home.path().to_path_buf();
    record::FAIL_PERSIST.set(Some(record::PersistFailure::SyncAfterRename));
    host.admit_for(TENANT, &placed(1, &[2, 3]))
        .expect_err("not durable");
    record::FAIL_PERSIST.set(None);
    assert!(record::read_held(&home).is_none(), "nothing rebuilt yet");
    let roots = || std::fs::read_to_string(host.witness_path()).map_or(0, |s| s.lines().count());
    let before = roots();
    let TopologyAdmission::AlreadyAdmitted(completed) =
        host.admit_for(TENANT, &placed(1, &[2, 3])).unwrap()
    else {
        panic!("expected the admission in force");
    };
    assert!(record::read_held(&home).is_some(), "completed");
    assert_eq!(completed.witness, WitnessDelivery::Sent);
    assert!(roots() > before, "the witness got the root");
}

/// A standby still being prepared (its pool directory exists, its record not
/// yet) is refused like any machine without a plan, with a message saying it
/// passes.
#[test]
fn a_standby_being_prepared_is_refused_with_a_retry_message() {
    let host = Host::new();
    let standby = "standby-00000000000000dd";
    running(&host, standby);
    std::fs::create_dir_all(mvm_core::config::pool_standby_dir_at(
        host.home.path(),
        standby,
    ))
    .unwrap();
    assert_eq!(
        strays(&host, &topology(1)),
        [format!(
            "{standby} (a standby is being prepared; retry in a few seconds)"
        )]
    );
}

/// Cells are removed only by a generation known durable: with the generation
/// in force renamed but not durable, a higher generation that would remove
/// an earlier generation's cells, or abandon a pending one, is refused and
/// removes nothing, so the cells of an earlier generation a power loss could
/// bring back stay.
#[test]
fn abandonment_removes_cells_only_by_a_durable_generation() {
    let host = Host::new();
    let mut first = topology(1);
    first.cells.push(cell("one", 16));
    admitted(host.admit(&host.sign(&first)).unwrap());
    let mut second = topology(2);
    second.cells.push(cell("two", 16));
    record::FAIL_PERSIST.set(Some(record::PersistFailure::SyncAfterRename));
    host.admit(&host.sign(&second)).expect_err("not durable");
    assert_eq!(cell_files(&host), 2);
    let mut third = topology(3);
    third.cells.push(cell("three", 16));

    // Generation 2 still cannot be made durable: generation 1's cell stays.
    let err = host.admit(&host.sign(&third)).expect_err("not durable yet");
    assert_eq!(refusal(&err).stage, RefusalStage::Record);
    assert_eq!(cell_files(&host), 2, "generation 1's cell stays");

    // Once it is, generation 1's cell goes; generation 3 is left pending.
    record::FAIL_PERSIST.set(Some(record::PersistFailure::Activate));
    host.admit(&host.sign(&third))
        .expect_err("the rename fails");
    assert_eq!(cell_files(&host), 2, "two and three");

    // A failing rewrite again: nothing abandoned or removed.
    record::FAIL_PERSIST.set(Some(record::PersistFailure::SyncAfterRename));
    let err = host
        .admit(&host.sign(&topology(4)))
        .expect_err("not durable yet");
    record::FAIL_PERSIST.set(None);
    assert_eq!(refusal(&err).stage, RefusalStage::Record);
    assert_eq!(chain_count(&host, TOPOLOGY_ADMISSION_ABANDONED_EVENT), 0);
    assert_eq!(cell_files(&host), 2);
    assert_eq!(pending_records(host.home.path()).unwrap().len(), 1);

    // Once it succeeds, generation 3 is abandoned with its cell.
    admitted(host.admit(&host.sign(&topology(4))).unwrap());
    assert_eq!(chain_count(&host, TOPOLOGY_ADMISSION_ABANDONED_EVENT), 1);
    assert_eq!(cell_files(&host), 0, "generation 4 declares no cell");
}

/// A repeat follows the fresh admission's rule: not sent only when the
/// witness holds the root, a failure when nothing proves it does.
#[test]
fn a_repeat_reports_the_witness_by_the_same_rule_as_a_fresh_admission() {
    let host = Host::new();
    let signed = host.sign(&topology(1));
    assert_eq!(
        admitted(host.admit(&signed).unwrap()).witness,
        WitnessDelivery::Sent
    );
    let repeat = |host: &Host| match host.admit(&signed).unwrap() {
        TopologyAdmission::AlreadyAdmitted(again) => again.witness,
        TopologyAdmission::Admitted(_) => panic!("expected the admission in force"),
    };
    assert_eq!(
        repeat(&host),
        WitnessDelivery::NotSent,
        "the witness holds it"
    );

    let sink = FileWitnessSink::new(host.witness_path());
    let audit = host.home.path().join("audit");
    let mark = crate::audit::witness::mark_path(&audit, TENANT, &sink);
    // The same tree size with another hash: the witness holds a different
    // root.
    let size = std::fs::read_to_string(&mark)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    std::fs::write(&mark, format!("{size} {}", "ff".repeat(32))).unwrap();
    assert!(
        matches!(repeat(&host), WitnessDelivery::Failed(_)),
        "diverged"
    );
    std::fs::write(
        crate::audit::witness::mark_path(&audit, TENANT, &sink),
        u64::MAX.to_string(),
    )
    .unwrap();
    assert!(
        matches!(repeat(&host), WitnessDelivery::Failed(_)),
        "mark past the root"
    );

    std::fs::remove_file(crate::audit::witness::mark_path(&audit, TENANT, &sink)).unwrap();
    let history = crate::audit::emitter::audit_root_history_path_for_tenant(&audit, TENANT);
    std::fs::remove_file(&history).unwrap();
    std::fs::create_dir(&history).unwrap();
    assert!(
        matches!(repeat(&host), WitnessDelivery::Failed(_)),
        "history unreadable"
    );
}

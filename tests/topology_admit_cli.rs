//! `mvmctl topology admit` through the real binary, against an isolated
//! `MVM_HOME`. No VM boots: the topology is signed by the tenant's resident
//! signer helper, which the command starts, and admitted on this host.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use mvm_contract::assurance::Sha256Digest;
use mvm_contract::plan::topology::{
    CoreId, CorePlacement, CryptoSuite, SealedTransitions, SignatureSuite, StateCell,
    TOPOLOGY_SCHEMA_VERSION, Topology, Unit, UnitResources, UnitRole,
};
use mvm_contract::timestamp::UtcTimestamp;
use mvm_core::plan::{TenantId, WorkloadId};

const TENANT: &str = "local";
const WITNESS_REQUIRED: &str = "topology admission refused at witness: the critical-systems \
     profile requires an off-host audit witness; set MVM_AUDIT_WITNESS to an http(s) URL or a \
     path the host cannot rewrite";

/// An isolated home. Dropping it stops the tenant daemon the command started.
struct Home {
    dir: tempfile::TempDir,
}

impl Drop for Home {
    fn drop(&mut self) {
        let agent = mvm_core::config::host_agent_dir_at(self.dir.path(), TENANT);
        for (file, group) in [("worker.pid", true), ("daemon.pid", false)] {
            let Ok(pid) = std::fs::read_to_string(agent.join(file)) else {
                continue;
            };
            let target = if group {
                format!("-{}", pid.trim())
            } else {
                pid.trim().to_string()
            };
            let _ = Command::new("kill").args(["-9", "--", &target]).status();
        }
    }
}

impl Home {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn witness(&self) -> PathBuf {
        self.path().join("witness.jsonl")
    }

    fn write(&self, topology: &Topology) -> PathBuf {
        let path = self
            .path()
            .join(format!("topology-{}.json", topology.generation));
        std::fs::write(&path, serde_json::to_vec_pretty(topology).unwrap()).unwrap();
        path
    }

    fn admit(&self, topology: &Topology, witness: bool) -> Output {
        self.admit_file(&self.write(topology), witness)
    }

    fn admit_file(&self, file: &Path, witness: bool) -> Output {
        let witness = witness.then(|| self.witness().display().to_string());
        self.admit_with(file, witness.as_deref(), &[])
    }

    fn admit_with(&self, file: &Path, witness: Option<&str>, extra: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mvmctl"));
        command
            .args(["topology", "admit"])
            .args(extra)
            .arg(file)
            .env("MVM_HOME", self.path())
            .env("HOME", self.path())
            .env_remove("MVM_TENANT")
            .env_remove("MVM_AUDIT_WITNESS");
        if let Some(witness) = witness {
            command.env("MVM_AUDIT_WITNESS", witness);
        }
        command.output().expect("run mvmctl")
    }

    fn entries(&self) -> Vec<serde_json::Value> {
        let chain = self.path().join("audit").join(format!("{TENANT}.jsonl"));
        std::fs::read_to_string(chain)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["entry"].clone())
            .collect()
    }

    fn topology_events(&self) -> Vec<serde_json::Value> {
        self.entries()
            .into_iter()
            .filter(|entry| {
                entry["event"]
                    .as_str()
                    .is_some_and(|event| event.starts_with("topology."))
            })
            .collect()
    }

    fn records(&self) -> usize {
        std::fs::read_dir(mvm_core::config::topologies_dir_at(self.path()).join(TENANT))
            .map_or(0, |entries| entries.count())
    }

    /// A machine whose live marker names this test process, recorded as
    /// running `workload` for the tenant.
    fn running(&self, name: &str, workload: &str) {
        let dir = mvm_core::config::vm_state_dir_at(self.path(), name);
        std::fs::create_dir_all(&dir).unwrap();
        let pid = std::process::id();
        std::fs::write(dir.join("libkrun.pid"), pid.to_string()).unwrap();
        let owner = serde_json::json!({
            "pid": pid,
            "owner": { "tenant": TENANT, "workload": workload, "exclusive": false },
        });
        std::fs::write(
            dir.join(mvm_core::spawn_scope::PLACEMENT_OWNER_FILE),
            owner.to_string(),
        )
        .unwrap();
    }
}

fn unit(name: &str) -> Unit {
    Unit {
        workload: WorkloadId(name.to_string()),
        role: UnitRole::Worker,
        recipe: Sha256Digest::from_bytes(&[7; 32]),
        resources: UnitResources {
            cpus: 1,
            mem_mib: 64,
            disk_mib: 0,
        },
        placement: CorePlacement::Floating,
        min_isolation: None,
        permits: SealedTransitions::default(),
        liveness_period_ms: None,
        require_isolated_cores: false,
    }
}

fn now() -> UtcTimestamp {
    mvm_core::time::Clock::now(&mvm_core::time::SystemClock)
}

fn topology(generation: u64) -> Topology {
    Topology {
        schema_version: TOPOLOGY_SCHEMA_VERSION,
        tenant: TenantId(TENANT.to_string()),
        generation,
        valid_from: now().checked_sub(Duration::from_secs(3600)).unwrap(),
        valid_until: now().checked_add(Duration::from_secs(86_400)).unwrap(),
        suite: CryptoSuite::CLASSICAL,
        units: vec![unit("worker")],
        standby_pairs: Vec::new(),
        cells: Vec::new(),
        edges: Vec::new(),
        succession: Vec::new(),
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn refused_at(home: &Home, output: &Output, stage: &str) -> String {
    assert!(!output.status.success(), "refused: {}", stderr(output));
    assert_eq!(home.records(), 0, "a refusal persists nothing");
    let last = home
        .topology_events()
        .pop()
        .expect("the refusal is audited");
    assert_eq!(last["event"], "topology.admission_refused");
    assert_eq!(last["labels"]["stage"], stage);
    stderr(output)
}

#[test]
fn without_a_witness_admission_is_refused_and_audited() {
    let home = Home::new();
    let output = home.admit(&topology(1), false);
    let stderr = refused_at(&home, &output, "witness");
    assert!(stderr.contains(WITNESS_REQUIRED), "{stderr}");
}

/// The units are floating: admitting them never makes them unlaunchable.
#[test]
fn with_a_file_witness_generations_are_admitted_audited_and_witnessed() {
    let home = Home::new();
    let generation_one = topology(1);
    let first = home.admit(&generation_one, true);
    assert!(first.status.success(), "{}", stderr(&first));
    let stdout = String::from_utf8_lossy(&first.stdout);
    assert!(stdout.contains("tenant local"), "{stdout}");
    assert!(stdout.contains("witness sent"), "{stdout}");
    assert_eq!(home.records(), 1);
    let admitted = home.topology_events().pop().unwrap();
    assert_eq!(admitted["event"], "topology.admitted");
    assert_eq!(admitted["labels"]["generation"], "1");
    let witnessed = std::fs::read_to_string(home.witness()).expect("the witness was written");
    assert_eq!(witnessed.lines().count(), 1);

    let again = home.admit(&generation_one, true);
    assert!(again.status.success(), "{}", stderr(&again));
    assert!(String::from_utf8_lossy(&again.stdout).contains("already admitted"));
    // A repeat publishes a root again and sends the witness what it lacks.
    let repeat = String::from_utf8_lossy(&again.stdout);
    assert!(!repeat.contains("NOT delivered"), "{repeat}");
    assert_eq!(home.topology_events().len(), 1, "no second entry");

    let next = home.admit(&topology(2), true);
    assert!(next.status.success(), "{}", stderr(&next));
    assert_eq!(home.records(), 2);
    assert_eq!(
        home.topology_events().pop().unwrap()["labels"]["generation"],
        "2"
    );
    // One root per admission, the repeat's included: it may be completing an
    // admission whose root never reached the witness.
    let witnessed = std::fs::read_to_string(home.witness()).unwrap();
    assert_eq!(witnessed.lines().count(), 3);
}

#[test]
fn a_topology_for_another_tenant_is_refused() {
    let home = Home::new();
    let mut other = topology(1);
    other.tenant = TenantId("globex".to_string());
    // Refused and audited before the signer helper is asked to sign it.
    let stderr = refused_at(&home, &home.admit(&other, true), "tenant");
    assert!(
        stderr.contains("the topology names another tenant"),
        "{stderr}"
    );
}

#[test]
fn an_expired_topology_is_refused() {
    let home = Home::new();
    let mut expired = topology(1);
    expired.valid_from = now().checked_sub(Duration::from_secs(7200)).unwrap();
    expired.valid_until = now().checked_sub(Duration::from_secs(3600)).unwrap();
    refused_at(&home, &home.admit(&expired, true), "validity_window");
}

#[test]
fn a_running_machine_no_unit_names_is_refused_by_name() {
    let home = Home::new();
    home.running("stray-vm", "stray");
    let stderr = refused_at(&home, &home.admit(&topology(1), true), "running_units");
    assert!(stderr.contains("stray-vm"), "{stderr}");
}

#[test]
fn an_unparseable_document_leaves_none_of_its_content_in_the_chain() {
    let home = Home::new();
    let file = home.path().join("leaky.json");
    std::fs::write(&file, r#"{"schema_version": "sk-live-SECRETVALUE"}"#).unwrap();
    let output = home.admit_file(&file, true);
    let stderr = refused_at(&home, &output, "document");
    let entry = home.topology_events().pop().unwrap();
    assert!(!entry.to_string().contains("SECRETVALUE"), "{entry}");
    assert!(
        stderr.contains("the document is not a topology"),
        "{stderr}"
    );
}

#[test]
fn unsorted_units_are_refused_before_signing_with_the_rule() {
    let home = Home::new();
    let mut unsorted = topology(1);
    unsorted.units = vec![unit("zeta"), unit("alpha")];
    let stderr = refused_at(&home, &home.admit(&unsorted, true), "document");
    assert!(stderr.contains("not a valid topology"), "{stderr}");
    assert!(stderr.contains("units by name"), "{stderr}");
}

/// Every refusal `mvmctl topology admit` can reach leaves a
/// `topology.admission_refused` entry with its stage, and persists nothing.
#[test]
fn every_refusal_is_audited_with_its_stage() {
    type Case = (&'static str, fn(&Home) -> Output);
    let cases: [Case; 14] = [
        ("witness", |home| home.admit(&topology(1), false)),
        ("document", |home| {
            home.admit_file(&home.path().join("absent.json"), true)
        }),
        ("document", |home| {
            let file = home.path().join("garbled.json");
            std::fs::write(&file, "{").unwrap();
            home.admit_file(&file, true)
        }),
        ("tenant", |home| {
            let mut other = topology(1);
            other.tenant = TenantId("globex".to_string());
            home.admit(&other, true)
        }),
        ("signature", |home| {
            let mut hybrid = topology(1);
            hybrid.suite.signature = SignatureSuite::Ed25519MlDsa65;
            home.admit(&hybrid, true)
        }),
        ("validity_window", |home| {
            let mut expired = topology(1);
            expired.valid_from = now().checked_sub(Duration::from_secs(7200)).unwrap();
            expired.valid_until = now().checked_sub(Duration::from_secs(3600)).unwrap();
            home.admit(&expired, true)
        }),
        ("running_units", |home| {
            home.running("stray-vm", "stray");
            home.admit(&topology(1), true)
        }),
        ("running_units", |home| {
            home.running("garbled-vm", "stray");
            let dir = mvm_core::config::vm_state_dir_at(home.path(), "garbled-vm");
            std::fs::write(dir.join(mvm_core::spawn_scope::PLACEMENT_OWNER_FILE), "{").unwrap();
            home.admit(&topology(1), true)
        }),
        ("running_units", |home| {
            // A file where the machines dir goes: unlistable whoever runs this.
            std::fs::write(mvm_core::config::vms_dir_at(home.path()), "x").unwrap();
            home.admit(&topology(1), true)
        }),
        ("record", |home| {
            let topologies = mvm_core::config::topologies_dir_at(home.path());
            std::fs::create_dir_all(&topologies).unwrap();
            std::fs::write(topologies.join(TENANT), "x").unwrap();
            home.admit(&topology(1), true)
        }),
        ("budget", |home| {
            let config = home.path().join("config");
            std::fs::create_dir_all(&config).unwrap();
            std::fs::write(config.join("config.toml"), "host_budget_memory_mib = 1\n").unwrap();
            home.admit(&topology(1), true)
        }),
        ("state_cells", |home| {
            let cells = mvm_core::config::state_cells_dir_at(home.path());
            std::fs::create_dir_all(&cells).unwrap();
            std::fs::write(cells.join(TENANT), "x").unwrap();
            let mut with_cell = topology(1);
            with_cell.cells = vec![StateCell {
                name: "setpoint".to_string(),
                writer: WorkloadId("worker".to_string()),
                readers: Vec::new(),
                size_bytes: std::num::NonZeroU64::new(64).unwrap(),
                update: Default::default(),
                per_write_audit: false,
            }];
            home.admit(&with_cell, true)
        }),
        ("generation", |home| {
            assert!(home.admit(&topology(2), true).status.success());
            home.admit(&topology(1), true)
        }),
        ("requirements", |home| {
            let mut placed = topology(1);
            placed.units[0].placement = CorePlacement::Exclusive(vec![CoreId(4095)]);
            home.admit(&placed, true)
        }),
    ];
    for (stage, case) in cases {
        let home = Home::new();
        let output = case(&home);
        assert!(!output.status.success(), "{stage}: {}", stderr(&output));
        let last = home
            .topology_events()
            .pop()
            .unwrap_or_else(|| panic!("{stage}: no audit entry; {}", stderr(&output)));
        assert_eq!(last["event"], "topology.admission_refused", "{stage}");
        assert_eq!(
            last["labels"]["stage"],
            stage,
            "{stage}: {}",
            stderr(&output)
        );
    }
}

/// A witness that cannot be reached is reported in both outputs, and neither
/// output nor the chain carries the URL's credentials or query.
#[test]
fn an_unreachable_witness_is_reported_without_its_url_secrets() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let lower = format!("http://user:hunter2@127.0.0.1:{port}/roots?token=SECRETTOKEN");
    let upper = format!(" HTTPS://user:hunter2@127.0.0.1:{port}/roots?token=SECRETTOKEN");
    for (generation, url, extra) in [
        (1, &lower, &[][..]),
        (2, &lower, &["--json"][..]),
        (3, &upper, &[][..]),
    ] {
        let home = Home::new();
        let file = home.write(&topology(generation));
        let output = home.admit_with(&file, Some(url), extra);
        assert!(output.status.success(), "{}", stderr(&output));
        let stdout = String::from_utf8_lossy(&output.stdout);
        if extra.is_empty() {
            assert!(stdout.contains("witness NOT delivered"), "{stdout}");
        } else {
            assert!(stdout.contains(r#""witness": "failed""#), "{stdout}");
        }
        let everything = format!("{stdout}{}{:?}", stderr(&output), home.entries());
        assert!(!everything.contains("hunter2"), "{everything}");
        assert!(!everything.contains("SECRETTOKEN"), "{everything}");
    }
}

//! Mock-backed lifecycle tests for the launch module.
//!
//! Everything here drives the hermetic in-memory mock backend under an
//! isolated `MVM_HOME`, so the full admitted-boot path (signing, admission,
//! chain audit, leases, sidecars, registry) runs against real on-disk state
//! with no hypervisor.

#![cfg(feature = "test-support")]

use std::sync::Arc;

use super::*;
use crate::secret::AuthType;
use crate::secret::{SecretService, SecretValueInput};
use mvm_core::client::MvmClient;
use mvm_core::util::test_env::TestEnv;
use mvm_hostd::keyholder::{FileBindingStore, SecretBindingMeta};

/// Isolated `MVM_HOME` for every test in this module. `TestEnv` serializes
/// process-wide env mutation behind its global lock.
struct Isolated {
    _env: TestEnv,
    dir: tempfile::TempDir,
}

impl Isolated {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut env = TestEnv::new();
        env.isolate_mvm_home(dir.path());
        Self { _env: env, dir }
    }

    fn path(&self) -> &std::path::Path {
        self.dir.path()
    }

    /// A minimal hashable rootfs file the mock backend boots.
    fn rootfs(&self) -> String {
        let path = self.path().join("rootfs.ext4");
        std::fs::write(&path, b"hashable-rootfs-bytes\n").expect("write rootfs");
        path.to_string_lossy().into_owned()
    }

    /// The local (unsigned) audit log, where an end that cannot be bound to a
    /// plan is recorded.
    fn local_audit_text(&self) -> String {
        std::fs::read_to_string(mvm_core::audit::default_audit_log()).unwrap_or_default()
    }

    /// The tenant audit chain the admitted boot writes.
    fn audit_text(&self) -> String {
        let audit = mvm_core::config::mvm_audit_dir().join("local.jsonl");
        std::fs::read_to_string(audit).unwrap_or_default()
    }
}

fn mock_client() -> LocalBackend {
    LocalBackend::with_hypervisor("mock")
}

fn client_with_failing_stop() -> (LocalBackend, AnyBackend) {
    let mock = mvm_runtime::MockBackend::new();
    let mut client = mock_client();
    client.backend = AnyBackend::Mock(mock.clone().with_failing_stop());
    (client, AnyBackend::Mock(mock))
}

/// A file-store-backed secret service rooted inside the isolated home whose
/// machines root matches the launch path's sidecar location.
fn fixture_secret_service(home: &Isolated) -> Arc<SecretService> {
    let service = SecretService::builder()
        .store(Arc::new(
            mvm_core::crypto::secret_store::FileSecretStore::with_dir(home.path().join("secrets")),
        ))
        .bindings(Arc::new(FileBindingStore::with_dir(
            home.path().join("bindings"),
        )))
        .machines_root(machine_state_root())
        .build()
        .expect("fixture secret service");
    Arc::new(service)
}

/// Store + bind one secret and return its typed reference.
fn seeded_secret_ref(service: &SecretService) -> MachineSecretRef {
    service
        .put(
            "local",
            "openai",
            SecretValueInput::new("sk-live-zzz".into()),
        )
        .expect("store secret");
    service
        .bind(
            "local",
            "openai",
            SecretBindingMeta {
                auth_type: AuthType::Bearer,
                allowed_hosts: vec!["api.openai.com".into()],
                sigv4: None,
                inject: Default::default(),
                provider: None,
                approve: Default::default(),
                oauth: None,
            },
        )
        .expect("bind secret");
    MachineSecretRef {
        tenant: "local".into(),
        name: "openai".into(),
        placeholder_var: Some("API_KEY".into()),
        guest_path: None,
        destinations: vec!["api.openai.com".into()],
    }
}

/// A parsed declaration from the string form these tests spell inline.
fn declared(image: &str) -> mvm_core::rootfs_source::RootfsSource {
    image.parse().expect("test image parses")
}

fn transient_request(image: &str) -> LaunchRequestBuilder {
    LaunchRequest::builder(LifecycleMode::Transient, declared(image))
}

fn persistent_request(image: &str, name: &str) -> LaunchRequestBuilder {
    LaunchRequest::builder(LifecycleMode::Persistent, declared(image)).name(name)
}

async fn listed_names(client: &LocalBackend) -> Vec<String> {
    client
        .list_machines(mvm_core::client::dto::MachineFilter::all())
        .await
        .expect("list")
        .into_iter()
        .map(|m| m.name)
        .collect()
}

// ── Transient lifecycle ─────────────────────────────────────────────

#[tokio::test]
async fn transient_launch_boots_admitted_and_audited() {
    let home = Isolated::new();
    let client = mock_client();
    let request = transient_request(&home.rootfs())
        .name("t-happy")
        .build()
        .expect("request");

    let outcome = client.launch(request).await.expect("launch");
    assert_eq!(
        outcome.machine.status,
        mvm_core::client::dto::MachineStatus::Running
    );
    assert_eq!(outcome.machine.name, "t-happy");
    assert!(outcome.plan_id.starts_with("sha256:"), "content-addressed");
    assert!(listed_names(&client).await.contains(&"t-happy".to_string()));

    // The canonical admission emitted the chain-signed pair.
    let audit = home.audit_text();
    assert!(audit.contains("plan.admitted"), "got: {audit}");
    assert!(audit.contains("plan.launched"), "got: {audit}");
    let entries: Vec<serde_json::Value> = audit
        .lines()
        .map(|line| serde_json::from_str(line).expect("audit entry"))
        .collect();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry["entry"]["event"] == "plan.admitted")
            .count(),
        1,
        "local transient admission must be recorded once"
    );
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry["entry"]["event"] == "plan.launched")
            .count(),
        1,
        "local transient launch must be recorded once"
    );
    let admitted = entries
        .iter()
        .position(|entry| entry["entry"]["event"] == "plan.admitted")
        .expect("admitted event");
    let launched = entries
        .iter()
        .position(|entry| entry["entry"]["event"] == "plan.launched")
        .expect("launched event");
    assert!(
        admitted < launched,
        "admission must precede immediate launch"
    );
    let admitted_labels = &entries[admitted]["entry"]["labels"];
    assert_eq!(admitted_labels["workload"], "t-happy");
    assert_eq!(
        admitted_labels["signer_id"],
        admitted_labels["authorizer_principal"]
    );
    assert!(admitted_labels["kernel_sha256"].is_string());
    let launched_labels = &entries[launched]["entry"]["labels"];
    assert_eq!(launched_labels["workload"], "t-happy");
    assert_eq!(launched_labels["backend"], "mock");
}

#[tokio::test]
async fn launch_recovers_from_stale_runtime_dir_leftovers() {
    let home = Isolated::new();
    let client = mock_client();

    // A crashed prior run leaves runtime residue (e.g. a dead endpoint
    // socket) under the per-VM dir; the machine is not running, so a fresh
    // launch must clear it rather than trip over it.
    let stale = vm_state_dir("t-stale");
    std::fs::create_dir_all(&stale).unwrap();
    std::fs::write(stale.join("substitution-endpoint.sock"), b"").unwrap();

    let request = transient_request(&home.rootfs())
        .name("t-stale")
        .build()
        .expect("request");
    let outcome = client.launch(request).await.expect("launch over residue");
    assert_eq!(
        outcome.machine.status,
        mvm_core::client::dto::MachineStatus::Running
    );
    assert!(
        !stale.join("substitution-endpoint.sock").exists(),
        "stale residue cleared before boot"
    );
    client
        .stop_machine(&outcome.machine.id)
        .await
        .expect("stop");
    client.cleanup_transient("t-stale").expect("cleanup");
}

#[tokio::test]
async fn transient_launch_without_a_name_generates_one() {
    let home = Isolated::new();
    let client = mock_client();
    let request = transient_request(&home.rootfs()).build().expect("request");
    let outcome = client.launch(request).await.expect("launch");
    assert!(
        outcome.machine.name.starts_with("transient-"),
        "generated name: {}",
        outcome.machine.name
    );
}

#[tokio::test]
async fn transient_exit_reports_code_and_cleanup_is_idempotent() {
    let home = Isolated::new();
    let client = mock_client();
    let service = fixture_secret_service(&home);
    let secret_ref = seeded_secret_ref(&service);
    let client = client.with_secret_service(service);

    let request = transient_request(&home.rootfs())
        .name("t-exit")
        .secret_ref(secret_ref)
        .build()
        .expect("request");
    let outcome = client.launch(request).await.expect("launch");

    // The sidecar was recorded before boot.
    assert!(
        machine_state_dir("t-exit")
            .join(crate::secret::refs::MACHINE_SECRET_REFS_FILENAME)
            .exists()
    );
    // Simulate run-to-completion: the guest reports exit 7, then powers off.
    let state_dir = vm_state_dir("t-exit");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(mvm_core::exit_capture::exit_file_path(&state_dir), b"7\n").unwrap();
    client
        .stop_machine(&outcome.machine.id)
        .await
        .expect("stop");

    let report = client
        .wait_for_exit(
            &outcome,
            std::time::Duration::from_millis(10),
            std::time::Duration::from_secs(2),
        )
        .expect("wait for exit");
    assert_eq!(report.exit_code, Some(7));

    // Everything session-owned is gone …
    assert!(!machine_state_dir("t-exit").exists(), "sidecar dir removed");
    assert!(!listed_names(&client).await.contains(&"t-exit".to_string()));
    // … the exit landed in the chain …
    assert!(home.audit_text().contains("plan.exited"));
    // … and cleanup is idempotent.
    client.cleanup_transient("t-exit").expect("re-clean");
    client
        .cleanup_transient("never-launched")
        .expect("absent ok");
}

#[tokio::test]
async fn an_exit_records_the_host_state_size_even_when_the_backend_measured_nothing() {
    // The host observes its own state directory and its own launch span
    // without any cooperation from the VMM, so these are measured on every
    // tier — including one that wrote no usage sidecar at all.
    let home = Isolated::new();
    let client = mock_client();

    let request = transient_request(&home.rootfs())
        .name("t-usage")
        .build()
        .expect("request");
    let outcome = client.launch(request).await.expect("launch");
    client
        .stop_machine(&outcome.machine.id)
        .await
        .expect("stop");

    client.report_exit(&outcome).expect("report exit");

    let audit = home.audit_text();
    assert!(audit.contains("state_dir_tree_bytes"), "got: {audit}");
    assert!(audit.contains("host_launch_span"), "got: {audit}");
    // Nothing wrote a sidecar, so CPU stays honestly unobserved.
    assert!(audit.contains("unavailable"), "got: {audit}");
}

#[tokio::test]
async fn a_transient_runs_boot_records_land_before_its_seal_and_are_covered_by_it() {
    let home = Isolated::new();
    let client = mock_client();
    let request = transient_request(&home.rootfs())
        .name("t-boot-order")
        .build()
        .expect("request");
    let outcome = client.launch(request).await.expect("launch");
    let signed_plan_json = serde_json::to_string(outcome.admitted.signed()).expect("signed plan");
    let before = home.audit_text().lines().count();

    record_transient_exit(TransientExitAudit {
        signed_plan_json: &signed_plan_json,
        vm_name: "t-boot-order",
        backend: "mock",
        exit_code: Some(0),
        completed: true,
        posture: Some(crate::admission::BootPosture {
            start: Some(crate::admission::StartMode::Warm),
            ..crate::admission::BootPosture::block()
        }),
    })
    .expect("record transient exit");

    let audit = home.audit_text();
    let events: Vec<String> = audit
        .lines()
        .skip(before)
        .map(|line| {
            let v: serde_json::Value = serde_json::from_str(line).expect("entry");
            v["entry"]["event"].as_str().unwrap_or_default().to_string()
        })
        .collect();
    assert_eq!(
        events,
        [
            "plan.launched",
            "plan.boot_posture",
            "plan.start_mode",
            "plan.exited",
            "session.sealed"
        ]
    );
    let signer = mvm_hostd::audit::host_keypair::load_or_init().expect("host signer");
    let verified = mvm_hostd::audit::session::verify_session(
        &mvm_core::config::mvm_audit_dir(),
        "local",
        &outcome.plan_id,
        &signer.verifying,
    );
    assert_eq!(verified.late_entries, 0, "{verified:?}");
}

#[tokio::test]
async fn a_transient_run_that_did_not_complete_records_no_boot_records_and_is_sealed_failed() {
    let home = Isolated::new();
    let client = mock_client();
    let request = transient_request(&home.rootfs())
        .name("t-boot-failed")
        .build()
        .expect("request");
    let outcome = client.launch(request).await.expect("launch");
    let signed_plan_json = serde_json::to_string(outcome.admitted.signed()).expect("signed plan");
    let before = home.audit_text().lines().count();

    record_transient_exit(TransientExitAudit {
        signed_plan_json: &signed_plan_json,
        vm_name: "t-boot-failed",
        backend: "mock",
        exit_code: None,
        completed: false,
        posture: Some(crate::admission::BootPosture::block()),
    })
    .expect("record transient exit");

    let events: Vec<String> = home
        .audit_text()
        .lines()
        .skip(before)
        .map(|line| {
            let v: serde_json::Value = serde_json::from_str(line).expect("entry");
            v["entry"]["event"].as_str().unwrap_or_default().to_string()
        })
        .collect();
    assert_eq!(events, ["plan.exited", "session.sealed"]);
    let signer = mvm_hostd::audit::host_keypair::load_or_init().expect("host signer");
    let verified = mvm_hostd::audit::session::verify_session(
        &mvm_core::config::mvm_audit_dir(),
        "local",
        &outcome.plan_id,
        &signer.verifying,
    );
    assert_eq!(verified.late_entries, 0, "{verified:?}");
}

#[tokio::test]
async fn a_transient_command_exit_is_sealed_from_its_admitted_plan() {
    let home = Isolated::new();
    let client = mock_client();
    let request = transient_request(&home.rootfs())
        .name("t-cli-exit")
        .build()
        .expect("request");
    let outcome = client.launch(request).await.expect("launch");
    let signed_plan_json = serde_json::to_string(outcome.admitted.signed()).expect("signed plan");

    record_transient_exit(TransientExitAudit {
        signed_plan_json: &signed_plan_json,
        vm_name: "t-cli-exit",
        backend: "mock",
        exit_code: Some(0),
        completed: true,
        posture: None,
    })
    .expect("record transient exit");

    let audit = home.audit_text();
    assert!(audit.contains("plan.exited"), "got: {audit}");
    assert!(audit.contains("session.sealed"), "got: {audit}");
    assert!(audit.contains("\"exit_code\":\"0\""), "got: {audit}");
    let signer = mvm_hostd::audit::host_keypair::load_or_init().expect("host signer");
    let verified = mvm_hostd::audit::session::verify_session(
        &mvm_core::config::mvm_audit_dir(),
        "local",
        &outcome.plan_id,
        &signer.verifying,
    );
    assert_eq!(
        verified.verdict,
        mvm_hostd::audit::session::Verdict::Verified,
        "{verified:?}"
    );
    // The closing root is published in the same flush as the seal, and still
    // after it: it covers every line, the seal included.
    let root: mvm_contract::merkle::SignedAuditRoot = serde_json::from_slice(
        &std::fs::read(mvm_hostd::audit::emitter::audit_root_path_for_tenant(
            &mvm_core::config::mvm_audit_dir(),
            "local",
        ))
        .expect("published root"),
    )
    .expect("root parses");
    let leaves: Vec<&str> = audit.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(root.tree_size, leaves.len() as u64);
    assert!(
        leaves
            .last()
            .is_some_and(|head| head.contains("session.sealed")),
        "the seal is the chain head the root closes over"
    );
}

/// A persistent machine whose VMM has died: its marker names no process.
async fn persistent_with_dead_vmm(home: &Isolated, name: &str) -> String {
    let outcome = mock_client()
        .launch(
            persistent_request(&home.rootfs(), name)
                .build()
                .expect("request"),
        )
        .await
        .expect("launch");
    let marker = vm_state_dir(name).join("fc.pid");
    std::fs::write(marker, i32::MAX.to_string()).expect("write marker");
    outcome.plan_id
}

#[tokio::test]
async fn a_vmm_that_died_outside_a_stop_has_its_session_sealed_once_by_reconcile() {
    use mvm_runtime::workload_runner::{ConsoleCapture, ConsoleStreamer as _};

    let home = Isolated::new();
    let plan_id = persistent_with_dead_vmm(&home, "p-died").await;
    // Output captured by a process that is gone, so nothing has sealed it.
    let console = vm_state_dir("p-died").join("console.log");
    std::fs::write(&console, b"").expect("console");
    let plane = mvm_hostd::stream::StreamPlane::new();
    plane.start(&ConsoleCapture {
        vm_name: "p-died",
        supervisor_owned: false,
        console_log: &console,
        display_socket: None,
        redaction: &Default::default(),
        retention: mvm_core::plan::StreamRetention::Persist,
    });
    std::fs::write(&console, b"last words\n").expect("console output");
    std::thread::sleep(std::time::Duration::from_millis(500));
    drop(plane);

    let report = crate::reconcile::converge(false);
    assert_eq!(report.dead_process_reaped, ["p-died"], "{report:?}");
    assert!(crate::reconcile::converge(false).is_clean());
    mock_client()
        .stop_machine(&MachineId("p-died".to_string()))
        .await
        .expect("stop after the fact");

    let audit = home.audit_text();
    assert_eq!(audit.matches("session.sealed").count(), 1, "{audit}");
    assert!(audit.contains("vmm-exited-outside-stop"), "{audit}");
    let transcript = audit.find("gateway.transcript_sealed").expect("transcript");
    assert!(
        transcript < audit.find("session.sealed").expect("seal"),
        "the seal covers the transcript: {audit}"
    );
    let signer = mvm_hostd::audit::host_keypair::load_or_init().expect("host signer");
    let verified = mvm_hostd::audit::session::verify_session(
        &mvm_core::config::mvm_audit_dir(),
        "local",
        &plan_id,
        &signer.verifying,
    );
    assert_eq!(
        verified.verdict,
        mvm_hostd::audit::session::Verdict::Verified,
        "{verified:?}"
    );
}

/// Seal `machine`'s persisted session as a stop does, leaving its state behind.
fn seal_as_stopped(machine: &str) {
    let plan = mvm_hostd::audit::plan_persist::read_plan(machine).expect("plan");
    crate::launch::seal_stopped_session(&plan, machine);
}

#[tokio::test]
async fn reconcile_reseals_an_already_sealed_session_with_its_own_reason() {
    use mvm_runtime::workload_runner::{ConsoleCapture, ConsoleStreamer as _};

    let home = Isolated::new();
    persistent_with_dead_vmm(&home, "p-sealed").await;
    let console = vm_state_dir("p-sealed").join("console.log");
    std::fs::write(&console, b"").expect("console");
    let plane = mvm_hostd::stream::StreamPlane::new();
    plane.start(&ConsoleCapture {
        vm_name: "p-sealed",
        supervisor_owned: false,
        console_log: &console,
        display_socket: None,
        redaction: &Default::default(),
        retention: mvm_core::plan::StreamRetention::Persist,
    });
    std::fs::write(&console, b"last words\n").expect("console output");
    std::thread::sleep(std::time::Duration::from_millis(500));
    drop(plane);
    seal_as_stopped("p-sealed");

    crate::reconcile::converge(false);

    let audit = home.audit_text();
    assert!(audit.contains("gateway.transcript_sealed"), "{audit}");
    assert!(!audit.contains("plan.failed"), "{audit}");
    let seals: Vec<&str> = audit
        .lines()
        .filter(|line| line.contains(r#""event":"session.sealed""#))
        .collect();
    assert!(
        seals
            .iter()
            .all(|line| line.contains(r#""seal.reason":"stopped""#)),
        "{audit}"
    );
    assert!(
        audit.find("gateway.transcript_sealed") < audit.rfind(r#""event":"session.sealed""#),
        "the last seal covers the transcript: {audit}"
    );
}

fn relaunch(home: &Isolated, name: &str) -> LaunchRequest {
    persistent_request(&home.rootfs(), name)
        .build()
        .expect("request")
}

fn verdict(plan_id: &str) -> mvm_hostd::audit::session::Verdict {
    let signer = mvm_hostd::audit::host_keypair::load_or_init().expect("host signer");
    mvm_hostd::audit::session::verify_session(
        &mvm_core::config::mvm_audit_dir(),
        "local",
        plan_id,
        &signer.verifying,
    )
    .verdict
}

#[tokio::test]
async fn retrying_a_session_that_cannot_be_sealed_records_why_once() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = Isolated::new();
    persistent_with_dead_vmm(&home, "p-noplan").await;
    std::fs::set_permissions(
        vm_state_dir("p-noplan").join("plan.json"),
        std::fs::Permissions::from_mode(0o644),
    )
    .expect("loosen");
    persistent_with_dead_vmm(&home, "p-maybe").await;
    std::fs::write(vm_state_dir("p-maybe").join("fc.pid"), b"garbage").expect("marker");

    for _ in 0..3 {
        crate::reconcile::converge(false);
    }

    let local = home.local_audit_text();
    assert_eq!(local.matches("no-verified-plan").count(), 1, "{local}");
    let audit = home.audit_text();
    assert_eq!(
        audit.matches(r#""event":"plan.teardown_failed""#).count(),
        1,
        "{audit}"
    );
}

#[tokio::test]
async fn recreating_a_dead_machine_detached_seals_nothing_on_the_way() {
    use crate::launch::detached::{DetachedBoot, persist_and_boot};

    let home = Isolated::new();
    let plan_id = persistent_with_dead_vmm(&home, "p-force").await;
    let before = home.audit_text();
    let mut spec = mp::load_machine_spec("p-force").expect("spec");
    spec.cpus += 1;
    let lifecycle =
        mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire("p-force").expect("lock");

    persist_and_boot(
        DetachedBoot {
            name: "p-force",
            spec: &spec,
            action: mp::SpecReconcile::Recreate {
                changed: "cpus".to_string(),
            },
            secret_refs: None,
        },
        &lifecycle,
        || Ok(()),
    )
    .expect("recreate");

    assert_eq!(home.audit_text(), before, "nothing about {plan_id}");
    assert!(vm_state_dir("p-force").join("plan.json").is_file());
}

#[tokio::test]
async fn a_start_over_a_dead_machine_is_refused_before_it_touches_anything() {
    use mvm_hostd::audit::session::Verdict;

    let home = Isolated::new();
    let own = persistent_with_dead_vmm(&home, "p-own").await;
    let other = persistent_with_dead_vmm(&home, "p-other").await;
    std::fs::write(vm_state_dir("p-own").join("old-evidence"), b"old").expect("old file");
    let before = home.audit_text();

    crate::reconcile::converge_before_launch();
    let error = mock_client()
        .launch(relaunch(&home, "p-own"))
        .await
        .expect_err("the name still holds an unsealed session");

    let error = error.to_string();
    assert!(error.contains("mvmctl reconcile"), "{error}");
    assert!(error.contains("mvmctl machine stop p-own"), "{error}");
    assert!(vm_state_dir("p-own").join("old-evidence").is_file());
    assert_eq!(
        home.audit_text().matches(&own).count(),
        before.matches(&own).count()
    );

    crate::reconcile::converge(false);
    assert_eq!(verdict(&own), Verdict::Verified);
    assert_eq!(verdict(&other), Verdict::Verified);
    mock_client()
        .launch(relaunch(&home, "p-own"))
        .await
        .expect("start once sealed");
}

#[tokio::test]
async fn reconcile_keeps_the_state_of_a_session_it_could_not_seal_and_retries() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = Isolated::new();
    persistent_with_dead_vmm(&home, "p-retry").await;
    let plan = vm_state_dir("p-retry").join("plan.json");
    std::fs::set_permissions(&plan, std::fs::Permissions::from_mode(0o644)).expect("loosen");

    let report = crate::reconcile::converge(false);

    assert!(report.dead_process_reaped.is_empty(), "{report:?}");
    assert!(!report.errors.is_empty(), "{report:?}");
    assert!(plan.is_file(), "the plan is what a retry seals from");
    assert!(!home.audit_text().contains("session.sealed"));

    std::fs::set_permissions(&plan, std::fs::Permissions::from_mode(0o600)).expect("restore");
    let report = crate::reconcile::converge(false);

    assert_eq!(report.dead_process_reaped, ["p-retry"], "{report:?}");
    assert!(home.audit_text().contains("session.sealed"));
}

#[tokio::test]
async fn a_forced_detached_recreate_stops_a_paused_machine_and_seals_it_as_stopped() {
    use crate::launch::detached::{DetachedBoot, persist_and_boot};

    let home = Isolated::new();
    let first = mock_client()
        .launch(relaunch(&home, "p-paused"))
        .await
        .expect("launch");
    let registry_path = mvm_runtime::vm::name_registry::registry_path();
    let mut registry =
        mvm_runtime::vm::name_registry::VmNameRegistry::load(&registry_path).expect("registry");
    assert!(registry.set_paused("p-paused", true).expect("pause"));
    registry.save(&registry_path).expect("save");
    let mut spec = mp::load_machine_spec("p-paused").expect("spec");
    spec.cpus += 1;
    let lifecycle = mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire("p-paused")
        .expect("lock");

    persist_and_boot(
        DetachedBoot {
            name: "p-paused",
            spec: &spec,
            action: mp::SpecReconcile::Recreate {
                changed: "cpus".to_string(),
            },
            secret_refs: None,
        },
        &lifecycle,
        || Ok(()),
    )
    .expect("recreate");

    assert_eq!(
        verdict(&first.plan_id),
        mvm_hostd::audit::session::Verdict::Verified
    );
    assert!(home.audit_text().contains(r#""seal.reason":"stopped""#));
    assert!(!vm_state_dir("p-paused").join("plan.json").exists());
}

#[tokio::test]
async fn a_forced_detached_recreate_stops_a_machine_live_on_a_non_default_backend() {
    use crate::launch::detached::{DetachedBoot, machine_is_running, persist_and_boot};

    let home = Isolated::new();
    let first = mock_client()
        .launch(relaunch(&home, "p-offdefault"))
        .await
        .expect("launch");
    // A libkrun marker naming a live process: no default backend reads it.
    let mut vmm = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("stand-in VMM");
    let marker = vm_state_dir("p-offdefault").join("libkrun.pid");
    std::fs::write(marker, vmm.id().to_string()).expect("write marker");
    let pid = vmm.id() as i32;
    // Reaped as it exits; the stop may get there first.
    std::thread::spawn(move || vmm.wait());
    assert!(!machine_is_running("p-offdefault"));
    crate::launch::machine_start::refuse_over_unsealed_session("p-offdefault")
        .expect("a live machine has not exited");
    let mut spec = mp::load_machine_spec("p-offdefault").expect("spec");
    spec.cpus += 1;
    let lifecycle =
        mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire("p-offdefault")
            .expect("lock");

    persist_and_boot(
        DetachedBoot {
            name: "p-offdefault",
            spec: &spec,
            action: mp::SpecReconcile::Recreate {
                changed: "cpus".to_string(),
            },
            secret_refs: None,
        },
        &lifecycle,
        || Ok(()),
    )
    .expect("recreate");

    assert_eq!(
        verdict(&first.plan_id),
        mvm_hostd::audit::session::Verdict::Verified
    );
    assert!(home.audit_text().contains(r#""seal.reason":"stopped""#));
    assert!(!mvm_vmm::host::process_liveness::pid_is_alive(pid));
}

#[tokio::test]
async fn reconfiguring_a_running_machine_seals_it_and_starts_it_again() {
    let home = Isolated::new();
    let client = mock_client();
    let first = client
        .launch(relaunch(&home, "p-reconf"))
        .await
        .expect("launch");

    let state = client
        .reconfigure_machine(
            &MachineId("p-reconf".to_string()),
            mvm_core::client::dto::ReconfigureRequest {
                cpus: Some(4),
                ..Default::default()
            },
        )
        .await
        .expect("reconfigure a running machine");

    assert_eq!(state.status, MachineStatus::Running);
    assert_eq!(
        verdict(&first.plan_id),
        mvm_hostd::audit::session::Verdict::Verified
    );
    assert!(home.audit_text().contains(r#""seal.reason":"stopped""#));
}

#[tokio::test]
async fn a_forced_recreate_seals_the_instance_it_stops_as_stopped() {
    let home = Isolated::new();
    let client = mock_client();
    let first = client
        .launch(relaunch(&home, "p-recreate"))
        .await
        .expect("launch");

    let changed = persistent_request(&home.rootfs(), "p-recreate")
        .cpus(2)
        .force(true)
        .build()
        .expect("request");
    client.launch(changed).await.expect("recreate");

    assert_eq!(
        verdict(&first.plan_id),
        mvm_hostd::audit::session::Verdict::Verified
    );
    let audit = home.audit_text();
    assert!(audit.contains(r#""seal.reason":"stopped""#), "{audit}");
    assert!(!audit.contains("vmm-exited-outside-stop"), "{audit}");
}

#[tokio::test]
async fn a_workload_that_exited_on_its_own_is_not_recorded_as_a_failure() {
    let home = Isolated::new();
    persistent_with_dead_vmm(&home, "p-exited").await;
    std::fs::write(
        mvm_core::exit_capture::exit_file_path(&vm_state_dir("p-exited")),
        "0\n",
    )
    .expect("captured exit");

    crate::reconcile::converge(false);

    let audit = home.audit_text();
    assert!(audit.contains("plan.exited"), "{audit}");
    assert!(audit.contains(r#""seal.reason":"exited""#), "{audit}");
    assert!(!audit.contains("plan.failed"), "{audit}");
}

#[tokio::test]
async fn reconcile_leaves_a_machine_in_transition_alone_and_unsealed() {
    let home = Isolated::new();
    persistent_with_dead_vmm(&home, "p-busy").await;
    let transition = mvm_runtime::vm::instance_snapshot::lock_resume("p-busy").expect("lock");

    let report = crate::reconcile::converge(false);

    assert!(report.dead_process_reaped.is_empty(), "{report:?}");
    assert!(vm_state_dir("p-busy").is_dir());
    assert!(!home.audit_text().contains("session.sealed"));
    drop(transition);
}

#[tokio::test]
async fn reconcile_does_not_seal_a_vmm_it_cannot_confirm_gone() {
    let home = Isolated::new();
    persistent_with_dead_vmm(&home, "p-unsure").await;
    std::fs::write(vm_state_dir("p-unsure").join("fc.pid"), b"garbage").expect("marker");

    crate::reconcile::converge(false);

    let audit = home.audit_text();
    assert!(!audit.contains("session.sealed"), "{audit}");
    assert!(audit.contains("plan.teardown_failed"), "{audit}");
    assert!(vm_state_dir("p-unsure").join("plan.json").is_file());
}

#[test]
fn malformed_transient_plan_cannot_create_an_exit_seal() {
    let home = Isolated::new();
    let result = record_transient_exit(TransientExitAudit {
        signed_plan_json: "not a signed plan",
        vm_name: "t-invalid-exit",
        backend: "mock",
        exit_code: Some(0),
        completed: true,
        posture: None,
    });

    assert!(result.is_err());
    assert!(!home.audit_text().contains("session.sealed"));
    let local = home.local_audit_text();
    assert!(local.contains("session_unsealed"), "{local}");
    assert!(local.contains("no-verified-plan"), "{local}");
}

#[tokio::test]
async fn a_transient_stop_failure_is_recorded_under_its_plan_and_left_unsealed() {
    let home = Isolated::new();
    let client = mock_client();
    let request = transient_request(&home.rootfs())
        .name("t-stop-failed")
        .build()
        .expect("request");
    let outcome = client.launch(request).await.expect("launch");
    let signed_plan_json = serde_json::to_string(outcome.admitted.signed()).expect("signed plan");

    record_transient_stop_failure(
        TransientExitAudit {
            signed_plan_json: &signed_plan_json,
            vm_name: "t-stop-failed",
            backend: "mock",
            exit_code: Some(0),
            completed: true,
            posture: None,
        },
        "vmm still running",
    );

    let audit = home.audit_text();
    assert!(audit.contains("plan.teardown_failed"), "got: {audit}");
    assert!(audit.contains("stop-failed"), "got: {audit}");
    assert!(!audit.contains("plan.exited"), "got: {audit}");
    assert!(!audit.contains("session.sealed"), "got: {audit}");
    let signer = mvm_hostd::audit::host_keypair::load_or_init().expect("host signer");
    let verified = mvm_hostd::audit::session::verify_session(
        &mvm_core::config::mvm_audit_dir(),
        "local",
        &outcome.plan_id,
        &signer.verifying,
    );
    assert_eq!(
        verified.verdict,
        mvm_hostd::audit::session::Verdict::Unsealed,
        "{verified:?}"
    );
}

#[tokio::test]
async fn a_tampered_transient_plan_cannot_create_an_exit_seal() {
    let home = Isolated::new();
    let client = mock_client();
    let request = transient_request(&home.rootfs())
        .name("t-tampered-exit")
        .build()
        .expect("request");
    let outcome = client.launch(request).await.expect("launch");
    let mut signed = outcome.admitted.signed().clone();
    signed.0.payload.push(b' ');
    let signed_plan_json = serde_json::to_string(&signed).expect("signed plan");

    let result = record_transient_exit(TransientExitAudit {
        signed_plan_json: &signed_plan_json,
        vm_name: "t-tampered-exit",
        backend: "mock",
        exit_code: Some(0),
        completed: true,
        posture: None,
    });

    assert!(result.is_err());
    assert!(!home.audit_text().contains("session.sealed"));
}

#[tokio::test]
async fn a_failed_transient_dispatch_never_attests_exit_zero() {
    let home = Isolated::new();
    let client = mock_client();
    let request = transient_request(&home.rootfs())
        .name("t-cli-failed")
        .build()
        .expect("request");
    let outcome = client.launch(request).await.expect("launch");
    let signed_plan_json = serde_json::to_string(outcome.admitted.signed()).expect("signed plan");

    record_transient_exit(TransientExitAudit {
        signed_plan_json: &signed_plan_json,
        vm_name: "t-cli-failed",
        backend: "mock",
        exit_code: None,
        completed: false,
        posture: None,
    })
    .expect("record failed transient");

    let audit = home.audit_text();
    assert!(audit.contains("\"captured\":\"false\""), "got: {audit}");
    assert!(audit.contains("\"exit_code\":\"none\""), "got: {audit}");
    assert!(audit.contains("\"seal.reason\":\"failed\""), "got: {audit}");
}

#[tokio::test]
async fn transient_failed_launch_rolls_back_session_state() {
    let home = Isolated::new();
    let service = fixture_secret_service(&home);
    let secret_ref = seeded_secret_ref(&service);
    let client = mock_client().with_secret_service(service);

    // An unparseable image reference fails resolution after the secret
    // refs were validated + recorded, before any boot.
    let request = transient_request("not a valid ref!!")
        .name("t-fail")
        .secret_ref(secret_ref)
        .build()
        .expect("request");
    let err = client.launch(request).await.unwrap_err();
    assert!(
        matches!(err, mvm_core::client::MvmError::InvalidSpec { .. })
            && err.to_string().contains("not a usable OCI reference"),
        "got: {err}"
    );

    // Nothing session-owned leaks: no sidecar, no machine dir, no listing.
    assert!(!machine_state_dir("t-fail").exists());
    assert!(!listed_names(&client).await.contains(&"t-fail".to_string()));
}

#[tokio::test]
async fn transient_name_collisions_are_refused() {
    let home = Isolated::new();
    let client = mock_client();
    let rootfs = home.rootfs();

    // Collides with a running machine of the same name.
    let first = transient_request(&rootfs).name("t-dup").build().unwrap();
    client.launch(first).await.expect("first launch");
    let second = transient_request(&rootfs).name("t-dup").build().unwrap();
    let err = client.launch(second).await.unwrap_err();
    assert!(
        matches!(err, mvm_core::client::MvmError::Conflict { .. }),
        "got: {err}"
    );

    // Collides with a persisted definition of the same name.
    client
        .create_from_request(&persistent_request(&rootfs, "p-claimed").build().unwrap())
        .expect("create definition");
    let third = transient_request(&rootfs)
        .name("p-claimed")
        .build()
        .unwrap();
    let err = client.launch(third).await.unwrap_err();
    assert!(err.to_string().contains("persistent machine"), "got: {err}");
}

// ── Persistent lifecycle ────────────────────────────────────────────

#[tokio::test]
async fn persistent_launch_boots_and_reuses_same_config() {
    let home = Isolated::new();
    let client = mock_client();
    let rootfs = home.rootfs();

    let request = persistent_request(&rootfs, "p-run").build().unwrap();
    let outcome = client.launch(request).await.expect("launch persistent");
    assert_eq!(
        outcome.machine.status,
        mvm_core::client::dto::MachineStatus::Running
    );
    assert!(machine_spec_path("p-run").exists());

    // Launching again while running: same config reuses the definition but
    // refuses the double boot.
    let request = persistent_request(&rootfs, "p-run").build().unwrap();
    let err = client.launch(request).await.unwrap_err();
    assert!(
        matches!(err, mvm_core::client::MvmError::Conflict { .. }),
        "got: {err}"
    );
}

#[tokio::test]
async fn persistent_name_collision_needs_force_to_recreate() {
    let home = Isolated::new();
    let client = mock_client();
    let rootfs = home.rootfs();

    client
        .create_from_request(
            &persistent_request(&rootfs, "p-dup")
                .cpus(1)
                .build()
                .unwrap(),
        )
        .expect("create");

    // A different config without force is refused …
    let changed = persistent_request(&rootfs, "p-dup")
        .cpus(4)
        .build()
        .unwrap();
    let err = client.create_from_request(&changed).unwrap_err();
    assert!(
        matches!(err, mvm_core::client::MvmError::Conflict { .. }),
        "got: {err}"
    );
    assert!(err.to_string().contains("different config"), "got: {err}");

    // … and recreates with the explicit force flow.
    let forced = persistent_request(&rootfs, "p-dup")
        .cpus(4)
        .force(true)
        .build()
        .unwrap();
    client
        .create_from_request(&forced)
        .expect("forced recreate");
    let spec = mvm_runtime::machine::persist::load_machine_spec("p-dup").unwrap();
    assert_eq!(spec.cpus, 4);
}

#[test]
fn concurrent_persistent_creates_of_one_name_produce_exactly_one_success() {
    // Two `mvmctl machine create` invocations racing on the same name must
    // not both succeed — the second one used to silently overwrite the
    // first's definition. Threads racing one isolated `MVM_HOME` reproduce
    // that: each builds its own client and request (the request/backend
    // carry no shared state), then all attempt `create_from_request` at
    // once.
    //
    // Each thread's config differs (distinct `cpus`) on purpose. With an
    // identical config, a thread that observes the winner's spec after
    // losing the race takes the `Reuse` branch and returns `Ok` too — a
    // second, harmless success that would make `successes == 1` flaky
    // under real scheduling rather than proving exclusivity. A different
    // config forces every loser through the "different config" refusal
    // instead (still `Conflict`), whichever step it loses at.
    let home = Isolated::new();
    let rootfs = home.rootfs();
    const CREATORS: usize = 16;
    let barrier = Arc::new(std::sync::Barrier::new(CREATORS));
    let (sender, receiver) = std::sync::mpsc::channel();
    let threads: Vec<_> = (0..CREATORS)
        .map(|i| {
            let barrier = Arc::clone(&barrier);
            let sender = sender.clone();
            let rootfs = rootfs.clone();
            std::thread::spawn(move || {
                let client = mock_client();
                let request = persistent_request(&rootfs, "p-race")
                    .cpus(i as u32 + 1)
                    .build()
                    .unwrap();
                barrier.wait();
                let result = client.create_from_request(&request);
                sender.send(result).expect("receiver stays alive");
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("creator thread exits");
    }
    drop(sender);
    let results: Vec<_> = receiver.iter().collect();

    let successes = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(successes, 1, "exactly one creator should win the race");
    for err in results.iter().filter_map(|r| r.as_ref().err()) {
        assert!(
            matches!(err, mvm_core::client::MvmError::Conflict { .. }),
            "loser should see a conflict, got: {err}"
        );
    }
    assert!(
        machine_spec_path("p-race").exists(),
        "the winner's spec landed"
    );
}

#[tokio::test]
async fn removing_a_running_persistent_machine_needs_the_force_flow() {
    let home = Isolated::new();
    let client = mock_client();
    let request = persistent_request(&home.rootfs(), "p-live")
        .build()
        .unwrap();
    client.launch(request).await.expect("launch");

    let id = mvm_core::client::dto::MachineId("p-live".into());
    let err = client.remove_machine(&id).await.unwrap_err();
    assert!(
        matches!(err, mvm_core::client::MvmError::Conflict { .. }),
        "got: {err}"
    );
    assert!(
        machine_spec_path("p-live").exists(),
        "refusal keeps the spec"
    );

    client
        .remove_machine_with(&id, RemoveOptions { force: true })
        .await
        .expect("force remove");
    assert!(!machine_spec_path("p-live").exists());
    assert!(!listed_names(&client).await.contains(&"p-live".to_string()));
}

#[tokio::test]
async fn failed_stop_preserves_persistent_definition_on_force_remove() {
    let home = Isolated::new();
    let (client, cleanup) = client_with_failing_stop();
    let name = "p-failed-remove";
    let outcome = client
        .launch(persistent_request(&home.rootfs(), name).build().unwrap())
        .await
        .expect("launch");
    let path = machine_spec_path(name);
    let before = std::fs::read(&path).unwrap();

    let error = client
        .remove_machine_with(&outcome.machine.id, RemoveOptions { force: true })
        .await
        .expect_err("failed stop must prevent removal");

    assert!(error.to_string().contains("forced stop failure"), "{error}");
    assert_eq!(std::fs::read(path).unwrap(), before);
    assert!(client.machine_running(name));
    cleanup.stop(&VmId(name.into())).unwrap();
}

#[tokio::test]
async fn failed_stop_preserves_persistent_definition_on_force_recreate() {
    let home = Isolated::new();
    let (client, cleanup) = client_with_failing_stop();
    let name = "p-failed-recreate";
    let rootfs = home.rootfs();
    client
        .launch(persistent_request(&rootfs, name).cpus(1).build().unwrap())
        .await
        .expect("launch");
    let path = machine_spec_path(name);
    let before = std::fs::read(&path).unwrap();
    let replacement = persistent_request(&rootfs, name)
        .cpus(4)
        .force(true)
        .build()
        .unwrap();

    let error = client
        .create_from_request(&replacement)
        .expect_err("failed stop must prevent replacement");

    assert!(error.to_string().contains("forced stop failure"), "{error}");
    assert_eq!(std::fs::read(path).unwrap(), before);
    assert!(client.machine_running(name));
    cleanup.stop(&VmId(name.into())).unwrap();
}

#[tokio::test]
async fn failed_stop_preserves_transient_sidecar_and_runtime_state() {
    let home = Isolated::new();
    let (client, cleanup) = client_with_failing_stop();
    let service = fixture_secret_service(&home);
    let secret_ref = seeded_secret_ref(&service);
    let client = client.with_secret_service(service);
    let name = "t-failed-cleanup";
    client
        .launch(
            transient_request(&home.rootfs())
                .name(name)
                .secret_ref(secret_ref)
                .build()
                .unwrap(),
        )
        .await
        .expect("launch");
    let sidecar = machine_state_dir(name).join(crate::secret::refs::MACHINE_SECRET_REFS_FILENAME);
    let before = std::fs::read(&sidecar).unwrap();
    let runtime = vm_state_dir(name);
    std::fs::create_dir_all(&runtime).unwrap();
    let retained = runtime.join("retained-state");
    std::fs::write(&retained, b"original runtime state").unwrap();

    let error = client
        .cleanup_transient(name)
        .expect_err("failed stop must prevent session cleanup");

    assert!(error.to_string().contains("forced stop failure"), "{error}");
    assert_eq!(std::fs::read(sidecar).unwrap(), before);
    assert_eq!(std::fs::read(retained).unwrap(), b"original runtime state");
    assert!(client.machine_running(name));
    cleanup.stop(&VmId(name.into())).unwrap();
}

#[tokio::test]
async fn failed_stop_during_command_rollback_preserves_persistent_state() {
    use crate::volume::CreateBlockVolumeRequest;

    for existing in [false, true] {
        for observed_running in [true, false] {
            let home = Isolated::new();
            let (client, cleanup) = client_with_failing_stop();
            let service = fixture_secret_service(&home);
            let secret_ref = seeded_secret_ref(&service);
            let starter = Arc::new(RecordingStarter {
                refuse: true,
                stop_before_refusal: (!observed_running).then(|| cleanup.handle()),
                ..Default::default()
            });
            let client = client
                .with_secret_service(service)
                .with_command_starter(starter.clone());
            let volumes = crate::volume::test_support::service();
            volumes
                .create_block_volume(
                    &CreateBlockVolumeRequest::builder("work")
                        .unwrap()
                        .capacity_mib(crate::volume::test_support::TEST_VOLUME_MIB)
                        .build()
                        .unwrap(),
                )
                .unwrap();
            volumes.unlock_volume("work").unwrap();
            let name = "p-failed-command-stop";
            let rootfs = home.rootfs();
            let request = persistent_request(&rootfs, name)
                .secret_ref(secret_ref)
                .volume(LaunchVolumeSpec {
                    volume: "work".into(),
                    guest_path: "/data/work".into(),
                    access: AccessMode::ReadOnly,
                });
            if existing {
                client
                    .create_from_request(&request.clone().build().unwrap())
                    .unwrap();
            }
            let request = request.command(["/bin/serve".to_string()]).build().unwrap();

            let error = client.launch(request).await.expect_err("command refused");

            starter.assert_retained_state();
            assert_eq!(starter.started.lock().unwrap().len(), 1);
            assert!(machine_spec_path(name).exists());
            assert_eq!(client.machine_running(name), observed_running);
            assert_eq!(
                volumes
                    .describe_volume("work")
                    .unwrap()
                    .attached_to
                    .as_deref(),
                Some(name),
                "failed stop cannot release the volume lease"
            );
            let message = error.to_string();
            let primary = message
                .find("guest refused the command")
                .expect("primary error");
            let rollback = message.find("forced stop failure").expect("rollback error");
            assert!(primary < rollback, "{message}");
            cleanup.stop(&VmId(name.into())).unwrap();
        }
    }
}

#[tokio::test]
async fn failed_stop_during_transient_command_rollback_preserves_state() {
    use crate::volume::CreateBlockVolumeRequest;

    for observed_running in [true, false] {
        let home = Isolated::new();
        let (client, cleanup) = client_with_failing_stop();
        let service = fixture_secret_service(&home);
        let secret_ref = seeded_secret_ref(&service);
        let starter = Arc::new(RecordingStarter {
            refuse: true,
            stop_before_refusal: (!observed_running).then(|| cleanup.handle()),
            ..Default::default()
        });
        let client = client
            .with_secret_service(service)
            .with_command_starter(starter.clone());
        let volumes = crate::volume::test_support::service();
        volumes
            .create_block_volume(
                &CreateBlockVolumeRequest::builder("work")
                    .unwrap()
                    .capacity_mib(crate::volume::test_support::TEST_VOLUME_MIB)
                    .build()
                    .unwrap(),
            )
            .unwrap();
        volumes.unlock_volume("work").unwrap();
        let name = "t-failed-command-stop";
        let request = transient_request(&home.rootfs())
            .name(name)
            .secret_ref(secret_ref)
            .volume(LaunchVolumeSpec {
                volume: "work".into(),
                guest_path: "/data/work".into(),
                access: AccessMode::ReadOnly,
            })
            .command(["/bin/serve".to_string()])
            .build()
            .unwrap();
        // Transient boot acquires attachments that are already registered.
        client
            .register_volume_attachments(
                name,
                &request.volumes,
                AdmittedProfile::from_profile_name(&request.profile),
            )
            .unwrap();

        let error = client.launch(request).await.expect_err("command refused");

        starter.assert_retained_state();
        assert_eq!(starter.started.lock().unwrap().len(), 1);
        assert_eq!(client.machine_running(name), observed_running);
        assert_eq!(
            volumes
                .describe_volume("work")
                .unwrap()
                .attached_to
                .as_deref(),
            Some(name)
        );
        let message = error.to_string();
        assert!(message.contains("guest refused the command"), "{message}");
        assert!(message.contains("forced stop failure"), "{message}");
        cleanup.stop(&VmId(name.into())).unwrap();
    }
}

#[tokio::test]
async fn start_refuses_spec_shapes_the_in_process_backend_cannot_honor() {
    let _home = Isolated::new();
    let client = mock_client();
    let spec = mvm_runtime::machine::persist::MachineSpec {
        caller_commitment: None,
        schema_version: mvm_runtime::machine::persist::MACHINE_SPEC_SCHEMA_VERSION,
        name: "p-vol".into(),
        image: Some("alpine:latest".into()),
        prepared_image: None,
        manifest: None,
        policy_generation: None,
        deployment: None,
        resolved_digest: None,
        runtime_pack: false,
        registry_pack_image: None,
        net: false,
        allow_host: vec![],
        peer: Vec::new(),
        routes: Vec::new(),
        cpus: 1,
        memory: "128M".into(),
        mem_initial: None,
        profile: "standard".into(),
        volumes: vec!["/h:/data".into()],
        init: vec![],
        agent_verb: vec![],
        workload_dir: None,
        created_at: None,
        last_started_at: None,
        health_check: None,
        grants: None,
        gpu: false,
        gpu_device: None,
        ports: vec![],
        ai: None,
    };
    // Refused before the image is resolved: nothing here reaches a registry.
    mvm_runtime::machine::persist::save_machine_spec(&spec, false).unwrap();
    let err = client
        .start_machine(&mvm_core::client::dto::MachineId("p-vol".into()))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("volume"), "got: {err}");

    // A machine that was never created is NotFound.
    let err = client
        .start_machine(&mvm_core::client::dto::MachineId("p-ghost".into()))
        .await
        .unwrap_err();
    assert!(
        matches!(err, mvm_core::client::MvmError::NotFound { .. }),
        "got: {err}"
    );
}

// ── Admission refusals ──────────────────────────────────────────────

#[tokio::test]
async fn launch_refuses_secret_ref_without_binding_and_boots_nothing() {
    let home = Isolated::new();
    let service = fixture_secret_service(&home);
    // Stored value but no egress binding → admission must fail closed.
    service
        .put("local", "unbound", SecretValueInput::new("sk-x".into()))
        .unwrap();
    let client = mock_client().with_secret_service(service);

    let request = transient_request(&home.rootfs())
        .name("t-refused")
        .secret_ref(MachineSecretRef {
            tenant: "local".into(),
            name: "unbound".into(),
            placeholder_var: None,
            guest_path: None,
            destinations: vec![],
        })
        .build()
        .unwrap();
    let err = client.launch(request).await.unwrap_err();
    assert!(
        matches!(err, mvm_core::client::MvmError::Rejected { .. }),
        "got: {err}"
    );
    assert!(err.to_string().contains("no egress binding"), "got: {err}");

    // Refused before boot: nothing listed, no chain launch entry.
    assert!(
        !listed_names(&client)
            .await
            .contains(&"t-refused".to_string())
    );
    assert!(!home.audit_text().contains("plan.launched"));
}

#[tokio::test]
async fn launch_refuses_cross_scope_secret_reference() {
    let home = Isolated::new();
    let service = fixture_secret_service(&home);
    let client = mock_client().with_secret_service(service);
    let request = transient_request(&home.rootfs())
        .name("t-cross")
        .secret_ref(MachineSecretRef {
            tenant: "acme".into(),
            name: "openai".into(),
            placeholder_var: None,
            guest_path: None,
            destinations: vec![],
        })
        .build()
        .unwrap();
    let err = client.launch(request).await.unwrap_err();
    assert!(err.to_string().contains("cross-scope"), "got: {err}");
}

#[tokio::test]
async fn persistent_relaunch_revalidates_sidecar_refs_recorded_earlier() {
    let home = Isolated::new();
    let service = fixture_secret_service(&home);
    let secret_ref = seeded_secret_ref(&service);
    let client = mock_client().with_secret_service(service.clone());
    let rootfs = home.rootfs();

    // Create the definition WITH a secret reference, then stop the machine.
    let with_refs = persistent_request(&rootfs, "p-refs")
        .secret_ref(secret_ref)
        .build()
        .unwrap();
    let outcome = client.launch(with_refs).await.expect("first launch");
    client
        .stop_machine(&outcome.machine.id)
        .await
        .expect("stop");

    // Revoke the binding out from under the recorded sidecar.
    service.unbind("local", "openai").expect("revoke binding");

    // An identical-config launch carrying NO refs hits the Reuse arm — the
    // sidecar's recorded references must still be re-validated fail-closed.
    let without_refs = persistent_request(&rootfs, "p-refs").build().unwrap();
    let spec_path = machine_spec_path("p-refs");
    let refs_path = machine_state_root()
        .join("p-refs")
        .join(crate::secret::refs::MACHINE_SECRET_REFS_FILENAME);
    let spec_before = std::fs::read(&spec_path).unwrap();
    let refs_before = std::fs::read(&refs_path).unwrap();
    let audit_before = home.audit_text();
    let stopped_before = client.inspect_machine(&outcome.machine.id).await.unwrap();
    assert_eq!(stopped_before.id, outcome.machine.id);
    assert_eq!(stopped_before.name, "p-refs");
    assert_eq!(stopped_before.status, MachineStatus::Stopped);
    assert_eq!(stopped_before.cpus, outcome.machine.cpus);
    assert_eq!(stopped_before.memory_mib, outcome.machine.memory_mib);
    assert_eq!(stopped_before.profile, outcome.machine.profile);
    assert!(client.backend.list().unwrap().is_empty());

    let err = client.launch(without_refs).await.unwrap_err();
    assert!(
        matches!(err, mvm_core::client::MvmError::Rejected { .. }),
        "got: {err}"
    );
    assert!(err.to_string().contains("no egress binding"), "got: {err}");
    assert!(
        client.backend.list().unwrap().is_empty(),
        "no backend machine remains after a refused relaunch"
    );
    assert!(
        std::fs::read(spec_path).unwrap() == spec_before,
        "definition changed"
    );
    assert!(
        std::fs::read(refs_path).unwrap() == refs_before,
        "secret references changed"
    );
    assert!(home.audit_text() == audit_before, "tenant audit changed");
    assert_eq!(
        client.inspect_machine(&outcome.machine.id).await.unwrap(),
        stopped_before
    );
}

#[tokio::test]
async fn launch_over_a_deployment_backed_spec_never_boots_it_as_a_plain_image() {
    let home = Isolated::new();
    let client = mock_client();
    let rootfs = home.rootfs();

    // A definition carrying an attested-deployment source, created by the
    // CLI's deployment flow.
    let spec = mvm_runtime::machine::persist::MachineSpec {
        deployment: Some("/deployments/web".into()),
        ..super::persisted_spec_from_request(
            &persistent_request(&rootfs, "p-deploy").build().unwrap(),
            "p-deploy",
        )
    };
    mvm_runtime::machine::persist::save_machine_spec(&spec, false).unwrap();

    // A same-image launch never silently boots it as a plain image:
    // the deployment field is part of the launch config, so the reconcile
    // refuses without the explicit force flow.
    let request = persistent_request(&rootfs, "p-deploy").build().unwrap();
    let err = client.launch(request).await.unwrap_err();
    assert!(
        matches!(err, mvm_core::client::MvmError::Conflict { .. }),
        "got: {err}"
    );
    assert!(err.to_string().contains("different config"), "got: {err}");

    // `start` boots the deployment the spec names, through the same start
    // path as the CLI, and that deployment is missing here: it must refuse on
    // the deployment rather than fall back to the spec's image.
    let err = client
        .start_machine(&mvm_core::client::dto::MachineId("p-deploy".into()))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("/deployments/web"), "got: {err}");
}

// ── Per-backend workload-kernel resolution ──────────────────────────

#[test]
fn firecracker_admitted_boot_receives_a_concrete_kernel_path() {
    let home = Isolated::new();
    let fc = mvm_runtime::AnyBackend::from_hypervisor("firecracker");

    // Cold cache: the Firecracker arm fails with the CLI's build hint —
    // never `Ok(None)`, which the FC driver would hard-refuse as a
    // bundled-kernel spec at boot time.
    let err = LocalBackend::resolve_workload_kernel(&fc).unwrap_err();
    assert!(
        err.to_string().contains("mvmctl kernel build"),
        "got: {err}"
    );

    // Seed the exact cache location the CLI's machine-run boot path reads:
    // `<cache>/kernels/<arch>/workload/vmlinux`.
    let cache = std::path::PathBuf::from(mvm_core::config::mvm_cache_dir());
    let arch = mvm_core::arch::GuestArch::host().to_string();
    let cached = mvm_build::kernel_fetch::cached_kernel_path(&cache, &arch, "workload");
    std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
    std::fs::write(&cached, b"kernel-bytes").unwrap();

    // Bytes with no recorded digest are not a cache hit. This assertion is the
    // point of the arm: Firecracker used to accept the path on `is_file()`, so
    // this staging — identical to the two lines above — booted.
    let err = LocalBackend::resolve_workload_kernel(&fc)
        .expect_err("an unpinned kernel must not resolve");
    assert!(
        err.to_string().contains("verified workload kernel"),
        "got: {err}"
    );

    std::fs::write(&cached, b"kernel-bytes").unwrap();
    mvm_build::kernel_fetch::record_kernel_digest(&cached).unwrap();
    let resolved = LocalBackend::resolve_workload_kernel(&fc)
        .expect("cached kernel resolves")
        .expect("firecracker must receive a concrete kernel path");
    assert_eq!(resolved, cached);

    // Identity discrepancy: a complete, readable kernel that is the wrong one.
    // Same length, so a size check would not notice either.
    std::fs::write(&cached, b"kernel-forged").unwrap();
    let err = LocalBackend::resolve_workload_kernel(&fc)
        .expect_err("a kernel that no longer matches its digest must not resolve");
    assert!(
        err.to_string().contains("verified workload kernel"),
        "got: {err}"
    );
    assert!(!cached.exists(), "the rejected entry is evicted");

    // libkrun boots an explicit kernel too. `None` became a bundled-kernel
    // spec that its workload driver refuses, so an embedder launch on libkrun
    // could never boot; it gets the same verified kernel as every other
    // backend. Only the hermetic mock boots nothing.
    std::fs::write(&cached, b"kernel-bytes").unwrap();
    mvm_build::kernel_fetch::record_kernel_digest(&cached).unwrap();
    let libkrun = mvm_runtime::AnyBackend::from_hypervisor("libkrun");
    assert_eq!(
        LocalBackend::resolve_workload_kernel(&libkrun).unwrap(),
        Some(cached.clone())
    );
    let mock = mvm_runtime::AnyBackend::from_hypervisor("mock");
    assert_eq!(LocalBackend::resolve_workload_kernel(&mock).unwrap(), None);

    drop(home);
}

// ── Typed volume attachments ────────────────────────────────────────

#[tokio::test]
async fn launch_with_managed_volume_takes_and_releases_the_lease() {
    use crate::volume::{CreateBlockVolumeRequest, VolumeService as _};

    let home = Isolated::new();
    let client = mock_client();
    let rootfs = home.rootfs();

    // A managed encrypted block volume, unlocked so it can be attached.
    let volumes = crate::volume::test_support::service();
    volumes
        .create_block_volume(
            &CreateBlockVolumeRequest::builder("work")
                .unwrap()
                .capacity_mib(crate::volume::test_support::TEST_VOLUME_MIB)
                .build()
                .unwrap(),
        )
        .expect("create volume");
    volumes.unlock_volume("work").expect("unlock");

    let request = persistent_request(&rootfs, "p-vols")
        .volume(LaunchVolumeSpec {
            volume: "work".into(),
            guest_path: "/data/work".into(),
            access: AccessMode::ReadOnly,
        })
        .build()
        .unwrap();
    let outcome = client.launch(request).await.expect("launch with volume");
    assert_eq!(
        outcome.machine.status,
        mvm_core::client::dto::MachineStatus::Running
    );

    // The lease is held by the running machine …
    let record = volumes.describe_volume("work").expect("describe");
    assert_eq!(record.attached_to.as_deref(), Some("p-vols"));

    // … a second launch attaching the same artifact is refused …
    let rival = persistent_request(&rootfs, "p-rival")
        .volume(LaunchVolumeSpec {
            volume: "work".into(),
            guest_path: "/data/work".into(),
            access: AccessMode::ReadOnly,
        })
        .build()
        .unwrap();
    let err = client.launch(rival).await.unwrap_err();
    assert!(err.to_string().contains("already attached"), "got: {err}");

    // … and the stop path releases it.
    client
        .stop_machine(&mvm_core::client::dto::MachineId("p-vols".into()))
        .await
        .expect("stop");
    let record = volumes.describe_volume("work").expect("describe");
    assert_eq!(record.attached_to, None, "lease released on stop");
}

/// A stop the guest refuses to flush for is not a stop: the machine keeps
/// running, registered, with its state dir and its volume lease, whether or
/// not the caller pinned the instance. Only a stop that does not need the
/// flush goes through, and the lease is released then.
#[tokio::test]
async fn a_refused_flush_keeps_the_machine_its_state_and_its_volume_lease() {
    use crate::volume::{CreateBlockVolumeRequest, VolumeService as _};

    let home = Isolated::new();
    let client = LocalBackend::with_mock(mvm_runtime::MockBackend::new().with_unflushable_guest());
    let rootfs = home.rootfs();
    let volumes = crate::volume::test_support::service();
    volumes
        .create_block_volume(
            &CreateBlockVolumeRequest::builder("work")
                .unwrap()
                .capacity_mib(crate::volume::test_support::TEST_VOLUME_MIB)
                .build()
                .unwrap(),
        )
        .expect("create volume");
    volumes.unlock_volume("work").expect("unlock");
    let request = persistent_request(&rootfs, "p-unflushed")
        .volume(LaunchVolumeSpec {
            volume: "work".into(),
            guest_path: "/data/work".into(),
            access: AccessMode::ReadOnly,
        })
        .build()
        .unwrap();
    let id = client.launch(request).await.expect("launch").machine.id;
    let instance = mvm_core::protocol::hvf_control::HvfInstance {
        vm_id: id.0.clone(),
        boot_nonce: [7; 32],
    };
    let intact = || {
        assert!(client.machine_running(&id.0));
        assert!(mvm_core::config::vm_state_dir(&id.0).is_dir());
        let record = volumes.describe_volume("work").expect("describe");
        assert_eq!(record.attached_to.as_deref(), Some("p-unflushed"));
    };

    let refused = client.stop_machine(&id).await.unwrap_err();
    assert!(refused.to_string().contains("flush"), "{refused}");
    intact();
    {
        let lifecycle =
            mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire(&id.0).unwrap();
        let refused = client
            .stop_machine_in_lifecycle(&id, &lifecycle, Some(&instance))
            .unwrap_err();
        assert!(refused.to_string().contains("flush"), "{refused}");
        intact();

        client
            .stop_unresponsive_machine_in_lifecycle(&id, &lifecycle, &instance)
            .expect("a recovery stop does not need the flush");
    }
    assert!(!client.machine_running(&id.0));
    let record = volumes.describe_volume("work").expect("describe");
    assert_eq!(record.attached_to, None, "lease released by the stop");
}

#[tokio::test]
async fn removal_cannot_erase_a_successor_during_a_locked_restart_gap() {
    let home = Isolated::new();
    let client = mock_client();
    let rootfs = home.rootfs();
    let launched = client
        .launch(persistent_request(&rootfs, "remove-race").build().unwrap())
        .await
        .unwrap();
    let guard =
        mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire("remove-race").unwrap();
    client
        .stop_machine_in_lifecycle(&launched.machine.id, &guard, None)
        .unwrap();
    let mut removal =
        Box::pin(client.remove_machine_with(&launched.machine.id, RemoveOptions { force: false }));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), removal.as_mut())
            .await
            .is_err()
    );
    let mut spec = mp::load_machine_spec("remove-race").unwrap();
    let (successor, _) = client
        .boot_spec(&mut spec, None, false, None, &guard)
        .await
        .unwrap();
    assert_ne!(successor.admitted.plan().plan_id.0, launched.plan_id);
    drop(guard);
    let error = removal
        .await
        .expect_err("non-forced removal observes the new running instance");
    assert!(error.to_string().contains("running"), "{error}");
    assert!(client.machine_running("remove-race"));
    assert!(mvm_core::config::machine_spec_path("remove-race").exists());
    client.stop_machine(&launched.machine.id).await.unwrap();
}

#[tokio::test]
async fn a_queued_stop_waits_for_fresh_admission_and_stops_the_resulting_instance() {
    let home = Isolated::new();
    let client = mock_client();
    let rootfs = home.rootfs();
    let launched = client
        .launch(persistent_request(&rootfs, "stop-race").build().unwrap())
        .await
        .unwrap();
    let guard =
        mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire("stop-race").unwrap();
    client
        .stop_machine_in_lifecycle(&launched.machine.id, &guard, None)
        .unwrap();
    let mut stop = Box::pin(client.stop_machine(&launched.machine.id));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), stop.as_mut())
            .await
            .is_err()
    );
    let mut spec = mp::load_machine_spec("stop-race").unwrap();
    let (successor, _) = client
        .boot_spec(&mut spec, None, false, None, &guard)
        .await
        .unwrap();
    assert_ne!(successor.admitted.plan().plan_id.0, launched.plan_id);
    drop(guard);
    stop.await
        .expect("queued stop acts after the fresh admitted start");
    assert!(!client.machine_running("stop-race"));
}

#[tokio::test]
async fn a_named_transient_waits_before_claiming_a_persistent_preparation() {
    let home = Isolated::new();
    let client = mock_client();
    let rootfs = home.rootfs();
    let name = "claim-race";
    let guard = mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire(name).unwrap();
    let request = transient_request(&rootfs).name(name).build().unwrap();
    let mut launch = Box::pin(client.launch(request));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), launch.as_mut())
            .await
            .is_err()
    );
    assert!(
        !mvm_core::config::machine_state_dir(name).exists(),
        "no session side effects before the name claim"
    );
    let spec = super::persisted_spec_from_request(
        &persistent_request(&rootfs, name).build().unwrap(),
        name,
    );
    mp::save_machine_spec(&spec, false).unwrap();
    let state = mvm_core::config::vm_state_dir(name);
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("preparing"), b"successor").unwrap();
    drop(guard);
    let error = launch.await.expect_err("persistent claim won");
    assert!(error.to_string().contains("persistent machine"), "{error}");
    assert_eq!(
        std::fs::read(state.join("preparing")).unwrap(),
        b"successor"
    );
}

#[tokio::test]
async fn writable_volume_blocks_replacement_until_the_predecessor_stop_succeeds() {
    use crate::volume::VolumeService as _;

    let home = Isolated::new();
    let (mut client, cleanup) = client_with_failing_stop();
    let volumes = work_volume_service();
    let rootfs = home.rootfs();
    let writable = LaunchVolumeSpec {
        volume: "work".into(),
        guest_path: "/data/work".into(),
        access: AccessMode::ReadWrite,
    };
    let request = |name| {
        persistent_request(&rootfs, name)
            .volume(writable.clone())
            .build()
            .unwrap()
    };
    let predecessor = client
        .launch(request("predecessor"))
        .await
        .expect("launch writable predecessor");
    assert_eq!(
        volumes.list_attachments("predecessor").unwrap()[0].access,
        AccessMode::ReadWrite
    );

    let error = client
        .launch(request("successor"))
        .await
        .expect_err("an active writer excludes another launch");
    assert!(error.to_string().contains("already attached"), "{error}");
    assert!(!client.machine_running("successor"));

    let error = client
        .stop_machine(&predecessor.machine.id)
        .await
        .expect_err("the injected stop failure is not termination proof");
    assert!(error.to_string().contains("forced stop failure"), "{error}");

    let replacement = persistent_request(&rootfs, "predecessor")
        .cpus(4)
        .force(true)
        .volume(writable.clone())
        .build()
        .unwrap();
    let error = client
        .launch(replacement)
        .await
        .expect_err("force must not bypass a failed predecessor stop");
    assert!(error.to_string().contains("forced stop failure"), "{error}");
    assert!(client.machine_running("predecessor"));
    assert_eq!(
        volumes
            .describe_volume("work")
            .unwrap()
            .attached_to
            .as_deref(),
        Some("predecessor"),
        "failed stop and replacement must retain the original lease"
    );

    let error = client
        .launch(request("successor"))
        .await
        .expect_err("a failed stop must not make the disk available");
    assert!(error.to_string().contains("already attached"), "{error}");
    assert!(!client.machine_running("successor"));

    // The same mock instance now confirms stop; only this permits lease release.
    client.backend = cleanup;
    client
        .stop_machine(&predecessor.machine.id)
        .await
        .expect("confirmed predecessor stop");
    assert_eq!(volumes.describe_volume("work").unwrap().attached_to, None);
    let successor = client
        .launch(request("successor"))
        .await
        .expect("successor acquires the released writable volume");
    assert_eq!(
        volumes
            .describe_volume("work")
            .unwrap()
            .attached_to
            .as_deref(),
        Some("successor")
    );
    assert_eq!(
        volumes.list_attachments("successor").unwrap()[0].access,
        AccessMode::ReadWrite
    );
    client
        .stop_machine(&successor.machine.id)
        .await
        .expect("stop successor");
    assert_eq!(volumes.describe_volume("work").unwrap().attached_to, None);
}

/// The library launch path attaches a managed volume read-write under the
/// default `standard` profile, and refuses it under `restrictive`.
#[tokio::test]
async fn launch_attaches_a_writable_managed_volume_under_standard_only_when_granted() {
    use crate::volume::{CreateBlockVolumeRequest, VolumeService as _};

    let home = Isolated::new();
    let client = mock_client();
    let rootfs = home.rootfs();
    let volumes = crate::volume::test_support::service();
    volumes
        .create_block_volume(
            &CreateBlockVolumeRequest::builder("state")
                .unwrap()
                .capacity_mib(crate::volume::test_support::TEST_VOLUME_MIB)
                .build()
                .unwrap(),
        )
        .expect("create volume");
    volumes.unlock_volume("state").expect("unlock");
    let writable = LaunchVolumeSpec {
        volume: "state".into(),
        guest_path: "/data/state".into(),
        access: AccessMode::ReadWrite,
    };

    let refused = persistent_request(&rootfs, "p-restrictive")
        .profile("restrictive")
        .volume(writable.clone())
        .build()
        .unwrap();
    let err = client.launch(refused).await.unwrap_err();
    assert!(
        err.to_string().contains("does not permit writable"),
        "got: {err}"
    );

    let request = persistent_request(&rootfs, "p-standard")
        .volume(writable)
        .build()
        .unwrap();
    let outcome = client.launch(request).await.expect("standard launch");
    assert_eq!(
        outcome.machine.status,
        mvm_core::client::dto::MachineStatus::Running
    );
    let attachments = volumes.list_attachments("p-standard").expect("list");
    assert_eq!(attachments.len(), 1);
    assert_eq!(attachments[0].access, AccessMode::ReadWrite);
    assert_eq!(
        volumes
            .describe_volume("state")
            .expect("describe")
            .attached_to
            .as_deref(),
        Some("p-standard")
    );
    client
        .stop_machine(&mvm_core::client::dto::MachineId("p-standard".into()))
        .await
        .expect("stop");
}

// ── Audit hygiene ───────────────────────────────────────────────────

#[tokio::test]
async fn lifecycle_audit_carries_no_secret_values_or_env() {
    let home = Isolated::new();
    let service = fixture_secret_service(&home);
    let secret_ref = seeded_secret_ref(&service);
    let client = mock_client().with_secret_service(service);

    let request = transient_request(&home.rootfs())
        .name("t-hygiene")
        .secret_ref(secret_ref)
        .build()
        .unwrap();
    let outcome = client.launch(request).await.expect("launch");
    client
        .stop_machine(&outcome.machine.id)
        .await
        .expect("stop");
    client.report_exit(&outcome).expect("exit report");

    // Walk every file the lifecycle wrote under the audit dir plus the
    // machine dirs: the stored secret value must appear nowhere, and no
    // environment-shaped assignment leaks either.
    let audit = home.audit_text();
    assert!(audit.contains("plan.admitted") && audit.contains("plan.exited"));
    assert!(
        !audit.contains("sk-live-zzz"),
        "secret value in audit: {audit}"
    );
    assert!(
        !audit.contains("API_KEY="),
        "env assignment in audit: {audit}"
    );

    let mut stack = vec![std::path::PathBuf::from(mvm_core::config::mvm_home())];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                // The encrypted secret store itself is allowed to hold the
                // (encrypted) value; everything else must not.
                if path.ends_with("secrets") {
                    continue;
                }
                stack.push(path);
            } else if let Ok(bytes) = std::fs::read(&path) {
                let text = String::from_utf8_lossy(&bytes);
                assert!(
                    !text.contains("sk-live-zzz"),
                    "secret value leaked into {}",
                    path.display()
                );
            }
        }
    }
}

// ── Grants across the library verbs ──────────────────────────────────
//
// The CLI half of this got the persistence right; the library half is where a
// caller's permission set can vanish without a word. Both verbs below dropped
// grants before these tests existed: `create_machine` never put them on the
// request, and `start_persistent` rebuilt the request from sizing alone.

fn egress_grants(host: &str, port: u16) -> mvm_contract::grants::Grants {
    mvm_contract::grants::Grants {
        cpu: Some(mvm_contract::grants::CpuGrant::Share { millicores: 1500 }),
        egress: Some(mvm_contract::grants::EgressGrant {
            allow: vec![mvm_core::policy::network_policy::HostPort::new(host, port)],
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn create_machine_persists_the_callers_grants() {
    // `MachineSpec.grants` is the only way a library caller expresses an egress
    // allow-list. Dropping it on the persistent verb would leave that
    // expression with nowhere to land — silently, which is what the sibling
    // `env` refusal in the same function exists to avoid.
    let home = Isolated::new();
    let client = mock_client();
    let rootfs = home.rootfs();

    let spec = mvm_core::client::dto::MachineSpec::builder("p-granted", rootfs)
        .expect("declared image parses")
        .cpus(2)
        .memory_mib(256)
        .cpu_millicores(1500)
        .allow_egress("api.example.com", 443)
        .build();
    client.create_machine(spec).await.expect("create");

    let persisted = mp::load_machine_spec("p-granted").expect("definition persisted");
    let grants = persisted
        .grants
        .expect("the caller's grants reached the persisted definition");
    assert_eq!(
        grants.cpu,
        Some(mvm_contract::grants::CpuGrant::Share { millicores: 1500 })
    );
    assert_eq!(
        grants.egress.expect("egress granted").allow,
        vec![mvm_core::policy::network_policy::HostPort::new(
            "api.example.com",
            443
        )]
    );
}

#[tokio::test]
async fn a_restart_re_admits_under_the_persisted_grants_not_deny_all() {
    // A permission set that holds for the first boot and lapses on the next is
    // the "my allowlist stopped applying" failure in its purest form: closed
    // for egress, so nothing breaks loudly, and silent for CPU and wall clock.
    // A start boots straight from the persisted definition, so the grants it
    // is admitted under are the definition's own.
    let home = Isolated::new();
    let client = mock_client();
    let rootfs = home.rootfs();
    let mut spec = super::persisted_spec_from_request(
        &persistent_request(&rootfs, "p-restart").build().unwrap(),
        "p-restart",
    );
    // An address, not a name: admission pins every allow-listed name to its
    // addresses, and this test must not depend on a resolver. Egress only,
    // because the start refuses a grant its backend cannot enforce and the
    // mock meters no CPU.
    spec.grants = Some(mvm_contract::grants::Grants {
        cpu: None,
        ..egress_grants("203.0.113.10", 443)
    });
    mp::save_machine_spec(&spec, false).unwrap();

    let lifecycle =
        mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire(&spec.name).unwrap();
    let (started, _) = client
        .boot_spec(&mut spec, None, false, None, &lifecycle)
        .await
        .expect("the start boots");
    let admitted = started
        .admitted
        .plan()
        .grants
        .clone()
        .expect("the start carries the definition's grants");
    // The policy the boot installs is derived from exactly those grants, so
    // asserting the projection is asserting what the gate will enforce.
    let policy = mvm_contract::grants::projection::network_policy_from_grants(&admitted);
    assert_eq!(
        policy
            .resolve_rules()
            .expect("an allow-list resolves to rules"),
        vec![mvm_core::policy::network_policy::HostPort::new(
            "203.0.113.10",
            443
        )],
        "a restart must not silently fall back to deny-all"
    );
}

#[test]
fn launch_request_carries_ports_into_the_persisted_spec() {
    let image: mvm_core::rootfs_source::RootfsSource = "oci:alpine:3.20".parse().expect("source");
    let request = LaunchRequest::builder(LifecycleMode::Persistent, image)
        .name("web")
        .port("8080:80")
        .port("8443:443")
        .build()
        .expect("valid request");
    let spec = super::persisted_spec_from_request(&request, "web");
    assert_eq!(
        spec.ports,
        vec!["8080:80".to_string(), "8443:443".to_string()]
    );
}

#[test]
fn launch_request_refuses_a_malformed_port_before_anything_is_persisted() {
    let image: mvm_core::rootfs_source::RootfsSource = "oci:alpine:3.20".parse().expect("source");
    let error = LaunchRequest::builder(LifecycleMode::Persistent, image)
        .name("web")
        .port("not-a-port:80")
        .build()
        .expect_err("a malformed port spec is refused at build");
    assert!(
        format!("{error:#}").contains("invalid port spec"),
        "{error:#}"
    );
}

// ── Boot commands ───────────────────────────────────────────────────

/// Records every command a launch hands over, answering with a fixed token
/// or refusing, in place of a guest agent the mock backend does not run.
#[derive(Default)]
struct RecordingStarter {
    started: std::sync::Mutex<Vec<(String, super::detached::BootCommand)>>,
    refuse: bool,
    stop_before_refusal: Option<AnyBackend>,
    retained_state: std::sync::Mutex<Vec<(PathBuf, Vec<u8>)>>,
}

impl RecordingStarter {
    fn assert_retained_state(&self) {
        let retained = self.retained_state.lock().unwrap();
        assert!(retained.len() >= 2, "capture the sidecar and runtime state");
        for (path, before) in retained.iter() {
            assert_eq!(std::fs::read(path).unwrap(), *before, "{}", path.display());
        }
    }
}

impl super::detached::CommandStarter for RecordingStarter {
    fn start(&self, name: &str, command: super::detached::BootCommand) -> anyhow::Result<String> {
        self.started
            .lock()
            .expect("recorder lock")
            .push((name.to_string(), command));
        if self.refuse {
            let runtime = vm_state_dir(name);
            std::fs::create_dir_all(&runtime)?;
            let marker = runtime.join("command-rollback-state");
            std::fs::write(&marker, b"original post-boot state")?;
            for path in [
                machine_spec_path(name),
                machine_state_dir(name).join(crate::secret::refs::MACHINE_SECRET_REFS_FILENAME),
                marker,
            ] {
                if path.exists() {
                    self.retained_state
                        .lock()
                        .expect("retained state lock")
                        .push((path.clone(), std::fs::read(&path)?));
                }
            }
            if let Some(backend) = &self.stop_before_refusal {
                backend.stop(&VmId(name.into()))?;
            }
            anyhow::bail!("the guest refused the command");
        }
        Ok("proc-1".to_string())
    }
}

fn client_starting_commands_with(starter: &Arc<RecordingStarter>) -> LocalBackend {
    mock_client()
        .with_command_starter(Arc::clone(starter) as Arc<dyn super::detached::CommandStarter>)
}

#[tokio::test]
async fn a_persistent_launch_starts_its_command_once_the_machine_is_up() {
    let home = Isolated::new();
    let starter = Arc::new(RecordingStarter::default());
    let client = client_starting_commands_with(&starter);
    let request = persistent_request(&home.rootfs(), "p-cmd")
        .command([
            "/bin/serve".to_string(),
            "--port".to_string(),
            "9222".to_string(),
        ])
        .env("MODE", "headless")
        .cwd("/srv")
        .build()
        .unwrap();
    let outcome = client.launch(request).await.expect("launch with a command");
    assert_eq!(outcome.process.as_deref(), Some("proc-1"));
    assert_eq!(
        outcome.machine.status,
        mvm_core::client::dto::MachineStatus::Running
    );
    let started = starter.started.lock().unwrap();
    let [(name, command)] = &started[..] else {
        panic!("exactly one command starts: {:?}", started.len())
    };
    assert_eq!(name, "p-cmd");
    assert_eq!(command.argv, ["/bin/serve", "--port", "9222"]);
    assert_eq!(
        command.env.get("MODE").map(String::as_str),
        Some("headless")
    );
    assert_eq!(command.cwd.as_deref(), Some("/srv"));
}

#[tokio::test]
async fn a_transient_launch_starts_its_command_once_the_machine_is_up() {
    let home = Isolated::new();
    let starter = Arc::new(RecordingStarter::default());
    let client = client_starting_commands_with(&starter);
    let request = transient_request(&home.rootfs())
        .name("t-cmd")
        .command(["/bin/true".to_string()])
        .build()
        .unwrap();
    let outcome = client.launch(request).await.expect("launch with a command");
    assert_eq!(outcome.process.as_deref(), Some("proc-1"));
    assert_eq!(starter.started.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_launch_without_a_command_starts_no_process() {
    let home = Isolated::new();
    let starter = Arc::new(RecordingStarter::default());
    let client = client_starting_commands_with(&starter);
    let request = persistent_request(&home.rootfs(), "p-nocmd")
        .build()
        .unwrap();
    let outcome = client.launch(request).await.expect("launch");
    assert_eq!(outcome.process, None);
    assert!(starter.started.lock().unwrap().is_empty());
}

/// A machine whose command never started is not what the caller asked for:
/// the launch fails and the machine is not left running.
#[tokio::test]
async fn a_command_the_guest_refuses_fails_the_launch_and_stops_the_machine() {
    let home = Isolated::new();
    let starter = Arc::new(RecordingStarter {
        refuse: true,
        ..Default::default()
    });
    let client = client_starting_commands_with(&starter);
    let request = persistent_request(&home.rootfs(), "p-refused-cmd")
        .command(["/bin/serve".to_string()])
        .build()
        .unwrap();
    let err = client.launch(request).await.unwrap_err();
    assert!(
        matches!(err, mvm_core::client::MvmError::Backend { .. }),
        "{err}"
    );
    assert!(err.to_string().contains("refused the command"), "{err}");
    let listed = client
        .list_machines(mvm_core::client::dto::MachineFilter::all())
        .await
        .expect("list");
    assert!(
        listed
            .iter()
            .filter(|m| m.name == "p-refused-cmd")
            .all(|m| m.status != mvm_core::client::dto::MachineStatus::Running),
        "{listed:?}"
    );
}

#[tokio::test]
async fn successful_command_rollback_removes_only_a_new_definition() {
    for existing in [false, true] {
        let home = Isolated::new();
        let starter = Arc::new(RecordingStarter {
            refuse: true,
            ..Default::default()
        });
        let client = client_starting_commands_with(&starter);
        let name = "p-command-rollback-ok";
        let request = persistent_request(&home.rootfs(), name);
        if existing {
            client
                .create_from_request(&request.clone().build().unwrap())
                .unwrap();
        }
        let error = client
            .launch(request.command(["/bin/serve".to_string()]).build().unwrap())
            .await
            .expect_err("command refused");

        assert!(error.to_string().contains("guest refused the command"));
        assert!(!client.machine_running(name));
        assert_eq!(machine_spec_path(name).exists(), existing);
        assert_eq!(
            vm_state_dir(name).join("command-rollback-state").exists(),
            existing
        );
        assert_eq!(starter.started.lock().unwrap().len(), 1);
    }
}

#[test]
fn create_refuses_a_command_it_would_have_nowhere_to_keep() {
    let home = Isolated::new();
    let client = mock_client();
    let request = persistent_request(&home.rootfs(), "p-create-cmd")
        .command(["/bin/true".to_string()])
        .build()
        .unwrap();
    let err = client.create_from_request(&request).unwrap_err();
    assert!(
        matches!(err, mvm_core::client::MvmError::InvalidSpec { .. }),
        "{err}"
    );
    assert!(!machine_spec_path("p-create-cmd").exists());
}

#[test]
fn a_persistent_request_stripped_of_its_name_is_refused_not_panicked() {
    let mut request = persistent_request("img", "p-named").build().unwrap();
    assert_eq!(super::persistent_name(&request).unwrap(), "p-named");
    request.name = None;
    assert!(matches!(
        super::persistent_name(&request),
        Err(MvmError::InvalidSpec { .. })
    ));
}

// ── Transient request-volume registration ───────────────────────────

fn work_volume_service() -> crate::volume::LocalVolumeService {
    let volumes = crate::volume::test_support::service();
    volumes
        .create_block_volume(
            &crate::volume::dto::CreateBlockVolumeRequest::builder("work")
                .unwrap()
                .capacity_mib(crate::volume::test_support::TEST_VOLUME_MIB)
                .build()
                .unwrap(),
        )
        .unwrap();
    volumes.unlock_volume("work").unwrap();
    volumes
}

fn work_volume_request(home: &Isolated, name: &str) -> LaunchRequestBuilder {
    transient_request(&home.rootfs())
        .name(name)
        .volume(LaunchVolumeSpec {
            volume: "work".into(),
            guest_path: "/data/work".into(),
            access: AccessMode::ReadOnly,
        })
}

#[tokio::test]
async fn transient_declared_volume_is_registered_and_leased_without_preregistration() {
    let home = Isolated::new();
    let client = mock_client();
    let volumes = work_volume_service();
    let name = "t-declared-volume";

    let outcome = client
        .launch(work_volume_request(&home, name).build().unwrap())
        .await
        .expect("launch");

    assert_eq!(volumes.list_attachments(name).unwrap().len(), 1);
    assert_eq!(
        volumes
            .describe_volume("work")
            .unwrap()
            .attached_to
            .as_deref(),
        Some(name)
    );
    client.stop_machine(&outcome.machine.id).await.unwrap();
    client.cleanup_transient(name).unwrap();
}

#[tokio::test]
async fn transient_declared_volume_missing_from_catalog_refuses_before_boot() {
    let home = Isolated::new();
    let client = mock_client();
    let name = "t-missing-volume";

    let error = client
        .launch(work_volume_request(&home, name).build().unwrap())
        .await
        .expect_err("an unknown volume must refuse");

    assert!(error.to_string().contains("work"), "{error}");
    assert!(!client.machine_running(name));
}

fn receipt_path(name: &str) -> std::path::PathBuf {
    machine_state_root().join(name).join("volume-receipt.json")
}

fn work_attachment(name: &str) -> AttachmentRequest {
    AttachmentRequest::builder(name, "work")
        .unwrap()
        .guest_path("/data/work")
        .access(AccessMode::ReadOnly)
        .profile(AdmittedProfile::from_profile_name("standard"))
        .build()
        .unwrap()
}

#[tokio::test]
async fn transient_cleanup_removes_what_the_session_registered_and_leased() {
    let home = Isolated::new();
    let client = mock_client();
    let volumes = work_volume_service();
    let name = "t-owned-volume";
    let outcome = client
        .launch(work_volume_request(&home, name).build().unwrap())
        .await
        .unwrap();
    assert!(receipt_path(name).exists());

    client.stop_machine(&outcome.machine.id).await.unwrap();
    client.cleanup_transient(name).unwrap();

    assert!(volumes.list_attachments(name).unwrap().is_empty());
    assert_eq!(volumes.describe_volume("work").unwrap().attached_to, None);
    assert!(!receipt_path(name).exists());
}

#[tokio::test]
async fn a_fresh_client_cleans_up_a_session_it_did_not_launch() {
    let home = Isolated::new();
    let volumes = work_volume_service();
    let name = "t-fresh-client";
    let launcher = mock_client();
    let outcome = launcher
        .launch(work_volume_request(&home, name).build().unwrap())
        .await
        .unwrap();
    launcher.stop_machine(&outcome.machine.id).await.unwrap();
    drop(launcher);

    mock_client().cleanup_transient(name).unwrap();

    assert!(volumes.list_attachments(name).unwrap().is_empty());
    assert!(!receipt_path(name).exists());
}

#[tokio::test]
async fn cleanup_keeps_a_registration_the_session_borrowed() {
    let home = Isolated::new();
    let client = mock_client();
    let volumes = work_volume_service();
    let name = "t-borrowed-volume";
    volumes.prepare_attachment(&work_attachment(name)).unwrap();

    let outcome = client
        .launch(work_volume_request(&home, name).build().unwrap())
        .await
        .unwrap();
    client.stop_machine(&outcome.machine.id).await.unwrap();
    client.cleanup_transient(name).unwrap();

    assert_eq!(volumes.list_attachments(name).unwrap().len(), 1);
    assert_eq!(volumes.describe_volume("work").unwrap().attached_to, None);
}

#[tokio::test]
async fn cleanup_keeps_a_registration_recreated_after_the_session_made_it() {
    let home = Isolated::new();
    let client = mock_client();
    let volumes = work_volume_service();
    let name = "t-recreated-volume";
    let outcome = client
        .launch(work_volume_request(&home, name).build().unwrap())
        .await
        .unwrap();
    client.stop_machine(&outcome.machine.id).await.unwrap();

    // Detach and recreate the identical registration within the same second:
    // every field of the record is equal, only its history differs.
    volumes.detach(name, "/data/work").unwrap();
    volumes.prepare_attachment(&work_attachment(name)).unwrap();
    client.cleanup_transient(name).unwrap();

    assert_eq!(volumes.list_attachments(name).unwrap().len(), 1);
    assert!(receipt_path(name).exists(), "the receipt is retained too");
    assert!(machine_state_dir(name).exists());
}

#[tokio::test]
async fn a_corrupt_receipt_retains_every_resource() {
    let home = Isolated::new();
    let client = mock_client();
    let volumes = work_volume_service();
    let name = "t-corrupt-receipt";
    let outcome = client
        .launch(work_volume_request(&home, name).build().unwrap())
        .await
        .unwrap();
    client.stop_machine(&outcome.machine.id).await.unwrap();
    std::fs::write(receipt_path(name), b"{not json").unwrap();

    client.cleanup_transient(name).unwrap();

    assert_eq!(volumes.list_attachments(name).unwrap().len(), 1);
    assert!(receipt_path(name).exists());
}

#[tokio::test]
async fn a_missing_receipt_retains_registrations() {
    let home = Isolated::new();
    let client = mock_client();
    let volumes = work_volume_service();
    let name = "t-missing-receipt";
    let outcome = client
        .launch(work_volume_request(&home, name).build().unwrap())
        .await
        .unwrap();
    client.stop_machine(&outcome.machine.id).await.unwrap();
    std::fs::remove_file(receipt_path(name)).unwrap();

    client.cleanup_transient(name).unwrap();

    assert_eq!(volumes.list_attachments(name).unwrap().len(), 1);
}

#[tokio::test]
async fn a_partly_registered_request_leaves_nothing_behind() {
    let home = Isolated::new();
    let client = mock_client();
    let volumes = work_volume_service();
    let name = "t-partial-volumes";
    let request = work_volume_request(&home, name)
        .volume(LaunchVolumeSpec {
            volume: "absent".into(),
            guest_path: "/data/absent".into(),
            access: AccessMode::ReadOnly,
        })
        .build()
        .unwrap();

    client
        .launch(request)
        .await
        .expect_err("second volume is unknown");

    assert!(volumes.list_attachments(name).unwrap().is_empty());
    assert_eq!(volumes.describe_volume("work").unwrap().attached_to, None);
    assert!(!client.machine_running(name));
}

#[tokio::test]
async fn cleanup_keeps_secret_references_changed_after_the_session_wrote_them() {
    let home = Isolated::new();
    let service = fixture_secret_service(&home);
    let secret_ref = seeded_secret_ref(&service);
    let client = mock_client().with_secret_service(service);
    let name = "t-changed-secret-refs";
    let request = transient_request(&home.rootfs())
        .name(name)
        .secret_ref(secret_ref)
        .build()
        .unwrap();
    let outcome = client.launch(request).await.unwrap();
    client.stop_machine(&outcome.machine.id).await.unwrap();
    let sidecar = machine_state_root().join(name).join("secret-refs.json");
    let mut text = std::fs::read_to_string(&sidecar).unwrap();
    text.push('\n');
    std::fs::write(&sidecar, text).unwrap();

    client.cleanup_transient(name).unwrap();

    assert!(sidecar.exists());
}

/// The mock cannot serve guest mailboxes. Reaching its canonical capability
/// refusal proves the persistent request retained its one-start grant through
/// admission instead of silently booting an ungranted machine (native EE006).
#[tokio::test]
async fn persistent_request_mailbox_reaches_canonical_backend_admission() {
    let home = Isolated::new();
    let mut config = mvm_core::user_config::load(None);
    config.max_mailbox_retention_ms = Some(60_000);
    mvm_core::user_config::save(&config, None).expect("authorize bounded mailbox retention");
    let client = mock_client();
    let name = "p-mailbox-one-start";
    let grant =
        crate::admission::mailbox_grant::resolve(Some(&"ab".repeat(32)), Some(60_000), None)
            .expect("host-authorized grant")
            .expect("requested grant");
    let request = persistent_request(&home.rootfs(), name)
        .mailbox(grant)
        .build()
        .expect("persistent mailbox request");
    let error = client.launch(request).await.expect_err(
        "an unsupported mailbox must refuse admission, not boot after stripping its grant",
    );
    assert!(
        error.to_string().contains("mailbox") && error.to_string().contains("cannot serve"),
        "must reach the canonical guest-mailbox capability gate, got: {error}"
    );
    assert!(
        !client.machine_running(name),
        "refusal must precede backend boot"
    );
    assert!(
        !machine_spec_path(name).exists(),
        "remove only the definition this failed launch created"
    );
}

/// Persisting a definition never persists the request's mailbox authority.
/// A later ordinary start must explicitly re-admit without that one-start grant.
#[tokio::test]
async fn persistent_definition_restart_does_not_inherit_request_mailbox() {
    let home = Isolated::new();
    let client = mock_client();
    let name = "p-mailbox-restart";
    let grant = crate::admission::mailbox_grant::resolve(Some(&"cd".repeat(32)), None, None)
        .expect("host-authorized grant")
        .expect("requested grant");
    let request = persistent_request(&home.rootfs(), name)
        .mailbox(grant)
        .build()
        .expect("persistent definition request");
    client
        .create_from_request(&request)
        .expect("definition only; no boot");
    let definition_before = std::fs::read(machine_spec_path(name)).expect("definition");
    let value: serde_json::Value = serde_json::from_slice(&definition_before).unwrap();
    assert!(
        value.get("mailbox").is_none(),
        "a one-start grant is not definition state"
    );
    let started = client
        .start_persistent(name)
        .await
        .expect("plain start on mock without mailbox");
    assert_eq!(
        started.status,
        mvm_core::client::dto::MachineStatus::Running
    );
    let plan =
        mvm_hostd::audit::plan_persist::read_plan(name).expect("canonical persisted admission");
    assert!(
        plan.mailbox.is_none(),
        "plain restart must not recover an earlier request's mailbox grant"
    );
}

/// A persistent launch and its stop leave no runtime state behind: no state
/// dir, and no short `/tmp` socket dir, which a home this deep moves the
/// sockets into.
#[tokio::test]
async fn a_stopped_machine_leaves_no_state_dir_and_no_socket_dir() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("d".repeat(60));
    let mut env = TestEnv::new();
    env.isolate_mvm_home(&home);
    std::fs::create_dir_all(&home).unwrap();
    let rootfs = home.join("rootfs.ext4");
    std::fs::write(&rootfs, b"hashable-rootfs-bytes\n").unwrap();
    let client = mock_client();
    let name = "p-teardown";
    let state_dir = vm_state_dir(name);
    let socket_dir = mvm_core::config::vm_socket_dir_at(&state_dir);
    assert_ne!(
        socket_dir, state_dir,
        "the fixture must keep its sockets apart"
    );

    let launched = client
        .launch(
            persistent_request(&rootfs.to_string_lossy(), name)
                .build()
                .expect("request"),
        )
        .await
        .expect("launch");
    mvm_core::config::secure_fallback_socket_dir_at(&state_dir).unwrap();
    client
        .stop_machine(&launched.machine.id)
        .await
        .expect("stop");

    let left: Vec<_> = [&state_dir, &socket_dir]
        .into_iter()
        .filter(|path| path.exists())
        .cloned()
        .collect();
    let _ = std::fs::remove_dir_all(&socket_dir);
    assert!(left.is_empty(), "left behind: {left:?}");
}

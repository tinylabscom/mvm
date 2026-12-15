use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::audit::audit_file::{FileAuditSigner, RotationPolicy};
use crate::audit::signer::{AuditError, AuditSigner, CapturingAuditSigner, PlanAuditEntry};

fn context() -> AuditContext {
    let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
    plan.execution_epoch = 7;
    AuditContext::Workload {
        plan: Box::new(plan),
    }
}

fn production_context() -> AuditContext {
    let mut context = context();
    if let AuditContext::Workload { plan } = &mut context {
        plan.agent_verbs = Some(Vec::new());
    }
    context
}

fn recorder(signer: Arc<dyn AuditSigner>) -> Arc<Recorder> {
    Arc::new(Recorder::new(
        signer,
        mvm_core::plan::TenantId("local".into()),
    ))
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
}

#[test]
fn health_creation_never_resets_existing_or_interrupted_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let health = dir.path().join("health.json");
    for previous in [b"".as_slice(), b"previous epoch evidence"] {
        std::fs::write(&health, previous).unwrap();
        let signer = Arc::new(CapturingAuditSigner::new());
        let error = BoundRecorder::builder(
            recorder(signer.clone()),
            runtime.handle().clone(),
            context(),
        )
        .health_file(health.clone())
        .build()
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&health).unwrap(), previous);
        assert!(signer.entries().is_empty());
    }
}

#[test]
fn health_updates_stay_private_and_replace_symlinks_without_following_them() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let health = dir.path().join("health.json");
    let sink = BoundRecorder::builder(
        recorder(Arc::new(CapturingAuditSigner::new())),
        runtime.handle().clone(),
        context(),
    )
    .health_file(health.clone())
    .build()
    .unwrap();
    assert_eq!(
        std::fs::metadata(&health).unwrap().permissions().mode() & 0o177,
        0,
        "health evidence must not grant execute, group, or other access"
    );
    let unrelated = dir.path().join("unrelated");
    std::fs::write(&unrelated, b"untouched").unwrap();
    std::fs::remove_file(&health).unwrap();
    symlink(&unrelated, &health).unwrap();
    sink.suppress_denial();
    sink.flush_health().unwrap();
    assert_eq!(std::fs::read(&unrelated).unwrap(), b"untouched");
    assert!(!std::fs::symlink_metadata(&health).unwrap().is_symlink());
    assert_eq!(
        std::fs::metadata(&health).unwrap().permissions().mode() & 0o177,
        0
    );
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&health).unwrap()).unwrap();
    assert_eq!(saved["health"]["denials_suppressed"], 1);
}

#[test]
fn binding_overwrites_forged_identity_labels_with_the_admitted_plan() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let signer = Arc::new(CapturingAuditSigner::new());
    let mut context = context();
    if let AuditContext::Workload { plan, .. } = &mut context {
        plan.audit_labels
            .insert("builder".into(), "forged-builder".into());
        plan.audit_labels
            .insert("vm_name".into(), "forged-instance".into());
        plan.audit_labels
            .insert("workload".into(), "forged-workload".into());
    }
    let plan = context.plan().unwrap().clone();
    let recorder = Arc::new(
        Recorder::new(signer.clone(), mvm_core::plan::TenantId("local".into()))
            .with_vm_name("physical-instance"),
    );
    let sink = BoundRecorder::builder(recorder, runtime.handle().clone(), context)
        .health_file(dir.path().join("health.json"))
        .build()
        .unwrap();
    sink.record(
        "host.flow.denied",
        BTreeMap::from([
            ("workload".into(), "another-workload".into()),
            ("execution_epoch".into(), "99".into()),
            ("category".into(), "secret".into()),
            ("audit_scope".into(), "builder".into()),
        ]),
    )
    .unwrap();
    let entries = signer.entries();
    let entry = entries.last().unwrap();
    assert_eq!(entry.plan_id, plan.plan_id);
    assert_eq!(entry.plan_version, plan.plan_version);
    assert_eq!(entry.tenant, plan.tenant);
    assert_eq!(entry.labels["workload"], plan.workload.0);
    assert_eq!(entry.labels["execution_epoch"], "7");
    assert_eq!(entry.labels["category"], "host");
    assert_eq!(entry.labels["audit_scope"], "workload");
    assert_eq!(entry.labels["vm_name"], "physical-instance");
    assert!(!entry.labels.contains_key("builder"));
}

#[test]
fn assembled_async_consumers_share_binding_and_never_fall_back_after_sink_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let signer = Arc::new(CapturingAuditSigner::new());
    let recorder = recorder(signer.clone());
    let assembled_consumer = recorder.as_ref().clone();
    let sink = Arc::new(
        BoundRecorder::builder(Arc::clone(&recorder), runtime.handle().clone(), context())
            .health_file(dir.path().join("health.json"))
            .build()
            .unwrap(),
    );
    let shared: Arc<dyn AuditSink> = sink.clone();
    recorder.bind_audit_sink(&shared).unwrap();
    assert!(recorder.bind_audit_sink(&shared).is_err());
    runtime
        .block_on(assembled_consumer.record_unbound(
            EventCategory::Secret,
            "secret.substituted",
            BTreeMap::new(),
        ))
        .unwrap();
    let entries = signer.entries();
    assert_eq!(entries.last().unwrap().labels["execution_epoch"], "7");
    assert_eq!(entries.last().unwrap().labels["category"], "secret");
    let count = entries.len();
    drop(shared);
    drop(sink);
    assert!(
        runtime
            .block_on(assembled_consumer.record_unbound(
                EventCategory::Secret,
                "secret.substituted",
                BTreeMap::new(),
            ))
            .is_err()
    );
    assert_eq!(
        signer.entries().len(),
        count,
        "expired binding must not emit unbound"
    );
}

#[test]
fn bound_builder_async_audit_does_not_recurse_into_its_own_bridge() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let signer = Arc::new(CapturingAuditSigner::new());
    let recorder = recorder(signer.clone());
    let sink: Arc<dyn AuditSink> = Arc::new(
        BoundRecorder::builder(
            Arc::clone(&recorder),
            runtime.handle().clone(),
            AuditContext::Builder {
                tenant: mvm_core::plan::TenantId("local".into()),
                name: "builder-one".into(),
            },
        )
        .health_file(dir.path().join("health.json"))
        .build()
        .unwrap(),
    );
    recorder.bind_audit_sink(&sink).unwrap();
    runtime
        .block_on(recorder.record_unbound(
            EventCategory::Host,
            "host.flow.allowed",
            BTreeMap::new(),
        ))
        .unwrap();
    assert_eq!(
        signer.entries().last().unwrap().labels["builder"],
        "builder-one"
    );
}

#[test]
fn builders_record_their_own_identity_without_a_fabricated_workload_plan() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let signer = Arc::new(CapturingAuditSigner::new());
    let sink = BoundRecorder::builder(
        recorder(signer.clone()),
        runtime.handle().clone(),
        AuditContext::Builder {
            tenant: mvm_core::plan::TenantId("local".into()),
            name: "builder-one".into(),
        },
    )
    .health_file(dir.path().join("health.json"))
    .build()
    .unwrap();
    sink.record("host.flow.denied", BTreeMap::new()).unwrap();
    let entries = signer.entries();
    let entry = entries.last().unwrap();
    assert_eq!(entry.labels["audit_scope"], "builder");
    assert_eq!(entry.labels["builder"], "builder-one");
    assert!(!entry.labels.contains_key("workload"));
    assert!(!entry.labels.contains_key("execution_epoch"));
}

#[test]
fn builder_reboots_keep_distinct_health_records_while_workload_binding_is_stable() {
    let root = std::path::Path::new("/tmp/audit-health-test");
    let builder = AuditContext::Builder {
        tenant: mvm_core::plan::TenantId("builder".into()),
        name: "persistent-builder".into(),
    };
    assert_ne!(
        BoundRecorder::health_path(root, &builder).unwrap(),
        BoundRecorder::health_path(root, &builder).unwrap(),
    );
    let workload = context();
    assert_eq!(
        BoundRecorder::health_path(root, &workload).unwrap(),
        BoundRecorder::health_path(root, &workload).unwrap(),
    );
}

struct SwitchableSigner {
    fail: AtomicBool,
}

struct SealRefusingSigner {
    refuse: AtomicBool,
}

#[async_trait::async_trait]
impl AuditSigner for SealRefusingSigner {
    async fn sign_and_emit(&self, _entry: &PlanAuditEntry) -> Result<(), AuditError> {
        if self.refuse.load(Ordering::SeqCst) {
            Err(AuditError::Seal("injected signer refusal".into()))
        } else {
            Ok(())
        }
    }
}

#[async_trait::async_trait]
impl AuditSigner for SwitchableSigner {
    async fn sign_and_emit(&self, _entry: &PlanAuditEntry) -> Result<(), AuditError> {
        if self.fail.load(Ordering::SeqCst) {
            Err(AuditError::Io("injected write failure".into()))
        } else {
            Ok(())
        }
    }
}

#[test]
fn flow_and_async_service_failures_share_one_streak() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let signer = Arc::new(SwitchableSigner {
        fail: AtomicBool::new(false),
    });
    let recorder = recorder(signer.clone());
    let sink = Arc::new(
        BoundRecorder::builder(Arc::clone(&recorder), runtime.handle().clone(), context())
            .health_file(dir.path().join("health.json"))
            .build()
            .unwrap(),
    );
    let shared: Arc<dyn AuditSink> = sink.clone();
    recorder.bind_audit_sink(&shared).unwrap();
    signer.fail.store(true, Ordering::SeqCst);
    assert!(sink.record("host.flow.denied", BTreeMap::new()).is_err());
    assert!(
        runtime
            .block_on(recorder.record_unbound(
                EventCategory::Secret,
                "secret.substituted",
                BTreeMap::new(),
            ))
            .is_err()
    );
    sink.suppress_denial();
    assert_eq!(sink.health().consecutive_write_failures, 2);
    assert!(shared.record("dns.refused", BTreeMap::new()).is_err());
    assert_eq!(sink.health().write_failures, 3);

    signer.fail.store(false, Ordering::SeqCst);
    runtime
        .block_on(recorder.record_unbound(
            EventCategory::Host,
            "host.flow.allowed",
            BTreeMap::new(),
        ))
        .unwrap();
    assert_eq!(sink.health().consecutive_write_failures, 0);
    assert_eq!(sink.health().write_failures, 3);
    assert!(sink.health().host_record_incomplete());
}

#[test]
fn production_latches_only_on_third_classified_append_and_never_clears_on_success() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let signer = Arc::new(SwitchableSigner {
        fail: AtomicBool::new(false),
    });
    let recorder = recorder(signer.clone());
    let sink = Arc::new(
        BoundRecorder::builder(
            recorder.clone(),
            runtime.handle().clone(),
            production_context(),
        )
        .health_file(dir.path().join("health.json"))
        .build()
        .unwrap(),
    );
    let shared: Arc<dyn AuditSink> = sink.clone();
    recorder.bind_audit_sink(&shared).unwrap();
    signer.fail.store(true, Ordering::SeqCst);
    for count in 1..=2 {
        assert!(sink.record("host.flow.denied", BTreeMap::new()).is_err());
        assert_eq!(sink.health().consecutive_write_failures, count);
        assert!(!sink.stop_snapshot().stop_requested);
    }
    sink.suppress_denial();
    assert!(sink.record("unsupported.event", BTreeMap::new()).is_err());
    assert_eq!(sink.health().consecutive_write_failures, 2);
    assert!(!sink.stop_snapshot().stop_requested);
    assert!(
        runtime
            .block_on(recorder.record_unbound(
                EventCategory::Secret,
                "secret.substituted",
                BTreeMap::new()
            ))
            .is_err()
    );
    assert_eq!(sink.health().consecutive_write_failures, 3);
    assert!(sink.stop_snapshot().stop_requested);
    assert!(!sink.stop_snapshot().append_in_flight);
    signer.fail.store(false, Ordering::SeqCst);
    sink.record("host.flow.allowed", BTreeMap::new()).unwrap();
    assert_eq!(sink.health().consecutive_write_failures, 0);
    assert!(sink.stop_snapshot().stop_requested);
}

#[test]
fn development_keeps_incomplete_evidence_without_stop_intent() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let signer = Arc::new(SwitchableSigner {
        fail: AtomicBool::new(false),
    });
    let sink = BoundRecorder::builder(
        recorder(signer.clone()),
        runtime.handle().clone(),
        context(),
    )
    .health_file(dir.path().join("health.json"))
    .build()
    .unwrap();
    signer.fail.store(true, Ordering::SeqCst);
    for _ in 0..4 {
        assert!(sink.record("host.flow.denied", BTreeMap::new()).is_err());
    }
    assert_eq!(sink.health().consecutive_write_failures, 4);
    assert!(sink.health().host_record_incomplete());
    assert!(!sink.stop_snapshot().stop_requested);
}

#[test]
fn snapshot_remains_available_while_recorder_lock_and_append_are_stalled() {
    struct BlockingSigner {
        calls: std::sync::atomic::AtomicUsize,
        entered: std::sync::mpsc::Sender<()>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }
    #[async_trait::async_trait]
    impl AuditSigner for BlockingSigner {
        async fn sign_and_emit(&self, _entry: &PlanAuditEntry) -> Result<(), AuditError> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                return Ok(());
            }
            if call < 3 {
                return Err(AuditError::Io("injected write failure".into()));
            }
            self.entered.send(()).unwrap();
            self.release.lock().unwrap().recv().unwrap();
            Err(AuditError::Io("injected stalled append".into()))
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let sink = Arc::new(
        BoundRecorder::builder(
            recorder(Arc::new(BlockingSigner {
                calls: std::sync::atomic::AtomicUsize::new(0),
                entered: entered_tx,
                release: Mutex::new(release_rx),
            })),
            runtime.handle().clone(),
            production_context(),
        )
        .health_file(dir.path().join("health.json"))
        .build()
        .unwrap(),
    );
    for _ in 0..2 {
        assert!(sink.record("host.flow.denied", BTreeMap::new()).is_err());
    }
    assert!(!sink.stop_snapshot().stop_requested);
    let writer = Arc::clone(&sink);
    let thread = std::thread::spawn(move || writer.record("host.flow.denied", BTreeMap::new()));
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let lock_held = sink.state.try_lock().is_err();
    let (snapshot_tx, snapshot_rx) = std::sync::mpsc::channel();
    let reader_sink = Arc::clone(&sink);
    let reader = std::thread::spawn(move || {
        snapshot_tx.send(reader_sink.stop_snapshot()).unwrap();
    });
    let observed = snapshot_rx.recv_timeout(std::time::Duration::from_secs(2));
    release_tx.send(()).unwrap();
    assert!(thread.join().unwrap().is_err());
    reader.join().unwrap();
    assert!(lock_held, "a stalled append must hold the streak lock");
    assert_eq!(
        observed.expect("snapshot must not wait for the stalled recorder lock"),
        AuditStopSnapshot {
            append_in_flight: true,
            stop_requested: false,
            health_persist_failed: false,
        }
    );
    assert!(!sink.stop_snapshot().append_in_flight);
    assert!(sink.stop_snapshot().stop_requested);
}

#[test]
fn a_failed_writer_cannot_clear_the_next_writers_in_flight_marker() {
    struct SequencedSigner {
        calls: std::sync::atomic::AtomicUsize,
        third_entered: std::sync::mpsc::Sender<()>,
        release_third: Mutex<std::sync::mpsc::Receiver<()>>,
    }
    #[async_trait::async_trait]
    impl AuditSigner for SequencedSigner {
        async fn sign_and_emit(&self, _entry: &PlanAuditEntry) -> Result<(), AuditError> {
            match self.calls.fetch_add(1, Ordering::SeqCst) {
                0 => Ok(()), // the readiness append
                1 | 2 => Err(AuditError::Io("injected write failure".into())),
                _ => {
                    self.third_entered.send(()).unwrap();
                    self.release_third.lock().unwrap().recv().unwrap();
                    Err(AuditError::Io("injected stalled third failure".into()))
                }
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let (third_entered_tx, third_entered_rx) = std::sync::mpsc::channel();
    let (release_third_tx, release_third_rx) = std::sync::mpsc::channel();
    let mut sink = BoundRecorder::builder(
        recorder(Arc::new(SequencedSigner {
            calls: std::sync::atomic::AtomicUsize::new(0),
            third_entered: third_entered_tx,
            release_third: Mutex::new(release_third_rx),
        })),
        runtime.handle().clone(),
        production_context(),
    )
    .health_file(dir.path().join("health.json"))
    .build()
    .unwrap();
    let (at_boundary_tx, at_boundary_rx) = std::sync::mpsc::channel();
    let (release_second_tx, release_second_rx) = std::sync::mpsc::channel();
    let release_second_rx = Mutex::new(release_second_rx);
    sink.after_failed = Some(Arc::new(move |state, streak| {
        if streak == 2 {
            at_boundary_tx.send(state.try_lock().is_err()).unwrap();
            release_second_rx.lock().unwrap().recv().unwrap();
        }
    }));
    let sink = Arc::new(sink);
    assert!(sink.record("host.flow.denied", BTreeMap::new()).is_err());
    let second_sink = Arc::clone(&sink);
    let second =
        std::thread::spawn(move || second_sink.record("host.flow.denied", BTreeMap::new()));
    let guard_held = at_boundary_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let third_sink = Arc::clone(&sink);
    let third = std::thread::spawn(move || third_sink.record("host.flow.denied", BTreeMap::new()));
    let third_started_early = third_entered_rx
        .recv_timeout(std::time::Duration::from_millis(100))
        .is_ok();
    release_second_tx.send(()).unwrap();
    assert!(second.join().unwrap().is_err());
    let third_entered = if third_started_early {
        true
    } else {
        third_entered_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .is_ok()
    };
    let (snapshot_tx, snapshot_rx) = std::sync::mpsc::channel();
    let reader_sink = Arc::clone(&sink);
    let reader = std::thread::spawn(move || {
        snapshot_tx.send(reader_sink.stop_snapshot()).unwrap();
    });
    let observed = snapshot_rx.recv_timeout(std::time::Duration::from_secs(2));
    release_third_tx.send(()).unwrap();
    assert!(third.join().unwrap().is_err());
    reader.join().unwrap();
    let snapshot = observed.expect("snapshot must not wait for the third writer's lock");
    assert!(
        guard_held,
        "the second writer released its lock before clearing its marker"
    );
    assert!(
        !third_started_early,
        "the third writer entered while the second still held its lock"
    );
    assert!(third_entered, "the third writer never reached the signer");
    assert!(
        snapshot.append_in_flight,
        "the third writer's marker was cleared by the second"
    );
    assert!(!snapshot.stop_requested);
    assert!(sink.stop_snapshot().stop_requested);
}

#[test]
fn repeated_write_errors_remain_counted_and_recovery_preserves_incomplete_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let signer = Arc::new(SwitchableSigner {
        fail: AtomicBool::new(false),
    });
    let sink = BoundRecorder::builder(
        recorder(signer.clone()),
        runtime.handle().clone(),
        context(),
    )
    .health_file(dir.path().join("health.json"))
    .build()
    .unwrap();

    signer.fail.store(true, Ordering::SeqCst);
    for _ in 0..4 {
        assert!(sink.record("host.flow.allowed", BTreeMap::new()).is_err());
    }
    assert_eq!(sink.health().write_failures, 4);
    assert_eq!(sink.health().consecutive_write_failures, 4);

    signer.fail.store(false, Ordering::SeqCst);
    sink.record("host.flow.allowed", BTreeMap::new()).unwrap();
    assert_eq!(sink.health().consecutive_write_failures, 0);
    assert_eq!(sink.health().write_failures, 4);
    assert!(sink.health().host_record_incomplete());
    sink.suppress_denial();
    sink.suppress_denial();
    sink.flush_health().unwrap();
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("health.json")).unwrap()).unwrap();
    assert_eq!(saved["completeness"], "host_record_incomplete");
    assert_eq!(saved["health"]["write_failures"], 4);
    assert_eq!(saved["health"]["denials_suppressed"], 2);
}

#[test]
fn invalid_events_refuse_and_mark_incomplete_without_advancing_append_streak() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let signer = Arc::new(SwitchableSigner {
        fail: AtomicBool::new(false),
    });
    let sink = BoundRecorder::builder(
        recorder(signer.clone()),
        runtime.handle().clone(),
        AuditContext::Builder {
            tenant: mvm_core::plan::TenantId("local".into()),
            name: "builder-one".into(),
        },
    )
    .health_file(dir.path().join("health.json"))
    .build()
    .unwrap();

    signer.fail.store(true, Ordering::SeqCst);
    assert!(sink.record("host.flow.denied", BTreeMap::new()).is_err());
    signer.fail.store(false, Ordering::SeqCst);
    assert_eq!(
        sink.record("invalid.event", BTreeMap::new())
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(sink.record("flow.opened", BTreeMap::new()).is_err());
    assert_eq!(sink.health().consecutive_write_failures, 1);
    assert_eq!(sink.health().write_failures, 3);
    assert!(sink.health().host_record_incomplete());

    signer.fail.store(true, Ordering::SeqCst);
    assert!(sink.record("host.flow.denied", BTreeMap::new()).is_err());
    assert_eq!(sink.health().consecutive_write_failures, 2);
    signer.fail.store(false, Ordering::SeqCst);
    sink.record("host.flow.allowed", BTreeMap::new()).unwrap();
    assert_eq!(sink.health().consecutive_write_failures, 0);
}

#[test]
fn signer_refusal_without_an_append_marks_unknown_evidence_not_a_write_streak() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let signer = Arc::new(SealRefusingSigner {
        refuse: AtomicBool::new(false),
    });
    let sink = BoundRecorder::builder(
        recorder(signer.clone()),
        runtime.handle().clone(),
        production_context(),
    )
    .health_file(dir.path().join("health.json"))
    .build()
    .unwrap();
    signer.refuse.store(true, Ordering::SeqCst);
    assert!(sink.record("host.flow.denied", BTreeMap::new()).is_err());
    assert!(sink.health().host_record_incomplete());
    assert_eq!(sink.health().write_failures, 1);
    assert_eq!(sink.health().consecutive_write_failures, 0);
    assert!(!sink.stop_snapshot().stop_requested);
}

#[test]
fn health_persistence_failure_does_not_advance_journal_append_streak() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = runtime();
    let signer = Arc::new(SwitchableSigner {
        fail: AtomicBool::new(false),
    });
    let health_dir = dir.path().join("health");
    std::fs::create_dir(&health_dir).unwrap();
    let health_file = health_dir.join("health.json");
    let sink = BoundRecorder::builder(
        recorder(signer.clone()),
        runtime.handle().clone(),
        production_context(),
    )
    .health_file(health_file.clone())
    .build()
    .unwrap();

    signer.fail.store(true, Ordering::SeqCst);
    assert!(sink.record("host.flow.denied", BTreeMap::new()).is_err());
    signer.fail.store(false, Ordering::SeqCst);
    std::fs::remove_dir_all(&health_dir).unwrap();
    std::fs::write(&health_dir, b"not a directory").unwrap();
    assert!(sink.flush_health().is_err());
    assert!(sink.flush_health().is_err());
    assert_eq!(sink.health().consecutive_write_failures, 1);
    assert_eq!(sink.health().write_failures, 3);
    assert!(sink.health().host_record_incomplete());
    assert!(sink.stop_snapshot().health_persist_failed);
    assert!(!sink.stop_snapshot().stop_requested);

    sink.record("host.flow.allowed", BTreeMap::new()).unwrap();
    assert_eq!(sink.health().consecutive_write_failures, 0);
    assert!(sink.stop_snapshot().health_persist_failed);
    std::fs::remove_file(&health_dir).unwrap();
    std::fs::create_dir(&health_dir).unwrap();
    sink.flush_health().unwrap();
    let saved: serde_json::Value =
        serde_json::from_slice(&std::fs::read(health_file).unwrap()).unwrap();
    assert_eq!(saved["completeness"], "host_record_incomplete");
    assert_eq!(saved["health"]["write_failures"], 3);
    assert_eq!(saved["health"]["consecutive_write_failures"], 0);
}

#[test]
fn malformed_and_truncated_journal_tails_mark_incomplete_without_a_write_streak() {
    for tail in [b"malformed\n".as_slice(), b"malformed".as_slice()] {
        let dir = crate::audit::test_fixtures::AuditDir::new();
        let runtime = runtime();
        let journal = dir.path().join("audit.jsonl");
        let signer =
            FileAuditSigner::open_file(ed25519_dalek::SigningKey::from_bytes(&[11; 32]), &journal)
                .unwrap();
        let sink = BoundRecorder::builder(
            recorder(Arc::new(signer)),
            runtime.handle().clone(),
            context(),
        )
        .health_file(dir.path().join("health.json"))
        .build()
        .unwrap();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&journal)
            .unwrap();
        std::io::Write::write_all(&mut file, tail).unwrap();
        assert!(sink.record("host.flow.denied", BTreeMap::new()).is_err());
        assert_eq!(sink.health().consecutive_write_failures, 0);
        assert_eq!(sink.health().write_failures, 1);
        assert!(sink.health().host_record_incomplete());
    }
}

#[test]
fn existing_rotation_destination_refuses_without_counting_a_write_failure() {
    let dir = crate::audit::test_fixtures::AuditDir::new();
    let runtime = runtime();
    let journal = dir.path().join("audit.jsonl");
    let signer =
        FileAuditSigner::open_file(ed25519_dalek::SigningKey::from_bytes(&[11; 32]), &journal)
            .unwrap()
            .with_rotation(RotationPolicy::at_bytes(1));
    let sink = BoundRecorder::builder(
        recorder(Arc::new(signer)),
        runtime.handle().clone(),
        context(),
    )
    .health_file(dir.path().join("health.json"))
    .build()
    .unwrap();
    let occupied = dir
        .path()
        .join(mvm_core::config::audit_segment_file_name("audit", 1));
    std::fs::write(&occupied, b"not the segment to overwrite").unwrap();

    assert!(sink.record("host.flow.denied", BTreeMap::new()).is_err());
    assert_eq!(
        std::fs::read(&occupied).unwrap(),
        b"not the segment to overwrite"
    );
    assert_eq!(sink.health().consecutive_write_failures, 0);
    assert_eq!(sink.health().write_failures, 1);
    assert!(sink.health().host_record_incomplete());
}

#[test]
fn an_unwritable_journal_marks_the_epoch_before_returning_the_error() {
    use std::os::unix::fs::PermissionsExt;

    let dir = crate::audit::test_fixtures::AuditDir::new();
    let runtime = runtime();
    let journal = dir.path().join("audit.jsonl");
    let key = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
    let signer = FileAuditSigner::open_file(key, &journal).unwrap();
    let health = dir.path().join("health.json");
    let sink = BoundRecorder::builder(
        recorder(Arc::new(signer)),
        runtime.handle().clone(),
        context(),
    )
    .health_file(health.clone())
    .build()
    .unwrap();
    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert!(sink.record("host.flow.allowed", BTreeMap::new()).is_err());
    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(health).unwrap()).unwrap();
    assert_eq!(saved["completeness"], "host_record_incomplete");
    assert_eq!(saved["binding"]["execution_epoch"], 7);
}

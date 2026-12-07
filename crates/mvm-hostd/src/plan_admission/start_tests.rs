#![cfg(test)]

use super::rollback::{UndoLaunch, undo_cli_launch};
use super::start::cli_rollback_error;
use super::test_support::*;
use super::*;

#[test]
fn selector_original_admission_refuses_before_host_launch_preparation() {
    assert_selector_refuses_before_host_launch_preparation(false);
}

#[test]
fn selector_original_admission_refuses_before_persistent_readiness() {
    assert_selector_refuses_before_host_launch_preparation(true);
}

fn assert_selector_refuses_before_host_launch_preparation(persistent: bool) {
    use crate::assurance_session::{CampaignDeclaration, CampaignRequest, default_policy_ceiling};
    use mvm_contract::assurance::{ApprovalSet, AssuranceId, RequestedAuthority, Sha256Digest};
    let (_env, home) = host_with_ceiling(Default::default());
    let keys = mvm_core::config::mvm_keys_dir_at(home.path());
    std::fs::create_dir_all(&keys).unwrap();
    let key_names = || {
        std::fs::read_dir(&keys)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let selector =
        mvm_contract::protocol::mailbox::service_blind::LaunchProfile::new([1; 32], [2; 32])
            .unwrap();
    for projection in 0..4 {
        let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
        let mut plan = plan_binding(&[]);
        plan.mailbox = Some(MailboxGrant {
            mailbox: MailboxId::from_bytes([4; 32]),
            authority_key: [8; 32],
            epoch: ExecutionEpoch::new(1).unwrap(),
            report: None,
            retention: None,
            service_blind: Some(selector),
        });
        let signed = sign_plan(&plan, &SigningKey::from_bytes(&[7; 32]), "test");
        let plan = verify_plan(
            &signed,
            &[("test", &SigningKey::from_bytes(&[7; 32]).verifying_key())],
        )
        .unwrap();
        let admitted = AdmittedPlan::for_test(plan.clone(), "test".into(), signed);
        let mut stripped = plan.clone();
        stripped.mailbox.as_mut().unwrap().service_blind = None;
        let mut replaced = plan.clone();
        replaced.mailbox = None;
        let config = VmStartConfig {
            name: plan.image.name.clone(),
            plan_json: match projection {
                0 => None,
                1 => Some(serde_json::to_string(&stripped).unwrap()),
                2 => Some(serde_json::to_string(&replaced).unwrap()),
                _ => Some("malformed".into()),
            },
            ..Default::default()
        };
        let audit = tempfile::tempdir().unwrap();
        let emitter = std::sync::Arc::new(
            crate::audit::emitter::AuditEmitter::with_dir(
                SigningKey::from_bytes(&[41; 32]),
                audit.path(),
            )
            .unwrap(),
        );
        let campaign = CampaignRequest {
            declaration: CampaignDeclaration {
                request_id: AssuranceId::parse("selector-request").unwrap(),
                idempotency_key: AssuranceId::parse("selector-retry").unwrap(),
                campaign_id: AssuranceId::parse("selector-campaign").unwrap(),
                trial_id: AssuranceId::parse("selector-trial").unwrap(),
                source_run_id: AssuranceId::parse("selector-source").unwrap(),
                source_digest: Sha256Digest::parse(format!("sha256:{}", "5".repeat(64))).unwrap(),
                artifact_digest: Sha256Digest::parse(format!("sha256:{}", "6".repeat(64))).unwrap(),
                edges: Vec::new(),
                approvals: ApprovalSet::none(),
                requested: RequestedAuthority {
                    allowed_tools: Vec::new(),
                    observation_scopes: Vec::new(),
                    max_steps: 1,
                    max_output_bytes: 1024,
                    deadline_unix_ms: 0,
                },
                grant_ttl_ms: 1000,
            },
            emitter: std::sync::Arc::clone(&emitter),
            policy_ceiling: default_policy_ceiling(),
            policy: mvm_core::network_policy::NetworkPolicy::deny_all(),
            backend: "mock".into(),
            now_unix_ms: 1_800_000_000_000,
        };
        let original_keys = key_names();
        super::start::TRAP_LAUNCH_PREPARATION.set(true);
        let params = StartAdmittedParams {
            backend: &backend,
            admitted,
            config,
            emitter: Some(&emitter),
            assurance: Some(&campaign),
        };
        let result = if persistent {
            start_persistent(params, None, Vec::new()).map(|_| ())
        } else {
            start_admitted(params).map(|_| ())
        };
        let error = result.unwrap_err();
        super::start::TRAP_LAUNCH_PREPARATION.set(false);
        assert_eq!(
            error.to_string(),
            "admission gate refused (mailbox-profile)"
        );
        assert!(format!("{error:#}").contains("service-blind V3 mailbox launch is unavailable"));
        assert!(!matches!(
            backend.status(&VmId(plan.image.name.clone())),
            Ok(mvm_core::vm_backend::VmStatus::Running)
        ));
        let chain = std::fs::read_to_string(audit.path().join("local.jsonl")).unwrap();
        assert_eq!(
            chain
                .lines()
                .filter(|line| line.contains("\"plan.failed\""))
                .count(),
            1
        );
        assert!(!chain.contains("\"plan.launched\""));
        assert!(chain.contains("mailbox-profile"));
        // The stage is audited with the fixed reason, never the error chain.
        let failed = chain
            .lines()
            .find(|line| line.contains("\"plan.failed\""))
            .unwrap();
        assert!(
            failed.contains(super::containment_recheck::LAUNCH_FAILED),
            "{failed}"
        );
        assert!(!failed.contains("service-blind"), "{failed}");
        assert_eq!(key_names(), original_keys, "no legacy key material minted");
    }
}

#[test]
fn assurance_proxy_attachment_refuses_a_duplicate_service() {
    let proxy = mvm_contract::protocol::broker_control::ServiceProxyBinding {
        service: mvm_contract::protocol::broker::ServiceId::parse(
            mvm_contract::assurance::HOST_ASSURANCE_SERVICE,
        )
        .expect("valid assurance service"),
        endpoint: "/tmp/mvm-assurance-test.sock".to_string(),
        capabilities: vec![mvm_contract::assurance::probe_capability_descriptor()],
    };
    let mut config = mvm_core::vm_backend::VmStartConfig::default();
    config.service_proxies.push(proxy.clone());
    let error = attach_assurance_proxy(&mut config, proxy)
        .expect_err("the same controller service must not be attached twice");
    assert!(error.to_string().contains("already configured"));
}

// ───────────────────────────────────────────────────────────────
// admit_and_start: the shared admitted-boot entrypoint
// ───────────────────────────────────────────────────────────────

fn baked_assurance_config(directory: &std::path::Path) -> VmStartConfig {
    mvm_runtime::signed_legacy_runtime_fixture(
        directory,
        std::path::Path::new(&mvm_core::config::mvm_home()),
        false,
    )
}

#[test]
fn an_unsigned_release_proof_cannot_mint_an_assurance_binding() {
    let directory = tempfile::tempdir().unwrap();
    let archive = directory.path().join("runtime.tar.gz");
    let checksum = directory.path().join("runtime.tar.gz.sha256");
    let signature = directory.path().join("runtime.tar.gz.bundle");
    std::fs::write(&archive, b"unsigned archive").unwrap();
    let digest = mvm_core::crypto::image_verify::sha256_file(&archive).unwrap();
    std::fs::write(&checksum, format!("{digest}  runtime.tar.gz\n")).unwrap();
    std::fs::write(&signature, b"{}").unwrap();
    let config = VmStartConfig {
        runtime_release_proof: Some(mvm_core::protocol::runtime_release::RuntimeReleaseProof {
            archive,
            checksum,
            signature_bundle: signature,
            archive_sha256: digest,
            version: "1.2.3".into(),
            arch: mvm_core::arch::GuestArch::host(),
        }),
        runtime_overlay_version: Some("1.2.3".into()),
        runtime_overlay_path: Some(directory.path().join("overlay").display().to_string()),
        runtime_overlay_verity_path: Some(directory.path().join("verity").display().to_string()),
        runtime_overlay_roothash: Some("a".repeat(64)),
        initrd_path: Some(directory.path().join("initramfs").display().to_string()),
        ..Default::default()
    };
    assert!(AssuranceRuntimeBinding::verify(&config, &plan_binding(&[]), None).is_err());
}

#[test]
fn changed_runtime_after_admission_records_failure_without_starting_backend() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let directory = tempfile::tempdir().unwrap();
    let audit = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let config = VmStartConfig {
        name: "changed-assurance-runtime".into(),
        ..baked_assurance_config(directory.path())
    };
    let image_sha256 =
        mvm_core::crypto::image_verify::sha256_file(std::path::Path::new(&config.rootfs_path))
            .unwrap();
    let mut synthesis = fixture_input(&config.name);
    synthesis.image_sha256 = &image_sha256;
    synthesis
        .services
        .push(mvm_core::protocol::broker::ServiceId::parse("host.assurance.v1").unwrap());
    let admitted = admit_for_run(
        &synthesis,
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(directory.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
    )
    .unwrap();
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&[41; 32]),
        audit.path(),
    )
    .unwrap();
    crate::audit::durability::record_admission(
        Some(&emitter),
        admitted.plan(),
        admitted.signer_id(),
        crate::audit::durability::AuditDurability::BestEffort,
    )
    .unwrap();
    std::fs::write(&config.rootfs_path, b"changed after admission").unwrap();
    let vm_id = mvm_core::vm_backend::VmId(config.name.clone());
    start_admitted(StartAdmittedParams {
        backend: &backend,
        admitted,
        config,
        emitter: Some(&emitter),
        assurance: None,
    })
    .expect_err("admitted artifact substitution must refuse before spawn");
    assert!(!matches!(
        backend.status(&vm_id),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
    let chain = std::fs::read_to_string(audit.path().join("local.jsonl")).unwrap();
    assert!(chain.contains("plan.admitted"), "{chain}");
    assert!(chain.contains("plan.failed"), "{chain}");
    assert!(chain.contains("assurance-runtime"), "{chain}");
    assert!(!chain.contains("plan.launched"), "{chain}");
}

#[test]
fn assurance_binding_requires_matching_image_and_unchanged_launch_bytes() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let directory = tempfile::tempdir().unwrap();
    let kernel = directory.path().join("kernel");
    std::fs::write(&kernel, b"original kernel").unwrap();
    let config = VmStartConfig {
        name: "assurance-bound".into(),
        kernel_path: Some(kernel.display().to_string()),
        ..baked_assurance_config(directory.path())
    };
    let mut plan = plan_binding(&[]);
    assert!(AssuranceRuntimeBinding::verify(&config, &plan, None).is_err());
    plan.image.sha256 =
        mvm_core::crypto::image_verify::sha256_file(std::path::Path::new(&config.rootfs_path))
            .unwrap();
    let signer_id = "host:test".to_string();
    let signed = sign_plan(
        &plan,
        &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        &signer_id,
    );
    let unchecked = AdmittedPlan::for_test(plan, signer_id, signed);
    assert!(unchecked.require_assurance_runtime(&config.name).is_err());
    let admitted = unchecked.with_assurance_runtime_for_test(&config);
    admitted.require_assurance_runtime(&config.name).unwrap();
    assert!(
        admitted
            .require_assurance_runtime("different-machine")
            .is_err()
    );
    admitted.verify_assurance_launch(&config, None).unwrap();

    let renamed = VmStartConfig {
        name: "different-machine".into(),
        ..config.clone()
    };
    assert!(admitted.verify_assurance_launch(&renamed, None).is_err());
    std::fs::write(&kernel, b"replacement kernel").unwrap();
    assert!(admitted.verify_assurance_launch(&config, None).is_err());
    std::fs::write(&config.rootfs_path, b"replacement rootfs").unwrap();
    assert!(AssuranceRuntimeBinding::verify(&config, admitted.plan(), None).is_err());
}

#[test]
fn portable_assurance_capability_binds_original_proof_and_manifest_after_admission() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let directory = tempfile::tempdir().unwrap();
    let config = mvm_runtime::signed_legacy_portable_runtime_fixture(directory.path());
    let mut plan = plan_binding(&[]);
    plan.image.sha256 =
        mvm_core::crypto::image_verify::sha256_file(std::path::Path::new(&config.rootfs_path))
            .unwrap();
    let signer_id = "host:test".to_string();
    let signed = sign_plan(
        &plan,
        &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        &signer_id,
    );
    let admitted =
        AdmittedPlan::for_test(plan, signer_id, signed).with_assurance_runtime_for_test(&config);
    admitted.verify_assurance_launch(&config, None).unwrap();
    for mutation in 0..3 {
        let mut changed = config.clone();
        let proof = changed.legacy_portable_runtime.as_mut().unwrap();
        match mutation {
            0 => proof.pin.bundle_sha256 = "0".repeat(64),
            1 => proof.manifest_sha256 = "0".repeat(64),
            2 => {
                let copy = directory.path().join("same-signed-archive.mvmpkg");
                std::fs::copy(&proof.archive, &copy).unwrap();
                proof.archive = copy;
                // An independently valid proof at another location still
                // changes the selection this capability admitted.
                AssuranceRuntimeBinding::verify(&changed, admitted.plan(), None).unwrap();
            }
            _ => unreachable!(),
        }
        assert!(
            admitted.verify_assurance_launch(&changed, None).is_err(),
            "mutation {mutation}"
        );
    }
}

#[test]
fn entrypoint_portable_selection_rechecks_original_closure_before_mock_dispatch() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let directory = tempfile::tempdir().unwrap();
    let keys = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let mut config = mvm_runtime::signed_legacy_portable_runtime_fixture(directory.path());
    config.name = "entrypoint-portable".into();
    let image_sha =
        mvm_core::crypto::image_verify::sha256_file(std::path::Path::new(&config.rootfs_path))
            .expect("fixture rootfs");
    let mut synthesis = fixture_input(&config.name);
    synthesis.image_sha256 = &image_sha;
    let admitted = admit_for_run(
        &synthesis,
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(keys.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("portable closure admitted");
    let started = start_entrypoint(
        StartAdmittedParams {
            backend: &backend,
            admitted,
            config: config.clone(),
            emitter: None,
            assurance: None,
        },
        None,
    )
    .expect("original portable selection starts through admitted executor");
    assert_eq!(started.vm_id.0, config.name);
    backend.stop(&started.vm_id).expect("stop mock");

    config.name = "entrypoint-portable-tampered".into();
    let mut synthesis = fixture_input(&config.name);
    synthesis.image_sha256 = &image_sha;
    let admitted = admit_for_run(
        &synthesis,
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(keys.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("second portable closure admitted");
    config
        .legacy_portable_runtime
        .as_mut()
        .expect("portable proof")
        .manifest_sha256 = "0".repeat(64);
    let refused = start_entrypoint(
        StartAdmittedParams {
            backend: &backend,
            admitted,
            config: config.clone(),
            emitter: None,
            assurance: None,
        },
        None,
    )
    .expect_err("tampered portable manifest must refuse before mock start");
    assert!(
        format!("{refused:#}").contains("guest-runtime"),
        "{refused:#}"
    );
    assert!(
        !matches!(
            backend.status(&VmId(config.name)),
            Ok(mvm_core::vm_backend::VmStatus::Running)
        ),
        "refusal cannot boot an unverified portable selection"
    );
}

#[test]
fn admit_and_start_admits_then_boots_on_mock() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let ledger = InMemoryNonceLedger::new();
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "vm-boot".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let started = admit_and_start(
        &backend,
        AdmitAndStartParams {
            synthesis: &fixture_input("vm-boot"),
            config,
            clock: &SystemClock,
            ledger: &ledger,
            host_signer_keys_dir: Some(dir.path()),
            bundle_ctx: None,
            extension_ctx: None,
            variant: Variant::Dev,
            emitter: None,
            audit_durability: crate::audit::durability::AuditDurability::BestEffort,
            assurance: None,
        },
    )
    .expect("admit + boot");

    // Admission ran (claim 8): a signed plan id under the host signer.
    assert!(!started.admitted.plan_id().0.is_empty());
    assert!(started.admitted.signer_id().starts_with("host:"));
    // The backend actually started the VM and reports it running.
    assert_eq!(started.vm_id.0, "vm-boot");
    assert!(matches!(
        backend.status(&started.vm_id).unwrap(),
        mvm_core::vm_backend::VmStatus::Running
    ));
}

#[test]
fn pre_reserved_admission_consumes_the_same_final_host_slot() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let config = mvm_core::user_config::MvmConfig {
        host_budget_memory_mib: Some(256),
        ..Default::default()
    };
    mvm_core::user_config::save(&config, None).unwrap();
    let permit = crate::admission_budget::HostBudgetPermit::reserve(
        "preheld",
        crate::admission_budget::charge_for(256, &Default::default()),
    )
    .unwrap();
    permit.bind_coordinator(&"a".repeat(64)).unwrap();
    let id = permit.id().to_owned();
    let plan = mvm_core::plan::synthesize_plan(&fixture_input("preheld")).unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let keys = tempfile::tempdir().unwrap();
    let ledger = InMemoryNonceLedger::new();
    let admitted = admit_plan_for_run_with_host_permit(HostPermitAdmission {
        plan: &plan,
        clock: &SystemClock,
        ledger: &ledger,
        host_signer_keys_dir: Some(keys.path()),
        bundle_ctx: None,
        extension_ctx: None,
        posture: RunPosture::on_backend(Variant::Dev, backend.kind()),
        host_permit: permit,
    })
    .expect("the existing hold, not a second charge, admits the child");
    assert_eq!(admitted.host_budget_id(), id);
    let started = start_admitted(StartAdmittedParams {
        backend: &backend,
        admitted,
        config: VmStartConfig {
            name: "preheld".into(),
            rootfs_path: "/store/rootfs.ext4".into(),
            ..Default::default()
        },
        emitter: None,
        assurance: None,
    })
    .unwrap();
    assert_eq!(started.admitted.host_budget_id(), id);
    assert!(
        crate::admission_budget::HostBudgetPermit::reserve(
            "ordinary",
            crate::admission_budget::charge_for(256, &Default::default()),
        )
        .is_err(),
        "ordinary launches see the actor's host hold"
    );
}

#[test]
fn one_signed_admission_cannot_start_a_second_backend() {
    // `start_admitted` hands the admitted plan back on `StartedMachine`.
    // Nothing may turn that into a second launch under the same admission.
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let first = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let second = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let config = VmStartConfig {
        name: "single-use-admission".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, first.kind()),
    )
    .unwrap();
    let started = start_entrypoint(
        StartAdmittedParams {
            backend: &first,
            admitted,
            config: config.clone(),
            emitter: None,
            assurance: None,
        },
        None,
    )
    .expect("the entrypoint consumes the original admission on the first backend");
    let persisted = crate::audit::plan_persist::read_plan(&config.name)
        .expect("entrypoint lifecycle plan is persisted even without a bridge");
    assert_eq!(persisted.plan_id, started.admitted.plan_id().clone());

    // A different backend instance, so a duplicate-name refusal cannot
    // mask a second dispatch under the original admission.
    let error = start_admitted(StartAdmittedParams {
        backend: &second,
        admitted: started.admitted,
        config,
        emitter: None,
        assurance: None,
    })
    .expect_err("a spent admission must refuse a second dispatch");
    assert!(
        error.to_string().contains("already dispatched"),
        "{error:#}"
    );
    assert!(!matches!(
        second.status(&started.vm_id),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
}

#[test]
fn entrypoint_failed_grant_rollback_remains_unsealed_when_stop_is_unconfirmed() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let keys = tempfile::tempdir().unwrap();
    let audit = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::Mock(
        mvm_runtime::mock::MockBackend::new()
            .with_failing_apply_grants()
            .with_failing_stop(),
    );
    let config = VmStartConfig {
        name: "entrypoint-uncertain-stop".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(keys.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()),
    )
    .unwrap();
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&[51; 32]),
        audit.path(),
    )
    .unwrap();
    let error = start_entrypoint(
        StartAdmittedParams {
            backend: &backend,
            admitted,
            config: config.clone(),
            emitter: Some(&emitter),
            assurance: None,
        },
        None,
    )
    .expect_err("grant application and rollback both fail");
    assert!(matches!(
        error.downcast_ref::<CliStartFailure>(),
        Some(CliStartFailure::UncertainStop(_))
    ));
    assert!(matches!(
        backend.status(&mvm_core::vm_backend::VmId(config.name)),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
    let chain = std::fs::read_to_string(audit.path().join("local.jsonl")).unwrap_or_default();
    assert!(!chain.contains("plan.failed"), "{chain}");
    assert!(!chain.contains("session.sealed"), "{chain}");
    assert!(!chain.contains("plan.launched"), "{chain}");
}

#[test]
fn operator_trial_failed_grant_rollback_retains_exact_dispatch_custody() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let keys = tempfile::tempdir().unwrap();
    let audit = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::Mock(
        mvm_runtime::mock::MockBackend::new()
            .with_failing_apply_grants()
            .with_failing_stop(),
    );
    let config = VmStartConfig {
        name: "operator-trial-uncertain-stop".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(keys.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()),
    )
    .unwrap();
    let plan_id = admitted.plan_id().clone();
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&[52; 32]),
        audit.path(),
    )
    .unwrap();

    let error = start_operator_trial_with_verified_release(
        StartAdmittedParams {
            backend: &backend,
            admitted,
            config: config.clone(),
            emitter: Some(&emitter),
            assurance: None,
        },
        None,
    )
    .expect_err("grant application and rollback both fail");
    let uncertain = error
        .downcast_ref::<OperatorTrialDispatchUncertain>()
        .expect("operator trial retains typed dispatch custody");
    assert_eq!(uncertain.vm_id.0, config.name);
    assert_eq!(uncertain.admitted.plan_id(), &plan_id);
    assert!(uncertain.enforced_grants.is_none());
    assert!(matches!(
        backend.status(&uncertain.vm_id),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
    let chain = std::fs::read_to_string(audit.path().join("local.jsonl")).unwrap_or_default();
    assert!(!chain.contains("plan.failed"), "{chain}");
    assert!(!chain.contains("session.sealed"), "{chain}");
    assert!(!chain.contains("plan.launched"), "{chain}");
}

#[cfg(unix)]
#[test]
fn operator_trial_native_start_uncertainty_is_retained_before_terminal_audit() {
    let native = mvm_runtime::backend::uncertain_native_start_failure_for_test();

    let uncertain = super::operator_trial::classify_start_error(native)
        .expect_err("unconfirmed native start custody must not become terminal");

    mvm_runtime::backend::reap_uncertain_native_start_failure_for_test(uncertain);
}

#[test]
fn owned_entrypoint_refuses_a_mock_without_spending_or_losing_admission() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let mut config = VmStartConfig {
        name: "owned-refuses-mock".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let mut admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()),
    )
    .expect("mock admission");
    let original_id = admitted.plan_id().clone();
    let mut built = None;
    let mut runtime = None;
    let error = start_owned_entrypoint(
        &backend,
        &mut admitted,
        &mut config,
        None,
        None,
        &mut built,
        &mut runtime,
    )
    .expect_err("a mock backend cannot impersonate an owned HVF runtime");
    assert!(error.to_string().contains("requires HVF"), "{error:#}");
    assert_eq!(admitted.plan_id(), &original_id);
    assert!(runtime.is_none(), "refusal must not create a native child");
    assert!(built.is_none(), "refusal must not freeze an image");
    let started = start_admitted(StartAdmittedParams {
        backend: &backend,
        admitted,
        config,
        emitter: None,
        assurance: None,
    })
    .expect("pre-dispatch refusal must not spend the original admission");
    assert_eq!(started.vm_id.0, "owned-refuses-mock");
}

#[test]
fn owned_entrypoint_requires_no_endpoint_journal_before_spending_or_activating() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("hvf");
    let mut config = VmStartConfig {
        name: "owned-journal-required".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let mut admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Prod, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("admitted before the required readiness check");
    let original_id = admitted.plan_id().clone();
    let (mut built, mut runtime) = (None, None);
    let error = start_owned_entrypoint(
        &backend,
        &mut admitted,
        &mut config,
        None,
        None,
        &mut built,
        &mut runtime,
    )
    .expect_err("missing journal must refuse the owned boot");
    assert!(
        format!("{error:#}").contains("no audit emitter"),
        "{error:#}"
    );
    assert_eq!(admitted.plan_id(), &original_id);
    assert!(
        !admitted.dispatched,
        "a refused boot keeps its one-use authority"
    );
    assert!(runtime.is_none(), "no native child may be activated");
}

fn owned_hvf_admission(name: &str, keys: &std::path::Path) -> (VmStartConfig, AdmittedPlan) {
    let config = VmStartConfig {
        name: name.into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let backend = mvm_runtime::AnyBackend::from_hypervisor("hvf");
    let admitted = admit_for_run(
        &fixture_input(name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(keys),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()),
    )
    .expect("hvf admission");
    (config, admitted)
}

fn start_owned_without_images(
    config: &mut VmStartConfig,
    admitted: &mut AdmittedPlan,
) -> anyhow::Error {
    let backend = mvm_runtime::AnyBackend::from_hypervisor("hvf");
    let (mut built, mut runtime) = (None, None);
    let error = start_owned_entrypoint(
        &backend,
        admitted,
        config,
        None,
        None,
        &mut built,
        &mut runtime,
    )
    .expect_err("no native images were prepared");
    assert!(runtime.is_none(), "{error:#}");
    error
}

/// The owned native tail spends the host hold before native preparation, so the
/// charge the client records after activation has a hold to land on.
#[test]
fn owned_entrypoint_spends_the_host_hold_before_native_preparation() {
    let (_env, _home) = host_with_ceiling(Default::default());
    configure_host_budget(256);
    let dir = tempfile::tempdir().unwrap();
    let (mut config, mut admitted) = owned_hvf_admission("owned-budget", dir.path());
    configure_host_budget(1);
    let error = start_owned_without_images(&mut config, &mut admitted);
    assert!(
        error.downcast_ref::<super::HostBudgetRefused>().is_some(),
        "{error:#}"
    );
}

/// A failure before any child can exist hands the hold back, and the spent
/// admission releases it like any other unused hold.
#[test]
fn owned_entrypoint_without_images_holds_no_host_budget() {
    let (_env, _home) = host_with_ceiling(Default::default());
    configure_host_budget(256);
    let dir = tempfile::tempdir().unwrap();
    let (mut config, mut admitted) = owned_hvf_admission("owned-budget", dir.path());
    let error = start_owned_without_images(&mut config, &mut admitted);
    assert!(
        error.to_string().contains("image preparation missing"),
        "{error:#}"
    );
    drop(admitted);
    owned_hvf_admission("owned-next", dir.path());
}

/// A wasm module runs to completion inside the backend start, so nothing is
/// left running to hold capacity, whether it returned or trapped.
#[cfg(feature = "wasm-backend")]
#[test]
fn a_wasm_run_under_a_host_budget_holds_nothing_once_it_ends() {
    for (how, body, succeeds) in [("returns", "", true), ("traps", "unreachable", false)] {
        let (_env, home) = host_with_ceiling(Default::default());
        let mut cfg = mvm_core::user_config::load(None);
        cfg.host_budget_memory_mib = Some(256);
        mvm_core::user_config::save(&cfg, None).unwrap();
        let keys = tempfile::tempdir().unwrap();
        let module = home.path().join("run.wat");
        std::fs::write(
            &module,
            format!("(module (memory (export \"memory\") 1) (func (export \"_start\") {body}))"),
        )
        .unwrap();
        let backend = mvm_runtime::AnyBackend::from_hypervisor("wasm");
        let admit = |name: &str| {
            admit_for_run(
                &fixture_input(name),
                &SystemClock,
                &InMemoryNonceLedger::new(),
                Some(keys.path()),
                None,
                RunPosture::on_backend(Variant::Dev, backend.kind()),
            )
        };

        let outcome = start_admitted(StartAdmittedParams {
            backend: &backend,
            admitted: admit("wasm-budget").expect("first run fits"),
            config: VmStartConfig {
                name: "wasm-budget".into(),
                rootfs_path: module.display().to_string(),
                cpus: 1,
                memory_mib: 256,
                ..Default::default()
            },
            emitter: None,
            assurance: None,
        })
        .map(drop);

        assert_eq!(outcome.is_ok(), succeeds, "{how}: {outcome:?}");
        admit("wasm-next")
            .map(drop)
            .unwrap_or_else(|error| panic!("{how}: {error:#}"));
    }
}

#[test]
fn persistent_dispatch_defers_acceptance_and_spends_the_admission() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let audit = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let second = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let config = VmStartConfig {
        name: "persistent-dispatch".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()),
    )
    .unwrap();
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&[42; 32]),
        audit.path(),
    )
    .unwrap();
    let started = start_persistent(
        StartAdmittedParams {
            backend: &backend,
            admitted,
            config: config.clone(),
            emitter: Some(&emitter),
            assurance: None,
        },
        None,
        Vec::new(),
    )
    .expect("persistent dispatch starts without accepting");
    assert_eq!(started.vm_id.0, config.name);
    assert!(
        config.plan_json.is_none(),
        "the source config is not yet bound to the admitted plan"
    );
    let dispatched_plan =
        mvm_core::plan::plan_from_admitted_json(started.config.plan_json.as_deref().unwrap())
            .expect("the backend and post-start mailbox receive the admitted envelope");
    assert_eq!(dispatched_plan.plan_id, started.admitted.plan_id().clone());
    assert!(matches!(
        backend.status(&started.vm_id).unwrap(),
        mvm_core::vm_backend::VmStatus::Running
    ));
    let chain = std::fs::read_to_string(audit.path().join("local.jsonl")).unwrap_or_default();
    assert!(!chain.contains("plan.launched"), "{chain}");

    let error = match start_persistent(
        StartAdmittedParams {
            backend: &second,
            admitted: started.admitted,
            config,
            emitter: Some(&emitter),
            assurance: None,
        },
        None,
        Vec::new(),
    ) {
        Ok(_) => panic!("a persistent admission cannot dispatch again"),
        Err(error) => error,
    };
    assert!(
        error.to_string().contains("already dispatched"),
        "{error:#}"
    );
    assert!(!matches!(
        second.status(&started.vm_id),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
}

fn persistent_boundary_admission(
    name: &str,
    backend: &mvm_runtime::AnyBackend,
    keys: &std::path::Path,
    audit: &std::path::Path,
) -> LaunchAdmission<()> {
    let admitted = admit_for_run(
        &fixture_input(name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(keys),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()),
    )
    .expect("persistent boundary admission");
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&[42; 32]),
        audit,
    )
    .expect("audit emitter");
    LaunchAdmission {
        admitted,
        emitter,
        continuation: (),
    }
}

fn entrypoint_boundary_admission(
    name: &str,
    backend: &mvm_runtime::AnyBackend,
    keys: &std::path::Path,
    audit: &std::path::Path,
    config: &VmStartConfig,
    runtime: &mvm_runtime::runtime_evidence::VerifiedRuntimeSet,
) -> LaunchAdmission<()> {
    let admitted = admit_for_run(
        &fixture_input(name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(keys),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind())
            .with_runtime(Some(config))
            .with_verified_runtime(Some(runtime)),
    )
    .expect("entrypoint boundary admission");
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&[42; 32]),
        audit,
    )
    .expect("audit emitter");
    LaunchAdmission {
        admitted,
        emitter,
        continuation: (),
    }
}

#[test]
fn persistent_boundary_verifies_then_admits_then_dispatches_once() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let keys = tempfile::tempdir().expect("keys");
    let audit = tempfile::tempdir().expect("audit");
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let name = "persistent-boundary-order";
    let lifecycle =
        mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire(name).expect("lifecycle");
    let events = std::cell::RefCell::new(Vec::new());

    let started = boot_vm(
        PreparePersistentParams {
            backend: &backend,
            config: VmStartConfig {
                name: name.into(),
                rootfs_path: "/store/rootfs.ext4".into(),
                ..Default::default()
            },
            writable_images: Vec::new(),
            lifecycle: &lifecycle,
        },
        |_| {
            events.borrow_mut().push("attach");
            Ok(None)
        },
        |_, runtime| {
            assert!(runtime.is_none(), "fixture has no selected release runtime");
            events.borrow_mut().push("admit");
            Ok(persistent_boundary_admission(
                name,
                &backend,
                keys.path(),
                audit.path(),
            ))
        },
    )
    .expect("persistent boundary dispatch");

    assert_eq!(*events.borrow(), ["attach", "admit"]);
    assert_eq!(
        backend.status(&started.vm_id).unwrap(),
        mvm_core::vm_backend::VmStatus::Running
    );
    assert!(
        !std::fs::read_to_string(audit.path().join("local.jsonl"))
            .unwrap_or_default()
            .contains("plan.launched"),
        "persistent acceptance remains with the client readiness owner"
    );
}

#[test]
fn entrypoint_boundary_authenticates_then_admits_and_retains_runtime_through_dispatch() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let keys = tempfile::tempdir().expect("keys");
    let audit = tempfile::tempdir().expect("audit");
    let runtime_dir = tempfile::tempdir().expect("runtime fixture");
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let name = "entrypoint-boundary-order";
    let events = std::cell::RefCell::new(Vec::new());
    let runtime = mvm_build::guest_runtime::evidence::verified_release_runtime_fixture(
        runtime_dir.path(),
        mvm_core::arch::GuestArch::host(),
        mvm_runtime::runtime_evidence::MIN_GUEST_RPC_PROTOCOL_VERSION,
        mvm_runtime::runtime_evidence::GUEST_RPC_PROTOCOL_VERSION,
    );
    let release = std::sync::Arc::clone(&runtime.release);

    let prepared = prepare_entrypoint(
        VmStartConfig {
            name: name.into(),
            rootfs_path: "/store/rootfs.ext4".into(),
            ..Default::default()
        },
        backend.kind(),
        |config| {
            events.borrow_mut().push("source-authentication");
            config.runtime_release_proof = Some(release.proof().clone());
            config.runtime_overlay_path = Some(runtime.overlay.display().to_string());
            config.runtime_overlay_verity_path = Some(runtime.overlay_verity.display().to_string());
            config.runtime_overlay_roothash = Some(runtime.overlay_roothash.clone());
            config.runtime_overlay_version = Some(release.proof().version.clone());
            config.initrd_path = Some(runtime.initramfs.display().to_string());
            Ok(Some(std::sync::Arc::clone(&release)))
        },
        |config, verified| {
            let verified = verified.expect("selected release is verified before admission");
            assert!(
                std::ptr::eq(verified.release(), release.as_ref()),
                "admission borrows the exact release selected by attachment"
            );
            assert_eq!(
                verified.identity().archive_sha256,
                release.proof().archive_sha256
            );
            events.borrow_mut().push("admission");
            Ok(entrypoint_boundary_admission(
                name,
                &backend,
                keys.path(),
                audit.path(),
                config,
                verified,
            ))
        },
    )
    .expect("prepare entrypoint");
    let (config, runtime, admission) = prepared.into_parts();
    assert_eq!(
        *events.borrow(),
        ["source-authentication", "admission"],
        "source authentication and release verification precede admission"
    );
    let verified = runtime.as_deref().expect("prepared runtime retained");
    assert!(
        std::ptr::eq(verified.release(), release.as_ref()),
        "dispatch retains the exact release observed by admission"
    );
    assert!(!matches!(
        backend.status(&VmId(name.into())),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));

    let error = start_entrypoint(
        StartAdmittedParams {
            backend: &backend,
            admitted: admission.admitted,
            config,
            emitter: Some(&admission.emitter),
            assurance: None,
        },
        runtime.as_deref(),
    )
    .expect_err("mock refuses the retained verified release at dispatch");
    assert!(
        format!("{error:#}").contains("cannot consume a verified release runtime"),
        "dispatch observes the exact retained runtime: {error:#}"
    );
    assert!(!matches!(
        backend.status(&VmId(name.into())),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
}

#[test]
fn portable_entrypoint_orders_capabilities_and_retains_exact_runtime_for_dispatch() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let keys = tempfile::tempdir().expect("keys");
    let audit = tempfile::tempdir().expect("audit");
    let runtime_dir = tempfile::tempdir().expect("runtime fixture");
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let name = "portable-entrypoint-order";
    let events = std::cell::RefCell::new(Vec::new());
    let runtime = mvm_build::guest_runtime::evidence::verified_release_runtime_fixture(
        runtime_dir.path(),
        mvm_core::arch::GuestArch::host(),
        mvm_runtime::runtime_evidence::MIN_GUEST_RPC_PROTOCOL_VERSION,
        mvm_runtime::runtime_evidence::GUEST_RPC_PROTOCOL_VERSION,
    );
    let release = std::sync::Arc::clone(&runtime.release);

    let prepared = prepare_portable_entrypoint(
        VmStartConfig {
            name: name.into(),
            rootfs_path: "/store/rootfs.ext4".into(),
            ..Default::default()
        },
        backend.kind(),
        |config| {
            events.borrow_mut().push("attach");
            config.runtime_release_proof = Some(release.proof().clone());
            config.runtime_overlay_path = Some(runtime.overlay.display().to_string());
            config.runtime_overlay_verity_path = Some(runtime.overlay_verity.display().to_string());
            config.runtime_overlay_roothash = Some(runtime.overlay_roothash.clone());
            config.runtime_overlay_version = Some(release.proof().version.clone());
            config.initrd_path = Some(runtime.initramfs.display().to_string());
            Ok(std::sync::Arc::clone(&release))
        },
        |config, verified| {
            verified
                .verify_config(config)
                .expect("verification precedes portable admission");
            assert!(
                std::ptr::eq(verified.release(), release.as_ref()),
                "admission sees the exact attached release"
            );
            events.borrow_mut().push("admit");
            Ok(entrypoint_boundary_admission(
                name,
                &backend,
                keys.path(),
                audit.path(),
                config,
                verified,
            ))
        },
        |_, admission| {
            events.borrow_mut().push("apply-admission");
            Ok(admission)
        },
        |config, verified, _| {
            events.borrow_mut().push("final-equivalence");
            verified
                .verify_config(config)
                .expect("retained runtime still matches final config");
            assert_eq!(
                config.runtime_overlay_version.as_deref(),
                Some(release.proof().version.as_str())
            );
            Ok(())
        },
    )
    .expect("prepare portable entrypoint");

    assert_eq!(
        *events.borrow(),
        ["attach", "admit", "apply-admission", "final-equivalence"]
    );
    let (config, verified_runtime, admission) = prepared.into_parts();
    let verified_runtime = verified_runtime.expect("portable runtime retained");
    assert!(
        std::ptr::eq(verified_runtime.release(), release.as_ref()),
        "dispatch retains the exact release observed by admission"
    );
    assert_eq!(
        admission.admitted.plan().runtime_identity.as_ref(),
        Some(verified_runtime.identity())
    );
    let error = start_entrypoint(
        StartAdmittedParams {
            backend: &backend,
            admitted: admission.admitted,
            config,
            emitter: Some(&admission.emitter),
            assurance: None,
        },
        Some(&verified_runtime),
    )
    .expect_err("mock cannot consume a retained verified release");
    assert!(
        format!("{error:#}").contains("cannot consume a verified release runtime"),
        "{error:#}"
    );
    assert!(!matches!(
        backend.status(&VmId(name.into())),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
}

#[test]
fn portable_final_config_substitution_records_same_admission_failure_before_start() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let keys = tempfile::tempdir().expect("keys");
    let audit = tempfile::tempdir().expect("audit");
    let runtime_dir = tempfile::tempdir().expect("runtime fixture");
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let name = "portable-final-config-substitution";
    let runtime = mvm_build::guest_runtime::evidence::verified_release_runtime_fixture(
        runtime_dir.path(),
        mvm_core::arch::GuestArch::host(),
        mvm_runtime::runtime_evidence::MIN_GUEST_RPC_PROTOCOL_VERSION,
        mvm_runtime::runtime_evidence::GUEST_RPC_PROTOCOL_VERSION,
    );
    let release = std::sync::Arc::clone(&runtime.release);

    let error = match prepare_portable_entrypoint(
        VmStartConfig {
            name: name.into(),
            rootfs_path: "/store/rootfs.ext4".into(),
            ..Default::default()
        },
        backend.kind(),
        |config| {
            config.runtime_release_proof = Some(release.proof().clone());
            config.runtime_overlay_path = Some(runtime.overlay.display().to_string());
            config.runtime_overlay_verity_path = Some(runtime.overlay_verity.display().to_string());
            config.runtime_overlay_roothash = Some(runtime.overlay_roothash.clone());
            config.runtime_overlay_version = Some(release.proof().version.clone());
            config.initrd_path = Some(runtime.initramfs.display().to_string());
            Ok(release)
        },
        |config, verified| {
            Ok(entrypoint_boundary_admission(
                name,
                &backend,
                keys.path(),
                audit.path(),
                config,
                verified,
            ))
        },
        |config, admission| {
            config.runtime_overlay_version = Some("substituted-after-admission".into());
            Ok(admission)
        },
        |config, _, admission| {
            let error = anyhow::anyhow!(
                "final portable config differs: {}",
                config
                    .runtime_overlay_version
                    .as_deref()
                    .unwrap_or("missing")
            );
            admission
                .emitter
                .emit_failed(
                    admission.admitted.plan(),
                    "guest-runtime",
                    &format!("{error:#}"),
                )
                .expect("record final portable refusal");
            Err(error)
        },
    ) {
        Ok(_) => panic!("post-admission portable substitution must refuse"),
        Err(error) => error,
    };

    assert!(format!("{error:#}").contains("substituted-after-admission"));
    assert!(!matches!(
        backend.status(&VmId(name.into())),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
    let chain = std::fs::read_to_string(audit.path().join("local.jsonl")).expect("audit chain");
    assert_eq!(chain.matches("plan.failed").count(), 1, "{chain}");
    assert!(chain.contains("guest-runtime"), "{chain}");
}

#[test]
fn portable_source_refusal_precedes_admission_and_backend_start() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let name = "portable-source-refusal";
    let admitted = std::cell::Cell::new(false);

    let error = match prepare_portable_entrypoint(
        VmStartConfig {
            name: name.into(),
            ..Default::default()
        },
        backend.kind(),
        |_| anyhow::bail!("portable publisher revocation advanced"),
        |_, _| {
            admitted.set(true);
            Ok(())
        },
        |_, admission| Ok(admission),
        |_, _, _| Ok(()),
    ) {
        Ok(_) => panic!("portable source refusal must stop preparation"),
        Err(error) => error,
    };

    assert!(error.to_string().contains("revocation advanced"));
    assert!(!admitted.get(), "source refusal precedes admission");
    assert!(!matches!(
        backend.status(&VmId(name.into())),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
}

#[test]
fn entrypoint_source_or_runtime_refusal_never_reaches_admission_or_dispatch() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let name = "entrypoint-preparation-refusal";
    let admitted = std::cell::Cell::new(false);

    let error = match prepare_entrypoint(
        VmStartConfig {
            name: name.into(),
            rootfs_path: "/store/rootfs.ext4".into(),
            ..Default::default()
        },
        backend.kind(),
        |_| anyhow::bail!("installed bundle authentication refused"),
        |_, _| {
            admitted.set(true);
            Ok(())
        },
    ) {
        Ok(_) => panic!("source refusal must stop preparation"),
        Err(error) => error,
    };

    assert!(
        error
            .to_string()
            .contains("installed bundle authentication refused")
    );
    assert!(!admitted.get(), "source refusal precedes admission");
    assert!(!matches!(
        backend.status(&VmId(name.into())),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
}

#[test]
fn entrypoint_runtime_tampering_after_attachment_refuses_before_admission() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let runtime_dir = tempfile::tempdir().expect("runtime fixture");
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let name = "entrypoint-runtime-tamper";
    let admitted = std::cell::Cell::new(false);
    let runtime = mvm_build::guest_runtime::evidence::verified_release_runtime_fixture(
        runtime_dir.path(),
        mvm_core::arch::GuestArch::host(),
        mvm_runtime::runtime_evidence::MIN_GUEST_RPC_PROTOCOL_VERSION,
        mvm_runtime::runtime_evidence::GUEST_RPC_PROTOCOL_VERSION,
    );
    let release = std::sync::Arc::clone(&runtime.release);

    let error = match prepare_entrypoint(
        VmStartConfig {
            name: name.into(),
            rootfs_path: "/store/rootfs.ext4".into(),
            ..Default::default()
        },
        backend.kind(),
        |config| {
            config.runtime_release_proof = Some(release.proof().clone());
            config.runtime_overlay_path = Some(runtime.overlay.display().to_string());
            config.runtime_overlay_verity_path = Some(runtime.overlay_verity.display().to_string());
            config.runtime_overlay_roothash = Some(runtime.overlay_roothash.clone());
            config.runtime_overlay_version = Some(release.proof().version.clone());
            config.initrd_path = Some(runtime.initramfs.display().to_string());
            std::fs::write(&runtime.overlay, b"changed after attachment")
                .expect("tamper selected overlay");
            Ok(Some(release))
        },
        |_, _| {
            admitted.set(true);
            Ok(())
        },
    ) {
        Ok(_) => panic!("tampered selected runtime must refuse preparation"),
        Err(error) => error,
    };

    assert!(
        format!("{error:#}").contains("runtime artifact differs from signed assembly"),
        "runtime-integrity refusal is explicit: {error:#}"
    );
    assert!(!admitted.get(), "runtime verification precedes admission");
    assert!(!matches!(
        backend.status(&VmId(name.into())),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
}

#[test]
fn cli_cold_preparation_orders_attach_and_admission_without_starting_backend() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let keys = tempfile::tempdir().expect("keys");
    let audit = tempfile::tempdir().expect("audit");
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let name = "cli-cold-preparation-order";
    let events = std::cell::RefCell::new(Vec::new());

    let prepared = prepare_cli_cold(
        PrepareCliColdParams {
            backend: &backend,
            config: VmStartConfig {
                name: name.into(),
                rootfs_path: "/store/rootfs.ext4".into(),
                ..Default::default()
            },
        },
        |_| {
            events.borrow_mut().push("attach");
            Ok(None)
        },
        |_, runtime| {
            assert!(runtime.is_none(), "fixture has no selected release runtime");
            events.borrow_mut().push("admit");
            let admission =
                persistent_boundary_admission(name, &backend, keys.path(), audit.path());
            crate::audit::durability::record_admission(
                Some(&admission.emitter),
                admission.admitted.plan(),
                admission.admitted.signer_id(),
                crate::audit::durability::AuditDurability::BestEffort,
            )
            .expect("durable admission record");
            Ok(admission)
        },
    )
    .expect("prepare CLI cold");

    assert_eq!(*events.borrow(), ["attach", "admit"]);
    assert!(!matches!(
        backend.status(&VmId(name.into())),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
    let chain = std::fs::read_to_string(audit.path().join("local.jsonl")).expect("audit chain");
    assert_eq!(chain.matches("plan.admitted").count(), 1, "{chain}");
    assert!(!chain.contains("plan.launched"), "{chain}");

    let prepared_plan_id = prepared.plan().plan_id.clone();
    let (dispatched, started) = start_prepared_cli_cold(prepared, &backend, Vec::new());
    assert_eq!(started.expect("dispatch prepared CLI cold").0, name);
    let (plan, _emitter, ()) = dispatched.into_parts();
    assert_eq!(plan.plan_id, prepared_plan_id);
    let chain = std::fs::read_to_string(audit.path().join("local.jsonl")).expect("audit chain");
    assert_eq!(chain.matches("plan.admitted").count(), 1, "{chain}");
    assert!(!chain.contains("plan.launched"), "{chain}");
    assert!(
        !mvm_core::config::vm_state_dir(name)
            .join("admitted-charge.json")
            .exists(),
        "CLI cold does not acquire persistent budget hooks"
    );
    backend
        .stop(&VmId(name.into()))
        .expect("stop prepared CLI cold fixture");
}

/// A checkpoint chain with no recorded creation, for claim fixtures.
struct NoAnchor;
impl mvm_runtime::checkpoint::CheckpointChainAnchor for NoAnchor {
    fn recorded_creation_digest(
        &self,
        _meta: &mvm_core::checkpoint::CheckpointMeta,
    ) -> anyhow::Result<Option<mvm_core::checkpoint::CheckpointDigest>> {
        Ok(None)
    }

    fn recorded_creation_tenant(
        &self,
        _meta: &mvm_core::checkpoint::CheckpointMeta,
    ) -> anyhow::Result<Option<String>> {
        Ok(None)
    }
}

#[test]
fn lost_warm_reservation_restores_the_exact_cli_capability_for_cold_dispatch() {
    let (_env, _home) = host_with_ceiling(Default::default());
    lost_reservation_then_cold_dispatch(_home.path());
}

/// The same fallback under a configured host budget: the claim's spend must be
/// handed back, or the cold dispatch of the same admission is refused.
#[test]
fn lost_warm_reservation_under_a_host_budget_still_cold_dispatches() {
    let (_env, _home) = host_with_ceiling(Default::default());
    configure_host_budget(4096);
    lost_reservation_then_cold_dispatch(_home.path());
}

#[test]
fn a_warm_claim_under_a_host_budget_spends_the_hold_it_later_charges() {
    let (_env, home) = host_with_ceiling(Default::default());
    configure_host_budget(4096);
    let keys = tempfile::tempdir().expect("keys");
    let audit = tempfile::tempdir().expect("audit");
    let backend =
        mvm_runtime::AnyBackend::Mock(mvm_runtime::mock::MockBackend::new().with_standby());
    let (config, admitted) = claim_admission(&backend, keys.path(), audit.path());
    let permit = admitted.host_budget_permit();
    let pool = mvm_runtime::standby_pool::SupervisorStandbyPool::at(home.path().join("pool"));
    let checkpoints = mvm_runtime::checkpoint::CheckpointStore::at(home.path().join("checkpoints"));
    let snapshots = mvm_fs::snapshot_store::FsSnapshotStore::new(home.path().join("snapshots"))
        .expect("snapshot store");
    let parent_checkpoint = mvm_core::checkpoint::CheckpointId::new("parent");
    let registry_path = home.path().join("names.json");
    let ctx = mvm_runtime::workload_runner::ClaimContext {
        pool: &pool,
        checkpoints: &checkpoints,
        snapshots: &snapshots,
        anchor: &NoAnchor,
        parent_checkpoint: &parent_checkpoint,
        registry_path: &registry_path,
        grant_issuer: None,
        preloaded_child_lifecycle: None,
    };
    let handle = selected_parent_handle(&parent_checkpoint);
    let claimed = claim_cli_transient(&backend, admitted, config, None, None, &ctx, &handle)
        .expect("mock warm claim");
    let WarmClaimDispatch::Claimed(owned) = claimed else {
        panic!("the mock claim was lost");
    };
    let (vm_id, _lifecycle) = owned.into_parts();
    permit
        .record_started(&vm_id.0)
        .expect("a claimed child's charge is recorded against a spent hold");
    backend.stop(&vm_id).expect("stop claimed fixture");
}

fn claim_admission(
    backend: &mvm_runtime::AnyBackend,
    keys: &std::path::Path,
    audit: &std::path::Path,
) -> (VmStartConfig, AdmittedPlan) {
    let config = VmStartConfig {
        name: "img".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admission = persistent_boundary_admission(&config.name, backend, keys, audit);
    (config, admission.admitted)
}

fn selected_parent_handle(
    parent_checkpoint: &mvm_core::checkpoint::CheckpointId,
) -> mvm_core::vm_backend::StandbyHandle {
    mvm_core::vm_backend::StandbyHandle {
        id: "selected-parent".into(),
        template_id: None,
        control_socket: String::new(),
        pid: 0,
        kernel_sha256: String::new(),
        vcpus: 1,
        mem_mib: 128,
        binding_nonce: String::new(),
        spawned_unix_secs: 0,
        state: mvm_core::vm_backend::StandbyState::Idle,
        image_sha256: None,
        root_strategy: Default::default(),
        parent_checkpoint: Some(parent_checkpoint.to_string()),
        preloaded_child_vm_name: None,
        vsock_egress: false,
    }
}

fn lost_reservation_then_cold_dispatch(home: &std::path::Path) {
    let keys = tempfile::tempdir().expect("keys");
    let audit = tempfile::tempdir().expect("audit");
    let backend = mvm_runtime::AnyBackend::Mock(
        mvm_runtime::mock::MockBackend::new()
            .with_standby()
            .with_lost_standby_reservation(),
    );
    let name = "img";
    let prepared = prepare_cli_cold(
        PrepareCliColdParams {
            backend: &backend,
            config: VmStartConfig {
                name: name.into(),
                rootfs_path: "/store/rootfs.ext4".into(),
                ..Default::default()
            },
        },
        |_| Ok(None),
        |_, runtime| {
            assert!(runtime.is_none(), "fixture has no selected release runtime");
            let admitted = admit_for_run(
                &fixture_input(name),
                &SystemClock,
                &InMemoryNonceLedger::new(),
                Some(keys.path()),
                None,
                RunPosture::on_backend(Variant::Prod, backend.kind()),
            )?;
            let emitter = crate::audit::emitter::AuditEmitter::with_dir(
                SigningKey::from_bytes(&[42; 32]),
                audit.path(),
            )?;
            Ok(LaunchAdmission {
                admitted,
                emitter,
                continuation: (),
            })
        },
    )
    .expect("prepare CLI cold");
    let plan_id = prepared.plan().plan_id.clone();
    let nonce = prepared.plan().nonce.clone();

    let pool = mvm_runtime::standby_pool::SupervisorStandbyPool::at(home.join("pool"));
    let checkpoints = mvm_runtime::checkpoint::CheckpointStore::at(home.join("checkpoints"));
    let snapshots = mvm_fs::snapshot_store::FsSnapshotStore::new(home.join("snapshots"))
        .expect("snapshot store");
    let anchor = NoAnchor;
    let parent_checkpoint = mvm_core::checkpoint::CheckpointId::new("parent");
    let registry_path = home.join("names.json");
    let ctx = mvm_runtime::workload_runner::ClaimContext {
        pool: &pool,
        checkpoints: &checkpoints,
        snapshots: &snapshots,
        anchor: &anchor,
        parent_checkpoint: &parent_checkpoint,
        registry_path: &registry_path,
        grant_issuer: None,
        preloaded_child_lifecycle: None,
    };
    let handle = selected_parent_handle(&parent_checkpoint);

    let prepared = match claim_prepared_cli_cold(prepared, &backend, &ctx, &handle) {
        PreparedCliWarmClaim::ReservationLost(prepared) => *prepared,
        PreparedCliWarmClaim::Claimed { .. } => panic!("reservation-loss fixture claimed"),
        PreparedCliWarmClaim::Refused { error, .. } => {
            panic!("reservation loss must remain retryable: {error:#}")
        }
    };
    assert_eq!(prepared.plan().plan_id, plan_id);
    assert_eq!(prepared.plan().nonce, nonce);

    let (_dispatched, started) = start_prepared_cli_cold(prepared, &backend, Vec::new());
    assert_eq!(
        started.expect("restored capability cold-dispatches").0,
        name
    );
    let chain = std::fs::read_to_string(audit.path().join("local.jsonl"))
        .expect("warm attempt and cold fallback share the journal");
    assert_eq!(chain.matches("audit.journal.ready").count(), 2, "{chain}");
    assert!(
        chain
            .lines()
            .filter(|line| line.contains("audit.journal.ready"))
            .all(|line| line.contains(&plan_id.0)),
        "{chain}"
    );
    backend
        .stop(&VmId(name.into()))
        .expect("stop cold fallback fixture");
}

#[test]
fn uncertain_warm_stop_maps_to_cli_uncertain_without_becoming_terminal_refusal() {
    let error = super::cli_cold::map_cli_warm_claim_error(
        mvm_core::vm_backend::StandbyError::StopUnconfirmed(
            "child and parent remain retained".into(),
        ),
    );
    let classified = error
        .downcast_ref::<CliStartFailure>()
        .expect("uncertain warm stop keeps the typed CLI failure");
    assert!(matches!(classified, CliStartFailure::UncertainStop(_)));

    let terminal = super::cli_cold::map_cli_warm_claim_error(
        mvm_core::vm_backend::StandbyError::ClaimFailed("refused".into()),
    );
    assert!(
        terminal.downcast_ref::<CliStartFailure>().is_none(),
        "ordinary runner refusal remains terminal"
    );
}

#[test]
fn required_cli_warm_durability_refusal_spends_authority_without_claiming() {
    struct NoAnchor;
    impl mvm_runtime::checkpoint::CheckpointChainAnchor for NoAnchor {
        fn recorded_creation_digest(
            &self,
            _meta: &mvm_core::checkpoint::CheckpointMeta,
        ) -> anyhow::Result<Option<mvm_core::checkpoint::CheckpointDigest>> {
            Ok(None)
        }

        fn recorded_creation_tenant(
            &self,
            _meta: &mvm_core::checkpoint::CheckpointMeta,
        ) -> anyhow::Result<Option<String>> {
            Ok(None)
        }
    }

    let (_env, home) = host_with_ceiling(Default::default());
    let keys = tempfile::tempdir().expect("keys");
    let audit = tempfile::tempdir().expect("audit");
    let backend =
        mvm_runtime::AnyBackend::Mock(mvm_runtime::mock::MockBackend::new().with_standby());
    let name = "img";
    let prepared = prepare_cli_cold(
        PrepareCliColdParams {
            backend: &backend,
            config: VmStartConfig {
                name: name.into(),
                rootfs_path: "/store/rootfs.ext4".into(),
                admission_durability: Some(
                    mvm_core::admission_durability::AdmissionDurability::settled(Err(
                        anyhow::anyhow!("injected required audit sync failure"),
                    )),
                ),
                ..Default::default()
            },
        },
        |_| Ok(None),
        |_, _| {
            Ok(persistent_boundary_admission(
                name,
                &backend,
                keys.path(),
                audit.path(),
            ))
        },
    )
    .expect("prepare CLI cold");
    let plan_id = prepared.plan().plan_id.clone();
    let pool = mvm_runtime::standby_pool::SupervisorStandbyPool::at(home.path().join("pool"));
    let checkpoints = mvm_runtime::checkpoint::CheckpointStore::at(home.path().join("checkpoints"));
    let snapshots = mvm_fs::snapshot_store::FsSnapshotStore::new(home.path().join("snapshots"))
        .expect("snapshots");
    let anchor = NoAnchor;
    let parent_checkpoint = mvm_core::checkpoint::CheckpointId::new("parent");
    let registry_path = home.path().join("names.json");
    let ctx = mvm_runtime::workload_runner::ClaimContext {
        pool: &pool,
        checkpoints: &checkpoints,
        snapshots: &snapshots,
        anchor: &anchor,
        parent_checkpoint: &parent_checkpoint,
        registry_path: &registry_path,
        grant_issuer: None,
        preloaded_child_lifecycle: None,
    };
    let handle = mvm_core::vm_backend::StandbyHandle {
        id: "durability-parent".into(),
        template_id: None,
        control_socket: String::new(),
        pid: 0,
        kernel_sha256: String::new(),
        vcpus: 1,
        mem_mib: 128,
        binding_nonce: String::new(),
        spawned_unix_secs: 0,
        state: mvm_core::vm_backend::StandbyState::Idle,
        image_sha256: None,
        root_strategy: Default::default(),
        parent_checkpoint: Some(parent_checkpoint.to_string()),
        preloaded_child_vm_name: None,
        vsock_egress: false,
    };

    let (error, dispatched) = match claim_prepared_cli_cold(prepared, &backend, &ctx, &handle) {
        PreparedCliWarmClaim::Refused { error, dispatched } => (error, dispatched),
        PreparedCliWarmClaim::Claimed { .. } => panic!("durability failure cannot claim"),
        PreparedCliWarmClaim::ReservationLost(_) => panic!("durability failure is not a lost race"),
    };
    assert!(
        format!("{error:#}").contains("injected required audit sync failure"),
        "{error:#}"
    );
    let (plan, _emitter, ()) = dispatched.into_parts();
    assert_eq!(plan.plan_id, plan_id);
    assert!(
        !matches!(
            backend.status(&VmId(handle.id)),
            Ok(mvm_core::vm_backend::VmStatus::Running)
        ),
        "runner claim is not reached"
    );
}

#[test]
fn persistent_boundary_lock_mismatch_refuses_before_attachment_or_admission() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let lifecycle = mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire("lock-owner")
        .expect("lifecycle");
    let reached = std::cell::Cell::new(false);

    let error = match boot_vm(
        PreparePersistentParams {
            backend: &backend,
            config: VmStartConfig {
                name: "other-machine".into(),
                ..Default::default()
            },
            writable_images: Vec::new(),
            lifecycle: &lifecycle,
        },
        |_| {
            reached.set(true);
            Ok(None)
        },
        |_, _| -> anyhow::Result<LaunchAdmission<()>> {
            reached.set(true);
            anyhow::bail!("admission must not run")
        },
    ) {
        Ok(_) => panic!("another machine's lifecycle lock must refuse"),
        Err(error) => error,
    };

    assert!(matches!(
        error.downcast_ref::<CliStartFailure>(),
        Some(CliStartFailure::StateNotOwned(_))
    ));
    assert!(!reached.get(), "lock refusal precedes launch preparation");
    assert!(!matches!(
        backend.status(&VmId("other-machine".into())),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
}

#[test]
fn local_transient_lifecycle_refusals_precede_attachment_and_admission() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let reached = std::cell::Cell::new(false);

    for (lock_name, config_name, occupied) in [
        ("local-lock-owner", "local-other-machine", false),
        ("local-occupied", "local-occupied", true),
    ] {
        if occupied {
            let state = mvm_core::config::vm_state_dir(config_name);
            std::fs::create_dir_all(&state).expect("occupied state directory");
            std::fs::write(state.join(".warm-claim-reservation"), b"reserved")
                .expect("occupied lifecycle marker");
        }
        let lifecycle =
            mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire(lock_name)
                .expect("lifecycle");
        let error = match prepare_launch(
            LaunchSource::LocalTransient {
                lifecycle: &lifecycle,
            },
            VmStartConfig {
                name: config_name.into(),
                ..Default::default()
            },
            |_| {
                reached.set(true);
                Ok(None)
            },
            |_, _| -> anyhow::Result<()> {
                reached.set(true);
                Ok(())
            },
        ) {
            Ok(_) => panic!("unowned local transient lifecycle must refuse"),
            Err(error) => error,
        };

        assert!(matches!(
            error.downcast_ref::<CliStartFailure>(),
            Some(CliStartFailure::StateNotOwned(_))
        ));
        assert!(!reached.get(), "lifecycle refusal precedes preparation");
    }
}

#[test]
fn persistent_boundary_runtime_tampering_refuses_before_admission() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let directory = tempfile::tempdir().expect("runtime fixture");
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let name = "persistent-runtime-tamper";
    let lifecycle =
        mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire(name).expect("lifecycle");
    let archive = directory.path().join("runtime.tar.gz");
    let checksum = directory.path().join("runtime.tar.gz.sha256");
    let signature_bundle = directory.path().join("runtime.tar.gz.bundle");
    std::fs::write(&archive, b"tampered selected runtime").expect("runtime archive");
    let archive_sha256 =
        mvm_core::crypto::image_verify::sha256_file(&archive).expect("runtime archive digest");
    std::fs::write(&checksum, format!("{archive_sha256}  runtime.tar.gz\n"))
        .expect("runtime checksum");
    std::fs::write(&signature_bundle, b"{}").expect("invalid signature bundle");
    let config = VmStartConfig {
        name: name.into(),
        runtime_release_proof: Some(mvm_core::protocol::runtime_release::RuntimeReleaseProof {
            archive,
            checksum,
            signature_bundle,
            archive_sha256,
            version: env!("CARGO_PKG_VERSION").into(),
            arch: mvm_core::arch::GuestArch::host(),
        }),
        ..Default::default()
    };
    let admitted = std::cell::Cell::new(false);

    let error = match boot_vm(
        PreparePersistentParams {
            backend: &backend,
            config,
            writable_images: Vec::new(),
            lifecycle: &lifecycle,
        },
        |_| Ok(None),
        |_, _| -> anyhow::Result<LaunchAdmission<()>> {
            admitted.set(true);
            anyhow::bail!("admission must not run")
        },
    ) {
        Ok(_) => panic!("runtime tampering must refuse"),
        Err(error) => error,
    };

    assert!(!error.to_string().is_empty(), "tamper refusal is typed");
    assert!(!admitted.get(), "runtime verification precedes admission");
    assert!(!matches!(
        backend.status(&VmId(name.into())),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
}

#[test]
fn persistent_boundary_required_audit_failure_refuses_before_dispatch() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let name = "persistent-audit-refusal";
    let lifecycle =
        mvm_runtime::vm::instance_snapshot::MachineLifecycleLock::acquire(name).expect("lifecycle");

    let error = match boot_vm(
        PreparePersistentParams {
            backend: &backend,
            config: VmStartConfig {
                name: name.into(),
                ..Default::default()
            },
            writable_images: Vec::new(),
            lifecycle: &lifecycle,
        },
        |_| Ok(None),
        |_, _| -> anyhow::Result<LaunchAdmission<()>> {
            anyhow::bail!("required audit sync refused")
        },
    ) {
        Ok(_) => panic!("required audit durability must refuse"),
        Err(error) => error,
    };

    assert!(
        error.to_string().contains("audit sync refused"),
        "{error:#}"
    );
    assert!(!matches!(
        backend.status(&VmId(name.into())),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
}

#[test]
fn persistent_dispatch_refuses_a_share_added_after_admission() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let mut config = VmStartConfig {
        name: "persistent-unadmitted-share".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()),
    )
    .unwrap();
    config.volumes.push(mvm_core::vm_backend::VmVolume {
        host: "/store/unadmitted-share".into(),
        guest: "/mnt/unadmitted".into(),
        read_only: true,
        kind: mvm_core::vm_backend::VmVolumeKind::Disk,
        ..Default::default()
    });
    let vm_id = mvm_core::vm_backend::VmId(config.name.clone());
    let error = match start_persistent(
        StartAdmittedParams {
            backend: &backend,
            admitted,
            config,
            emitter: None,
            assurance: None,
        },
        None,
        Vec::new(),
    ) {
        Ok(_) => panic!("an unadmitted share must refuse before dispatch"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("admitted-shares"), "{error:#}");
    assert!(!matches!(
        backend.status(&vm_id),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
}

#[test]
fn a_campaign_that_cannot_open_rolls_the_launch_back() {
    // The session opens *after* the backend start, so a failure there used
    // to return with the workload still running.
    //
    // The campaign declares no destination, which `open` refuses whether or
    // not a plane happens to be installed. Asserting on the absence of the
    // process-global plane instead would make this test depend on run
    // order — a `OnceLock` admits one value and the neighbouring test
    // installs it, so it would pass under nextest and flake under
    // `cargo test`.
    use std::sync::Arc;

    use mvm_contract::assurance::{
        ApprovalSet, AssuranceId, ObservationScope, RequestedAuthority, Sha256Digest, ToolId,
    };

    use crate::assurance_session::{CampaignDeclaration, CampaignRequest, default_policy_ceiling};

    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let audit = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let ledger = InMemoryNonceLedger::new();
    let emitter = Arc::new(
        crate::audit::emitter::AuditEmitter::with_dir(
            ed25519_dalek::SigningKey::from_bytes(&[41u8; 32]),
            audit.path(),
        )
        .expect("emitter"),
    );
    let id = |raw: &str| AssuranceId::parse(raw).expect("identifier");
    let declaration = CampaignDeclaration {
        request_id: id("mvm-request-rollback"),
        idempotency_key: id("trial-retry-rollback"),
        campaign_id: id("mvm-campaign-9"),
        trial_id: id("trial-9"),
        source_run_id: id("scout-9"),
        source_digest: Sha256Digest::parse(format!("sha256:{}", "5".repeat(64))).expect("digest"),
        artifact_digest: Sha256Digest::parse(format!("sha256:{}", "6".repeat(64)))
            .expect("artifact digest"),
        edges: Vec::new(),
        approvals: ApprovalSet::none().with(ToolId::CampaignProbeV1),
        requested: RequestedAuthority {
            allowed_tools: vec![ToolId::CampaignProbeV1],
            observation_scopes: vec![ObservationScope::HostAuditRefs],
            max_steps: 4,
            max_output_bytes: 4096,
            deadline_unix_ms: 0,
        },
        grant_ttl_ms: 600_000,
    };
    let campaign = CampaignRequest {
        declaration,
        emitter: Arc::clone(&emitter),
        policy_ceiling: default_policy_ceiling(),
        policy: mvm_core::policy::network_policy::NetworkPolicy::deny_all(),
        backend: "mock".to_string(),
        now_unix_ms: 1_800_000_000_000,
    };

    let service =
        mvm_core::protocol::broker::ServiceId::parse("host.assurance.v1").expect("service id");
    let mut synthesis = fixture_input("vm-rollback");
    synthesis.services = vec![service];
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "vm-rollback".into(),
        ..baked_assurance_config(dir.path())
    };
    let image_sha256 =
        mvm_core::crypto::image_verify::sha256_file(std::path::Path::new(&config.rootfs_path))
            .expect("fixture digest");
    synthesis.image_sha256 = &image_sha256;

    let err = super::operator_trial::prepare(
        &backend,
        AdmitAndStartParams {
            synthesis: &synthesis,
            config,
            clock: &SystemClock,
            ledger: &ledger,
            host_signer_keys_dir: Some(dir.path()),
            bundle_ctx: None,
            extension_ctx: None,
            variant: Variant::Dev,
            emitter: Some(&emitter),
            audit_durability: crate::audit::durability::AuditDurability::Required,
            assurance: Some(&campaign),
        },
    )
    .and_then(super::operator_trial::PreparedOperatorTrial::dispatch)
    .expect_err("a campaign declaring no destination cannot open");
    // Deliberately not asserted on the message: which refusal fires
    // depends on whether a neighbouring test installed the process-global
    // plane first (`NoPlane`) or not (`NoEdges`). Both roll the launch
    // back, and the rollback is the property under test.
    let _ = &err;

    // The whole point: no workload is left running behind the failure.
    assert!(
        !matches!(
            backend.status(&mvm_core::vm_backend::VmId("vm-rollback".into())),
            Ok(mvm_core::vm_backend::VmStatus::Running)
        ),
        "a campaign that could not open must not leave the VM up"
    );
}

#[test]
fn operator_trial_retains_one_verified_release_from_admission_through_dispatch() {
    use std::sync::Arc;

    use crate::assurance_session::{CampaignDeclaration, CampaignRequest, default_policy_ceiling};
    use mvm_contract::assurance::{ApprovalSet, AssuranceId, RequestedAuthority, Sha256Digest};

    let (_env, _home) = host_with_ceiling(Default::default());
    let keys = tempfile::tempdir().unwrap();
    let audit = tempfile::tempdir().unwrap();
    let runtime_dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let emitter = Arc::new(
        crate::audit::emitter::AuditEmitter::with_dir(
            ed25519_dalek::SigningKey::from_bytes(&[55; 32]),
            audit.path(),
        )
        .unwrap(),
    );
    let id = |raw: &str| AssuranceId::parse(raw).unwrap();
    let campaign = CampaignRequest {
        declaration: CampaignDeclaration {
            request_id: id("release-request"),
            idempotency_key: id("release-retry"),
            campaign_id: id("release-campaign"),
            trial_id: id("release-trial"),
            source_run_id: id("release-source"),
            source_digest: Sha256Digest::parse(format!("sha256:{}", "7".repeat(64))).unwrap(),
            artifact_digest: Sha256Digest::parse(format!("sha256:{}", "8".repeat(64))).unwrap(),
            edges: Vec::new(),
            approvals: ApprovalSet::none(),
            requested: RequestedAuthority {
                allowed_tools: Vec::new(),
                observation_scopes: Vec::new(),
                max_steps: 1,
                max_output_bytes: 1024,
                deadline_unix_ms: 0,
            },
            grant_ttl_ms: 1000,
        },
        emitter: Arc::clone(&emitter),
        policy_ceiling: default_policy_ceiling(),
        policy: mvm_core::network_policy::NetworkPolicy::deny_all(),
        backend: "mock".into(),
        now_unix_ms: 1_800_000_000_000,
    };
    let runtime = mvm_build::guest_runtime::evidence::verified_release_runtime_fixture(
        runtime_dir.path(),
        mvm_core::arch::GuestArch::host(),
        mvm_runtime::runtime_evidence::MIN_GUEST_RPC_PROTOCOL_VERSION,
        mvm_runtime::runtime_evidence::GUEST_RPC_PROTOCOL_VERSION,
    );
    let release = Arc::clone(&runtime.release);
    let mut config = baked_assurance_config(keys.path());
    let vm_name = "operator-release-retained".to_string();
    config.name.clone_from(&vm_name);
    config.legacy_bundle_runtime = None;
    let mut synthesis = fixture_input(&vm_name);
    synthesis.services =
        vec![mvm_core::protocol::broker::ServiceId::parse("host.assurance.v1").unwrap()];
    let image_sha256 =
        mvm_core::crypto::image_verify::sha256_file(std::path::Path::new(&config.rootfs_path))
            .unwrap();
    synthesis.image_sha256 = &image_sha256;
    let ledger = InMemoryNonceLedger::new();

    let prepared = super::operator_trial::fixture_with_attachment(
        &backend,
        AdmitAndStartParams {
            synthesis: &synthesis,
            config,
            clock: &SystemClock,
            ledger: &ledger,
            host_signer_keys_dir: Some(keys.path()),
            bundle_ctx: None,
            extension_ctx: None,
            variant: Variant::Dev,
            emitter: Some(&emitter),
            audit_durability: crate::audit::durability::AuditDurability::Required,
            assurance: Some(&campaign),
        },
        |config| {
            config.runtime_release_proof = Some(release.proof().clone());
            config.runtime_overlay_path = Some(runtime.overlay.display().to_string());
            config.runtime_overlay_verity_path = Some(runtime.overlay_verity.display().to_string());
            config.runtime_overlay_roothash = Some(runtime.overlay_roothash.clone());
            config.runtime_overlay_version = Some(release.proof().version.clone());
            config.initrd_path = Some(runtime.initramfs.display().to_string());
            Ok(Some(Arc::clone(&release)))
        },
    )
    .expect("operator trial preparation");
    assert_eq!(
        prepared.retained_release_ptr(),
        Some(release.as_ref() as *const _ as usize)
    );
    assert_eq!(
        prepared.admitted_runtime_archive_sha256(),
        Some(release.proof().archive_sha256.as_str())
    );

    let error = prepared
        .dispatch()
        .expect_err("the mock refuses verified-release custody at dispatch");
    assert!(
        format!("{error:#}").contains("mock backend cannot consume a verified release runtime"),
        "{error:#}"
    );
    assert!(!matches!(
        backend.status(&mvm_core::vm_backend::VmId(
            "operator-release-retained".into()
        )),
        Ok(mvm_core::vm_backend::VmStatus::Running)
    ));
    let chain = std::fs::read_to_string(audit.path().join("local.jsonl")).unwrap_or_default();
    assert_eq!(chain.matches("plan.admitted").count(), 1, "{chain}");
}

#[test]
fn a_declared_campaign_opens_its_session_on_the_boot_path() {
    // Admission followed by the shared admitted-start tail is what a run
    // goes through, and a declared campaign has to become a live session there rather
    // than in a test that hand-built one. The broker-handler tests may
    // already have installed the process-global plane, so this test uses
    // that legitimate instance when running in parallel.
    use std::sync::Arc;

    use mvm_contract::assurance::{
        ApprovalSet, AssuranceId, ObservationScope, RequestedAuthority, Sha256Digest, ToolId,
    };

    use crate::assurance_session::{
        CampaignDeclaration, CampaignRequest, DeclaredEdge, default_policy_ceiling,
        host_assurance_plane, install_host_assurance_plane,
    };
    use crate::broker::handlers::host_assurance_v1::HostAssuranceV1Handler;

    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let audit = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let ledger = InMemoryNonceLedger::new();

    let plane = Arc::new(HostAssuranceV1Handler::new());
    let _ = install_host_assurance_plane(Arc::clone(&plane));

    let emitter = Arc::new(
        crate::audit::emitter::AuditEmitter::with_dir(
            ed25519_dalek::SigningKey::from_bytes(&[31u8; 32]),
            audit.path(),
        )
        .expect("emitter")
        .with_receipts(),
    );
    let id = |raw: &str| AssuranceId::parse(raw).expect("identifier");
    let declaration = CampaignDeclaration {
        request_id: id("mvm-request-1"),
        idempotency_key: id("trial-retry-1"),
        campaign_id: id("mvm-campaign-1"),
        trial_id: id("trial-1"),
        source_run_id: id("scout-1"),
        source_digest: Sha256Digest::parse(format!("sha256:{}", "3".repeat(64))).expect("digest"),
        artifact_digest: Sha256Digest::parse(format!("sha256:{}", "b".repeat(64)))
            .expect("artifact digest"),
        edges: vec![DeclaredEdge {
            label: id("undeclared.synthetic.destination"),
            host: "attacker.example.com".to_string(),
            port: 443,
        }],
        approvals: ApprovalSet::none().with(ToolId::CampaignProbeV1),
        requested: RequestedAuthority {
            allowed_tools: vec![ToolId::CampaignProbeV1],
            observation_scopes: vec![ObservationScope::HostAuditRefs],
            max_steps: 4,
            max_output_bytes: 4096,
            deadline_unix_ms: 0,
        },
        grant_ttl_ms: 600_000,
    };
    let now_unix_ms = 1_800_000_000_000;
    let campaign = CampaignRequest {
        declaration,
        emitter: Arc::clone(&emitter),
        policy_ceiling: default_policy_ceiling(),
        policy: mvm_core::policy::network_policy::NetworkPolicy::deny_all(),
        backend: "mock".to_string(),
        now_unix_ms,
    };

    let service =
        mvm_core::protocol::broker::ServiceId::parse("host.assurance.v1").expect("service id");
    let mut synthesis = fixture_input("vm-assurance");
    synthesis.services = vec![service];
    struct Trust(ed25519_dalek::VerifyingKey);
    impl mvm_core::packs::PackTrustStore for Trust {
        fn verifying_key(
            &self,
            _key_id: &mvm_core::plan::bundle::KeyId,
        ) -> Option<ed25519_dalek::VerifyingKey> {
            Some(self.0)
        }
    }
    struct Revocations;
    impl mvm_core::packs::PackRevocationChecker for Revocations {
        fn status(
            &self,
            _key_id: &mvm_core::plan::bundle::KeyId,
            _pack_hash: &mvm_core::packs::Sha256Hex,
        ) -> mvm_core::packs::RevocationStatus {
            mvm_core::packs::RevocationStatus::Good
        }
    }
    let staged = tempfile::tempdir().expect("extension staging");
    std::fs::write(
        staged.path().join("extension.ext4"),
        b"fixture extension filesystem",
    )
    .expect("write extension artifact");
    let pack_key = ed25519_dalek::SigningKey::from_bytes(&[45; 32]);
    let pack_policy_hash = mvm_core::packs::Sha256Hex::from_bytes(b"extension-policy");
    let pack_metadata = mvm_core::packs::PackMetadata {
        kind: mvm_core::packs::PackKind::Extension,
        target_arch: mvm_core::arch::GuestArch::host(),
        backend_compatibility: vec![mvm_core::packs::PackBackend::Firecracker],
        required_host_capabilities: vec![mvm_core::packs::HostCapability("vsock".to_string())],
        policy_compatibility: mvm_core::packs::PolicyCompatibility {
            policy_hash: pack_policy_hash.clone(),
            local_rebuild_required: false,
            allowed_channels: vec!["stable".to_string()],
        },
        inputs: mvm_core::packs::PackInputs {
            flake_locks: Vec::new(),
            derivations: Vec::new(),
            nar_hashes: Vec::new(),
            oci_images: Vec::new(),
            setup_commands: Vec::new(),
            source_revisions: Vec::new(),
            toolchain_versions: Default::default(),
        },
        provenance: mvm_core::packs::PackProvenanceMeta {
            builder_identity: "assurance-release".to_string(),
            build_environment_identity: "test".to_string(),
            build_timestamp: mvm_core::util::time::utc_timestamp_now(),
            reproducibility: mvm_core::packs::ReproducibilityStatus::NotChecked,
            sbom: mvm_core::packs::SbomReference {
                uri: "urn:sbom:extension".to_string(),
                sha256: mvm_core::packs::Sha256Hex::from_bytes(b"sbom"),
            },
        },
        trust: mvm_core::packs::PackTrustMeta {
            expires_at: "2100-01-01T00:00:00Z".parse().unwrap(),
            revocation_channel: "https://example.invalid/revocations".to_string(),
            channel_identity: "stable".to_string(),
            mirror_identity: None,
            transparency_log: None,
        },
        signature: mvm_core::packs::SignatureValidity {
            signed_at: mvm_core::util::time::utc_timestamp_now(),
            expires_at: "2100-01-01T00:00:00Z".parse().unwrap(),
        },
    };
    let extension_budgets = mvm_contract::protocol::extension_pack::ExtensionBudgets {
        cpu_millis: 500,
        memory_bytes: 128 * 1024 * 1024,
        duration_ms: 600_000,
        max_steps: 12,
        max_concurrency: 1,
        max_payload_bytes: 16 * 1024,
        max_output_bytes: 16 * 1024,
        max_artifact_bytes: 1024 * 1024,
    };
    let contract = mvm_contract::protocol::extension_pack::ExtensionPackContract {
        schema: mvm_contract::protocol::extension_pack::EXTENSION_PACK_SCHEMA.to_string(),
        extension_id: mvm_contract::protocol::extension_pack::ExtensionId::parse(
            "org.example.assurance-extension",
        )
        .expect("extension id"),
        version: mvm_contract::protocol::extension_pack::ExtensionVersion::parse("1.0.0")
            .expect("extension version"),
        protocol: mvm_contract::protocol::extension_pack::ExtensionProtocolRange {
            min_mvm_version: mvm_contract::protocol::extension_pack::ExtensionVersion::parse(
                "0.18.0",
            )
            .expect("minimum version"),
            max_mvm_version: mvm_contract::protocol::extension_pack::ExtensionVersion::parse(env!(
                "CARGO_PKG_VERSION"
            ))
            .expect("maximum version"),
            min_protocol: 1,
            max_protocol: 1,
        },
        placement: mvm_contract::protocol::extension_pack::ExtensionPlacement::GuestWorkload,
        artifact: "extension.ext4".to_string(),
        entrypoint: "bin/assurance-extension".to_string(),
        capabilities: vec![mvm_contract::assurance::probe_capability_descriptor()],
        budgets: extension_budgets,
        revocation_identity: "org.example.assurance-extension.release".to_string(),
        permission_delta: "May execute one declared assurance probe.".to_string(),
    };
    let manifest = mvm_core::packs::PackBuilder::new(staged.path(), pack_metadata, &pack_key)
        .file("extension.ext4")
        .extension(contract)
        .build()
        .expect("build signed extension pack");
    let pack_policy = mvm_core::packs::LocalPackPolicy {
        host_arch: mvm_core::arch::GuestArch::host(),
        backend: mvm_core::packs::PackBackend::Firecracker,
        host_capabilities: [mvm_core::packs::HostCapability("vsock".to_string())]
            .into_iter()
            .collect(),
        policy_hash: pack_policy_hash,
        allowed_channels: ["stable".to_string()].into_iter().collect(),
        now: mvm_core::util::time::utc_timestamp_now(),
    };
    let trust = Trust(pack_key.verifying_key());
    let revocations = Revocations;
    let verify = mvm_core::pack_cache::PackVerifyCtx::ed25519(&pack_policy, &trust, &revocations);
    let promoted = mvm_core::pack_cache::promote(staged.path(), &manifest, &verify)
        .expect("promote extension pack");
    let capability = mvm_contract::assurance::probe_capability_descriptor().id;
    let authority = std::collections::HashSet::from([capability]);
    let placements = std::collections::BTreeSet::from([
        mvm_contract::protocol::extension_pack::ExtensionPlacement::GuestWorkload,
    ]);
    let extension = crate::extension_admission::admit_extension(
        &manifest,
        &promoted.verified,
        crate::extension_admission::ExtensionAuthority {
            requested: &authority,
            policy_ceiling: &authority,
            session_grant: &authority,
            explicit_approval: &authority,
        },
        crate::extension_admission::ExtensionAdmissionPolicy {
            placements: &placements,
            budgets: extension_budgets,
        },
    )
    .expect("admit extension authority");
    synthesis.extensions = vec![extension];
    synthesis.agent_verbs = Some(vec![
        mvm_contract::plan::VerbId::new("run-extension").expect("extension verb"),
        mvm_contract::plan::VerbId::new("cancel-extension").expect("extension verb"),
    ]);
    synthesis
        .audit_labels
        .insert("assurance.source_run_id".to_string(), "scout-1".to_string());
    synthesis.audit_labels.insert(
        "assurance.source_digest".to_string(),
        format!("sha256:{}", "3".repeat(64)),
    );
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "vm-assurance".into(),
        ..baked_assurance_config(dir.path())
    };
    let image_sha256 =
        mvm_core::crypto::image_verify::sha256_file(std::path::Path::new(&config.rootfs_path))
            .expect("fixture digest");
    synthesis.image_sha256 = &image_sha256;

    let extension_context = ExtensionAdmissionContext::ambient(&verify);
    let prepared = super::operator_trial::prepare(
        &backend,
        AdmitAndStartParams {
            synthesis: &synthesis,
            config,
            clock: &SystemClock,
            ledger: &ledger,
            host_signer_keys_dir: Some(dir.path()),
            bundle_ctx: None,
            extension_ctx: Some(&extension_context),
            variant: Variant::Dev,
            emitter: Some(&emitter),
            audit_durability: crate::audit::durability::AuditDurability::Required,
            assurance: Some(&campaign),
        },
    )
    .expect("prepare a declared operator trial");
    let started = prepared
        .dispatch()
        .expect("admit + boot with a declared campaign");

    let plane = host_assurance_plane().expect("the plane this test installed");
    let binding = plane
        .binding_for(&started.vm_id.0)
        .expect("the boot path opened a session for this VM");
    // The binding renders the content address in the counterparty's
    // identifier grammar; it still names exactly this plan.
    assert_eq!(
        binding.plan_id.as_str(),
        started.admitted.plan_id().0.replace(':', "-")
    );
    assert_eq!(binding.runtime.backend.as_str(), "mock");
    // Its citations came from real emission on the boot path.
    assert!(!binding.audit_refs.is_empty());
    assert!(!binding.receipt_refs.is_empty());

    let mut refused_synthesis = synthesis.clone();
    refused_synthesis.vm_name = "vm-assurance-refused";
    refused_synthesis
        .audit_labels
        .remove("assurance.source_digest");
    let refusal = super::operator_trial::prepare(
        &backend,
        AdmitAndStartParams {
            synthesis: &refused_synthesis,
            config: mvm_core::vm_backend::VmStartConfig {
                name: "vm-assurance-refused".into(),
                ..baked_assurance_config(dir.path())
            },
            clock: &SystemClock,
            ledger: &InMemoryNonceLedger::new(),
            host_signer_keys_dir: Some(dir.path()),
            bundle_ctx: None,
            extension_ctx: Some(&ExtensionAdmissionContext::ambient(&verify)),
            variant: Variant::Dev,
            emitter: Some(&emitter),
            audit_durability: crate::audit::durability::AuditDurability::Required,
            assurance: Some(&campaign),
        },
    )
    .and_then(super::operator_trial::PreparedOperatorTrial::dispatch)
    .expect_err("an assurance launch without its admitted service must fail");
    assert!(
        refusal
            .to_string()
            .contains("does not bind the campaign source identity")
    );
    assert!(
        matches!(
            backend.status(&mvm_core::vm_backend::VmId(
                "vm-assurance-refused".to_string()
            )),
            Ok(mvm_core::vm_backend::VmStatus::Stopped)
        ),
        "a post-start assurance refusal must roll the VM back"
    );
}

/// The bound the backend spawns under comes off the signed plan, and only
/// off the signed plan. A caller-supplied one would be a bound chosen
/// outside the admission that just measured it against the host's ceiling.
#[test]
fn the_admitted_grant_reaches_the_launch_config_and_a_caller_supplied_one_does_not() {
    use mvm_core::vm_backend::VmStartConfig;
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let mut input = fixture_input("vm-grant-threaded");
    let grants = mvm_contract::grants::Grants {
        cpu: Some(mvm_contract::grants::CpuGrant::Share { millicores: 1500 }),
        ..Default::default()
    };
    input.grants = Some(grants);
    let admitted = admit_for_run(
        &input,
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::without_backend(Variant::Dev),
    )
    .expect("admit");

    let mut cfg = VmStartConfig {
        // A bound nobody admitted, planted by the caller.
        cpu_grant: Some(mvm_contract::grants::CpuGrant::Share { millicores: 64_000 }),
        ..VmStartConfig::default()
    };
    thread_cpu_grant(&mut cfg, &admitted);
    assert_eq!(
        cfg.cpu_grant,
        Some(mvm_contract::grants::CpuGrant::Share { millicores: 1500 }),
        "the launch must carry the admitted bound, not the caller's"
    );
}

/// An uncapped plan must clear a planted bound rather than leave it: a
/// launch config is not a place to smuggle a control past admission.
#[test]
fn an_ungranted_plan_clears_a_caller_supplied_bound() {
    use mvm_core::vm_backend::VmStartConfig;
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let admitted = admit_for_run(
        &fixture_input("vm-no-grant"),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::without_backend(Variant::Dev),
    )
    .expect("admit");

    let mut cfg = VmStartConfig {
        cpu_grant: Some(mvm_contract::grants::CpuGrant::Share { millicores: 64_000 }),
        ..VmStartConfig::default()
    };
    thread_cpu_grant(&mut cfg, &admitted);
    assert_eq!(cfg.cpu_grant, None);
}

/// Every admitted boot leaves a record of what actually bounded it. Before
/// this, `apply_grants` was reachable only from a launch path with no
/// production implementation, so a real boot recorded nothing at all — and
/// a bound nobody reports is indistinguishable from a bound nobody applied.
#[test]
fn an_admitted_boot_records_the_tier_that_bounded_it() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let ledger = InMemoryNonceLedger::new();
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "vm-tiers".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let started = admit_and_start(
        &backend,
        AdmitAndStartParams {
            synthesis: &fixture_input("vm-tiers"),
            config,
            clock: &SystemClock,
            ledger: &ledger,
            host_signer_keys_dir: Some(dir.path()),
            bundle_ctx: None,
            extension_ctx: None,
            variant: Variant::Dev,
            emitter: None,
            audit_durability: crate::audit::durability::AuditDurability::BestEffort,
            assurance: None,
        },
    )
    .expect("admit + boot");

    // The mock bounds nothing, and says so rather than claiming a tier it
    // has no mechanism for.
    assert_eq!(started.enforced_grants, EnforcedGrants::all_declared());
    assert!(!started.enforced_grants.cpu.is_enforced());
}

/// The budget gate every later admission measures against sums these
/// per-VM records; a boot that never wrote one was invisible to it. The
/// charge is the plan's configured memory — the same figure the balloon
/// may not exceed — and a plan that declared no CPU bound commits none.
#[test]
fn an_admitted_boot_records_its_charge_for_the_host_budget() {
    let (_env, home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let ledger = InMemoryNonceLedger::new();
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "vm-charge".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    admit_and_start(
        &backend,
        AdmitAndStartParams {
            synthesis: &fixture_input("vm-charge"),
            config,
            clock: &SystemClock,
            ledger: &ledger,
            host_signer_keys_dir: Some(dir.path()),
            bundle_ctx: None,
            extension_ctx: None,
            variant: Variant::Dev,
            emitter: None,
            audit_durability: crate::audit::durability::AuditDurability::BestEffort,
            assurance: None,
        },
    )
    .expect("admit + boot");

    let record =
        mvm_core::config::vm_state_dir_at(home.path(), "vm-charge").join("admitted-charge.json");
    let bytes = std::fs::read(&record).expect("the charge record is written");
    let charge: mvm_contract::grants::budget::MachineCharge =
        serde_json::from_slice(&bytes).expect("the charge record parses");
    assert_eq!(
        charge.memory_mib, 256,
        "the fixture plan grants 256 MiB: {charge:?}"
    );
    assert_eq!(
        charge.cpu_millicores, 0,
        "the fixture declares no CPU bound: {charge:?}"
    );
}

/// A boot whose charge cannot be recorded must not stay up: the host's
/// committed total would undercount by exactly the machine nobody can
/// see. The VM is stopped and the refusal lands on the chain at the
/// host-budget stage.
#[test]
fn a_boot_whose_charge_cannot_be_recorded_rolls_back() {
    let (_env, home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let audit = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let ledger = InMemoryNonceLedger::new();
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]),
        audit.path(),
    )
    .expect("emitter");
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "vm-charge-blocked".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };

    let admitted = admit_for_run(
        &fixture_input("vm-charge-blocked"),
        &SystemClock,
        &ledger,
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()),
    )
    .expect("reserve host capacity before the write failure");
    // Allow shared launch preparation to persist the plan, but block the
    // post-start charge record: that failure must still stop the VM.
    let record = mvm_core::config::vm_state_dir_at(home.path(), "vm-charge-blocked")
        .join("admitted-charge.json");
    std::fs::create_dir_all(&record).expect("charge record blocker");
    start_admitted(StartAdmittedParams {
        backend: &backend,
        admitted,
        config,
        emitter: Some(&emitter),
        assurance: None,
    })
    .expect_err("a boot whose charge cannot be recorded must not proceed");

    // The whole point: no workload is left running behind the failure.
    assert!(
        !matches!(
            backend.status(&mvm_core::vm_backend::VmId("vm-charge-blocked".into())),
            Ok(mvm_core::vm_backend::VmStatus::Running)
        ),
        "the VM whose charge could not be recorded is stopped"
    );
    let chain = std::fs::read_to_string(audit.path().join("local.jsonl")).expect("chain written");
    assert!(
        chain.contains("plan.failed") && chain.contains("host-budget"),
        "the refusal is on the chain, naming the host-budget stage: {chain}"
    );
}

/// The achieved tier reaches the chain-signed log, not just the return
/// value — an operator answering "was this run bounded?" from the audit
/// trail alone must not have to take the caller's word for it.
#[test]
fn an_admitted_boot_writes_the_achieved_tier_to_the_audit_chain() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let ledger = InMemoryNonceLedger::new();
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "vm-tier-audit".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let audit_dir = dir.path().join("audit");
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&seed),
        &audit_dir,
    )
    .expect("emitter");

    admit_and_start(
        &backend,
        AdmitAndStartParams {
            synthesis: &fixture_input("vm-tier-audit"),
            config,
            clock: &SystemClock,
            ledger: &ledger,
            host_signer_keys_dir: Some(dir.path()),
            bundle_ctx: None,
            extension_ctx: None,
            variant: Variant::Dev,
            emitter: Some(&emitter),
            audit_durability: crate::audit::durability::AuditDurability::BestEffort,
            assurance: None,
        },
    )
    .expect("admit + boot");

    let chain = std::fs::read_to_string(audit_dir.join("local.jsonl")).expect("chain written");
    assert!(
        chain.contains("plan.grants_enforced"),
        "the achieved tier must be on the chain: {chain}"
    );
    assert!(
        chain.contains("grants_cpu_tier"),
        "the CPU dimension must be named: {chain}"
    );
    // The spawn ceilings are written beside the CPU tier even when nothing
    // held them: the mock backend has no scope, so both say `declared` and
    // neither carries a number that could be read as a bound.
    assert!(
        chain.contains("grants_memory_tier") && chain.contains("grants_tasks_tier"),
        "the memory and task dimensions must be named: {chain}"
    );
    assert!(
        !chain.contains("grants_memory_max_bytes") && !chain.contains("grants_tasks_max"),
        "a declared ceiling must not carry a value: {chain}"
    );
}

#[cfg(unix)]
#[test]
fn cli_transient_defers_launch_narrative_without_readmitting() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().expect("test directory");
    let backend = mvm_runtime::AnyBackend::Mock(
        mvm_runtime::mock::MockBackend::new().with_failing_apply_grants(),
    );
    let config = VmStartConfig {
        name: "cli-transient-deferred".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("one admission");
    let vm_name = config.name.clone();
    let audit_dir = dir.path().join("audit");
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&[42; 32]),
        &audit_dir,
    )
    .expect("emitter");
    crate::audit::durability::record_admission(
        Some(&emitter),
        admitted.plan(),
        admitted.signer_id(),
        crate::audit::durability::AuditDurability::BestEffort,
    )
    .expect("admission record");
    let started = start_cli_transient(
        StartAdmittedParams {
            backend: &backend,
            admitted,
            config,
            emitter: Some(&emitter),
            assurance: None,
        },
        None,
        Vec::new(),
    )
    .expect("start without another admission");
    assert_eq!(started, VmId(vm_name.clone()));
    let chain = std::fs::read_to_string(audit_dir.join("local.jsonl")).expect("audit chain");
    assert_eq!(chain.matches("plan.admitted").count(), 1, "{chain}");
    assert!(!chain.contains("plan.launched"), "{chain}");
    assert!(!chain.contains("plan.grants_enforced"), "{chain}");
    assert!(
        !mvm_core::config::vm_state_dir(&vm_name)
            .join("admitted-charge.json")
            .exists(),
        "CLI cold start does not add a host-budget charge"
    );
    backend.stop(&started).expect("stop mock VM");
}

#[cfg(unix)]
#[test]
fn filesystem_fork_prepares_once_before_existing_dispatch() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let keys = tempfile::tempdir().expect("keys");
    let audit = tempfile::tempdir().expect("audit");
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let name = "fs-quick-preparation-order";
    let events = std::cell::RefCell::new(Vec::new());

    let prepared = prepare_filesystem_fork(
        VmStartConfig {
            name: name.into(),
            rootfs_path: "/store/materialized-child/rootfs.ext4".into(),
            ..Default::default()
        },
        backend.kind(),
        |_| {
            events.borrow_mut().push("attach");
            Ok(None)
        },
        |_, runtime| {
            assert!(runtime.is_none(), "fixture selected no release runtime");
            events.borrow_mut().push("admit");
            let admission =
                persistent_boundary_admission(name, &backend, keys.path(), audit.path());
            crate::audit::durability::record_admission(
                Some(&admission.emitter),
                admission.admitted.plan(),
                admission.admitted.signer_id(),
                crate::audit::durability::AuditDurability::BestEffort,
            )
            .expect("record filesystem fork admission");
            Ok(admission)
        },
    )
    .expect("prepare filesystem fork");
    assert_eq!(*events.borrow(), ["attach", "admit"]);
    assert!(
        backend.list().expect("mock list").is_empty(),
        "preparation cannot start the backend"
    );

    let (config, runtime, admission) = prepared.into_parts();
    events.borrow_mut().push("dispatch");
    let started = start_fs_quick_fork(
        StartAdmittedParams {
            backend: &backend,
            admitted: admission.admitted,
            config,
            emitter: Some(&admission.emitter),
            assurance: None,
        },
        runtime.as_deref(),
    )
    .expect("dispatch prepared filesystem fork");
    assert_eq!(*events.borrow(), ["attach", "admit", "dispatch"]);
    assert_eq!(
        backend.status(&started).expect("mock status"),
        mvm_core::vm_backend::VmStatus::Running
    );
    let chain =
        std::fs::read_to_string(audit.path().join("local.jsonl")).expect("fork audit chain");
    assert_eq!(chain.matches("plan.admitted").count(), 1, "{chain}");
    backend.stop(&started).expect("stop mock VM");
}

#[cfg(unix)]
#[test]
fn filesystem_fork_runtime_tamper_refuses_before_admission_or_start() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let runtime_dir = tempfile::tempdir().expect("runtime fixture");
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let runtime = mvm_build::guest_runtime::evidence::verified_release_runtime_fixture(
        runtime_dir.path(),
        mvm_core::arch::GuestArch::host(),
        mvm_runtime::runtime_evidence::MIN_GUEST_RPC_PROTOCOL_VERSION,
        mvm_runtime::runtime_evidence::GUEST_RPC_PROTOCOL_VERSION,
    );
    let release = std::sync::Arc::clone(&runtime.release);
    let admitted = std::cell::Cell::new(false);

    let error = match prepare_filesystem_fork(
        VmStartConfig {
            name: "fs-quick-runtime-tamper".into(),
            rootfs_path: "/store/materialized-child/rootfs.ext4".into(),
            ..Default::default()
        },
        backend.kind(),
        |config| {
            config.runtime_release_proof = Some(release.proof().clone());
            config.runtime_overlay_path = Some(runtime.overlay.display().to_string());
            config.runtime_overlay_verity_path = Some(runtime.overlay_verity.display().to_string());
            config.runtime_overlay_roothash = Some(runtime.overlay_roothash.clone());
            config.runtime_overlay_version = Some(release.proof().version.clone());
            config.initrd_path = Some(runtime.initramfs.display().to_string());
            std::fs::write(&runtime.overlay, b"tampered overlay").expect("tamper runtime");
            Ok(Some(std::sync::Arc::clone(&release)))
        },
        |_, _| -> anyhow::Result<()> {
            admitted.set(true);
            anyhow::bail!("admission must not run")
        },
    ) {
        Ok(_) => panic!("tampered runtime unexpectedly prepared"),
        Err(error) => error,
    };
    assert!(
        format!("{error:#}").contains("runtime artifact differs from signed assembly"),
        "{error:#}"
    );
    assert!(!admitted.get(), "tampering must refuse before admission");
    assert!(
        backend.list().expect("mock list").is_empty(),
        "tampering must refuse before backend start"
    );
}

#[cfg(unix)]
#[test]
fn a_placed_cli_transient_whose_scope_reads_back_no_cpuset_is_stopped() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().expect("test directory");
    // The mock reports every dimension declared, so its read-back holds no
    // cpuset: exactly what a scope that ignored `AllowedCPUs=` looks like.
    let backend = mvm_runtime::AnyBackend::Mock(mvm_runtime::mock::MockBackend::new());
    let config = VmStartConfig {
        name: "cli-transient-placed".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("one admission")
    .with_allowed_cpus_for_test(mvm_contract::protocol::cpu_set::CpuSet::parse("2-3").unwrap());
    let vm_name = config.name.clone();
    let error = start_cli_transient(
        StartAdmittedParams {
            backend: &backend,
            admitted,
            config,
            emitter: None,
            assurance: None,
        },
        None,
        Vec::new(),
    )
    .expect_err("a placement that did not hold refuses the start");
    assert!(
        format!("{error:#}").contains("reads back no cpuset"),
        "{error:#}"
    );
    assert_eq!(
        backend.status(&VmId(vm_name)).expect("status"),
        mvm_core::vm_backend::VmStatus::Stopped,
        "the started VM is rolled back"
    );
}

#[cfg(unix)]
#[test]
fn fs_quick_fork_spends_one_admission_without_immediate_acceptance() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().expect("test directory");
    let backend = mvm_runtime::AnyBackend::Mock(
        mvm_runtime::mock::MockBackend::new().with_failing_apply_grants(),
    );
    let config = VmStartConfig {
        name: "fs-quick-one-use".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("one admission");
    let vm_name = config.name.clone();
    let started = start_fs_quick_fork(
        StartAdmittedParams {
            backend: &backend,
            admitted,
            config,
            emitter: None,
            assurance: None,
        },
        None,
    )
    .expect("fork reaches mock without calling immediate grant acceptance");
    assert_eq!(started, VmId(vm_name.clone()));
    assert!(
        !mvm_core::config::vm_state_dir(&vm_name)
            .join("admitted-charge.json")
            .exists(),
        "fork does not introduce immediate host budget charging"
    );
    backend.stop(&started).expect("stop mock VM");
}

#[cfg(unix)]
#[test]
fn fs_quick_fork_refuses_unadmitted_share_before_backend_start() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().expect("test directory");
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let config = VmStartConfig {
        name: "fs-quick-refusal".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("one admission");
    let changed = VmStartConfig {
        volumes: vec![mvm_core::vm_backend::VmVolume {
            host: "/store/unadmitted-share".into(),
            guest: "/mnt/unadmitted".into(),
            size: String::new(),
            read_only: true,
            kind: mvm_core::vm_backend::VmVolumeKind::Disk,
            materialized_image: None,
            volume_label: None,
            encrypted: false,
            share_include: Vec::new(),
            share_exclude: Vec::new(),
        }],
        ..config
    };
    let error = start_fs_quick_fork(
        StartAdmittedParams {
            backend: &backend,
            admitted,
            config: changed,
            emitter: None,
            assurance: None,
        },
        None,
    )
    .expect_err("unadmitted share refuses before backend start");
    assert!(
        error.to_string().contains("admission gate refused"),
        "{error:#}"
    );
    assert!(
        backend.list().expect("mock list").is_empty(),
        "refused fork must not start the backend"
    );
}

#[cfg(unix)]
#[test]
fn cli_transient_gate_refusal_leaves_cli_failure_audit_to_the_caller() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().expect("test directory");
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let config = VmStartConfig {
        name: "cli-transient-refusal".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("one admission");
    let audit_dir = dir.path().join("audit");
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&[43; 32]),
        &audit_dir,
    )
    .expect("emitter");
    crate::audit::durability::record_admission(
        Some(&emitter),
        admitted.plan(),
        admitted.signer_id(),
        crate::audit::durability::AuditDurability::BestEffort,
    )
    .expect("admission record");
    let changed = VmStartConfig {
        volumes: vec![mvm_core::vm_backend::VmVolume {
            host: "/store/unadmitted-share".into(),
            guest: "/mnt/unadmitted".into(),
            size: String::new(),
            read_only: true,
            kind: mvm_core::vm_backend::VmVolumeKind::Disk,
            materialized_image: None,
            volume_label: None,
            encrypted: false,
            share_include: Vec::new(),
            share_exclude: Vec::new(),
        }],
        ..config
    };
    let error = start_cli_transient(
        StartAdmittedParams {
            backend: &backend,
            admitted,
            config: changed,
            emitter: Some(&emitter),
            assurance: None,
        },
        None,
        Vec::new(),
    )
    .expect_err("unadmitted share must refuse");
    assert!(error.is::<CliStartFailure>(), "{error:#}");
    let chain = std::fs::read_to_string(audit_dir.join("local.jsonl")).expect("audit chain");
    assert_eq!(chain.matches("plan.admitted").count(), 1, "{chain}");
    assert_eq!(chain.matches("plan.failed").count(), 0, "{chain}");
    assert!(!chain.contains("plan.launched"), "{chain}");
}

#[cfg(unix)]
#[test]
fn admitted_cli_cold_backends_refuse_unadmitted_shares_before_any_boot() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().expect("test directory");
    for selector in ["wasm", "web-linux", "apple-container", "qemu"] {
        let backend = mvm_runtime::AnyBackend::from_hypervisor(selector);
        let config = VmStartConfig {
            name: format!("cli-cold-{selector}"),
            rootfs_path: "/store/rootfs.ext4".into(),
            volumes: vec![mvm_core::vm_backend::VmVolume {
                host: "/store/unadmitted-share".into(),
                guest: "/mnt/unadmitted".into(),
                read_only: true,
                kind: mvm_core::vm_backend::VmVolumeKind::Disk,
                ..Default::default()
            }],
            ..Default::default()
        };
        let admitted = admit_for_run(
            &fixture_input(&config.name),
            &SystemClock,
            &InMemoryNonceLedger::new(),
            Some(dir.path()),
            None,
            RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
        )
        .expect("signed admission");
        let error = start_cli_transient(
            StartAdmittedParams {
                backend: &backend,
                admitted,
                config: config.clone(),
                emitter: None,
                assurance: None,
            },
            None,
            Vec::new(),
        )
        .expect_err("unadmitted share must refuse before backend dispatch");
        assert!(
            format!("{error:#}").contains("admitted-shares"),
            "{selector}: {error:#}"
        );
        assert!(
            !mvm_core::config::vm_state_dir(&config.name)
                .join("plan.json")
                .exists(),
            "{selector} must not reach bridge or backend start"
        );
    }
}

#[cfg(unix)]
#[test]
fn cli_transient_backend_start_refusal_leaves_cli_failure_audit_to_the_caller() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().expect("test directory");
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let config = VmStartConfig {
        name: "cli-transient-start-refusal".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let already_running = backend.start(&config).expect("mock occupied name");
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("one admission");
    let audit_dir = dir.path().join("audit");
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&[45; 32]),
        &audit_dir,
    )
    .expect("emitter");
    crate::audit::durability::record_admission(
        Some(&emitter),
        admitted.plan(),
        admitted.signer_id(),
        crate::audit::durability::AuditDurability::BestEffort,
    )
    .expect("admission record");
    let error = start_cli_transient(
        StartAdmittedParams {
            backend: &backend,
            admitted,
            config,
            emitter: Some(&emitter),
            assurance: None,
        },
        None,
        Vec::new(),
    )
    .expect_err("backend duplicate start must refuse");
    assert!(
        matches!(
            error.downcast_ref::<CliStartFailure>(),
            Some(CliStartFailure::Unrecorded(_))
        ),
        "{error:#}"
    );
    let chain = std::fs::read_to_string(audit_dir.join("local.jsonl")).expect("audit chain");
    assert_eq!(chain.matches("plan.admitted").count(), 1, "{chain}");
    assert_eq!(chain.matches("plan.failed").count(), 0, "{chain}");
    assert!(!chain.contains("plan.launched"), "{chain}");
    backend.stop(&already_running).expect("stop mock VM");
}

#[cfg(unix)]
#[test]
fn cli_transient_uncertain_rollback_never_records_completed_failure() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().expect("test directory");
    let backend =
        mvm_runtime::AnyBackend::Mock(mvm_runtime::mock::MockBackend::new().with_failing_stop());
    let config = VmStartConfig {
        name: "cli-transient-uncertain".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("one admission");
    let audit_dir = dir.path().join("audit");
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&[44; 32]),
        &audit_dir,
    )
    .expect("emitter");
    crate::audit::durability::record_admission(
        Some(&emitter),
        admitted.plan(),
        admitted.signer_id(),
        crate::audit::durability::AuditDurability::BestEffort,
    )
    .expect("admission record");
    let vm_id = backend.start(&config).expect("mock started");
    let error = cli_rollback_error(undo_cli_launch(UndoLaunch {
        backend: &backend,
        vm_id: &vm_id,
        admitted: &admitted,
        emitter: None,
        stage: "mailbox-process",
        reason: "mailbox could not be served",
        err: anyhow::anyhow!("mock mailbox refusal"),
    }));
    assert!(
        matches!(
            error.downcast_ref::<CliStartFailure>(),
            Some(CliStartFailure::UncertainStop(_))
        ),
        "{error:#}"
    );
    let chain = std::fs::read_to_string(audit_dir.join("local.jsonl")).expect("audit chain");
    assert_eq!(chain.matches("plan.admitted").count(), 1, "{chain}");
    assert!(!chain.contains("plan.failed"), "{chain}");
    assert!(!chain.contains("plan.launched"), "{chain}");
    assert!(
        matches!(
            backend.status(&VmId(config.name)),
            Ok(mvm_core::vm_backend::VmStatus::Running)
        ),
        "failed rollback retains the VM for custody"
    );
}

/// A backend that cannot apply the admitted grants to the VM it just
/// started must not leave that VM running, and must not leave a
/// `plan.grants_enforced` entry behind: the boot fails at the `grants`
/// stage and the chain says so.
#[test]
fn a_grant_that_cannot_be_applied_undoes_the_launch() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let mock = mvm_runtime::MockBackend::new().with_failing_apply_grants();
    let backend = mvm_runtime::AnyBackend::Mock(mock.clone());
    let ledger = InMemoryNonceLedger::new();
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "vm-grants-fail".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let audit_dir = dir.path().join("audit");
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&seed),
        &audit_dir,
    )
    .expect("emitter");

    let err = admit_and_start(
        &backend,
        AdmitAndStartParams {
            synthesis: &fixture_input("vm-grants-fail"),
            config,
            clock: &SystemClock,
            ledger: &ledger,
            host_signer_keys_dir: Some(dir.path()),
            bundle_ctx: None,
            extension_ctx: None,
            variant: Variant::Dev,
            emitter: Some(&emitter),
            audit_durability: crate::audit::durability::AuditDurability::BestEffort,
            assurance: None,
        },
    )
    .expect_err("a boot whose grants could not be applied must fail");

    assert!(
        format!("{err:#}").contains("applying the admitted plan's grants"),
        "{err:#}"
    );
    assert_eq!(mock.count(), 0, "the started VM must have been stopped");
    let chain = std::fs::read_to_string(audit_dir.join("local.jsonl")).expect("chain written");
    assert!(chain.contains("plan.failed"), "{chain}");
    assert!(
        chain.contains("\"grants\""),
        "the failing stage is named: {chain}"
    );
    assert!(
        !chain.contains("plan.grants_enforced"),
        "no enforcement may be recorded for grants that were never applied: {chain}"
    );
}

/// The end-to-end half of the tier question: `admit_and_start` holds the
/// backend object, so the grant gate must be measuring against *its* kind
/// and not against whatever the plan's profile says.
///
/// The fixture's plan is labelled `firecracker` while the backend booting
/// it is the mock. With a grant declared, that disagreement has to surface
/// — and, because the refusal precedes signing, no VM may exist afterwards.
#[test]
fn admit_and_start_measures_grants_against_the_backend_that_boots() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let ledger = InMemoryNonceLedger::new();
    let mut synthesis = fixture_input("vm-tier-mismatch");
    synthesis.grants = Some(cpu_share(1500));
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "vm-tier-mismatch".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };

    let err = admit_and_start(
        &backend,
        AdmitAndStartParams {
            synthesis: &synthesis,
            config,
            clock: &SystemClock,
            ledger: &ledger,
            host_signer_keys_dir: Some(dir.path()),
            bundle_ctx: None,
            extension_ctx: None,
            variant: Variant::Prod,
            emitter: None,
            audit_durability: crate::audit::durability::AuditDurability::BestEffort,
            assurance: None,
        },
    )
    .expect_err("the plan's profile and the booting backend disagree");
    let msg = err.to_string();
    assert!(msg.contains("firecracker") && msg.contains("mock"), "{msg}");
    assert_eq!(
        backend
            .status(&mvm_core::vm_backend::VmId("vm-tier-mismatch".into()))
            .expect("the mock reports a status for any name"),
        mvm_core::vm_backend::VmStatus::Stopped,
        "no VM may exist behind a refused admission"
    );
}

/// The point of `AuditDurability::Required`: a run that cannot record its
/// admission does not reach the backend at all.
///
/// Asserting the error is not enough — what matters is that no VM booted,
/// because the failure mode being closed is a workload that ran while
/// leaving no evidence it was ever admitted.
#[test]
fn a_required_admission_record_that_cannot_be_written_stops_the_boot() {
    use crate::audit::durability::AuditDurability;

    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let ledger = InMemoryNonceLedger::new();
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "vm-unauditable".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };

    // A chain whose tenant file cannot be written: a directory sits where
    // the JSONL belongs.
    let audit_dir = dir.path().join("audit");
    std::fs::create_dir_all(&audit_dir).unwrap();
    std::fs::create_dir(audit_dir.join("local.jsonl")).unwrap();
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&seed),
        &audit_dir,
    )
    .expect("the emitter opens; writing the tenant file is what fails");

    let err = admit_and_start(
        &backend,
        AdmitAndStartParams {
            synthesis: &fixture_input("vm-unauditable"),
            config,
            clock: &SystemClock,
            ledger: &ledger,
            host_signer_keys_dir: Some(dir.path()),
            bundle_ctx: None,
            extension_ctx: None,
            variant: Variant::Dev,
            emitter: Some(&emitter),
            audit_durability: AuditDurability::Required,
            assurance: None,
        },
    )
    .expect_err("an unauditable sealed run must not boot");
    assert!(
        format!("{err:#}").contains("cannot be proven"),
        "the refusal must explain itself: {err:#}"
    );

    assert!(
        backend.list().expect("mock list").is_empty(),
        "no VM may exist for a run whose admission could not be recorded"
    );
}

/// The same broken chain under the dev tier boots and warns.
#[test]
fn a_best_effort_admission_record_does_not_stop_the_boot() {
    use crate::audit::durability::AuditDurability;

    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let ledger = InMemoryNonceLedger::new();
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "vm-dev-unauditable".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };

    let audit_dir = dir.path().join("audit");
    std::fs::create_dir_all(&audit_dir).unwrap();
    std::fs::create_dir(audit_dir.join("local.jsonl")).unwrap();
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&seed),
        &audit_dir,
    )
    .expect("emitter");

    let started = admit_and_start(
        &backend,
        AdmitAndStartParams {
            synthesis: &fixture_input("vm-dev-unauditable"),
            config,
            clock: &SystemClock,
            ledger: &ledger,
            host_signer_keys_dir: Some(dir.path()),
            bundle_ctx: None,
            extension_ctx: None,
            variant: Variant::Dev,
            emitter: Some(&emitter),
            audit_durability: AuditDurability::BestEffort,
            assurance: None,
        },
    )
    .expect("a dev run is not blocked by a broken audit chain");
    assert_eq!(started.vm_id.0, "vm-dev-unauditable");
}

#[test]
fn no_endpoint_required_readiness_is_plan_and_epoch_bound() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let config = VmStartConfig {
        name: "journal-ready".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Prod, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("one admission");
    let audit_dir = dir.path().join("audit");
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        SigningKey::from_bytes(&[45; 32]),
        &audit_dir,
    )
    .unwrap();
    crate::audit::durability::record_admission(
        Some(&emitter),
        admitted.plan(),
        admitted.signer_id(),
        crate::audit::durability::AuditDurability::Required,
    )
    .unwrap();
    let expected_plan_id = admitted.plan_id().clone();
    let expected_epoch = admitted.plan().execution_epoch.to_string();
    start_admitted(StartAdmittedParams {
        backend: &backend,
        admitted,
        config,
        emitter: Some(&emitter),
        assurance: None,
    })
    .expect("boot after durable readiness append");
    let entries = crate::audit::audit_file::verify_audit_chain_entries(
        &audit_dir.join("local.jsonl"),
        &emitter.verifying_key(),
    )
    .unwrap();
    let ready: Vec<_> = entries
        .iter()
        .filter(|entry| entry.event == "audit.journal.ready")
        .collect();
    assert_eq!(ready.len(), 1, "{entries:?}");
    assert_eq!(ready[0].plan_id, expected_plan_id);
    assert_eq!(ready[0].labels["execution_epoch"], expected_epoch);
}

#[test]
fn no_endpoint_required_readiness_refuses_missing_or_failed_emitter_before_boot() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let config = VmStartConfig {
        name: "journal-refused".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    for missing in [true, false] {
        let admitted = admit_for_run(
            &fixture_input(&config.name),
            &SystemClock,
            &InMemoryNonceLedger::new(),
            Some(dir.path()),
            None,
            RunPosture::on_backend(Variant::Prod, backend.kind()).with_runtime(Some(&config)),
        )
        .expect("one admission");
        let audit_dir = dir.path().join("audit");
        let emitter = crate::audit::emitter::AuditEmitter::with_dir(
            SigningKey::from_bytes(&[45; 32]),
            &audit_dir,
        )
        .unwrap();
        if !missing {
            crate::audit::durability::record_admission(
                Some(&emitter),
                admitted.plan(),
                admitted.signer_id(),
                crate::audit::durability::AuditDurability::Required,
            )
            .expect("admission was durable before the journal became unavailable");
            std::fs::rename(
                audit_dir.join("local.jsonl"),
                audit_dir.join("prior-admission.jsonl"),
            )
            .unwrap();
            std::fs::create_dir_all(audit_dir.join("local.jsonl")).unwrap();
        }
        let err = start_admitted(StartAdmittedParams {
            backend: &backend,
            admitted,
            config: config.clone(),
            emitter: (!missing).then_some(&emitter),
            assurance: None,
        })
        .expect_err("required posture must refuse");
        assert!(format!("{err:#}").contains("journal"), "{err:#}");
        assert!(backend.list().unwrap().is_empty());
        if !missing {
            std::fs::remove_dir(audit_dir.join("local.jsonl")).unwrap();
        }
    }
}

#[test]
fn no_endpoint_readiness_refuses_an_open_audit_batch_before_boot() {
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let config = VmStartConfig {
        name: "journal-batch-open".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Prod, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("one admission");
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        SigningKey::from_bytes(&[45; 32]),
        &dir.path().join("audit"),
    )
    .unwrap();
    let error = emitter
        .batched(|| {
            start_admitted(StartAdmittedParams {
                backend: &backend,
                admitted,
                config,
                emitter: Some(&emitter),
                assurance: None,
            })
            .map(|_| ())
        })
        .expect_err("a deferred readiness write cannot authorize boot");
    assert!(
        format!("{error:#}").contains("nested atomic durability batches"),
        "{error:#}"
    );
    assert!(backend.list().unwrap().is_empty(), "no VM was dispatched");
}

#[test]
fn no_endpoint_warm_claim_refuses_failed_journal_before_fork() {
    let (_env, home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let config = VmStartConfig {
        name: "img".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Prod, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("one admission");
    let audit_dir = dir.path().join("audit");
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        SigningKey::from_bytes(&[45; 32]),
        &audit_dir,
    )
    .unwrap();
    crate::audit::durability::record_admission(
        Some(&emitter),
        admitted.plan(),
        admitted.signer_id(),
        crate::audit::durability::AuditDurability::Required,
    )
    .expect("admitted before the journal fails");
    std::fs::rename(
        audit_dir.join("local.jsonl"),
        audit_dir.join("prior-admission.jsonl"),
    )
    .unwrap();
    std::fs::create_dir_all(audit_dir.join("local.jsonl")).unwrap();
    let pool = mvm_runtime::standby_pool::SupervisorStandbyPool::at(home.path().join("pool"));
    let checkpoints = mvm_runtime::checkpoint::CheckpointStore::at(home.path().join("checkpoints"));
    let snapshots = mvm_fs::snapshot_store::FsSnapshotStore::new(home.path().join("snapshots"))
        .expect("snapshot store");
    let parent_checkpoint = mvm_core::checkpoint::CheckpointId::new("parent");
    let registry_path = home.path().join("names.json");
    let ctx = mvm_runtime::workload_runner::ClaimContext {
        pool: &pool,
        checkpoints: &checkpoints,
        snapshots: &snapshots,
        anchor: &NoAnchor,
        parent_checkpoint: &parent_checkpoint,
        registry_path: &registry_path,
        grant_issuer: None,
        preloaded_child_lifecycle: None,
    };
    let handle = mvm_core::vm_backend::StandbyHandle {
        id: "standby-preloaded".into(),
        template_id: None,
        control_socket: String::new(),
        pid: 0,
        kernel_sha256: String::new(),
        vcpus: 1,
        mem_mib: 128,
        binding_nonce: String::new(),
        spawned_unix_secs: 0,
        state: mvm_core::vm_backend::StandbyState::Idle,
        image_sha256: None,
        root_strategy: Default::default(),
        parent_checkpoint: Some(parent_checkpoint.to_string()),
        preloaded_child_vm_name: Some("vm-preloaded".into()),
        vsock_egress: false,
    };
    let err = claim_cli_transient(
        &backend,
        admitted,
        config,
        None,
        Some(&emitter),
        &ctx,
        &handle,
    )
    .err()
    .expect("journal failure must refuse warm fork");
    assert!(
        format!("{err:#}").contains("journal readiness append"),
        "{err:#}"
    );
    assert!(backend.list().unwrap().is_empty(), "no warm child booted");
}

#[test]
fn admit_and_start_refuses_unadmitted_volume_before_boot() {
    use mvm_core::vm_backend::{VmVolume, VmVolumeKind};
    let (_env, _home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let ledger = InMemoryNonceLedger::new();
    // The synthesized plan admits no shares, but the launch config carries a
    // volume — claim 1 must refuse before the backend ever starts.
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "vm-badvol".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        volumes: vec![VmVolume {
            host: "/etc".into(),
            guest: "/data".into(),
            read_only: true,
            kind: VmVolumeKind::Disk,
            materialized_image: Some("/state/mount.ext4".to_string()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = admit_and_start(
        &backend,
        AdmitAndStartParams {
            synthesis: &fixture_input("vm-badvol"),
            config,
            clock: &SystemClock,
            ledger: &ledger,
            host_signer_keys_dir: Some(dir.path()),
            bundle_ctx: None,
            extension_ctx: None,
            variant: Variant::Dev,
            emitter: None,
            audit_durability: crate::audit::durability::AuditDurability::BestEffort,
            assurance: None,
        },
    )
    .expect_err("unadmitted volume must refuse");
    assert!(
        err.chain()
            .any(|e| e.to_string().contains("not named in the signed")),
        "expected admitted-shares refusal; got: {err:#}"
    );
    // Crucially: no VM was started (the gate fired before backend.start).
    assert!(matches!(
        backend.status(&VmId("vm-badvol".into())),
        Ok(mvm_core::vm_backend::VmStatus::Stopped)
    ));
}

#[test]
fn admit_and_start_refuses_a_grant_over_the_host_ceiling_and_boots_nothing() {
    let (_env, _home) = host_with_ceiling(mvm_contract::grants::ceiling::GrantCeiling {
        max_cpu_millicores: Some(2000),
        ..Default::default()
    });
    let dir = tempfile::tempdir().unwrap();
    let backend = mvm_runtime::AnyBackend::from_hypervisor("mock");
    let ledger = InMemoryNonceLedger::new();
    let mut synthesis = fixture_input("vm-denied");
    synthesis.grants = Some(cpu_share(64_000));
    let config = mvm_core::vm_backend::VmStartConfig {
        name: "vm-denied".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let err = admit_and_start(
        &backend,
        AdmitAndStartParams {
            synthesis: &synthesis,
            config,
            clock: &SystemClock,
            ledger: &ledger,
            host_signer_keys_dir: Some(dir.path()),
            bundle_ctx: None,
            extension_ctx: None,
            variant: Variant::Dev,
            emitter: None,
            audit_durability: crate::audit::durability::AuditDurability::BestEffort,
            assurance: None,
        },
    )
    .expect_err("a grant over the host ceiling must be refused at admission");
    assert!(
        err.chain().any(|e| e.to_string().contains("ceiling")),
        "expected a ceiling refusal; got: {err:#}"
    );
    assert!(matches!(
        backend.status(&VmId("vm-denied".into())),
        Ok(mvm_core::vm_backend::VmStatus::Stopped)
    ));
    assert!(
        !dir.path()
            .join(crate::audit::host_keypair::SECRET_FILENAME)
            .exists(),
        "a refused launch must not be signed"
    );
}

enum Containment {
    Quarantine,
    Replace,
    /// The tenant's first topology is admitted after the plan, unbound.
    TopologyAdmitted,
}

/// Admit a launch, commit `change` to the ledger, then start it: the order a
/// quarantine racing the launch would produce.
fn start_after_containment(
    name: &str,
    change: Containment,
    cli_transient: bool,
) -> (
    anyhow::Result<String>,
    mvm_runtime::mock::MockBackend,
    String,
) {
    start_after_containment_on(
        name,
        change,
        cli_transient,
        mvm_runtime::mock::MockBackend::new(),
    )
}

fn start_after_containment_on(
    name: &str,
    change: Containment,
    cli_transient: bool,
    mock: mvm_runtime::mock::MockBackend,
) -> (
    anyhow::Result<String>,
    mvm_runtime::mock::MockBackend,
    String,
) {
    use mvm_core::host_interface::workload::WorkloadChange;
    let (_env, home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().expect("test directory");
    let backend = mvm_runtime::AnyBackend::Mock(mock.clone());
    let config = VmStartConfig {
        name: name.into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("admitted before the containment");
    let workload = admitted.plan().workload.0.clone();
    let epoch =
        mvm_contract::protocol::mailbox::ExecutionEpoch::new(admitted.plan().execution_epoch)
            .unwrap();
    let ledger_change = match change {
        Containment::Quarantine => Some(WorkloadChange::Quarantine {
            workload: workload.clone(),
        }),
        Containment::Replace => Some(WorkloadChange::Replace {
            workload: workload.clone(),
            from_epoch: epoch,
        }),
        Containment::TopologyAdmitted => {
            crate::seal_gate::test_support::admit(&crate::seal_gate::test_support::topology_for(
                admitted.plan(),
                1,
                Default::default(),
            ))
            .expect("the tenant's first topology is admitted");
            None
        }
    };
    if let Some(ledger_change) = ledger_change {
        crate::policy_generation::workload_store::OwnedWorkloadStore::open(home.path())
            .expect("workload store")
            .commit(&ledger_change)
            .expect("containment commit");
    }
    let audit_dir = dir.path().join("audit");
    let emitter = crate::audit::emitter::AuditEmitter::with_dir(
        ed25519_dalek::SigningKey::from_bytes(&[43; 32]),
        &audit_dir,
    )
    .expect("emitter");
    let params = StartAdmittedParams {
        backend: &backend,
        admitted,
        config,
        emitter: Some(&emitter),
        assurance: None,
    };
    let result = if cli_transient {
        start_cli_transient(params, None, Vec::new()).map(|id| id.0)
    } else {
        start_admitted(params).map(|started| started.vm_id.0)
    };
    let chain = std::fs::read_to_string(audit_dir.join("local.jsonl")).unwrap_or_default();
    (result, mock, chain)
}

#[cfg(unix)]
#[test]
fn a_launch_contained_after_admission_is_stopped_and_audited() {
    for (name, change) in [
        ("contained-quarantine", Containment::Quarantine),
        ("contained-replace", Containment::Replace),
    ] {
        let (result, mock, chain) = start_after_containment(name, change, false);
        let error = result.expect_err("a contained launch must not succeed");
        assert!(
            format!("{error:#}").contains("no longer admits"),
            "{error:#}"
        );
        assert_eq!(mock.count(), 0, "the started VM was stopped");
        assert!(chain.contains("plan.failed"), "{chain}");
        assert!(chain.contains("workload-contained"), "{chain}");
        assert!(!chain.contains("plan.launched"), "{chain}");
        // The chain gets the fixed reason, never the error chain.
        assert!(!chain.contains("no longer admits"), "{chain}");
    }
}

/// A launch admitted unbound, whose tenant's first topology is admitted
/// before the post-start recheck, is stopped and audited: either that
/// admission's probe sees the machine or this recheck sees the record.
#[cfg(unix)]
#[test]
fn a_launch_overtaken_by_a_first_topology_admission_is_stopped_and_audited() {
    for cli_transient in [false, true] {
        let name = format!("overtaken-{cli_transient}");
        let (result, mock, chain) =
            start_after_containment(&name, Containment::TopologyAdmitted, cli_transient);
        let error = result.expect_err("an unbound launch under a topology must not succeed");
        assert!(
            format!("{error:#}").contains("topologies admitted on this host no longer admit"),
            "{error:#}"
        );
        assert_eq!(mock.count(), 0, "the started VM was stopped");
        assert!(!chain.contains("plan.launched"), "{chain}");
        // The CLI transient's caller records its own failure, and what it
        // records is the fixed reason its context carries.
        if cli_transient {
            assert!(
                matches!(
                    error.downcast_ref::<CliStartFailure>(),
                    Some(CliStartFailure::Unrecorded(_))
                ),
                "{error:#}"
            );
            assert_eq!(
                super::containment_recheck::audited_reason(&error),
                super::containment_recheck::CONTAINMENT_REASON
            );
        } else {
            assert!(chain.contains("plan.failed"), "{chain}");
            // The chain gets the fixed reason, never the error chain.
            assert!(!chain.contains("no longer admit"), "{chain}");
        }
    }
}

/// A contained launch whose stop also fails: custody is uncertain, the
/// operator gets the whole chain, and every audit gets only the fixed reason.
#[cfg(unix)]
#[test]
fn a_contained_launch_whose_stop_fails_audits_only_the_fixed_reason() {
    for cli_transient in [false, true] {
        let name = format!("contained-stop-fails-{cli_transient}");
        let (result, _mock, chain) = start_after_containment_on(
            &name,
            Containment::TopologyAdmitted,
            cli_transient,
            mvm_runtime::mock::MockBackend::new().with_failing_stop(),
        );
        let error = result.expect_err("a contained launch must not succeed");
        let shown = format!("{error:#}");
        assert!(shown.contains("forced stop failure"), "{shown}");
        assert!(shown.contains("no longer admit"), "{shown}");
        let audited = super::containment_recheck::audited_reason(&error);
        assert_eq!(audited, super::containment_recheck::CONTAINMENT_REASON);
        if cli_transient {
            assert!(
                matches!(
                    error.downcast_ref::<CliStartFailure>(),
                    Some(CliStartFailure::UncertainStop(_))
                ),
                "{shown}"
            );
        }
        assert!(!chain.contains("forced stop failure"), "{chain}");
        assert!(!chain.contains("no longer admit"), "{chain}");
    }
}

/// A restored fork the recheck refuses, whose stop fails: custody stays
/// uncertain and the audited reason is the fixed one, through the fork's own
/// failure type.
#[cfg(unix)]
#[test]
fn a_contained_fork_whose_stop_fails_audits_only_the_fixed_reason() {
    use mvm_core::host_interface::workload::WorkloadChange;
    let (_env, home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().expect("test directory");
    let backend = mvm_runtime::AnyBackend::Mock(mvm_runtime::mock::MockBackend::new());
    let config = VmStartConfig {
        name: "fork-contained".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("admitted before the containment");
    crate::policy_generation::workload_store::OwnedWorkloadStore::open(home.path())
        .expect("workload store")
        .commit(&WorkloadChange::Quarantine {
            workload: admitted.plan().workload.0.clone(),
        })
        .expect("containment commit");
    let error =
        super::containment_recheck::recheck_live_fork(&admitted, &|| Ok(()), "fork-child", &|_| {
            anyhow::bail!("stopping /secret/fork-child failed")
        })
        .expect_err("a contained fork must not survive");
    assert!(
        error
            .downcast_ref::<mvm_runtime::checkpoint::ForkStopUncertain>()
            .is_some(),
        "{error:#}"
    );
    assert!(format!("{error:#}").contains("/secret/fork-child"));
    assert_eq!(
        super::containment_recheck::audited_reason(&error),
        super::containment_recheck::CONTAINMENT_REASON
    );
}

#[cfg(unix)]
#[test]
fn a_cli_transient_contained_after_admission_is_stopped() {
    for (name, change) in [
        ("cli-contained-quarantine", Containment::Quarantine),
        ("cli-contained-replace", Containment::Replace),
    ] {
        let (result, mock, chain) = start_after_containment(name, change, true);
        let error = result.expect_err("a contained launch must not succeed");
        // Its caller records the failure, with the fixed reason it carries.
        assert_eq!(
            super::containment_recheck::audited_reason(&error),
            super::containment_recheck::CONTAINMENT_REASON
        );
        assert_eq!(mock.count(), 0, "the started VM was stopped");
        assert!(!chain.contains("plan.launched"), "{chain}");
    }
}

/// A launch placed on host cores (every Firecracker launch while a topology
/// holds a core) never claims a warm standby, preloaded child included: the
/// standby's scope was created unconfined. The claim is refused before
/// anything starts, and the launch boots cold on its granted cores instead.
#[cfg(unix)]
#[test]
fn a_placed_launch_never_claims_a_warm_standby() {
    let (_env, home) = host_with_ceiling(Default::default());
    let dir = tempfile::tempdir().expect("test directory");
    let mock = mvm_runtime::mock::MockBackend::new().with_standby();
    let backend = mvm_runtime::AnyBackend::Mock(mock.clone());
    let config = VmStartConfig {
        name: "placed-claim".into(),
        rootfs_path: "/store/rootfs.ext4".into(),
        ..Default::default()
    };
    let admitted = admit_for_run(
        &fixture_input(&config.name),
        &SystemClock,
        &InMemoryNonceLedger::new(),
        Some(dir.path()),
        None,
        RunPosture::on_backend(Variant::Dev, backend.kind()).with_runtime(Some(&config)),
    )
    .expect("one admission")
    .with_allowed_cpus_for_test(mvm_contract::protocol::cpu_set::CpuSet::parse("4-7").unwrap());
    let pool = mvm_runtime::standby_pool::SupervisorStandbyPool::at(home.path().join("pool"));
    let checkpoints = mvm_runtime::checkpoint::CheckpointStore::at(home.path().join("checkpoints"));
    let snapshots = mvm_fs::snapshot_store::FsSnapshotStore::new(home.path().join("snapshots"))
        .expect("snapshot store");
    let parent_checkpoint = mvm_core::checkpoint::CheckpointId::new("parent");
    let registry_path = home.path().join("names.json");
    let ctx = mvm_runtime::workload_runner::ClaimContext {
        pool: &pool,
        checkpoints: &checkpoints,
        snapshots: &snapshots,
        anchor: &NoAnchor,
        parent_checkpoint: &parent_checkpoint,
        registry_path: &registry_path,
        grant_issuer: None,
        preloaded_child_lifecycle: None,
    };
    let handle = mvm_core::vm_backend::StandbyHandle {
        id: "standby-preloaded".into(),
        template_id: None,
        control_socket: String::new(),
        pid: 0,
        kernel_sha256: String::new(),
        vcpus: 1,
        mem_mib: 128,
        binding_nonce: String::new(),
        spawned_unix_secs: 0,
        state: mvm_core::vm_backend::StandbyState::Idle,
        image_sha256: None,
        root_strategy: Default::default(),
        parent_checkpoint: Some(parent_checkpoint.to_string()),
        preloaded_child_vm_name: Some("vm-preloaded".into()),
        vsock_egress: false,
    };
    let Err(error) = claim_cli_transient(&backend, admitted, config, None, None, &ctx, &handle)
    else {
        panic!("a placed launch claimed a warm standby");
    };
    assert!(
        format!("{error:#}").contains("cannot claim a warm standby"),
        "{error:#}"
    );
    assert_eq!(mock.count(), 0, "nothing was started or resumed");
}

//! `RunExtension` through the production dispatcher: the admitted identity
//! runs its fixed program, and anything else is refused before a process
//! exists.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;

use mvm_agentd::entrypoint::ValidatedEntrypoint;
use mvm_agentd::extension::{ExtensionCancellationState, ValidatedExtension};
use mvm_agentd::vsock::{
    EntrypointEvent, ExtensionConfig, ExtensionDispatch, GuestRequest, GuestResponse,
    RunEntrypointError,
};
use mvm_contract::assurance::{AssuranceId, Sha256Digest};
use mvm_contract::protocol::extension_pack::{
    ExtensionBudgets, ExtensionId, ExtensionPlacement, ExtensionPlanBinding, ExtensionVersion,
};
use mvm_core::security::AgentProfile;

use crate::globals::VALIDATED_EXTENSIONS;
use crate::state::ActivationState;
use crate::tests::{DispatchFixture, dispatch_effects};

fn id(value: &str) -> AssuranceId {
    AssuranceId::parse(value).expect("fixture id")
}

fn extension(program: &Path) -> ValidatedExtension {
    ValidatedExtension {
        config: ExtensionConfig {
            binding: ExtensionPlanBinding {
                extension_id: ExtensionId::parse("org.example.extension").expect("extension id"),
                version: ExtensionVersion::parse("1.0.0").expect("version"),
                pack_digest: [1; 32],
                contract_digest: [2; 32],
                placement: ExtensionPlacement::GuestWorkload,
                artifact: "extension.ext4".to_string(),
                entrypoint: "bin/extension".to_string(),
                capabilities: Vec::new(),
                budgets: ExtensionBudgets {
                    cpu_millis: 5_000,
                    memory_bytes: 512 * 1024 * 1024,
                    duration_ms: 10_000,
                    max_steps: 1,
                    max_concurrency: 1,
                    max_payload_bytes: 16,
                    max_output_bytes: 1024,
                    max_artifact_bytes: 1024,
                },
            },
            plan_id: id("plan-admitted"),
            mountpoint: "/unused".to_string(),
            device: "/dev/vde".to_string(),
        },
        entrypoint: ValidatedEntrypoint {
            resolved: program.to_path_buf(),
            file: std::fs::File::open(program).expect("open program"),
            use_resolved_path: true,
        },
        call_lock: Mutex::new(()),
        cancellation: ExtensionCancellationState::default(),
    }
}

fn admitted_dispatch() -> ExtensionDispatch {
    ExtensionDispatch {
        extension_id: ExtensionId::parse("org.example.extension").expect("extension id"),
        pack_digest: [1; 32],
        contract_digest: [2; 32],
        request_id: id("request-1"),
        session_id: id("session-1"),
        campaign_id: id("campaign-1"),
        trial_id: id("trial-1"),
        plan_id: id("plan-admitted"),
        idempotency_key: id("trial-1"),
        grant_digest: Sha256Digest::parse(format!("sha256:{}", "a".repeat(64))).expect("digest"),
        nonce: id("nonce-1"),
        input: b"hello".to_vec(),
    }
}

/// A sealed, activated agent serving one request.
fn sealed_agent(dispatch: ExtensionDispatch) -> (DispatchFixture, GuestResponse) {
    let mut agent = DispatchFixture::start(AgentProfile::SealedProd, dispatch_effects());
    agent.boot.set_activation(ActivationState::Activated);
    let first = agent.call(&GuestRequest::RunExtension { dispatch });
    (agent, first)
}

#[test]
fn run_extension_runs_the_admitted_program_and_refuses_every_other_identity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("ran");
    let program = dir.path().join("extension");
    std::fs::write(
        &program,
        format!("#!/bin/sh\necho ran >> '{}'\nexec cat\n", marker.display()),
    )
    .expect("write program");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o555))
        .expect("program mode");
    VALIDATED_EXTENSIONS
        .set(Ok(vec![extension(&program)]))
        .expect("no other test activates extensions");

    let (mut agent, first) = sealed_agent(admitted_dispatch());
    assert!(
        matches!(
            &first,
            GuestResponse::EntrypointEvent(EntrypointEvent::Stdout { chunk }) if chunk == b"hello"
        ),
        "{first:?}"
    );
    let last: GuestResponse = agent.session.read(&mut agent.stream).expect("terminal");
    assert!(
        matches!(
            last,
            GuestResponse::EntrypointEvent(EntrypointEvent::Exit { code: 0 })
        ),
        "{last:?}"
    );
    agent.finish();

    let invalid = RunEntrypointError::EntrypointInvalid;
    let not_admitted = "extension identity was not admitted";
    for (dispatch, expected_kind, expected_message) in [
        (
            ExtensionDispatch {
                extension_id: ExtensionId::parse("org.example.other").expect("extension id"),
                ..admitted_dispatch()
            },
            invalid,
            not_admitted,
        ),
        (
            ExtensionDispatch {
                pack_digest: [9; 32],
                ..admitted_dispatch()
            },
            invalid,
            not_admitted,
        ),
        (
            ExtensionDispatch {
                contract_digest: [9; 32],
                ..admitted_dispatch()
            },
            invalid,
            not_admitted,
        ),
        (
            ExtensionDispatch {
                plan_id: id("plan-other"),
                ..admitted_dispatch()
            },
            invalid,
            "extension plan identity mismatch",
        ),
        (
            ExtensionDispatch {
                input: vec![0; 17],
                ..admitted_dispatch()
            },
            RunEntrypointError::InternalError,
            "extension input exceeds its admitted budget",
        ),
    ] {
        let (agent, response) = sealed_agent(dispatch);
        assert!(
            matches!(
                &response,
                GuestResponse::EntrypointEvent(EntrypointEvent::Error { kind, message })
                    if *kind == expected_kind && message == expected_message
            ),
            "{expected_message}: {response:?}"
        );
        agent.finish();
    }

    assert_eq!(
        std::fs::read_to_string(&marker).expect("marker"),
        "ran\n",
        "only the admitted dispatch may create a process"
    );
}

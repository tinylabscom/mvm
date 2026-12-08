use super::*;
use crate::audit::emitter::{AuditEmitter, audit_path_for_tenant};
use crate::audit::signer::for_plan;
use crate::audit::test_fixtures::AuditDir;
use ed25519_dalek::SigningKey;
use mvm_core::plan::ExecutionPlan;
use mvm_core::plan::test_support::PlanFixture;

const TENANT: &str = "local";

pub(super) fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub(super) fn plan(id: &str) -> ExecutionPlan {
    PlanFixture::new().tenant(TENANT).plan_id(id).build()
}

pub(super) fn request(plan_id: &str, reason: SealReason) -> SealRequest<'_> {
    SealRequest {
        plan_id,
        reason,
        image_sha256: None,
        kernel_sha256: None,
        compute_environment: None,
    }
}

pub(super) struct Chain {
    pub(super) emitter: AuditEmitter,
    key: SigningKey,
    dir: AuditDir,
}

impl Chain {
    pub(super) fn new() -> Self {
        let dir = AuditDir::new();
        let key = key(7);
        let emitter = AuditEmitter::with_dir(key.clone(), dir.path()).expect("emitter");
        Self { dir, emitter, key }
    }

    pub(super) fn vk(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// Admit, launch and exit one run, then seal it.
    pub(super) fn run_and_seal(&self, plan: &ExecutionPlan, exit_code: i32) -> SessionSeal {
        self.emitter.emit_admitted(plan, "host:test").unwrap();
        self.emitter.emit_launched(plan, "mock").unwrap();
        self.emitter.emit_exited(plan, exit_code, "mock").unwrap();
        self.emitter
            .seal_session(plan, SealReason::Exited)
            .expect("seal")
    }

    /// Append a seal entry exactly as the host would sign it, but carrying
    /// whatever `seal` says.
    pub(super) fn append_seal(&self, plan: &ExecutionPlan, labels: Vec<(String, String)>) {
        self.emitter
            .emit_entry_for_evidence(
                &for_plan(plan, SESSION_SEALED_EVENT, labels),
                crate::audit::evidence::EvidenceReceipt::Omitted,
            )
            .unwrap();
    }

    pub(super) fn path(&self) -> std::path::PathBuf {
        audit_path_for_tenant(self.dir.path(), TENANT)
    }

    pub(super) fn lines(&self) -> Vec<String> {
        std::fs::read_to_string(self.path())
            .unwrap()
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }

    pub(super) fn write_lines(&self, lines: &[String]) {
        let mut body = lines.join("\n");
        body.push('\n');
        std::fs::write(self.path(), body).unwrap();
    }

    pub(super) fn verify(&self, plan_id: &str) -> SessionVerification {
        verify_session(self.dir.path(), TENANT, plan_id, &self.vk())
    }

    pub(super) fn line_index(&self, plan_id: &str, event: &str) -> usize {
        self.lines()
            .iter()
            .position(|line| {
                let env: SignedEnvelope = serde_json::from_str(line).unwrap();
                env.entry.plan_id == plan_id && env.entry.event == event
            })
            .expect("event present")
    }
}

#[test]
fn a_sealed_session_verifies_and_the_seal_describes_it() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    let seal = chain.run_and_seal(&p, 0);

    assert_eq!(seal.reason, SealReason::Exited);
    assert_eq!(seal.exit_code.as_deref(), Some("0"));
    assert!(
        seal.event_count >= 3,
        "admitted, launched and exited at least"
    );
    assert_eq!(seal.prev_seal, GENESIS_SEAL);
    assert_eq!(seal.image_sha256.as_deref(), Some(p.image.sha256.as_str()));
    assert_eq!(seal.kernel_sha256, None);

    let report = chain.verify(&p.plan_id.0);
    assert_eq!(report.verdict, Verdict::Verified, "{report:?}");
    assert_eq!(report.event_count, seal.event_count);
    assert_eq!(report.seals.len(), 1);
    assert_eq!(report.seals[0].seal, seal);
    assert_eq!(report.late_entries, 0);
}

#[test]
fn a_pinned_kernel_is_bound_to_signed_admission_and_the_seal() {
    let chain = Chain::new();
    let mut p = plan("sha256:kernel-bound");
    p.environment = Some(mvm_core::plan::EnvironmentRef {
        kernel_sha256: "b".repeat(64),
    });
    let seal = chain.run_and_seal(&p, 0);
    assert_eq!(seal.kernel_sha256.as_deref(), Some("b".repeat(64).as_str()));
    assert_eq!(chain.verify(&p.plan_id.0).verdict, Verdict::Verified);

    let admitted: SignedEnvelope = serde_json::from_str(&chain.lines()[0]).unwrap();
    assert_eq!(
        admitted.entry.labels.get("kernel_sha256"),
        seal.kernel_sha256.as_ref()
    );
}

#[test]
fn a_signed_seal_with_false_image_or_kernel_identity_is_refused() {
    for field in ["image", "kernel", "missing_kernel", "compute_environment"] {
        let chain = Chain::new();
        let mut p = plan(&format!("sha256:false-{field}"));
        p.environment = Some(mvm_core::plan::EnvironmentRef {
            kernel_sha256: "b".repeat(64),
        });
        chain.emitter.emit_admitted(&p, "host:test").unwrap();
        chain.emitter.emit_exited(&p, 0, "mock").unwrap();
        let mut claim = request(&p.plan_id.0, SealReason::Exited);
        claim.image_sha256 = Some(p.image.sha256.clone());
        claim.kernel_sha256 = Some("b".repeat(64));
        let mut seal = compute_seal(&chain.lines(), &claim).unwrap();
        if field == "image" {
            seal.image_sha256 = Some("c".repeat(64));
        } else if field == "kernel" {
            seal.kernel_sha256 = Some("c".repeat(64));
        } else if field == "missing_kernel" {
            seal.kernel_sha256 = None;
        } else {
            seal.compute_environment = Some("c".repeat(64));
        }
        chain.append_seal(&p, seal.to_labels());
        assert_eq!(
            chain.verify(&p.plan_id.0).reason,
            Some(MismatchReason::EnvironmentMismatch),
            "{field}"
        );
    }
}

#[test]
fn plan_audit_labels_cannot_spoof_the_admitted_kernel() {
    let chain = Chain::new();
    let p = PlanFixture::new()
        .tenant(TENANT)
        .plan_id("sha256:spoofed-kernel")
        .audit_labels(BTreeMap::from([(
            "kernel_sha256".to_string(),
            "c".repeat(64),
        )]))
        .build();
    let seal = chain.run_and_seal(&p, 0);
    let admitted: SignedEnvelope = serde_json::from_str(&chain.lines()[0]).unwrap();
    assert_eq!(
        admitted
            .entry
            .labels
            .get("kernel_sha256")
            .map(String::as_str),
        Some("")
    );
    assert_eq!(seal.kernel_sha256, None);
    assert_eq!(chain.verify(&p.plan_id.0).verdict, Verdict::Verified);
}

#[test]
fn conflicting_signed_admissions_for_one_session_are_refused() {
    let chain = Chain::new();
    let p = plan("sha256:conflicting-admission");
    chain.emitter.emit_admitted(&p, "host:test").unwrap();
    let mut conflicting = p.clone();
    conflicting.image.sha256 = "d".repeat(64);
    chain
        .emitter
        .emit_admitted(&conflicting, "host:test")
        .unwrap();
    chain.emitter.emit_exited(&p, 0, "mock").unwrap();
    let seal = chain.emitter.seal_session(&p, SealReason::Exited).unwrap();
    assert_eq!(seal.image_sha256.as_deref(), Some(p.image.sha256.as_str()));
    assert_eq!(
        chain.verify(&p.plan_id.0).reason,
        Some(MismatchReason::EnvironmentMismatch)
    );
}

#[test]
fn an_identity_bearing_seal_without_admission_is_refused() {
    let chain = Chain::new();
    let p = plan("sha256:no-admission");
    chain.emitter.emit_exited(&p, 0, "mock").unwrap();
    let mut claim = request(&p.plan_id.0, SealReason::Exited);
    claim.image_sha256 = Some(p.image.sha256.clone());
    let seal = compute_seal(&chain.lines(), &claim).unwrap();
    chain.append_seal(&p, seal.to_labels());
    assert_eq!(
        chain.verify(&p.plan_id.0).reason,
        Some(MismatchReason::EnvironmentMismatch)
    );
}

#[test]
fn a_session_seal_commits_the_ordered_checkpoint_roots() {
    let chain = Chain::new();
    let p = plan("sha256:snapshot1");
    let first = format!("sha256:{}", "a".repeat(64));
    let second = format!("sha256:{}", "b".repeat(64));
    chain.emitter.emit_admitted(&p, "host:test").unwrap();
    chain
        .emitter
        .emit_checkpoint_created(&p, "step-1", "vm_full", &first, "worker")
        .unwrap();
    chain
        .emitter
        .emit_checkpoint_created(&p, "step-2", "vm_full", &second, "worker")
        .unwrap();
    chain.emitter.emit_exited(&p, 0, "mock").unwrap();

    let seal = chain.emitter.seal_session(&p, SealReason::Exited).unwrap();
    assert_eq!(
        seal.snapshot_root,
        Some(hex(&merkle_root(&[first.as_str(), second.as_str()])))
    );
    assert_eq!(chain.verify(&p.plan_id.0).verdict, Verdict::Verified);
}

#[test]
fn a_signed_seal_with_the_wrong_checkpoint_root_is_refused() {
    let chain = Chain::new();
    let p = plan("sha256:snapshot-mismatch");
    let digest = format!("sha256:{}", "a".repeat(64));
    chain.emitter.emit_admitted(&p, "host:test").unwrap();
    chain
        .emitter
        .emit_checkpoint_created(&p, "step-1", "vm_full", &digest, "worker")
        .unwrap();
    chain.emitter.emit_exited(&p, 0, "mock").unwrap();
    let mut seal =
        compute_seal(&chain.lines(), &request(&p.plan_id.0, SealReason::Exited)).unwrap();
    seal.snapshot_root = Some(GENESIS_SEAL.to_string());
    chain.append_seal(&p, seal.to_labels());

    let report = chain.verify(&p.plan_id.0);
    assert_eq!(report.verdict, Verdict::Mismatch);
    assert_eq!(report.reason, Some(MismatchReason::SnapshotRootMismatch));
}

#[test]
fn a_legacy_seal_without_a_checkpoint_root_still_verifies() {
    let chain = Chain::new();
    let p = plan("sha256:legacy-snapshot");
    let digest = format!("sha256:{}", "b".repeat(64));
    chain.emitter.emit_admitted(&p, "host:test").unwrap();
    chain
        .emitter
        .emit_checkpoint_created(&p, "step-1", "vm_full", &digest, "worker")
        .unwrap();
    chain.emitter.emit_exited(&p, 0, "mock").unwrap();
    let mut seal =
        compute_seal(&chain.lines(), &request(&p.plan_id.0, SealReason::Exited)).unwrap();
    seal.snapshot_root = None;
    chain.append_seal(&p, seal.to_labels());

    assert_eq!(chain.verify(&p.plan_id.0).verdict, Verdict::Verified);
}

#[test]
fn a_legacy_image_asset_seal_does_not_claim_a_kernel_identity() {
    let chain = Chain::new();
    let mut p = plan("sha256:legacy-image-asset");
    p.environment = Some(mvm_core::plan::EnvironmentRef {
        kernel_sha256: "b".repeat(64),
    });
    chain.emitter.emit_admitted(&p, "host:test").unwrap();
    chain.emitter.emit_exited(&p, 0, "mock").unwrap();
    let mut claim = request(&p.plan_id.0, SealReason::Exited);
    claim.compute_environment = Some(p.image.sha256.clone());
    let seal = compute_seal(&chain.lines(), &claim).unwrap();
    chain.append_seal(&p, seal.to_labels());
    assert_eq!(chain.verify(&p.plan_id.0).verdict, Verdict::Verified);
}

#[test]
fn a_checkpoint_without_a_digest_cannot_be_sealed() {
    let chain = Chain::new();
    let p = plan("sha256:missing-checkpoint-digest");
    chain.emitter.emit_admitted(&p, "host:test").unwrap();
    chain
        .emitter
        .emit_entry_for_evidence(
            &for_plan(
                &p,
                crate::audit::emitter::checkpoint_audit::CREATED_EVENT,
                vec![],
            ),
            crate::audit::evidence::EvidenceReceipt::Omitted,
        )
        .unwrap();
    chain.emitter.emit_exited(&p, 0, "mock").unwrap();

    let error = compute_seal(&chain.lines(), &request(&p.plan_id.0, SealReason::Exited))
        .expect_err("missing checkpoint digest must prevent sealing");
    assert!(error.to_string().contains("missing meta_digest"));
}

/// The durability policy for the records that bound a session and a segment.
/// Each is a completeness claim — "this session had N entries", "this segment
/// ended here" — and a claim that can be lost in a crash while the entries it
/// describes survive would read, afterwards, as a truncation it never was.
#[test]
fn session_and_segment_boundaries_are_sync_barriers() {
    use crate::audit::audit_file::{SyncPolicy, sync_policy_for};
    use mvm_core::audit_verify::segment::{CHAIN_CONTINUED, CHAIN_PRUNED, CHAIN_SEALED};
    for event in [
        SESSION_SEALED_EVENT,
        "plan.exited",
        CHAIN_SEALED,
        CHAIN_CONTINUED,
        CHAIN_PRUNED,
    ] {
        assert_eq!(
            sync_policy_for(event),
            SyncPolicy::Barrier,
            "{event} must be on disk before the call that wrote it returns"
        );
    }
}

#[test]
fn seals_form_a_hash_chained_ledger() {
    let chain = Chain::new();
    let first = chain.run_and_seal(&plan("sha256:aaaa1111"), 0);
    let second = chain.run_and_seal(&plan("sha256:bbbb2222"), 3);
    let seal_line = &chain.lines()[chain.line_index("sha256:aaaa1111", SESSION_SEALED_EVENT)];

    assert_eq!(first.prev_seal, GENESIS_SEAL);
    assert_eq!(second.prev_seal, hex(&hash_line(seal_line.as_bytes())));

    let (sessions, ledger) = list_sessions(&chain.lines(), TimeRange::default()).unwrap();
    assert!(ledger.intact, "{ledger:?}");
    assert_eq!(ledger.seals, 2);
    assert_eq!(
        sessions
            .iter()
            .map(|s| s.plan_id.as_str())
            .collect::<Vec<_>>(),
        ["sha256:aaaa1111", "sha256:bbbb2222"]
    );
    assert!(sessions.iter().all(|s| s.sealed));
    assert_eq!(
        sessions[1].seal.as_ref().unwrap().exit_code.as_deref(),
        Some("3")
    );
}

#[test]
fn interleaved_sessions_each_seal_only_their_own_entries() {
    let chain = Chain::new();
    let a = plan("sha256:aaaa1111");
    let b = plan("sha256:bbbb2222");
    chain.emitter.emit_admitted(&a, "host:test").unwrap();
    chain.emitter.emit_admitted(&b, "host:test").unwrap();
    chain.emitter.emit_launched(&a, "mock").unwrap();
    chain
        .emitter
        .emit_failed(&b, "backend-start", "boom")
        .unwrap();
    let b_seal = chain.emitter.seal_session(&b, SealReason::Failed).unwrap();
    chain.emitter.emit_exited(&a, 0, "mock").unwrap();
    chain.emitter.seal_session(&a, SealReason::Exited).unwrap();

    assert_eq!(b_seal.error_class.as_deref(), Some("backend-start"));
    for id in [&a.plan_id.0, &b.plan_id.0] {
        assert_eq!(chain.verify(id).verdict, Verdict::Verified, "{id}");
    }
}

#[test]
fn an_edited_event_is_a_signature_mismatch() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    chain.run_and_seal(&p, 0);
    let mut lines = chain.lines();
    let i = chain.line_index(&p.plan_id.0, "plan.exited");
    let edited = lines[i].replace("\"exit_code\":\"0\"", "\"exit_code\":\"1\"");
    assert_ne!(
        edited, lines[i],
        "the edit must land for this test to mean anything"
    );
    lines[i] = edited;
    chain.write_lines(&lines);

    let report = chain.verify(&p.plan_id.0);
    assert_eq!(report.verdict, Verdict::Mismatch);
    assert_eq!(report.reason, Some(MismatchReason::Signature), "{report:?}");
}

#[test]
fn a_removed_event_is_a_chain_break() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    chain.run_and_seal(&p, 0);
    let mut lines = chain.lines();
    lines.remove(chain.line_index(&p.plan_id.0, "plan.launched"));
    chain.write_lines(&lines);

    let report = chain.verify(&p.plan_id.0);
    assert_eq!(report.verdict, Verdict::Mismatch);
    assert_eq!(
        report.reason,
        Some(MismatchReason::ChainBreak),
        "{report:?}"
    );
    assert_eq!(report.verdict.exit_code(), 1);
}

#[test]
fn reordered_events_are_a_chain_break() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    chain.run_and_seal(&p, 0);
    let mut lines = chain.lines();
    let launched = chain.line_index(&p.plan_id.0, "plan.launched");
    let exited = chain.line_index(&p.plan_id.0, "plan.exited");
    lines.swap(launched, exited);
    chain.write_lines(&lines);

    assert_eq!(
        chain.verify(&p.plan_id.0).reason,
        Some(MismatchReason::ChainBreak)
    );
}

#[test]
fn a_seal_signed_by_another_key_is_a_signature_mismatch() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    let seal = chain.run_and_seal(&p, 0);
    let forged = for_plan(&p, SESSION_SEALED_EVENT, seal.to_labels());
    let mut lines = chain.lines();
    let prev = hash_line(lines.last().unwrap().as_bytes());
    let envelope = mvm_contract::verify::seal(&forged, prev, &key(9)).expect("sign");
    lines.push(serde_json::to_string(&envelope).unwrap());
    chain.write_lines(&lines);

    let report = chain.verify(&p.plan_id.0);
    assert_eq!(report.reason, Some(MismatchReason::Signature), "{report:?}");
}

#[test]
fn a_seal_missing_a_field_is_a_malformed_seal() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    chain.emitter.emit_admitted(&p, "host:test").unwrap();
    chain.append_seal(&p, vec![("seal.event_count".to_string(), "1".to_string())]);
    assert_eq!(
        chain.verify(&p.plan_id.0).reason,
        Some(MismatchReason::MalformedSeal)
    );
}

#[test]
fn truncating_after_the_seal_keeps_the_session_verified() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    chain.run_and_seal(&p, 0);
    let later = plan("sha256:bbbb2222");
    chain.emitter.emit_admitted(&later, "host:test").unwrap();
    let mut lines = chain.lines();
    lines.pop();
    chain.write_lines(&lines);

    assert_eq!(chain.verify(&p.plan_id.0).verdict, Verdict::Verified);
}

#[test]
fn a_record_cut_mid_line_is_reported_as_a_truncated_tail() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    chain.run_and_seal(&p, 0);
    let body = std::fs::read_to_string(chain.path()).unwrap();
    std::fs::write(chain.path(), &body[..body.len() - 20]).unwrap();

    let report = chain.verify(&p.plan_id.0);
    assert_eq!(report.verdict, Verdict::Mismatch);
    assert!(
        matches!(
            report.reason,
            Some(MismatchReason::TruncatedTail | MismatchReason::Malformed)
        ),
        "{report:?}"
    );
}

#[test]
fn entries_after_the_seal_are_reported_but_not_a_mismatch() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    chain.run_and_seal(&p, 0);
    chain.emitter.emit_verb_denied(&p, "exec").unwrap();

    let report = chain.verify(&p.plan_id.0);
    assert_eq!(report.verdict, Verdict::Verified);
    assert_eq!(report.late_entries, 1);
}

#[test]
fn an_unknown_session_is_not_found() {
    let chain = Chain::new();
    chain.run_and_seal(&plan("sha256:aaaa1111"), 0);
    let report = chain.verify("sha256:ffff0000");
    assert_eq!(report.verdict, Verdict::NotFound);
    assert_eq!(report.verdict.exit_code(), 3);
}

#[test]
fn a_session_without_a_seal_is_unsealed_not_verified() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    chain.emitter.emit_admitted(&p, "host:test").unwrap();
    assert_eq!(chain.verify(&p.plan_id.0).verdict, Verdict::Unsealed);
}

#[test]
fn a_broken_ledger_link_is_reported_by_the_listing() {
    let chain = Chain::new();
    chain.run_and_seal(&plan("sha256:aaaa1111"), 0);
    let p = plan("sha256:bbbb2222");
    chain.emitter.emit_admitted(&p, "host:test").unwrap();
    let mut seal =
        compute_seal(&chain.lines(), &request(&p.plan_id.0, SealReason::Stopped)).unwrap();
    seal.prev_seal = GENESIS_SEAL.to_string();
    chain.append_seal(&p, seal.to_labels());

    let (_, ledger) = list_sessions(&chain.lines(), TimeRange::default()).unwrap();
    assert!(!ledger.intact);
    assert!(ledger.detail.unwrap().contains("links to"));
}

#[test]
fn host_entries_under_no_plan_are_not_sessions() {
    let chain = Chain::new();
    chain.run_and_seal(&plan("sha256:aaaa1111"), 0);
    // An entry for a plan id that was never admitted, like the host-level
    // command bookends the CLI writes under the nil plan id.
    let stray = plan("00000000-0000-0000-0000-000000000000");
    chain.emitter.emit_verb_denied(&stray, "exec").unwrap();

    let (sessions, _) = list_sessions(&chain.lines(), TimeRange::default()).unwrap();
    assert_eq!(sessions.len(), 1);
}

#[test]
fn time_ranges_select_overlapping_sessions() {
    let chain = Chain::new();
    chain.run_and_seal(&plan("sha256:aaaa1111"), 0);
    let lines = chain.lines();
    let past = "2000-01-01T00:00:00Z".parse::<UtcTimestamp>().unwrap();
    let future = "2999-01-01T00:00:00Z".parse::<UtcTimestamp>().unwrap();

    let count = |range: TimeRange| list_sessions(&lines, range).unwrap().0.len();
    assert_eq!(count(TimeRange::default()), 1);
    assert_eq!(
        count(TimeRange {
            since: Some(past),
            until: None
        }),
        1
    );
    assert_eq!(
        count(TimeRange {
            since: Some(future),
            until: None
        }),
        0
    );
    assert_eq!(
        count(TimeRange {
            since: None,
            until: Some(past)
        }),
        0
    );
}

#[test]
fn show_filters_events_by_kind_glob_and_time() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    chain.run_and_seal(&p, 0);
    let lines = chain.lines();
    let events = |filter: EventFilter| {
        session_events(&lines, &p.plan_id.0, &filter)
            .unwrap()
            .into_iter()
            .map(|e| e.envelope.entry.event)
            .collect::<Vec<_>>()
    };

    let all = events(EventFilter::default());
    assert!(all.contains(&"plan.admitted".to_string()));
    assert_eq!(all.last().map(String::as_str), Some(SESSION_SEALED_EVENT));
    let plan_only = events(EventFilter {
        kind: Some("plan.*".to_string()),
        ..EventFilter::default()
    });
    assert!(!plan_only.is_empty());
    assert!(plan_only.iter().all(|e| e.starts_with("plan.")));
    assert_eq!(
        events(EventFilter {
            kind: Some("*.sealed".to_string()),
            ..EventFilter::default()
        }),
        [SESSION_SEALED_EVENT]
    );
    let future = "2999-01-01T00:00:00Z".parse::<UtcTimestamp>().unwrap();
    assert!(
        events(EventFilter {
            kind: None,
            range: TimeRange {
                since: Some(future),
                until: None
            },
        })
        .is_empty()
    );
}

#[test]
fn a_session_resolves_from_a_unique_prefix_and_refuses_ambiguity() {
    let chain = Chain::new();
    chain.run_and_seal(&plan("sha256:aaaa1111ffff"), 0);
    chain.run_and_seal(&plan("sha256:aaaa1111eeee"), 0);
    chain.run_and_seal(&plan("sha256:bbbb2222cccc"), 0);
    let lines = chain.lines();

    assert_eq!(
        resolve_session(&lines, "bbbb2222").unwrap(),
        "sha256:bbbb2222cccc"
    );
    assert_eq!(
        resolve_session(&lines, "sha256:aaaa1111ffff").unwrap(),
        "sha256:aaaa1111ffff"
    );
    assert_eq!(
        resolve_session(&lines, "aaaa1111ffff").unwrap(),
        "sha256:aaaa1111ffff",
        "the id without its sha256: prefix"
    );
    assert_eq!(
        resolve_session(&lines, "sha256:aaaa1111f").unwrap(),
        "sha256:aaaa1111ffff",
        "a prefixed selector longer than the minimum"
    );
    let ambiguous = resolve_session(&lines, "aaaa1111").unwrap_err().to_string();
    assert!(ambiguous.contains("matches 2 sessions"), "{ambiguous}");
    assert!(resolve_session(&lines, "abc").is_err(), "too short");
    // Unique, but one character under the minimum: the length rule refuses it
    // before any matching, so a short selector never resolves by luck.
    let short = resolve_session(&lines, "bbbb222").unwrap_err().to_string();
    assert!(short.contains("too short"), "{short}");
    assert!(resolve_session(&lines, "99999999").is_err());
}

#[test]
fn the_listing_counts_every_event_of_a_session_except_its_seal() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    let seal = chain.run_and_seal(&p, 0);
    chain.run_and_seal(&plan("sha256:bbbb2222"), 0);

    let (sessions, _) = list_sessions(&chain.lines(), TimeRange::default()).unwrap();
    let summary = sessions
        .iter()
        .find(|s| s.plan_id == p.plan_id.0)
        .expect("listed");
    assert!(summary.sealed);
    assert!(summary.event_count >= 3, "admitted, launched and exited");
    assert_eq!(summary.event_count, seal.event_count);
}

/// Seal positions are read relative to the chain head, so a recorded prune —
/// which shifts every index the seal names by the same amount — still
/// verifies. Here the seal is signed with every position offset by five, as
/// if five older lines had since been pruned away.
#[test]
fn a_seal_whose_positions_are_uniformly_shifted_still_verifies() {
    const PRUNED: u64 = 5;
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    chain.emitter.emit_admitted(&p, "host:test").unwrap();
    chain.emitter.emit_launched(&p, "mock").unwrap();
    chain.emitter.emit_exited(&p, 0, "mock").unwrap();
    let mut seal =
        compute_seal(&chain.lines(), &request(&p.plan_id.0, SealReason::Exited)).unwrap();
    seal.first_seq += PRUNED;
    seal.last_seq += PRUNED;
    seal.head_seq += PRUNED;
    chain.append_seal(&p, seal.to_labels());

    let report = chain.verify(&p.plan_id.0);
    assert_eq!(report.verdict, Verdict::Verified, "{report:?}");

    // Shifting one position alone is a change within the session, not a prune.
    let q = plan("sha256:bbbb2222");
    chain.emitter.emit_admitted(&q, "host:test").unwrap();
    chain.emitter.emit_exited(&q, 0, "mock").unwrap();
    let mut seal =
        compute_seal(&chain.lines(), &request(&q.plan_id.0, SealReason::Exited)).unwrap();
    seal.first_seq += PRUNED;
    chain.append_seal(&q, seal.to_labels());
    assert_eq!(chain.verify(&q.plan_id.0).verdict, Verdict::Mismatch);
}

/// A seal's digests are exactly 64 hex characters: the right length is not
/// enough, and neither is the right alphabet.
#[test]
fn seal_digests_need_both_the_length_and_the_alphabet_of_sha256_hex() {
    let chain = Chain::new();
    let seal = chain.run_and_seal(&plan("sha256:aaaa1111"), 0);
    for (field, value) in [
        ("session_root", "g".repeat(64)),
        ("session_root", "a".repeat(63)),
        ("snapshot_root", "g".repeat(64)),
        ("snapshot_root", "a".repeat(63)),
        ("image_sha256", "g".repeat(64)),
        ("image_sha256", "a".repeat(63)),
    ] {
        let mut labels: BTreeMap<String, String> = seal.to_labels().into_iter().collect();
        labels.insert(format!("seal.{field}"), value.clone());
        assert!(
            SessionSeal::from_labels(&labels).is_err(),
            "{field} = {value:?} must be refused"
        );
    }
}

#[test]
fn a_tenant_without_a_chain_is_an_io_failure() {
    let dir = tempfile::tempdir().unwrap();
    let (reason, detail) = read_lines_from_genesis(dir.path(), TENANT, &key(7).verifying_key())
        .expect_err("there is no chain to read");
    assert_eq!(reason, MismatchReason::Io);
    assert!(detail.contains("no audit chain"), "{detail}");
}

#[test]
fn seal_labels_round_trip_and_refuse_bad_values() {
    let chain = Chain::new();
    let seal = chain.run_and_seal(&plan("sha256:aaaa1111"), 0);
    let labels: BTreeMap<String, String> = seal.to_labels().into_iter().collect();
    assert_eq!(SessionSeal::from_labels(&labels).unwrap(), seal);

    let mut bad = labels.clone();
    bad.insert("seal.session_root".to_string(), "not-hex".to_string());
    assert!(SessionSeal::from_labels(&bad).is_err());
    let mut bad = labels;
    bad.insert("seal.reason".to_string(), "vanished".to_string());
    assert!(SessionSeal::from_labels(&bad).is_err());

    let mut bad: BTreeMap<String, String> = seal.to_labels().into_iter().collect();
    bad.insert("seal.snapshot_root".to_string(), "not-hex".to_string());
    assert!(SessionSeal::from_labels(&bad).is_err());
    for field in ["image_sha256", "kernel_sha256"] {
        let mut bad: BTreeMap<String, String> = seal.to_labels().into_iter().collect();
        bad.insert(format!("seal.{field}"), "not-hex".to_string());
        assert!(SessionSeal::from_labels(&bad).is_err(), "{field}");
    }
}

#[test]
fn the_verification_report_has_a_stable_json_shape() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    chain.run_and_seal(&p, 0);
    let json = serde_json::to_value(chain.verify(&p.plan_id.0)).unwrap();
    assert_eq!(json["verdict"], "VERIFIED");
    assert_eq!(json["plan_id"], "sha256:aaaa1111");
    assert!(json.get("reason").is_none(), "no reason on success: {json}");
    assert!(json["seals"][0]["seal"]["session_root"].is_string());
    assert_eq!(json["seals"][0]["seal"]["reason"], "exited");

    let mut lines = chain.lines();
    lines.remove(1);
    chain.write_lines(&lines);
    let json = serde_json::to_value(chain.verify(&p.plan_id.0)).unwrap();
    assert_eq!(json["verdict"], "MISMATCH");
    assert_eq!(json["reason"], "chain_break");
    assert!(json["detail"].is_string());
}

#[test]
fn a_seal_survives_rotation_between_its_entries() {
    let dir = AuditDir::new();
    let key = key(7);
    let signer = crate::audit::audit_file::FileAuditSigner::open(key.clone(), dir.path())
        .unwrap()
        .with_rotation(crate::audit::audit_file::RotationPolicy::at_bytes(1024));
    let emitter =
        AuditEmitter::with_primary_signer(key.clone(), dir.path(), std::sync::Arc::new(signer))
            .expect("emitter with a rotating signer");
    let p = plan("sha256:aaaa1111");
    emitter.emit_admitted(&p, "host:test").unwrap();
    for _ in 0..6 {
        emitter.emit_launched(&p, "mock").unwrap();
    }
    emitter.emit_exited(&p, 0, "mock").unwrap();
    emitter.seal_session(&p, SealReason::Exited).unwrap();

    let rotated = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().contains(".seg-"));
    assert!(
        rotated,
        "the chain must have rotated for this test to mean anything"
    );
    let report = verify_session(dir.path(), TENANT, &p.plan_id.0, &key.verifying_key());
    assert_eq!(report.verdict, Verdict::Verified, "{report:?}");
}

#[test]
fn sealing_twice_with_nothing_new_writes_one_seal() {
    let chain = Chain::new();
    let p = plan("sha256:aaaa1111");
    let first = chain.run_and_seal(&p, 0);
    let again = chain.emitter.seal_session(&p, SealReason::Stopped).unwrap();
    assert_eq!(again, first);
    let seals = chain
        .lines()
        .iter()
        .filter(|l| l.contains(SESSION_SEALED_EVENT))
        .count();
    assert_eq!(seals, 1);

    // A new entry reopens it, and the next seal covers that entry too.
    chain.emitter.emit_verb_denied(&p, "exec").unwrap();
    let reseal = chain.emitter.seal_session(&p, SealReason::Stopped).unwrap();
    assert_eq!(reseal.event_count, first.event_count + 1);
    assert_eq!(chain.verify(&p.plan_id.0).verdict, Verdict::Verified);
}

/// A session can have entries ahead of `plan.admitted`, so its opening being in
/// the live segment does not show that no seal of it lies further back.
#[test]
fn the_latest_seal_is_found_behind_a_later_admission_in_a_sealed_segment() {
    let dir = AuditDir::new();
    let p = plan("sha256:admitted-late");
    let emitter = rotating_emitter(dir.path(), 1);
    emitter.emit_refused(&p, "pre_admission", "test").unwrap();
    let seal = emitter.seal_session(&p, SealReason::Failed).unwrap();
    drop(emitter);
    // Reopening with a one-byte limit rotates once, on the next append.
    rotating_emitter(dir.path(), 1)
        .emit_admitted(&plan("sha256:rotator"), "host:test")
        .unwrap();
    let emitter = AuditEmitter::with_dir(key(7), dir.path()).unwrap();
    emitter.emit_admitted(&p, "host:test").unwrap();
    emitter.publish_root(TENANT).unwrap();

    assert_eq!(emitter.latest_seal(&p).unwrap(), Some(seal));
}

/// An emitter whose chain rotates every `bytes`, so a test decides when the
/// chain splits.
fn rotating_emitter(dir: &std::path::Path, bytes: u64) -> AuditEmitter {
    let signer = crate::audit::audit_file::FileAuditSigner::open(key(7), dir)
        .unwrap()
        .with_rotation(crate::audit::audit_file::RotationPolicy::at_bytes(bytes));
    AuditEmitter::with_primary_signer(key(7), dir, std::sync::Arc::new(signer))
        .expect("emitter with a rotating signer")
}

/// Run a session the way a launch does: note it before anything is recorded,
/// admit it and publish the opening root in one batch, then record its run and
/// exit. Leaves it unsealed.
fn run_noted_session(emitter: &AuditEmitter, p: &ExecutionPlan) {
    note_new_session(emitter.audit_dir(), TENANT, &p.plan_id.0);
    emitter
        .batched(|| {
            emitter.emit_admitted(p, "host:test")?;
            emitter.publish_root(TENANT)?;
            Ok(())
        })
        .unwrap();
    emitter.emit_launched(p, "mock").unwrap();
    emitter.emit_exited(p, 0, "mock").unwrap();
}

fn segments_in(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".seg-"))
        .count()
}

/// The seal the whole chain gives for `p` — exactly what sealing computed
/// before it learned to read the live segment alone.
fn whole_chain_seal(emitter: &AuditEmitter, p: &ExecutionPlan) -> SessionSeal {
    let lines =
        crate::audit::merkle::read_leaves(emitter.audit_dir(), TENANT, &key(7).verifying_key())
            .unwrap();
    compute_seal(
        &lines,
        &SealRequest {
            plan_id: &p.plan_id.0,
            reason: SealReason::Exited,
            image_sha256: Some(p.image.sha256.to_ascii_lowercase()),
            kernel_sha256: None,
            compute_environment: None,
        },
    )
    .unwrap()
}

fn live_segment_seal(emitter: &AuditEmitter, p: &ExecutionPlan) -> Option<SessionSeal> {
    let request = SealRequest {
        plan_id: &p.plan_id.0,
        reason: SealReason::Exited,
        image_sha256: Some(p.image.sha256.to_ascii_lowercase()),
        kernel_sha256: None,
        compute_environment: None,
    };
    match emitter
        .decide_seal_in_live_segment(TENANT, &request)
        .unwrap()?
    {
        SealDecision::New(seal) => Some(seal),
        SealDecision::Existing(_) => panic!("the session was not sealed yet"),
    }
}

#[test]
fn a_malformed_seal_reports_its_absolute_chain_position() {
    let lines = [
        "unrelated".to_string(),
        r#"{"event":"session.sealed""#.to_string(),
    ];
    let tail = ChainTail {
        lines: lines.iter().map(String::as_str).collect(),
        first_seq: 17,
    };
    let error = last_seal_hash(&tail).unwrap_err();
    assert_eq!(error.to_string(), "decoding audit line 18");
}

#[test]
fn a_previous_seal_in_a_sealed_segment_cannot_be_replaced_by_genesis() {
    let dir = AuditDir::new();
    let previous = plan("sha256:previous");
    let emitter = rotating_emitter(dir.path(), 1);
    run_noted_session(&emitter, &previous);
    emitter.seal_session(&previous, SealReason::Exited).unwrap();
    // Rotate the previous session's seal out before the next session exists.
    emitter.emit_launched(&previous, "mock").unwrap();
    drop(emitter);

    let emitter = AuditEmitter::with_dir(key(7), dir.path()).unwrap();
    let next = plan("sha256:next");
    run_noted_session(&emitter, &next);
    let chain =
        crate::audit::merkle::CachedChain::load(dir.path(), TENANT, &key(7).verifying_key())
            .expect("the published prefix and active suffix are valid");
    assert!(chain.has_sealed_segments());
    assert!(floor::confined_to(
        dir.path(),
        TENANT,
        &next.plan_id.0,
        chain.active_seq
    ));
    assert_eq!(
        last_seal_hash(&ChainTail {
            lines: chain.active_lines(),
            first_seq: chain.tree_size() - chain.active_lines().len() as u64,
        })
        .unwrap(),
        None
    );
    assert_eq!(live_segment_seal(&emitter, &next), None);
    let expected = whole_chain_seal(&emitter, &next);
    assert_ne!(expected.prev_seal, GENESIS_SEAL);
    assert_eq!(
        emitter.seal_session(&next, SealReason::Exited).unwrap(),
        expected
    );
    assert_eq!(
        verify_session(dir.path(), TENANT, &next.plan_id.0, &key(7).verifying_key()).verdict,
        Verdict::Verified
    );
}

#[test]
fn the_live_segment_seal_is_the_whole_chain_seal_across_rotations() {
    let dir = AuditDir::new();
    let emitter = rotating_emitter(dir.path(), 24 * 1024);
    let mut engaged = 0;
    for n in 0..16 {
        let p = plan(&format!("sha256:{n:08x}"));
        run_noted_session(&emitter, &p);

        let whole = whole_chain_seal(&emitter, &p);
        if let Some(live) = live_segment_seal(&emitter, &p) {
            // Byte for byte: the labels are what the seal entry carries.
            assert_eq!(live, whole, "session {n}");
            assert_eq!(live.to_labels(), whole.to_labels(), "session {n}");
            engaged += 1;
        }
        let written = emitter.seal_session(&p, SealReason::Exited).unwrap();
        assert_eq!(written, whole, "session {n}");
        let report = verify_session(dir.path(), TENANT, &p.plan_id.0, &key(7).verifying_key());
        assert_eq!(report.verdict, Verdict::Verified, "session {n}: {report:?}");
    }
    assert!(
        segments_in(dir.path()) >= 2,
        "the chain must span several sealed segments for this test to mean anything"
    );
    // Only a session the chain rotated under, or the first one after a
    // rotation (whose previous seal is in a sealed segment), reads the whole
    // chain. Everything else must take the live segment.
    assert!(
        engaged >= 10,
        "the live-segment seal engaged {engaged} of 16 times"
    );
}

#[test]
fn an_unrotated_chain_seals_from_the_live_segment_without_a_note() {
    let chain = Chain::new();
    for n in 0..3 {
        let p = plan(&format!("sha256:{n:08x}"));
        chain
            .emitter
            .batched(|| {
                chain.emitter.emit_admitted(&p, "host:test")?;
                chain.emitter.publish_root(TENANT)?;
                Ok(())
            })
            .unwrap();
        chain.emitter.emit_exited(&p, 0, "mock").unwrap();
        let live = live_segment_seal(&chain.emitter, &p)
            .expect("an unrotated chain needs no note to seal from its live segment");
        assert_eq!(live, whole_chain_seal(&chain.emitter, &p));
        chain.emitter.seal_session(&p, SealReason::Exited).unwrap();
        assert_eq!(chain.verify(&p.plan_id.0).verdict, Verdict::Verified);
    }
}

#[test]
fn a_rotated_chain_without_a_note_is_sealed_from_the_whole_chain() {
    let dir = AuditDir::new();
    let emitter = rotating_emitter(dir.path(), 2 * 1024);
    for n in 0..4 {
        let p = plan(&format!("sha256:{n:08x}"));
        run_noted_session(&emitter, &p);
        emitter.seal_session(&p, SealReason::Exited).unwrap();
    }
    assert!(segments_in(dir.path()) >= 1);
    // A session this process did not admit: nothing says its first line is in
    // the live segment, so the whole chain is read.
    let p = plan("sha256:0000beef");
    emitter
        .batched(|| {
            emitter.emit_admitted(&p, "host:test")?;
            emitter.publish_root(TENANT)?;
            Ok(())
        })
        .unwrap();
    emitter.emit_exited(&p, 0, "mock").unwrap();
    assert_eq!(live_segment_seal(&emitter, &p), None);
    emitter.seal_session(&p, SealReason::Exited).unwrap();
    let report = verify_session(dir.path(), TENANT, &p.plan_id.0, &key(7).verifying_key());
    assert_eq!(report.verdict, Verdict::Verified, "{report:?}");
}

#[test]
fn a_session_the_chain_rotated_under_is_sealed_from_the_whole_chain() {
    let dir = AuditDir::new();
    let emitter = rotating_emitter(dir.path(), 4 * 1024);
    let first = plan("sha256:00000001");
    run_noted_session(&emitter, &first);
    emitter.seal_session(&first, SealReason::Exited).unwrap();

    let p = plan("sha256:00000002");
    run_noted_session(&emitter, &p);
    let before = segments_in(dir.path());
    while segments_in(dir.path()) == before {
        emitter.emit_launched(&p, "mock").unwrap();
    }
    emitter.emit_exited(&p, 0, "mock").unwrap();
    assert_eq!(
        live_segment_seal(&emitter, &p),
        None,
        "part of the session is in a sealed segment"
    );
    let seal = emitter.seal_session(&p, SealReason::Exited).unwrap();
    assert_eq!(seal, seal_on_chain(&emitter, &p));
    let report = verify_session(dir.path(), TENANT, &p.plan_id.0, &key(7).verifying_key());
    assert_eq!(report.verdict, Verdict::Verified, "{report:?}");
}

/// The seal `p` carries, read back from the whole chain.
fn seal_on_chain(emitter: &AuditEmitter, p: &ExecutionPlan) -> SessionSeal {
    let lines =
        crate::audit::merkle::read_leaves(emitter.audit_dir(), TENANT, &key(7).verifying_key())
            .unwrap();
    current_seal(&lines, &p.plan_id.0)
        .unwrap()
        .expect("the session is sealed")
}

/// Seal `long` after `before_rotation` has left some of its entries in a sealed
/// segment and another session's seal has landed in the live one.
fn seal_across_a_rotation(
    before_rotation: impl FnOnce(&AuditEmitter, &ExecutionPlan),
    after_rotation: impl FnOnce(&AuditEmitter, &ExecutionPlan),
) {
    let dir = AuditDir::new();
    let long = plan("sha256:long-running");
    before_rotation(&rotating_emitter(dir.path(), 1), &long);

    // Reopening with a one-byte limit rotates once, on the next append.
    let first = plan("sha256:rotator");
    rotating_emitter(dir.path(), 1)
        .emit_admitted(&first, "host:test")
        .unwrap();
    let emitter = AuditEmitter::with_dir(key(7), dir.path()).unwrap();
    after_rotation(&emitter, &long);
    let other = plan("sha256:other");
    emitter.emit_admitted(&other, "host:test").unwrap();
    emitter.seal_session(&other, SealReason::Exited).unwrap();
    emitter.publish_root(TENANT).unwrap();

    let expected = whole_chain_seal(&emitter, &long);
    assert_eq!(
        emitter.seal_session(&long, SealReason::Exited).unwrap(),
        expected
    );
    let report = verify_session(dir.path(), TENANT, &long.plan_id.0, &key(7).verifying_key());
    assert_eq!(report.verdict, Verdict::Verified, "{report:?}");
}

#[test]
fn a_session_opened_in_a_sealed_segment_is_sealed_over_all_its_entries() {
    seal_across_a_rotation(
        |emitter, p| emitter.emit_admitted(p, "host:test").unwrap(),
        |emitter, p| emitter.emit_exited(p, 0, "mock").unwrap(),
    );
}

/// A session can have entries ahead of `plan.admitted`, so finding the opening
/// in the live segment does not show that the whole session is there.
#[test]
fn an_entry_ahead_of_admission_in_a_sealed_segment_is_sealed_too() {
    seal_across_a_rotation(
        |emitter, p| emitter.emit_refused(p, "pre_admission", "test").unwrap(),
        |emitter, p| emitter.emit_admitted(p, "host:test").unwrap(),
    );
}

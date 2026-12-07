//! Inputs for the `mvmctl trust audit` verb scenarios.
//!
//! The commands themselves run through `I run mvmctl in the scratch directory
//! with`, so every argv stays visible in the feature file. These steps only
//! stage what those commands read (decision records, destruction
//! certificates, a transcript VM's admitted plan, an inclusion proof over
//! entries no root signed) and move files between the isolated home and the
//! scratch directory so a scenario can name them by relative path.

use std::path::{Path, PathBuf};

use cucumber::{given, when};
use mvm_contract::provenance::{
    ActorRef, AttestationBinding, CausalLink, CausalRelation, DecisionCategory, DecisionOutcome,
    DecisionRecord, DecisionRecordBuilder, DecisionScenario,
};
use mvm_hostd::audit::decisions::DecisionStore;

use crate::world::CliWorld;

fn home(world: &CliWorld) -> &Path {
    world
        .isolated_home
        .as_ref()
        .expect("`Given an isolated mvm home` must run before this step")
        .path()
}

fn scratch(world: &CliWorld, name: &str) -> PathBuf {
    world
        .scratch_dir
        .as_ref()
        .expect("`Given a scratch working directory` must run before this step")
        .path()
        .join(name)
}

fn signing_key(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

#[when(expr = "the isolated home file {string} is copied to {string}")]
fn copy_home_file(world: &mut CliWorld, from: String, to: String) {
    let source = home(world).join(&from);
    std::fs::copy(&source, scratch(world, &to))
        .unwrap_or_else(|e| panic!("copy {} to scratch: {e}", source.display()));
}

/// Replace the first occurrence of `from` in a scratch file, byte for byte, so
/// a binary archive can be altered as easily as a JSON document.
#[when(expr = "the text {string} in {string} is replaced with {string}")]
fn replace_in_scratch_file(world: &mut CliWorld, from: String, file: String, to: String) {
    let path = scratch(world, &file);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let at = bytes
        .windows(from.len())
        .position(|window| window == from.as_bytes())
        .unwrap_or_else(|| panic!("{from:?} does not occur in {file}"));
    let mut altered = bytes[..at].to_vec();
    altered.extend_from_slice(to.as_bytes());
    altered.extend_from_slice(&bytes[at + from.len()..]);
    std::fs::write(&path, altered).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
}

#[when(expr = "the output is saved to {string}")]
fn save_output(world: &mut CliWorld, file: String) {
    let stdout = world.last_output().stdout.clone();
    std::fs::write(scratch(world, &file), stdout).expect("save command output");
}

#[when(expr = "the {string} field of the JSON output is saved to {string}")]
fn save_output_field(world: &mut CliWorld, field: String, file: String) {
    let value: serde_json::Value =
        serde_json::from_slice(&world.last_output().stdout).expect("command output is JSON");
    let part = value
        .get(&field)
        .unwrap_or_else(|| panic!("no {field:?} in {value}"));
    std::fs::write(scratch(world, &file), part.to_string()).expect("save JSON field");
}

/// A proof over every line now in the chain, for its newest line: it folds to
/// a root over entries no published root has signed.
#[when(expr = "an inclusion proof for the newest audit entry is saved to {string}")]
fn proof_for_newest_entry(world: &mut CliWorld, file: String) {
    let chain = std::fs::read_to_string(home(world).join("audit/local.jsonl"))
        .expect("read the audit chain");
    let lines: Vec<String> = chain.lines().map(str::to_string).collect();
    let proof = mvm_contract::merkle::build_inclusion_proof(&lines, lines.len() - 1)
        .expect("build inclusion proof");
    std::fs::write(
        scratch(world, &file),
        serde_json::to_string(&proof).expect("serialize inclusion proof"),
    )
    .expect("write inclusion proof");
}

fn destruction_certificate_signed_by(
    seed: u8,
    workload: &str,
) -> mvm_client::audit::chain::overlay::SignedDestructionReceipt {
    use mvm_client::audit::chain::overlay::{DestructionReceipt, sign_destruction_receipt};
    let receipt = DestructionReceipt {
        tenant: "acme".to_string(),
        workload: workload.to_string(),
        destroyed_at: "2026-08-13T00:00:00Z".parse().expect("fixed timestamp"),
        files_wiped: 3,
        bytes_wiped: 4096,
    };
    sign_destruction_receipt(&receipt, &signing_key(seed))
}

/// URL-safe base64, the one key encoding both `verify-cert` and the Merkle
/// verbs accept; a certificate's `signer_pubkey` already carries it.
#[given(expr = "an unrelated public key in {string}")]
fn unrelated_public_key(world: &mut CliWorld, file: String) {
    let other = destruction_certificate_signed_by(0x51, "unrelated");
    std::fs::write(scratch(world, &file), other.signer_pubkey).expect("write unrelated key");
}

#[given(expr = "a signed destruction certificate for {string} in {string}")]
fn destruction_certificate(world: &mut CliWorld, workload: String, file: String) {
    let signed = destruction_certificate_signed_by(0x42, &workload);
    std::fs::write(
        scratch(world, &file),
        serde_json::to_string(&signed).expect("serialize certificate"),
    )
    .expect("write certificate");
}

fn decision(plan_id: &str, cause: Option<&DecisionRecord>) -> DecisionRecord {
    let mut builder = DecisionRecordBuilder::new()
        .version(1)
        .category(DecisionCategory::Admission)
        .actor(ActorRef {
            principal: "host:test".to_string(),
            key_id: "signer-1".to_string(),
            key_role: None,
        })
        .scenario(DecisionScenario {
            plan_id: Some(plan_id.to_string()),
            ..DecisionScenario::default()
        })
        .reasoning("grant ceiling satisfied")
        .outcome(DecisionOutcome::Approved)
        .timestamp("2026-08-13T00:00:00Z".to_string())
        .attestation(AttestationBinding {
            plan_id: Some(plan_id.to_string()),
            audit_entry_hash: "sha256:entryhash".to_string(),
            signer_pubkey: "ed25519:pubkey".to_string(),
            ..AttestationBinding::default()
        });
    if let Some(parent) = cause {
        builder = builder.causal_link(CausalLink {
            relation: CausalRelation::Caused,
            decision_id: parent.decision_id.clone(),
        });
    }
    builder.build().expect("valid decision record")
}

fn decisions_dir(world: &CliWorld) -> PathBuf {
    home(world).join("decisions")
}

/// The records are fully determined, so their content addresses are stable
/// and the scenarios name them literally.
#[given("cached decision records where plan-a caused plan-b and plan-b caused plan-c")]
fn cached_decision_chain(world: &mut CliWorld) {
    let a = decision("plan-a", None);
    let b = decision("plan-b", Some(&a));
    let c = decision("plan-c", Some(&b));
    let store = DecisionStore::open(&decisions_dir(world), "local").expect("open decision store");
    for record in [&a, &b, &c] {
        store.put(record).expect("cache decision record");
    }
}

#[given(expr = "the cached decision record {string} is rewritten")]
fn rewrite_cached_decision(world: &mut CliWorld, decision_id: String) {
    let path = decisions_dir(world)
        .join("local")
        .join(format!("{decision_id}.json"));
    let body = std::fs::read_to_string(&path).expect("read cached decision record");
    let forged = body.replace("grant ceiling satisfied", "forged");
    assert_ne!(forged, body, "the record body must change");
    std::fs::write(&path, forged).expect("write forged decision record");
}

#[given("an unparseable decision record is cached")]
fn unparseable_decision(world: &mut CliWorld) {
    let dir = decisions_dir(world).join("local");
    std::fs::create_dir_all(&dir).expect("create decision cache");
    std::fs::write(dir.join("sha256:junk.json"), "{not json").expect("write junk record");
}

/// The 0600 `plan.json` an admitted launch leaves in the VM's state directory,
/// which `transcript disarm` binds the seal to.
#[given(expr = "the admitted plan for transcript VM {string} is persisted")]
fn persisted_transcript_plan(world: &mut CliWorld, vm: String) {
    use std::os::unix::fs::PermissionsExt as _;
    let plan = mvm_core::plan::test_support::PlanFixture::new()
        .tenant("local")
        .workload(&vm)
        .plan_id(format!("transcript-{vm}"))
        .build();
    let dir = mvm_core::config::vms_dir_at(home(world)).join(&vm);
    std::fs::create_dir_all(&dir).expect("create VM state dir");
    let path = dir.join("plan.json");
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&plan).expect("serialize plan"),
    )
    .expect("write plan");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("tighten plan permissions");
}

#[given(expr = "an unreadable audit chain for tenant {string}")]
fn unreadable_chain(world: &mut CliWorld, tenant: String) {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = home(world).join("audit");
    std::fs::create_dir_all(&dir).expect("create audit dir");
    let path = dir.join(format!("{tenant}.jsonl"));
    std::fs::write(&path, "").expect("write chain file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))
        .expect("make chain file unreadable");
}

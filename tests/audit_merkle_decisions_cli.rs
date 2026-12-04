//! `mvmctl trust audit publish-root | verify-inclusion` and
//! `mvmctl trust audit decisions list | trace` against a real chain and a
//! real decision store written in an isolated `MVM_HOME`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use mvm_contract::merkle::{
    SignedAuditRoot, build_inclusion_proof, merkle_root, verify_signed_root,
};
use mvm_contract::provenance::{
    ActorRef, AttestationBinding, CausalLink, CausalRelation, DecisionCategory, DecisionOutcome,
    DecisionRecord, DecisionRecordBuilder, DecisionScenario,
};
use mvm_core::plan::{PlanId, TenantId};
use mvm_hostd::audit::decisions::DecisionStore;
use mvm_hostd::audit::host_keypair::{self, HostSigner};
use mvm_hostd::supervisor::audit::signer::PlanAuditEntry;
use mvm_hostd::supervisor::{AuditSigner, FileAuditSigner};

struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn empty() -> Self {
        Self {
            dir: tempfile::tempdir().expect("tempdir"),
        }
    }

    /// A home whose host key signed a chain of `plan_ids.len()` entries.
    fn with_chain(plan_ids: &[&str]) -> Self {
        let home = Self::empty();
        home.append(plan_ids);
        home
    }

    fn signer(&self) -> HostSigner {
        host_keypair::load_or_init_at(&self.dir.path().join("keys")).expect("host key")
    }

    /// Append entries to the `local` chain under the home's host key.
    fn append(&self, plan_ids: &[&str]) {
        let file_signer =
            FileAuditSigner::open(self.signer().signing, self.audit_dir()).expect("signer");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for plan_id in plan_ids {
            let entry = PlanAuditEntry {
                timestamp: mvm_core::util::time::utc_timestamp_now(),
                tenant: TenantId("local".into()),
                plan_id: PlanId((*plan_id).into()),
                plan_version: 1,
                bundle_id: None,
                bundle_version: None,
                image_name: "test-image".into(),
                image_sha256: "00".repeat(32),
                caller_commitment: None,
                event: "plan.admitted".into(),
                labels: BTreeMap::new(),
            };
            rt.block_on(file_signer.sign_and_emit(&entry)).unwrap();
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn audit_dir(&self) -> PathBuf {
        self.path("audit")
    }

    fn chain_path(&self) -> PathBuf {
        self.audit_dir().join("local.jsonl")
    }

    fn root_path(&self) -> PathBuf {
        self.audit_dir().join("local.root.json")
    }

    fn chain_lines(&self) -> Vec<String> {
        std::fs::read_to_string(self.chain_path())
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn store(&self) -> DecisionStore {
        DecisionStore::open(&self.path("decisions"), "local").expect("decision store")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mvmctl"));
        cmd.env("MVM_HOME", self.dir.path())
            .env("HOME", self.dir.path())
            .env("MVM_NO_AUTO_DEV", "1")
            .env_remove("RUST_LOG")
            .args(args);
        cmd
    }

    fn mvmctl(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("run mvmctl")
    }

    fn published_root(&self) -> SignedAuditRoot {
        serde_json::from_str(&std::fs::read_to_string(self.root_path()).unwrap()).unwrap()
    }

    /// Write an inclusion proof for `index` over the first `size` chain lines.
    fn proof_file(&self, size: usize, index: usize) -> PathBuf {
        let proof = build_inclusion_proof(&self.chain_lines()[..size], index).unwrap();
        let path = self.path("proof.json");
        std::fs::write(&path, serde_json::to_string(&proof).unwrap()).unwrap();
        path
    }

    /// A proof for `index` over exactly the lines the published root signed.
    fn proof_for_published_root(&self, index: usize) -> PathBuf {
        self.proof_file(self.published_root().tree_size as usize, index)
    }

    fn verify_inclusion(&self, proof: &Path, extra: &[&str]) -> Output {
        let mut args = vec![
            "--verbose",
            "trust",
            "audit",
            "verify-inclusion",
            "--proof",
            proof.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        self.mvmctl(&args)
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("not JSON ({e}): {}", text(out)))
}

fn assert_success(out: &Output) {
    assert!(out.status.success(), "{}", text(out));
}

fn assert_refused(out: &Output, needle: &str) {
    assert!(!out.status.success(), "expected a refusal:\n{}", text(out));
    assert!(
        text(out).contains(needle),
        "missing {needle:?}:\n{}",
        text(out)
    );
}

// ---- publish-root ----

#[test]
fn publish_root_signs_the_chain_under_the_host_key() {
    let home = Home::with_chain(&["plan-a", "plan-b", "plan-c"]);
    let out = home.mvmctl(&["--verbose", "trust", "audit", "publish-root"]);
    assert_success(&out);
    // The three seeded entries plus the command's own `cmd.audit.invoked`.
    assert!(text(&out).contains("over 4 entries"), "{}", text(&out));

    let root = home.published_root();
    let lines = home.chain_lines();
    assert_eq!(root.tenant, "local");
    assert_eq!(root.tree_size, 4);
    assert!(lines[3].contains("cmd.audit.invoked"), "{}", lines[3]);
    assert_eq!(root.root_hash, hex::encode(merkle_root(&lines[..4])));
    verify_signed_root(&root, &home.signer().verifying).expect("root verifies under host key");
}

#[test]
fn publish_root_refuses_a_tampered_chain_and_writes_no_root() {
    let home = Home::with_chain(&["plan-a", "plan-b", "plan-c"]);
    let body = std::fs::read_to_string(home.chain_path()).unwrap();
    std::fs::write(home.chain_path(), body.replacen("plan-b", "plan-z", 1)).unwrap();

    let out = home.mvmctl(&["trust", "audit", "publish-root"]);
    assert_refused(&out, "publishing Merkle root for tenant 'local'");
    assert!(
        !home.root_path().exists(),
        "a root was published over a tampered chain"
    );
}

// ---- verify-inclusion ----

#[test]
fn verify_inclusion_accepts_a_proof_against_the_published_root() {
    let home = Home::with_chain(&["plan-a", "plan-b", "plan-c", "plan-d"]);
    assert_success(&home.mvmctl(&["trust", "audit", "publish-root"]));
    let proof = home.proof_for_published_root(2);

    // Default root and host key.
    let out = home.verify_inclusion(&proof, &[]);
    assert_success(&out);
    assert!(
        text(&out).contains("entry at index 2 of 5"),
        "{}",
        text(&out)
    );

    // Explicit root and a hex pubkey file, proof on stdin.
    let pubkey = home.path("host.hex");
    std::fs::write(&pubkey, hex::encode(home.signer().verifying.to_bytes())).unwrap();
    let mut child = home
        .command(&[
            "--verbose",
            "trust",
            "audit",
            "verify-inclusion",
            "--proof",
            "-",
            "--root",
            home.root_path().to_str().unwrap(),
            "--pubkey",
            pubkey.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&std::fs::read(&proof).unwrap())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_success(&out);
    assert!(
        text(&out).contains("entry at index 2 of 5"),
        "{}",
        text(&out)
    );
}

#[test]
fn verify_inclusion_refuses_a_tampered_signed_root() {
    let home = Home::with_chain(&["plan-a", "plan-b", "plan-c"]);
    assert_success(&home.mvmctl(&["trust", "audit", "publish-root"]));
    let proof = home.proof_for_published_root(0);
    let mut root: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(home.root_path()).unwrap()).unwrap();
    root["tree_size"] = (home.published_root().tree_size + 1).into();
    std::fs::write(home.root_path(), root.to_string()).unwrap();

    assert_refused(
        &home.verify_inclusion(&proof, &[]),
        "signed-root verification failed",
    );
}

#[test]
fn verify_inclusion_refuses_a_root_checked_against_another_key() {
    let home = Home::with_chain(&["plan-a", "plan-b"]);
    assert_success(&home.mvmctl(&["trust", "audit", "publish-root"]));
    let proof = home.proof_for_published_root(1);
    let other = host_keypair::load_or_init_at(&home.path("other-keys")).unwrap();
    let pubkey = home.path("other.pub");
    std::fs::write(&pubkey, other.verifying.to_bytes()).unwrap();

    assert_refused(
        &home.verify_inclusion(&proof, &["--pubkey", pubkey.to_str().unwrap()]),
        "signed-root verification failed",
    );
}

#[test]
fn verify_inclusion_refuses_a_proof_moved_to_another_leaf() {
    let home = Home::with_chain(&["plan-a", "plan-b", "plan-c", "plan-d"]);
    assert_success(&home.mvmctl(&["trust", "audit", "publish-root"]));
    let proof = home.proof_for_published_root(1);
    let mut forged: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&proof).unwrap()).unwrap();
    forged["leaf_index"] = 2.into();
    std::fs::write(&proof, forged.to_string()).unwrap();

    assert_refused(
        &home.verify_inclusion(&proof, &[]),
        "inclusion-proof verification failed",
    );
}

#[test]
fn verify_inclusion_refuses_a_proof_over_entries_the_root_never_signed() {
    // The proof covers an entry appended after the root was signed, so it
    // self-verifies but folds to a root nobody signed.
    let home = Home::with_chain(&["plan-a", "plan-b", "plan-c"]);
    assert_success(&home.mvmctl(&["trust", "audit", "publish-root"]));
    home.append(&["plan-d"]);
    let lines = home.chain_lines().len();
    let proof = home.proof_file(lines, lines - 1);
    assert!(home.chain_lines()[lines - 1].contains("plan-d"));

    assert_refused(&home.verify_inclusion(&proof, &[]), "root binding failed");
}

#[test]
fn verify_inclusion_refuses_another_tenants_root() {
    let home = Home::with_chain(&["plan-a", "plan-b"]);
    assert_success(&home.mvmctl(&["trust", "audit", "publish-root"]));
    let proof = home.proof_for_published_root(0);

    let out = home.verify_inclusion(
        &proof,
        &[
            "--root",
            home.root_path().to_str().unwrap(),
            "--tenant",
            "acme",
        ],
    );
    assert_refused(&out, "tenant binding failed");
    assert!(
        text(&out).contains("'local', expected 'acme'"),
        "{}",
        text(&out)
    );
}

#[test]
fn verify_inclusion_refuses_missing_or_malformed_inputs() {
    let home = Home::with_chain(&["plan-a", "plan-b"]);
    let missing = home.path("absent.json");
    assert_refused(
        &home.verify_inclusion(&missing, &[]),
        "reading inclusion proof",
    );

    let garbage = home.path("garbage.json");
    std::fs::write(&garbage, "{not json").unwrap();
    assert_refused(
        &home.verify_inclusion(&garbage, &[]),
        "decoding inclusion-proof JSON",
    );

    // A valid proof but no root was ever published.
    let proof = home.proof_file(2, 0);
    assert_refused(&home.verify_inclusion(&proof, &[]), "reading signed root");

    std::fs::write(home.root_path(), "[]").unwrap();
    assert_refused(
        &home.verify_inclusion(&proof, &[]),
        "decoding signed-root JSON",
    );
}

// ---- decisions list / trace ----

fn record(plan_id: &str, causes: Option<&DecisionRecord>) -> DecisionRecord {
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
    if let Some(parent) = causes {
        builder = builder.causal_link(CausalLink {
            relation: CausalRelation::Caused,
            decision_id: parent.decision_id.clone(),
        });
    }
    builder.build().expect("valid record")
}

/// Three records where `a` caused `b` and `b` caused `c`.
fn seed_chain(home: &Home) -> [DecisionRecord; 3] {
    let a = record("plan-a", None);
    let b = record("plan-b", Some(&a));
    let c = record("plan-c", Some(&b));
    let store = home.store();
    for r in [&a, &b, &c] {
        store.put(r).unwrap();
    }
    [a, b, c]
}

fn ids(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["decision_id"].as_str().unwrap().to_string())
        .collect()
}

/// Rewrite a stored record's reasoning so its content-address no longer
/// matches its body.
fn tamper(home: &Home, r: &DecisionRecord) {
    let path = home
        .path("decisions")
        .join("local")
        .join(format!("{}.json", r.decision_id.0));
    let body = std::fs::read_to_string(&path).unwrap();
    assert!(body.contains("grant ceiling satisfied"));
    std::fs::write(&path, body.replace("grant ceiling satisfied", "forged")).unwrap();
}

#[test]
fn decisions_list_reports_an_empty_cache() {
    let home = Home::empty();
    let out = home.mvmctl(&["trust", "audit", "decisions", "list", "--json"]);
    assert_success(&out);
    assert_eq!(json(&out), serde_json::json!([]));

    let out = home.mvmctl(&["--verbose", "trust", "audit", "decisions", "list"]);
    assert_success(&out);
    assert!(
        text(&out).contains("No decision records cached for tenant 'local'"),
        "{}",
        text(&out)
    );
}

#[test]
fn decisions_list_shows_every_cached_record_sorted_by_id() {
    let home = Home::empty();
    let records = seed_chain(&home);
    let mut want: Vec<String> = records.iter().map(|r| r.decision_id.0.clone()).collect();
    want.sort();

    let out = home.mvmctl(&["trust", "audit", "decisions", "list", "--json"]);
    assert_success(&out);
    assert_eq!(ids(&json(&out)), want);

    let out = home.mvmctl(&["trust", "audit", "decisions", "list"]);
    assert_success(&out);
    let human = String::from_utf8_lossy(&out.stdout);
    assert!(human.contains("DECISION_ID"), "{human}");
    for r in &records {
        let row = human
            .lines()
            .find(|l| l.starts_with(&r.decision_id.0))
            .unwrap_or_else(|| panic!("no row for {}:\n{human}", r.decision_id.0));
        assert!(row.contains("Admission"), "{row}");
        assert!(row.contains("Approved"), "{row}");
        assert!(
            row.ends_with(r.scenario.plan_id.as_deref().unwrap()),
            "{row}"
        );
    }
}

#[test]
fn decisions_list_drops_a_record_whose_body_was_tampered() {
    let home = Home::empty();
    let [a, b, c] = seed_chain(&home);
    tamper(&home, &b);

    let out = home.mvmctl(&["trust", "audit", "decisions", "list", "--json"]);
    assert_success(&out);
    let listed = ids(&json(&out));
    assert!(!listed.contains(&b.decision_id.0), "{listed:?}");
    assert!(listed.contains(&a.decision_id.0) && listed.contains(&c.decision_id.0));
}

#[test]
fn decisions_list_refuses_an_unparseable_record() {
    let home = Home::empty();
    seed_chain(&home);
    std::fs::write(home.path("decisions/local/sha256:junk.json"), "{not json").unwrap();

    assert_refused(
        &home.mvmctl(&["trust", "audit", "decisions", "list"]),
        "parsing decision record",
    );
}

#[test]
fn decisions_trace_walks_back_to_the_earliest_cause() {
    let home = Home::empty();
    let [a, b, c] = seed_chain(&home);
    let want = vec![
        a.decision_id.0.clone(),
        b.decision_id.0.clone(),
        c.decision_id.0.clone(),
    ];

    let out = home.mvmctl(&[
        "trust",
        "audit",
        "decisions",
        "trace",
        &c.decision_id.0,
        "--json",
    ]);
    assert_success(&out);
    assert_eq!(ids(&json(&out)), want);

    // Tracing from the root of the chain is just the root.
    let out = home.mvmctl(&[
        "trust",
        "audit",
        "decisions",
        "trace",
        &a.decision_id.0,
        "--json",
    ]);
    assert_success(&out);
    assert_eq!(ids(&json(&out)), want[..1]);

    let out = home.mvmctl(&[
        "--verbose",
        "trust",
        "audit",
        "decisions",
        "trace",
        &c.decision_id.0,
    ]);
    assert_success(&out);
    let human = text(&out);
    assert!(
        human.contains("3 decision record(s) for chain trace in tenant 'local'"),
        "{human}"
    );
    let order: Vec<usize> = want
        .iter()
        .map(|id| human.find(id.as_str()).unwrap())
        .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{human}");
}

#[test]
fn decisions_trace_refuses_an_unknown_decision() {
    let home = Home::empty();
    seed_chain(&home);
    let unknown = format!("sha256:{}", "ab".repeat(32));

    let out = home.mvmctl(&["trust", "audit", "decisions", "trace", &unknown]);
    assert_refused(&out, &format!("tracing decision chain for '{unknown}'"));
    assert!(
        text(&out).contains(&format!("missing decision record {unknown}")),
        "{}",
        text(&out)
    );
}

#[test]
fn decisions_trace_refuses_a_chain_through_a_tampered_record() {
    let home = Home::empty();
    let [_, b, c] = seed_chain(&home);
    tamper(&home, &b);

    let out = home.mvmctl(&["trust", "audit", "decisions", "trace", &c.decision_id.0]);
    assert_refused(
        &out,
        &format!("missing decision record {}", b.decision_id.0),
    );
}

// ---- prove against a published root ----

/// `prove --json`, with the proof half written out for `verify-inclusion`.
fn prove(home: &Home, selector: &str) -> (serde_json::Value, PathBuf) {
    let out = home.mvmctl(&["trust", "audit", "prove", selector, "--json"]);
    assert_success(&out);
    let value = json(&out);
    let path = home.path("proof.json");
    std::fs::write(&path, value["proof"].to_string()).unwrap();
    (value, path)
}

#[test]
fn a_proof_made_after_publish_root_verifies_against_that_root() {
    let home = Home::with_chain(&["plan-a", "plan-b", "plan-c"]);
    assert_success(&home.mvmctl(&["trust", "audit", "publish-root"]));
    let (value, proof) = prove(&home, "plan-c");
    assert_eq!(
        value["proof"]["tree_size"],
        value["signed_root"]["tree_size"]
    );
    assert_eq!(value["proof"]["root"], value["signed_root"]["root_hash"]);
    assert_success(&home.verify_inclusion(&proof, &[]));
}

#[test]
fn prove_refuses_an_entry_newer_than_the_published_root() {
    let home = Home::with_chain(&["plan-a"]);
    assert_success(&home.mvmctl(&["trust", "audit", "publish-root"]));
    home.append(&["plan-late"]);
    let out = home.mvmctl(&["trust", "audit", "prove", "plan-late"]);
    assert_refused(&out, "newer than the published root");
}

#[test]
fn prove_refuses_a_published_root_the_chain_no_longer_matches() {
    let home = Home::with_chain(&["plan-a", "plan-b"]);
    assert_success(&home.mvmctl(&["trust", "audit", "publish-root"]));
    let mut root = home.published_root();
    root.root_hash = "00".repeat(32);
    std::fs::write(home.root_path(), serde_json::to_string(&root).unwrap()).unwrap();
    let out = home.mvmctl(&["trust", "audit", "prove", "plan-a"]);
    assert_refused(&out, "does not match the published root");
}

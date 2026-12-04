//! Merkle transparency log: `publish-root`, `prove` and `verify-inclusion`.

use super::*;

/// Build, sign, and publish a Merkle root over the tenant's audit chain.
pub(super) fn audit_publish_root(tenant: &str) -> Result<()> {
    let signer =
        host_keypair::load_or_init().context("loading host signer to publish audit root")?;
    let emitter = AuditEmitter::new(signer.signing).context("opening host audit emitter")?;
    let signed = emitter
        .publish_root(tenant)
        .with_context(|| format!("publishing Merkle root for tenant '{tenant}'"))?;
    let path = mvm_core::config::audit_root_path(tenant);
    ui::success(&format!(
        "published Merkle root for tenant '{tenant}': root {root} over {n} entries -> {path}",
        root = signed.root_hash,
        n = signed.tree_size,
        path = path.display(),
    ));
    Ok(())
}

/// Build an inclusion proof for the selector-resolved leaf and print it
/// (paired with the current signed root) as JSON, or a one-line summary.
pub(super) fn audit_prove(tenant: &str, selector: &str, json: bool) -> Result<()> {
    use mvm_contract::merkle::build_inclusion_proof;

    let signer =
        host_keypair::load_or_init().context("loading host signer to build inclusion proof")?;
    let dir = default_audit_dir()?;
    // Read the verified leaf set once; the selector resolves against exactly
    // the leaves the proof is built over, so indices can't drift.
    let leaves = mvm_client::audit::chain::merkle::read_leaves(&dir, tenant, &signer.verifying)
        .with_context(|| format!("reading the verified audit chain for tenant '{tenant}'"))?;
    // A published root covers only the entries that existed when it was signed,
    // and every command appends to the chain, so prove against that prefix.
    let root_path = mvm_core::config::audit_root_path(tenant);
    let signed_root: Option<SignedAuditRoot> = if root_path.exists() {
        let raw = std::fs::read_to_string(&root_path)
            .with_context(|| format!("reading signed root {}", root_path.display()))?;
        Some(
            serde_json::from_str(&raw)
                .with_context(|| format!("decoding signed root {}", root_path.display()))?,
        )
    } else {
        None
    };
    let covered = match &signed_root {
        Some(root) => covered_leaves(&leaves, root)?,
        None => &leaves[..],
    };
    let index = resolve_selector(covered, selector).map_err(|e| {
        match resolve_selector(&leaves, selector) {
            Ok(newer) if newer >= covered.len() => anyhow::anyhow!(
                "line {newer} is newer than the published root, which covers {} entries; \
                 run `mvmctl trust audit publish-root` again",
                covered.len()
            ),
            _ => e,
        }
    })?;
    let proof = build_inclusion_proof(covered, index)
        .map_err(|e| anyhow::anyhow!("building inclusion proof for leaf {index}: {e}"))?;

    if json {
        let out = serde_json::json!({ "proof": proof, "signed_root": signed_root });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        ui::info(&format!(
            "inclusion proof: leaf {idx} of {n} (root {root})",
            idx = proof.leaf_index,
            n = proof.tree_size,
            root = proof.root,
        ));
        if signed_root.is_none() {
            ui::warn(&format!(
                "no published root at {}; run `mvmctl trust audit publish-root` first \
                 so `verify-inclusion` has a signed root to bind against.",
                root_path.display()
            ));
        }
    }
    Ok(())
}

/// The chain lines a published root signed over.
fn covered_leaves<'a>(leaves: &'a [String], root: &SignedAuditRoot) -> Result<&'a [String]> {
    usize::try_from(root.tree_size)
        .ok()
        .and_then(|size| leaves.get(..size))
        .filter(|prefix| hex::encode(mvm_contract::merkle::merkle_root(prefix)) == root.root_hash)
        .with_context(|| {
            format!(
                "the audit chain ({} entries) does not match the published root over {} entries; \
                 run `mvmctl trust audit verify`",
                leaves.len(),
                root.tree_size
            )
        })
}

/// Resolve a `prove` selector to a 0-based leaf index over `leaves`.
///
/// Accepts a numeric line index, a `plan_id`, or `sha256:<hex>` of the exact
/// audit line. Every non-numeric interpretation is collected across all
/// lines; a selector matching more than one line is refused as ambiguous so
/// the resolution is fail-closed.
fn resolve_selector(leaves: &[String], selector: &str) -> Result<usize> {
    use sha2::{Digest, Sha256};

    // 1. numeric 0-based line index.
    if let Ok(idx) = selector.parse::<usize>() {
        if idx >= leaves.len() {
            anyhow::bail!(
                "line index {idx} out of range: the chain has {} entries",
                leaves.len()
            );
        }
        return Ok(idx);
    }

    // 2 & 3. a `sha256:<hex>` line hash and/or a plan_id. Collect every match.
    let line_hash_want = selector
        .strip_prefix("sha256:")
        .map(str::to_ascii_lowercase);
    let mut matches: Vec<usize> = Vec::new();
    for (i, line) in leaves.iter().enumerate() {
        let mut matched = false;
        if let Some(want) = &line_hash_want {
            let got = hex::encode(Sha256::digest(line.as_bytes()));
            if &got == want {
                matched = true;
            }
        }
        if !matched
            && let Ok(env) = serde_json::from_str::<SignedEnvelope>(line)
            && env.entry.plan_id.0 == selector
        {
            matched = true;
        }
        if matched {
            matches.push(i);
        }
    }

    match matches.as_slice() {
        [] => anyhow::bail!("selector '{selector}' matched no audit line in the chain"),
        [only] => Ok(*only),
        many => anyhow::bail!(
            "selector '{selector}' is ambiguous: it matches {} lines (indices {many:?}); \
             use a numeric line index or a `sha256:<hex>` line hash to disambiguate",
            many.len()
        ),
    }
}

/// Verify an inclusion proof against a host-signed root — the full
/// membership check. Loads the proof, the signed root, and the trusted host
/// key, then enforces the composition via [`run_verify_inclusion`].
pub(super) fn audit_verify_inclusion(
    proof_arg: &str,
    root_path: Option<&std::path::Path>,
    pubkey_path: Option<&std::path::Path>,
    tenant: &str,
) -> Result<()> {
    // 1. load the inclusion proof (file or stdin).
    let proof_raw = if proof_arg == "-" {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
            .context("reading inclusion proof from stdin")?;
        buf
    } else {
        std::fs::read_to_string(proof_arg)
            .with_context(|| format!("reading inclusion proof {proof_arg}"))?
    };
    let proof: InclusionProof =
        serde_json::from_str(&proof_raw).context("decoding inclusion-proof JSON")?;

    // 2. load the signed root (default: ~/.mvm/audit/<tenant>.root.json).
    let root_path = root_path
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| mvm_core::config::audit_root_path(tenant));
    let root_raw = std::fs::read_to_string(&root_path)
        .with_context(|| format!("reading signed root {}", root_path.display()))?;
    let signed_root: SignedAuditRoot =
        serde_json::from_str(&root_raw).context("decoding signed-root JSON")?;

    // 3. load the trusted host verifying key (default: host-signer.pub).
    let vk = match pubkey_path {
        Some(p) => load_verifying_key(p)?,
        None => {
            host_keypair::load_or_init()
                .context("loading host signer public key")?
                .verifying
        }
    };

    // 4-7: the composition. Fail closed naming the failed check.
    let message = run_verify_inclusion(&proof, &signed_root, &vk, tenant)?;
    ui::success(&message);
    Ok(())
}

/// The full inclusion-membership check as a pure function, so the security
/// composition is unit-testable without touching the filesystem.
///
/// Enforces, in order and fail-closed:
///   1. the signed root verifies under the trusted host key;
///   2. the signed root is for the tenant the caller intended
///      (`signed_root.tenant == expected_tenant`) — a genuinely-signed root
///      for a different tenant is not evidence for this one;
///   3. the inclusion proof is internally consistent (folds to its own root);
///   4. the proof binds to THIS signed root — `root_hash` and `tree_size`
///      must match.
///
/// Only when all hold does it return the success message. A proof that
/// self-verifies but whose embedded root differs from the host-signed root is
/// rejected at step 4 — self-consistency is not membership.
fn run_verify_inclusion(
    proof: &InclusionProof,
    signed_root: &SignedAuditRoot,
    vk: &VerifyingKey,
    expected_tenant: &str,
) -> Result<String> {
    verify_membership(proof, signed_root, vk, expected_tenant)?;
    Ok(format!(
        "verified: entry at index {idx} of {n} is in the host-signed log (root {root})",
        idx = proof.leaf_index,
        n = proof.tree_size,
        root = signed_root.root_hash,
    ))
}

/// Load a trusted Ed25519 verifying key from a file. Accepts the raw
/// 32-byte form (`~/.mvm/keys/host-signer.pub`), 64-char hex, or base64.
pub(in crate::commands) fn load_verifying_key(path: &std::path::Path) -> Result<VerifyingKey> {
    let raw =
        std::fs::read(path).with_context(|| format!("reading pubkey file {}", path.display()))?;
    // Raw 32-byte key half — the on-disk host-signer.pub shape.
    if raw.len() == 32 {
        let arr: [u8; 32] = raw.as_slice().try_into().expect("length checked");
        return VerifyingKey::from_bytes(&arr)
            .with_context(|| format!("parsing raw pubkey {}", path.display()));
    }
    // Otherwise the file is text: hex (64 chars) or base64.
    let text = String::from_utf8(raw).with_context(|| {
        format!(
            "pubkey file {} is neither 32 raw bytes nor UTF-8 text",
            path.display()
        )
    })?;
    let text = text.trim();
    let bytes = hex::decode(text)
        .ok()
        .filter(|b| b.len() == 32)
        .or_else(|| {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .ok()
                .or_else(|| {
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(text)
                        .ok()
                })
                .filter(|b| b.len() == 32)
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "pubkey file {} did not contain a 32-byte Ed25519 key (raw, hex, or base64)",
                path.display()
            )
        })?;
    let arr: [u8; 32] = bytes.as_slice().try_into().expect("length checked");
    VerifyingKey::from_bytes(&arr).with_context(|| format!("parsing pubkey {}", path.display()))
}

#[cfg(test)]
pub(super) mod merkle_verb_tests {
    use super::*;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use mvm_contract::merkle::{
        build_inclusion_proof, merkle_root, root_signing_bytes, verify_inclusion,
    };
    use rand::Rng;

    pub(in crate::commands::ops::audit) fn fresh_key() -> SigningKey {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        SigningKey::from_bytes(&seed)
    }

    fn lines(n: usize) -> Vec<String> {
        (0..n).map(|i| format!(r#"{{"line":{i}}}"#)).collect()
    }

    /// Sign a root over `leaves` exactly the way `publish_root` does.
    pub(in crate::commands::ops::audit) fn sign_root(
        key: &SigningKey,
        tenant: &str,
        leaves: &[String],
    ) -> SignedAuditRoot {
        sign_root_fields(
            key,
            tenant,
            leaves.len() as u64,
            &hex::encode(merkle_root(leaves)),
        )
    }

    /// Sign a root over caller-chosen `tree_size` / `root_hash` (to isolate the
    /// tree_size-binding check, which needs a validly-signed-but-mismatched root).
    fn sign_root_fields(
        key: &SigningKey,
        tenant: &str,
        tree_size: u64,
        root_hash: &str,
    ) -> SignedAuditRoot {
        let timestamp = "2026-07-26T00:00:00Z".to_string();
        let payload = root_signing_bytes(tenant, tree_size, root_hash, &timestamp).unwrap();
        let sig = key.sign(&payload);
        SignedAuditRoot {
            tenant: tenant.to_string(),
            tree_size,
            root_hash: root_hash.to_string(),
            timestamp,
            signature: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
            signer_pubkey: hex::encode(key.verifying_key().to_bytes()),
        }
    }

    // ---- run_verify_inclusion composition ----

    #[test]
    fn composition_accepts_valid_proof_against_signed_root() {
        let key = fresh_key();
        let vk = key.verifying_key();
        let leaves = lines(5);
        let signed = sign_root(&key, "local", &leaves);
        let proof = build_inclusion_proof(&leaves, 2).unwrap();
        let msg = run_verify_inclusion(&proof, &signed, &vk, "local").unwrap();
        assert!(msg.contains("index 2 of 5"), "{msg}");
        assert!(msg.contains(&signed.root_hash), "{msg}");
    }

    #[test]
    fn composition_rejects_self_consistent_proof_over_a_different_root() {
        // THE CRUX: a proof that self-verifies (verify_inclusion Ok) with the
        // SAME tree_size as the signed root, but whose embedded root differs.
        // Self-consistency is not membership — it must be rejected at the
        // root-binding step.
        let key = fresh_key();
        let vk = key.verifying_key();
        let signed = sign_root(&key, "local", &lines(5)); // root A, size 5
        let foreign_leaves: Vec<String> = (0..5).map(|i| format!(r#"{{"forged":{i}}}"#)).collect(); // root B, size 5
        let proof = build_inclusion_proof(&foreign_leaves, 2).unwrap();
        // Sanity: the forged proof self-verifies and its size matches.
        assert!(verify_inclusion(&proof).is_ok());
        assert_eq!(proof.tree_size, signed.tree_size);
        assert_ne!(proof.root, signed.root_hash);

        let err = run_verify_inclusion(&proof, &signed, &vk, "local").unwrap_err();
        assert!(
            format!("{err:#}").contains("root binding failed"),
            "{err:#}"
        );
    }

    #[test]
    fn composition_rejects_tampered_signed_root() {
        // Tamper the signed root's root_hash: the signature no longer covers
        // it, so verify_signed_root refuses before the proof is even folded.
        let key = fresh_key();
        let vk = key.verifying_key();
        let leaves = lines(5);
        let mut signed = sign_root(&key, "local", &leaves);
        let proof = build_inclusion_proof(&leaves, 0).unwrap();
        signed.root_hash = hex::encode([0xabu8; 32]);
        let err = run_verify_inclusion(&proof, &signed, &vk, "local").unwrap_err();
        assert!(
            format!("{err:#}").contains("signed-root verification failed"),
            "{err:#}"
        );
    }

    #[test]
    fn composition_rejects_signed_root_under_wrong_key() {
        // The signed root is valid, but we hand verify the WRONG trusted key.
        let key = fresh_key();
        let leaves = lines(4);
        let signed = sign_root(&key, "local", &leaves);
        let proof = build_inclusion_proof(&leaves, 1).unwrap();
        let wrong_vk = fresh_key().verifying_key();
        let err = run_verify_inclusion(&proof, &signed, &wrong_vk, "local").unwrap_err();
        assert!(
            format!("{err:#}").contains("signed-root verification failed"),
            "{err:#}"
        );
    }

    #[test]
    fn composition_rejects_wrong_entry_proof() {
        // A proof for a real tree whose leaf_index is re-pointed folds to a
        // different root → verify_inclusion fails before any binding check.
        let key = fresh_key();
        let vk = key.verifying_key();
        let leaves = lines(8);
        let signed = sign_root(&key, "local", &leaves);
        let mut proof = build_inclusion_proof(&leaves, 3).unwrap();
        proof.leaf_index = 4;
        let err = run_verify_inclusion(&proof, &signed, &vk, "local").unwrap_err();
        assert!(
            format!("{err:#}").contains("inclusion-proof verification failed"),
            "{err:#}"
        );
    }

    #[test]
    fn composition_rejects_tree_size_mismatch() {
        // Isolate the tree_size binding: sign a root that claims the SAME
        // root_hash the proof folds to, but a different tree_size. The
        // signature is valid and the proof self-verifies, so only the
        // tree_size bind can catch it.
        let key = fresh_key();
        let vk = key.verifying_key();
        let leaves = lines(5);
        let proof = build_inclusion_proof(&leaves, 0).unwrap();
        let signed = sign_root_fields(&key, "local", 99, &proof.root);
        let err = run_verify_inclusion(&proof, &signed, &vk, "local").unwrap_err();
        assert!(
            format!("{err:#}").contains("tree-size binding failed"),
            "{err:#}"
        );
    }

    #[test]
    fn composition_rejects_root_for_a_different_tenant() {
        // A genuinely-signed root+proof for tenant `beta` must NOT count as
        // evidence for tenant `acme` — the signed `tenant` field is checked
        // against the caller's intent, fail closed. Same key, same valid
        // signature: only the tenant binding catches the mix-up.
        let key = fresh_key();
        let vk = key.verifying_key();
        let leaves = lines(5);
        let signed = sign_root(&key, "beta", &leaves);
        let proof = build_inclusion_proof(&leaves, 2).unwrap();

        let err = run_verify_inclusion(&proof, &signed, &vk, "acme").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("tenant binding failed"), "{msg}");
        assert!(msg.contains("beta") && msg.contains("acme"), "{msg}");

        // The same root+proof verifies when the intended tenant matches.
        let ok = run_verify_inclusion(&proof, &signed, &vk, "beta").unwrap();
        assert!(ok.contains("index 2 of 5"), "{ok}");
    }

    // ---- resolve_selector ----

    /// Seed a real chain of SignedEnvelope lines via `FileAuditSigner`,
    /// returning the verified leaf set. `plan_ids` names each entry's plan_id.
    fn seed_leaves(plan_ids: &[&str]) -> (tempfile::TempDir, Vec<String>) {
        seed_leaves_with_key(plan_ids, fresh_key())
    }

    pub(in crate::commands::ops::audit) fn seed_leaves_with_key(
        plan_ids: &[&str],
        key: SigningKey,
    ) -> (tempfile::TempDir, Vec<String>) {
        use mvm_client::audit::chain::supervisor::{AuditSigner, FileAuditSigner, PlanAuditEntry};
        use std::collections::BTreeMap;

        let _env = mvm_core::util::test_env::TestEnv::new();
        let dir = tempfile::tempdir().unwrap();
        let chain_dir = dir.path().join("audit");
        std::fs::create_dir_all(&chain_dir).unwrap();
        let vk = key.verifying_key();
        let signer = FileAuditSigner::open(key, &chain_dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for (i, plan_id) in plan_ids.iter().enumerate() {
            let entry = PlanAuditEntry {
                timestamp: mvm_core::util::time::utc_timestamp_now(),
                tenant: mvm_core::plan::TenantId("local".to_string()),
                plan_id: mvm_core::plan::PlanId(plan_id.to_string()),
                plan_version: 1,
                bundle_id: None,
                bundle_version: None,
                image_name: "img".to_string(),
                image_sha256: "abc".to_string(),
                event: format!("e-{i}"),
                caller_commitment: None,
                labels: BTreeMap::new(),
            };
            rt.block_on(signer.sign_and_emit(&entry)).unwrap();
        }
        let leaves =
            mvm_client::audit::chain::merkle::read_leaves(&chain_dir, "local", &vk).unwrap();
        (dir, leaves)
    }

    #[test]
    fn resolve_selector_numeric_index() {
        let leaves = lines(4);
        assert_eq!(resolve_selector(&leaves, "0").unwrap(), 0);
        assert_eq!(resolve_selector(&leaves, "3").unwrap(), 3);
    }

    #[test]
    fn resolve_selector_numeric_out_of_range_refused() {
        let leaves = lines(3);
        let err = resolve_selector(&leaves, "3").unwrap_err();
        assert!(format!("{err:#}").contains("out of range"), "{err:#}");
    }

    #[test]
    fn resolve_selector_line_hash() {
        use sha2::{Digest, Sha256};
        let leaves = lines(4);
        let want = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(leaves[2].as_bytes()))
        );
        assert_eq!(resolve_selector(&leaves, &want).unwrap(), 2);
    }

    #[test]
    fn resolve_selector_no_match_refused() {
        let leaves = lines(3);
        let err = resolve_selector(&leaves, "sha256:deadbeef").unwrap_err();
        assert!(
            format!("{err:#}").contains("matched no audit line"),
            "{err:#}"
        );
    }

    #[test]
    fn resolve_selector_unique_plan_id() {
        let (_dir, leaves) = seed_leaves(&["plan-a", "plan-b", "plan-c"]);
        assert_eq!(resolve_selector(&leaves, "plan-b").unwrap(), 1);
    }

    #[test]
    fn resolve_selector_ambiguous_plan_id_refused() {
        // Two lines carry the same plan_id → the selector is ambiguous and
        // must be refused (fail closed) rather than silently proving one.
        let (_dir, leaves) = seed_leaves(&["plan-x", "plan-dup", "plan-dup"]);
        let err = resolve_selector(&leaves, "plan-dup").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("ambiguous"), "{msg}");
    }

    #[test]
    fn prove_selector_to_verify_inclusion_round_trip() {
        // End-to-end over real SignedEnvelope leaves: resolve a plan_id, build
        // the proof over the exact leaf bytes, sign a matching root, and run
        // the full composition. The leaf bytes fold to `merkle_root(leaves)`
        // independent of which key signed the chain, so signing the root with
        // a fresh key exercises the proof↔root binding faithfully.
        let (_dir, leaves) = seed_leaves(&["plan-a", "plan-b", "plan-c", "plan-d"]);
        let key = fresh_key();
        let idx = resolve_selector(&leaves, "plan-c").unwrap();
        assert_eq!(idx, 2);
        let proof = build_inclusion_proof(&leaves, idx).unwrap();
        let signed = sign_root(&key, "local", &leaves);
        let msg = run_verify_inclusion(&proof, &signed, &key.verifying_key(), "local").unwrap();
        assert!(msg.contains("index 2 of 4"), "{msg}");
    }

    // ---- load_verifying_key ----

    #[test]
    fn load_verifying_key_raw_32_bytes() {
        let key = fresh_key();
        let vk = key.verifying_key();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host-signer.pub");
        std::fs::write(&path, vk.to_bytes()).unwrap();
        let loaded = load_verifying_key(&path).unwrap();
        assert_eq!(loaded.to_bytes(), vk.to_bytes());
    }

    #[test]
    fn load_verifying_key_hex_text() {
        let key = fresh_key();
        let vk = key.verifying_key();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pub.hex");
        std::fs::write(&path, format!("{}\n", hex::encode(vk.to_bytes()))).unwrap();
        let loaded = load_verifying_key(&path).unwrap();
        assert_eq!(loaded.to_bytes(), vk.to_bytes());
    }

    #[test]
    fn load_verifying_key_rejects_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.pub");
        std::fs::write(&path, "not-a-key").unwrap();
        assert!(load_verifying_key(&path).is_err());
    }
}

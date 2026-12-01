//! Chain-signed audit for egress secrets (claim 13).
//!
//! Every event here is in the `Secret` category and carries **metadata only** —
//! the secret name, the destination, the auth-type — and **never the value**.
//! This is claim 13's "no raw secret value crosses the audit chain": the label
//! set is fixed and value-free, so a chain reader (or a leaked chain file)
//! learns *where* a secret went, never *what* it is. The entries ride the same
//! chain-signed stream as the claim-8 plan events, so `verify_audit_chain`
//! (surfaced by `mvmctl trust audit verify`) detects any tampering.

use mvm_contract::ir::AuthType;

use crate::keyholder::{OAuthRefreshObserver, OAuthRefreshOutcome};
use crate::supervisor::audit::audit_recorder::{EventCategory, Recorder, RecorderError};
use mvm_core::policy::RewriteProofRecord;

fn auth_type_label(t: AuthType) -> &'static str {
    match t {
        AuthType::Sigv4 => "sigv4",
        AuthType::Hmac => "hmac",
        AuthType::Bearer => "bearer",
        AuthType::Basic => "basic",
    }
}

/// Emit `secret.substituted { name, destination, auth_type }` — one per secret
/// the endpoint substituted into an outbound request. Metadata only (claim 13).
pub async fn emit_secret_substituted(
    recorder: &Recorder,
    secret_name: &str,
    destination: &str,
    auth_type: AuthType,
) -> Result<(), RecorderError> {
    recorder
        .record_unbound(
            EventCategory::Secret,
            "secret.substituted",
            [
                ("name".to_string(), secret_name.to_string()),
                ("destination".to_string(), destination.to_string()),
                (
                    "auth_type".to_string(),
                    auth_type_label(auth_type).to_string(),
                ),
            ],
        )
        .await
}

/// How a forward that carried a substituted credential ended.
///
/// Recorded separately from `secret.substituted`, which is written when the
/// request is handed to the forward leg: from that point the destination may
/// have the credential whether or not a response ever arrives, so the two
/// facts are two entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardOutcome {
    /// The upstream response was delivered to the workload in full.
    Completed,
    /// The forward leg failed before a response head arrived: connect, TLS,
    /// timeout, or an upstream that closed early.
    UpstreamFailed,
    /// The request body could not be streamed to the forward leg.
    RequestFailed,
    /// The upstream response body failed partway.
    ResponseFailed,
    /// The response was refused by a fail-closed transform before it reached
    /// the workload.
    ResponseRefused,
    /// The workload stopped reading the response.
    Canceled,
}

/// Whether a forward leg dialed its destination directly or through the
/// operator's upstream proxy. Recorded beside the outcome so a proxied
/// connection never reads as a direct one in the chain.
///
/// `NoProxyBypass` is a direct dial too, but it is recorded apart from
/// `Direct`: a bypass is an operator-declared exception to a configured
/// proxy, and a chain reader must be able to tell it from a leg that had no
/// proxy to take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardPath {
    Direct,
    Proxy,
    NoProxyBypass,
}

impl ForwardPath {
    /// The fixed label recorded in the chain.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Proxy => "proxy",
            Self::NoProxyBypass => "no_proxy",
        }
    }
}

impl ForwardOutcome {
    /// The fixed label recorded in the chain.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::UpstreamFailed => "upstream_failed",
            Self::RequestFailed => "request_failed",
            Self::ResponseFailed => "response_failed",
            Self::ResponseRefused => "response_refused",
            Self::Canceled => "canceled",
        }
    }
}

/// Emit `secret.forward_outcome { destination, outcome, via }` — how a forward
/// that carried a substituted credential ended, and whether the leg dialed
/// directly, went through the operator's upstream proxy, or was excepted by
/// its `NO_PROXY` list. `outcome` and `via` are fixed labels; no error text is
/// recorded, because an upstream error can quote the request URL.
pub async fn emit_secret_forward_outcome(
    recorder: &Recorder,
    destination: &str,
    outcome: ForwardOutcome,
    path: ForwardPath,
) -> Result<(), RecorderError> {
    recorder
        .record_unbound(
            EventCategory::Secret,
            "secret.forward_outcome",
            [
                ("destination".to_string(), destination.to_string()),
                ("outcome".to_string(), outcome.label().to_string()),
                ("via".to_string(), path.label().to_string()),
            ],
        )
        .await
}

/// Emit `secret.oauth_refresh { name, destination, outcome }` — how one step of
/// the host-side OAuth refresher ended for the secret `name`.
///
/// `destination` is the token endpoint's host, never its URL. `outcome` is a
/// fixed label: no error text is recorded, because a token endpoint's error can
/// echo the client secret it was sent. The client secret, the tokens, and the
/// response body never reach either field (claim 13).
pub async fn emit_secret_oauth_refresh(
    recorder: &Recorder,
    secret_name: &str,
    destination: &str,
    outcome: OAuthRefreshOutcome,
) -> Result<(), RecorderError> {
    recorder
        .record_unbound(
            EventCategory::Secret,
            "secret.oauth_refresh",
            [
                ("name".to_string(), secret_name.to_string()),
                ("destination".to_string(), destination.to_string()),
                ("outcome".to_string(), outcome.label().to_string()),
            ],
        )
        .await
}

/// The endpoint's refresher reports into the chain. Best-effort, like every
/// other emit on the endpoint: a failed write is logged, never fatal to the
/// refresh it describes.
#[async_trait::async_trait]
impl OAuthRefreshObserver for Recorder {
    async fn refresh_outcome(
        &self,
        secret_name: &str,
        destination: &str,
        outcome: OAuthRefreshOutcome,
    ) {
        if let Err(e) = emit_secret_oauth_refresh(self, secret_name, destination, outcome).await {
            tracing::warn!(error = %e, secret = %secret_name, "secret.oauth_refresh audit emit failed");
        }
    }
}

/// Emit `secret.redacted { destination, categories }` — the egress redactor
/// masked an *undeclared* secret-shaped / PII run out of an outbound request
/// before forwarding. `categories` is the comma-joined set
/// of rule names that fired (e.g. `openai-key,email`); the matched bytes are
/// never recorded (claim 13). `masked` is `false` when the destination is
/// audit-only (`--redact HOST=audit`): the rules fired but the bytes left as
/// the workload wrote them.
pub async fn emit_secret_redacted(
    recorder: &Recorder,
    destination: &str,
    categories: &str,
    masked: bool,
) -> Result<(), RecorderError> {
    recorder
        .record_unbound(
            EventCategory::Secret,
            "secret.redacted",
            [
                ("destination".to_string(), destination.to_string()),
                ("categories".to_string(), categories.to_string()),
                ("masked".to_string(), masked.to_string()),
            ],
        )
        .await
}

/// Emit `secret.placeholder_dropped { destination }` — a placeholder smuggled
/// onto the raw egress wire was dropped. Metadata only.
pub async fn emit_secret_placeholder_dropped(
    recorder: &Recorder,
    destination: &str,
) -> Result<(), RecorderError> {
    recorder
        .record_unbound(
            EventCategory::Secret,
            "secret.placeholder_dropped",
            [("destination".to_string(), destination.to_string())],
        )
        .await
}

/// Emit `secret.flow_refused { destination, reason }` — a flow to a
/// credentialed destination was refused before anything was forwarded.
///
/// `destination` is the authority the flow was admitted against, which the
/// connect-time flow entry already names. `reason` is one of a fixed set of
/// host-chosen labels; nothing the workload sent — no header value, no URL, no
/// body byte — ever reaches either field (claim 13).
///
/// This exists because a refusal is otherwise invisible to the chain: an
/// attempt to address a credentialed flow somewhere other than the authority
/// it was opened against is the single most interesting event on this path,
/// and without a record `trust audit verify` reads clean across it.
pub async fn emit_secret_flow_refused(
    recorder: &Recorder,
    destination: &str,
    reason: &str,
) -> Result<(), RecorderError> {
    recorder
        .record_unbound(
            EventCategory::Secret,
            "secret.flow_refused",
            [
                ("destination".to_string(), destination.to_string()),
                ("reason".to_string(), reason.to_string()),
            ],
        )
        .await
}

/// Emit `secret.reflection_scrubbed { name, destination, count }` — a response
/// from `destination` carried the value substituted for `name`, `count` times,
/// and each occurrence was replaced by the binding's placeholder before the
/// response reached the workload. Name and count only; never the value.
pub async fn emit_secret_reflection_scrubbed(
    recorder: &Recorder,
    secret_name: &str,
    destination: &str,
    count: u64,
) -> Result<(), RecorderError> {
    recorder
        .record_unbound(
            EventCategory::Secret,
            "secret.reflection_scrubbed",
            [
                ("name".to_string(), secret_name.to_string()),
                ("destination".to_string(), destination.to_string()),
                ("count".to_string(), count.to_string()),
            ],
        )
        .await
}

/// Emit one `secret.rewrite_proof` metadata record for an owned replace or
/// reinject event. The digests are keyed HMACs of the original and rewritten
/// bytes; no plaintext crosses the audit chain.
pub async fn emit_rewrite_proof(
    recorder: &Recorder,
    destination: &str,
    phase: &str,
    proof: &RewriteProofRecord,
) -> Result<(), RecorderError> {
    recorder
        .record_unbound(
            EventCategory::Secret,
            "secret.rewrite_proof",
            [
                ("destination".to_string(), destination.to_string()),
                ("phase".to_string(), phase.to_string()),
                ("flow_id".to_string(), proof.flow_id.0.clone()),
                ("event_index".to_string(), proof.event_index.to_string()),
                (
                    "class".to_string(),
                    format!("{:?}", proof.class).to_ascii_lowercase(),
                ),
                (
                    "surface".to_string(),
                    format!("{:?}", proof.surface).to_ascii_lowercase(),
                ),
                (
                    "field_name".to_string(),
                    proof.field_name.clone().unwrap_or_default(),
                ),
                ("offset".to_string(), proof.offset.to_string()),
                ("original_len".to_string(), proof.original_len.to_string()),
                ("rewritten_len".to_string(), proof.rewritten_len.to_string()),
                ("token_id".to_string(), proof.token_id.0.clone()),
                (
                    "original_hmac_sha256".to_string(),
                    proof.original_hmac_sha256.clone(),
                ),
                (
                    "rewritten_hmac_sha256".to_string(),
                    proof.rewritten_hmac_sha256.clone(),
                ),
                ("policy_decision".to_string(), proof.policy_decision.clone()),
                (
                    "authorization_decision".to_string(),
                    proof.authorization_decision.clone(),
                ),
            ],
        )
        .await
}

#[cfg(test)]
mod tests {
    /// Each outcome has its own label, so the chain can tell a completed
    /// forward from any failure and the failures from each other.
    #[test]
    fn every_forward_outcome_has_a_distinct_label() {
        let outcomes = [
            ForwardOutcome::Completed,
            ForwardOutcome::UpstreamFailed,
            ForwardOutcome::RequestFailed,
            ForwardOutcome::ResponseFailed,
            ForwardOutcome::ResponseRefused,
            ForwardOutcome::Canceled,
        ];
        let labels: std::collections::BTreeSet<&str> =
            outcomes.iter().map(|outcome| outcome.label()).collect();
        assert_eq!(labels.len(), outcomes.len());
    }

    /// Each forward path has its own label: a proxied leg, a NO_PROXY bypass,
    /// and a direct dial are three different facts, and collapsing any two
    /// would let one read as another in the chain.
    #[test]
    fn every_forward_path_has_a_distinct_label() {
        let paths = [
            ForwardPath::Direct,
            ForwardPath::Proxy,
            ForwardPath::NoProxyBypass,
        ];
        let labels: std::collections::BTreeSet<&str> =
            paths.iter().map(|path| path.label()).collect();
        assert_eq!(labels.len(), paths.len());
        // The wire strings are pinned: downstream readers grep these literals.
        assert_eq!(ForwardPath::Direct.label(), "direct");
        assert_eq!(ForwardPath::Proxy.label(), "proxy");
        assert_eq!(ForwardPath::NoProxyBypass.label(), "no_proxy");
    }

    /// Each refresh outcome has its own label, so the chain can tell a refresh
    /// from a failed attempt, a policy refusal, and the loop giving up.
    #[test]
    fn every_oauth_refresh_outcome_has_a_distinct_label() {
        let outcomes = [
            OAuthRefreshOutcome::Refreshed,
            OAuthRefreshOutcome::Failed,
            OAuthRefreshOutcome::PolicyDenied,
            OAuthRefreshOutcome::Stopped,
        ];
        let labels: std::collections::BTreeSet<&str> =
            outcomes.iter().map(|outcome| outcome.label()).collect();
        assert_eq!(labels.len(), outcomes.len());
    }

    use super::*;
    use crate::supervisor::audit::audit_file::{FileAuditSigner, verify_audit_chain};
    use ed25519_dalek::SigningKey;
    use mvm_core::plan::TenantId;
    use std::sync::Arc;
    use tempfile::tempdir;

    struct RecorderFixture {
        recorder: Recorder,
        vk: ed25519_dalek::VerifyingKey,
        // Drop the signer before restoring the home used by directory classification.
        _environment: mvm_core::util::test_env::TestEnv,
    }

    fn recorder_at(file: &std::path::Path) -> RecorderFixture {
        let environment = mvm_core::util::test_env::TestEnv::new();
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let vk = signing.verifying_key();
        let signer = FileAuditSigner::open_file(signing, file).unwrap();
        RecorderFixture {
            recorder: Recorder::new(Arc::new(signer), TenantId("local".into())),
            vk,
            _environment: environment,
        }
    }

    #[test]
    fn recorder_fixture_owns_its_home_until_the_recorder_is_dropped() {
        mvm_core::util::test_env::isolated_env_probe(|| {
            let previous_home = std::env::var_os("MVM_HOME");
            let dir = tempdir().unwrap();
            let fixture = recorder_at(&dir.path().join("audit.jsonl"));
            let fixture_home = std::path::PathBuf::from(mvm_core::config::mvm_home());
            assert_ne!(Some(fixture_home.as_os_str()), previous_home.as_deref());
            assert!(fixture_home.is_dir());
            drop(fixture);
            assert_eq!(std::env::var_os("MVM_HOME"), previous_home);
            assert!(!fixture_home.exists());
        });
    }

    // The signed `entry` payloads only — the claim-13 surface. The opaque
    // base64 `signature`/`prev_hash` fields carry arbitrary bytes that can spell
    // any substring (the signature covers a wall-clock timestamp, so it varies
    // per run); scanning them for value leaks is nondeterministic and wrong.
    fn entry_payloads(chain: &str) -> String {
        chain
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let v: serde_json::Value = serde_json::from_str(l).unwrap();
                v["entry"].to_string()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[tokio::test]
    async fn substituted_event_is_metadata_only_and_chain_verifies() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("audit.jsonl");
        let fixture = recorder_at(&file);
        let (recorder, vk) = (&fixture.recorder, &fixture.vk);

        emit_secret_substituted(recorder, "openai", "api.openai.com", AuthType::Bearer)
            .await
            .unwrap();

        let chain = std::fs::read_to_string(&file).unwrap();
        assert!(chain.contains("secret.substituted"));
        assert!(chain.contains("openai"));
        assert!(chain.contains("api.openai.com"));
        assert!(chain.contains("bearer"));
        // claim 13: the value never appears in the signed entry.
        let payloads = entry_payloads(&chain);
        assert!(
            !payloads.contains("sk-live"),
            "audit chain must not carry the secret value: {payloads}"
        );

        assert_eq!(verify_audit_chain(&file, vk).unwrap(), 1);
    }

    #[tokio::test]
    async fn oauth_refresh_event_is_metadata_only_and_chain_verifies() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("audit.jsonl");
        let fixture = recorder_at(&file);
        let (recorder, vk) = (&fixture.recorder, &fixture.vk);

        emit_secret_oauth_refresh(
            recorder,
            "oauth-secret",
            "auth.example.com",
            OAuthRefreshOutcome::Refreshed,
        )
        .await
        .unwrap();
        // The observer impl writes the same entry.
        recorder
            .refresh_outcome(
                "oauth-secret",
                "auth.example.com",
                OAuthRefreshOutcome::PolicyDenied,
            )
            .await;

        let chain = std::fs::read_to_string(&file).unwrap();
        let entries: Vec<serde_json::Value> = chain
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["entry"].clone())
            .collect();
        assert_eq!(entries.len(), 2);
        for (entry, outcome) in entries.iter().zip(["refreshed", "policy_denied"]) {
            assert_eq!(entry["event"], "secret.oauth_refresh");
            assert_eq!(entry["labels"]["name"], "oauth-secret");
            assert_eq!(entry["labels"]["destination"], "auth.example.com");
            assert_eq!(entry["labels"]["outcome"], outcome);
        }
        // claim 13: no client secret, token, or token URL in the signed entry.
        let payloads = entry_payloads(&chain);
        for leaked in [
            "the-client-secret",
            "fresh-access-token",
            "https://",
            "/token",
        ] {
            assert!(
                !payloads.contains(leaked),
                "audit chain must carry metadata only, found `{leaked}`: {payloads}"
            );
        }

        assert_eq!(verify_audit_chain(&file, vk).unwrap(), 2);
    }

    #[tokio::test]
    async fn a_tampered_entry_fails_verification() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("audit.jsonl");
        let fixture = recorder_at(&file);
        let (recorder, vk) = (&fixture.recorder, &fixture.vk);
        emit_secret_substituted(recorder, "openai", "api.openai.com", AuthType::Bearer)
            .await
            .unwrap();

        // Flip the destination label after signing.
        let tampered = std::fs::read_to_string(&file)
            .unwrap()
            .replace("api.openai.com", "evil.example.com");
        std::fs::write(&file, tampered).unwrap();
        assert!(verify_audit_chain(&file, vk).is_err());
    }

    #[tokio::test]
    async fn redacted_event_records_categories_and_destination_only() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("audit.jsonl");
        let fixture = recorder_at(&file);
        let (recorder, vk) = (&fixture.recorder, &fixture.vk);

        emit_secret_redacted(recorder, "api.openai.com", "openai-key,email", true)
            .await
            .unwrap();
        emit_secret_redacted(recorder, "logs.example.com", "openai-key", false)
            .await
            .unwrap();

        let chain = std::fs::read_to_string(&file).unwrap();
        let mut lines = chain.lines();
        assert!(lines.next().unwrap().contains("\"masked\":\"true\""));
        assert!(lines.next().unwrap().contains("\"masked\":\"false\""));
        assert!(chain.contains("secret.redacted"));
        assert!(chain.contains("api.openai.com"));
        assert!(chain.contains("openai-key,email"));
        // claim 13: the masked bytes / value never appear — only category names.
        let payloads = entry_payloads(&chain);
        assert!(
            !payloads.contains("sk-") && !payloads.contains("XXX"),
            "audit chain must carry no matched bytes: {payloads}"
        );
        assert_eq!(verify_audit_chain(&file, vk).unwrap(), 2);
    }

    #[tokio::test]
    async fn placeholder_dropped_event_records_destination() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("audit.jsonl");
        let fixture = recorder_at(&file);
        let (recorder, vk) = (&fixture.recorder, &fixture.vk);
        emit_secret_placeholder_dropped(recorder, "evil.example.com")
            .await
            .unwrap();
        let chain = std::fs::read_to_string(&file).unwrap();
        assert!(chain.contains("secret.placeholder_dropped"));
        assert!(chain.contains("evil.example.com"));
        assert_eq!(verify_audit_chain(&file, vk).unwrap(), 1);
    }

    #[tokio::test]
    async fn rewrite_proof_event_records_only_metadata_and_digests() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("audit.jsonl");
        let fixture = recorder_at(&file);
        let (recorder, vk) = (&fixture.recorder, &fixture.vk);
        let proof = RewriteProofRecord {
            flow_id: mvm_core::policy::RewriteFlowId("flow-1".into()),
            event_index: 1,
            class: mvm_core::policy::SensitiveClass::Pii,
            surface: mvm_core::policy::RewriteSurface::ResponseBody,
            field_name: None,
            offset: 3,
            original_len: 12,
            rewritten_len: 12,
            token_id: mvm_core::policy::OpaqueRewriteToken("mvmr1_x".into()),
            original_hmac_sha256: "abc".into(),
            rewritten_hmac_sha256: "def".into(),
            policy_decision: "replace:email".into(),
            authorization_decision: "runtime_owned".into(),
        };
        emit_rewrite_proof(recorder, "api.openai.com", "replace", &proof)
            .await
            .unwrap();

        let chain = std::fs::read_to_string(&file).unwrap();
        assert!(chain.contains("secret.rewrite_proof"));
        assert!(chain.contains("flow-1"));
        assert!(chain.contains("mvmr1_x"));
        let payloads = entry_payloads(&chain);
        assert!(!payloads.contains("alice@example.com"));
        assert_eq!(verify_audit_chain(&file, vk).unwrap(), 1);
    }
}

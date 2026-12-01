//! Per-destination egress redaction policy. Pure data; the destination
//! resolver lives in mvm-hostd (it needs `mvm_contract::ir::host_matches`,
//! which sits above mvm-core). The default masks curated secrets and
//! structured PII on every destination; a profile can only downgrade one
//! destination to audit-only.

use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::policy::policies::PiiPolicy;

/// Exists only to hold the signed-plan wire format (`{"action":"off"}`) of a
/// removed detector, so every plan keeps its bytes and its id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum EntropyMode {
    #[default]
    Off,
}

/// Exists only to hold the signed-plan wire format (`"off"`) of a removed
/// detector, so every plan keeps its bytes and its id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NameMode {
    #[default]
    Off,
}

/// Curated `SecretsScanner` disposition. Default Block — a known secret prefix
/// on egress is always a fail.
// allow(secret-debug): data-free disposition enum (audit/redact/block); carries no key material
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SecretAction {
    Audit,
    Redact,
    #[default]
    Block,
}

/// What to do at one destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct RedactionAction {
    pub entropy: EntropyMode,
    /// Structured PII for this destination. Default (empty) runs the always-on
    /// ruleset; `mode = "disabled"` skips PII here; a category list restricts it.
    pub pii: PiiPolicy,
    pub names: NameMode,
    /// Curated-secret disposition for this destination. Default `Block` masks;
    /// `Audit` observes a trusted sink without masking.
    pub secrets: SecretAction,
}

impl RedactionAction {
    /// `--redact HOST=audit`: curated secrets and structured PII are detected
    /// and reported but not masked.
    #[must_use]
    pub fn audit_only() -> Self {
        Self {
            pii: PiiPolicy {
                mode: Some("detect".into()),
                categories: Vec::new(),
            },
            secrets: SecretAction::Audit,
            ..Self::default()
        }
    }

    /// Whether what fires at this destination is masked: curated secrets are
    /// not audit-only and PII is not detect-only. `!masks()` is the one rule
    /// for "audit-only": it sets `masked=false` on the audit record, lists the
    /// destination on the receipt, refuses a bound credential there, and
    /// refuses an opaque tunnel to it when the action observes anything (a
    /// hand-written `{secrets: audit, pii: disabled}` observes nothing and is
    /// relayed opaque, unscanned). Secrets masked with detect-only PII is
    /// audit-only under this rule, because PII to it leaves unmasked.
    #[must_use]
    pub fn masks(&self) -> bool {
        self.secrets != SecretAction::Audit && self.pii.mode.as_deref() != Some("detect")
    }
}

/// One host-pattern → action mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionProfile {
    /// Host or `*.`-wildcard, matched by `host_matches` at resolve time.
    pub host: String,
    pub action: RedactionAction,
}

/// A workload's per-destination redaction policy. Absent / default ⇒ the
/// `default` action masks curated secrets and PII on every destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct RedactionPolicy {
    pub default: RedactionAction,
    pub profiles: Vec<RedactionProfile>,
}

impl RedactionPolicy {
    /// The destinations whose action does not mask (`!masks()`), with `*`
    /// standing for the default action. Empty when every destination masks.
    /// The audit record, admission and the credential refusal all read this.
    #[must_use]
    pub fn audit_only_hosts(&self) -> Vec<&str> {
        (!self.default.masks())
            .then_some("*")
            .into_iter()
            .chain(
                self.profiles
                    .iter()
                    .filter(|profile| !profile.action.masks())
                    .map(|profile| profile.host.as_str()),
            )
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_audit_profile_roundtrips() {
        let p = RedactionPolicy {
            default: RedactionAction::default(),
            profiles: vec![RedactionProfile {
                host: "*.untrusted.example".into(),
                action: RedactionAction::audit_only(),
            }],
        };
        let s = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<RedactionPolicy>(&s).unwrap(), p);
    }

    /// The removed detectors' other modes have no meaning any more, so a plan
    /// naming one is refused at parse rather than silently treated as off.
    #[test]
    fn a_removed_detector_mode_is_refused() {
        for action in [
            r#"{"entropy":{"action":"audit","min_bits_per_char":4.0,"min_run_len":20}}"#,
            r#"{"entropy":{"action":"redact","min_bits_per_char":4.0,"min_run_len":20}}"#,
            r#"{"names":"audit"}"#,
            r#"{"names":"redact"}"#,
        ] {
            assert!(
                serde_json::from_str::<RedactionAction>(action).is_err(),
                "{action}"
            );
        }
    }

    /// Every signed plan carries the default policy, so these bytes are inside
    /// every plan id; a change here moves the id of every plan.
    #[test]
    fn default_policy_wire_bytes_are_pinned() {
        const WIRE: &str = r#"{"default":{"entropy":{"action":"off"},"pii":{"mode":null,"categories":[]},"names":"off","secrets":"block"},"profiles":[]}"#;
        assert_eq!(
            serde_json::to_string(&RedactionPolicy::default()).unwrap(),
            WIRE
        );
        assert_eq!(
            serde_json::from_str::<RedactionPolicy>(WIRE).unwrap(),
            RedactionPolicy::default()
        );
    }

    #[test]
    fn unknown_field_is_rejected() {
        let json = r#"{ "default": {}, "bogus": 1 }"#;
        assert!(serde_json::from_str::<RedactionPolicy>(json).is_err());
    }

    #[test]
    fn the_default_masks_secrets_and_runs_the_always_on_pii_rules() {
        let p = RedactionPolicy::default();
        assert!(p.profiles.is_empty());
        assert_eq!(p.default.secrets, SecretAction::Block);
        assert_eq!(p.default.pii, PiiPolicy::default());
    }
}

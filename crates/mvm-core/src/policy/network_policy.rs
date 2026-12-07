//! Egress-policy logic — the policy's content identity.
//!
//! The DTO half (`HostPort`, `NetworkPreset`, `EgressMode`,
//! `NetworkPolicy`, the `BANNED_SSH_PORT`/`MANDATORY_DENY_RANGES`
//! consts, `is_banned_ssh_port`, every pure constructor/accessor, and
//! the `ipnet`-typed mandatory-deny predicates the egress projection
//! decides with) lives in `mvm_contract::policy::network_policy` and is
//! re-exported below so every existing `crate::policy::network_policy::X`
//! / `mvm_core::policy::network_policy::X` path keeps resolving unchanged.

pub use mvm_contract::policy::network_policy::{
    AiBudget, AiBudgetModel, AiPolicy, AiRequestBudget, BANNED_SSH_PORT, EgressMode, HostPort,
    MANDATORY_DENY_RANGES, NetworkPolicy, NetworkPolicyParseError, NetworkPreset, canonical_host,
    canonical_pattern, is_banned_ssh_port, is_mandatory_deny, is_numeric_ipv4_spelling,
    mandatory_deny_ranges, unmap_v4_mapped,
};

/// Lowercase-hex SHA-256 of a resolved policy's canonical serialization.
///
/// Admission records this digest as the plan's network-policy asset identity,
/// and a warm claim compares the policy it is about to install in a child's
/// endpoint against it. One function so the two can never hash different
/// bytes for the same policy.
pub fn content_sha256(policy: &NetworkPolicy) -> String {
    use sha2::Digest as _;
    let bytes = serde_json::to_vec(policy).expect("a network policy always serializes");
    hex::encode(sha2::Sha256::digest(bytes))
}

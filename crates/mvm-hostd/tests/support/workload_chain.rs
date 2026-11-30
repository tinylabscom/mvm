//! Reading a workload chain's entries in integration tests.

use std::path::Path;

use base64::Engine;

/// The decoded `canonical` entry of every line on the chain at `path`.
pub fn entries(path: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| {
            let line: serde_json::Value = serde_json::from_str(line).unwrap();
            let canonical = base64::engine::general_purpose::STANDARD
                .decode(line["canonical"].as_str().unwrap())
                .unwrap();
            serde_json::from_slice(&canonical).unwrap()
        })
        .collect()
}

/// How many entries a workload emitted through `host.audit.v1`, leaving out
/// the host's own entries (capability registrations, health).
pub fn workload_audit_count(path: &Path) -> usize {
    entries(path)
        .iter()
        .filter(|entry| entry["category"] == "workload_audit")
        .count()
}

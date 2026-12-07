//! Which operations below the `mvmctl` verbs a scenario or a test proves to
//! succeed, and which it proves to refuse: guest-agent requests, broker host
//! services, host-library methods, `MvmClient` calls and C ABI symbols.
//!
//! Every operation list is parsed from the source that defines it, so a new
//! operation appears untested without an edit here. Evidence follows the rule
//! [`crate::verb_coverage`] uses: a recognised run and an assertion on that
//! run's outcome. A test that names an operation without that shape is counted
//! as unverified, never as proof.
//!
//! Test sources are read as text: a receiver's type is not resolved, a run
//! hidden behind a helper is not followed, and a table-driven loop names no
//! operation to credit.

mod derive;
mod rust_tests;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::verb_coverage::{Evidence, Outcome, VerbTally, first_quoted, scenario_instances};

pub use derive::{Operation, Surface, operations};

/// Host-service step texts, and the `host.kv.v1` verb each one calls.
const KV_RUN_STEPS: &[(&str, &str)] = &[
    ("the workload puts key ", "put"),
    ("the workload gets key ", "get"),
    ("the workload sends a get request ", "get"),
];

/// Every asserted host-service call in a feature file. A `When` step that is
/// not a recognised call detaches the assertions after it.
#[must_use]
pub fn service_scenario_evidence(file: &str, contents: &str) -> Vec<Evidence> {
    let mut evidence = Vec::new();
    for (scenario, tags, steps) in scenario_instances(file, contents) {
        let mut last: Option<String> = None;
        for step in &steps {
            let text = step.text.as_str();
            let outcome = match text {
                "the stored value is returned" | "the read reports the key absent" => {
                    Some(Outcome::Success)
                }
                _ if text.starts_with("the service call is refused ") => Some(Outcome::Failure),
                _ => None,
            };
            if let (Some(outcome), Some(operation)) = (outcome, &last) {
                evidence.push(Evidence {
                    scenario: scenario.clone(),
                    argv: vec![operation.clone()],
                    outcome,
                    live: tags.iter().any(|tag| tag == "@live"),
                    wip: tags.iter().any(|tag| tag == "@wip"),
                });
            } else if step.is_when == Some(true) {
                last = service_call(text);
            }
        }
    }
    evidence
}

fn service_call(text: &str) -> Option<String> {
    if let Some(rest) = text.strip_prefix("the workload calls ") {
        let service = first_quoted(rest)?;
        let (_, verb) = rest.split_once(" verb ")?;
        return Some(format!("{service} {}", first_quoted(verb)?));
    }
    // `workload "w1" puts key …` names the caller before the verb.
    let verb = KV_RUN_STEPS
        .iter()
        .find(|(phrase, _)| text.starts_with(phrase))
        .map(|(_, verb)| *verb)
        .or_else(|| {
            let rest = text.strip_prefix("workload \"")?.split_once("\" ")?.1;
            ["put", "get"]
                .into_iter()
                .find(|verb| rest.starts_with(&format!("{verb}s key ")))
        })?;
    Some(format!("host.kv.v1 {verb}"))
}

/// What the corpus says about one operation.
#[derive(Debug, Default)]
pub struct OperationTally {
    pub scenarios: VerbTally,
    pub tests: VerbTally,
    /// Tests that name the operation without a run and assertion to credit.
    pub unverified: BTreeSet<String>,
}

impl OperationTally {
    /// Whether the standard lane, scenarios and tests together, proves a
    /// success and a refusal.
    #[must_use]
    pub fn proven(&self) -> (bool, bool) {
        let tallies = [&self.scenarios, &self.tests];
        (
            tallies.iter().any(|t| !t.success.standard.is_empty()),
            tallies.iter().any(|t| !t.failure.standard.is_empty()),
        )
    }
}

fn credit(tally: &mut VerbTally, item: &Evidence) {
    match item.outcome {
        Outcome::Success => tally.success.insert(item),
        Outcome::Failure => tally.failure.insert(item),
    }
}

/// Tally every operation of every surface against the feature files and the
/// Rust tests under `root`, the repository checkout.
///
/// # Errors
///
/// A source file could not be read, or a derivation found no operation.
pub fn tally(
    root: &Path,
    features: &[(String, String)],
) -> Result<BTreeMap<Operation, OperationTally>, String> {
    let operations = operations(root)?;
    let mut tallies: BTreeMap<Operation, OperationTally> = operations
        .iter()
        .map(|operation| (operation.clone(), OperationTally::default()))
        .collect();
    for (file, contents) in features {
        for item in service_scenario_evidence(file, contents) {
            let key = tallies
                .keys()
                .find(|op| op.surface == Surface::HostService && op.name == item.argv[0])
                .cloned();
            if let Some(entry) = key.and_then(|key| tallies.get_mut(&key)) {
                credit(&mut entry.scenarios, &item);
            }
        }
    }
    for found in rust_tests::scan(root, &operations)? {
        let Some(entry) = tallies.get_mut(&found.operation) else {
            continue;
        };
        match found.outcome {
            Some(outcome) => credit(
                &mut entry.tests,
                &Evidence {
                    scenario: found.test,
                    argv: Vec::new(),
                    outcome,
                    live: found.gated,
                    wip: false,
                },
            ),
            None => {
                entry.unverified.insert(found.test);
            }
        }
    }
    Ok(tallies)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_assertion_applies_to_the_call_before_it() {
        let feature = r#"Feature: f
  Scenario: s
    Given a broker registry binding "host.kv.v1"
    When workload "w1" puts key "secret" with 3 bytes
    And workload "w2" gets key "secret"
    Then the read reports the key absent
  Scenario: refused
    When the workload calls "host.kv.v1" verb "list"
    Then the service call is refused as not bound
  Scenario: detached
    When the workload gets key "k"
    And something else happens
    Then the stored value is returned
"#;
        let found: Vec<(String, Outcome)> = service_scenario_evidence("f", feature)
            .into_iter()
            .map(|item| (item.argv[0].clone(), item.outcome))
            .collect();
        assert_eq!(
            found,
            [
                ("host.kv.v1 get".to_string(), Outcome::Success),
                ("host.kv.v1 list".to_string(), Outcome::Failure),
            ]
        );
    }
}

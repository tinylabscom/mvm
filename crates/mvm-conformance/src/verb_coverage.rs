//! Which `mvmctl` verbs a feature file proves to succeed, and which it proves
//! to fail.
//!
//! A scenario is evidence for a verb only when it runs that verb and then
//! asserts the exit status of that run. The assertion belongs to the most
//! recent recognised run on the channel the assertion step reads: `the command
//! exits with code N` reads the last CLI run, `the launch succeeds` the last
//! launch. Anything that cannot be tied to a verb that way is returned as
//! [`Unattributed`] rather than dropped, so the report can show it.

use std::collections::{BTreeMap, BTreeSet};

use crate::doc_examples::{command_path_in, tokenize};

/// The two places a step records a run for later assertions to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Channel {
    /// `CliWorld::last_run`, read by `the command exits with code N`.
    Cli,
    /// `CliWorld::last_launch`, read by `the launch succeeds`/`fails`.
    Launch,
}

/// Whether a run step's first quoted string is the tail of `mvmctl`'s argv.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quoted {
    /// The step appends it to the fixed arguments.
    Args,
    /// The step's quoted strings are values, not arguments; the fixed
    /// arguments are the whole command path.
    Values,
}

/// The step texts that run `mvmctl` and record the run for an exit assertion,
/// with the arguments the step definition puts in front of any quoted ones.
const RUN_STEPS: &[(&str, Channel, &[&str], Quoted)] = &[
    ("I run mvmctl ", Channel::Cli, &[], Quoted::Args),
    (
        "I run the agent workload example with ",
        Channel::Cli,
        &[],
        Quoted::Args,
    ),
    (
        "I boot the installed bundle with ",
        Channel::Cli,
        &["machine", "run"],
        Quoted::Args,
    ),
    (
        "I boot the signed artifact in the live home with ",
        Channel::Cli,
        &["machine", "run"],
        Quoted::Args,
    ),
    (
        "I execute shell command ",
        Channel::Cli,
        &["machine", "exec"],
        Quoted::Values,
    ),
    (
        "the entrypoint of machine ",
        Channel::Cli,
        &["machine", "run"],
        Quoted::Values,
    ),
    (
        "I install the bundle fixture",
        Channel::Cli,
        &["bundle", "install"],
        Quoted::Values,
    ),
    (
        "I verify the agent workload audit chain",
        Channel::Cli,
        &["trust", "audit", "verify"],
        Quoted::Values,
    ),
    (
        "I compute the asset identity of ",
        Channel::Cli,
        &["trust", "audit", "asset", "id"],
        Quoted::Values,
    ),
    (
        "I run remote volume catalog without gateway configuration",
        Channel::Cli,
        &["machine", "volume", "catalog"],
        Quoted::Values,
    ),
    ("I launch ", Channel::Launch, &[], Quoted::Args),
    (
        "I prepare launch artifacts with ",
        Channel::Launch,
        &[],
        Quoted::Args,
    ),
];

/// Words that mark an outcome assertion this module does not recognise.
const OUTCOME_WORDS: &[&str] = &[
    "refuse",
    "refused",
    "refuses",
    "fail",
    "fails",
    "succeed",
    "succeeds",
    "exits",
    "rejected",
    "denied",
    "passes",
    "successfully",
    "runs",
    "executes",
];

/// Whether an asserted exit status was zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Success,
    Failure,
}

/// One run whose exit status a scenario asserts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    /// `<file>:<line> <scenario name>`, with the example row for an outline.
    pub scenario: String,
    pub argv: Vec<String>,
    pub outcome: Outcome,
    /// Tagged `@live` (the standard lane does not run it).
    pub live: bool,
    /// Tagged `@wip` (no lane runs it).
    pub wip: bool,
}

/// Why a step or run could not be credited to a verb.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    /// A `When` step that is not a recognised `mvmctl` run; it may run
    /// anything, so it also detaches later assertions from earlier runs.
    UnrecognisedRunStep,
    /// A `Then` step that asserts an outcome in a phrasing not recognised here.
    UnrecognisedAssertStep,
    /// An exit assertion with no recognised run before it on its channel.
    AssertWithoutRun,
    /// The asserted run's arguments name no command in the tree.
    UnresolvedCommand,
    /// The asserted run's arguments stop at a command group, not a leaf.
    GroupNotLeaf,
}

/// A step or run that could not be credited to a verb.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unattributed {
    pub scenario: String,
    /// The step text, or the argv for a resolution failure.
    pub step: String,
    pub reason: Reason,
}

/// Scenario counts behind one outcome of one verb, split by lane.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lanes {
    pub standard: BTreeSet<String>,
    pub live: BTreeSet<String>,
    pub wip: BTreeSet<String>,
}

impl Lanes {
    pub(crate) fn insert(&mut self, evidence: &Evidence) {
        let lane = if evidence.wip {
            &mut self.wip
        } else if evidence.live {
            &mut self.live
        } else {
            &mut self.standard
        };
        lane.insert(evidence.scenario.clone());
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.standard.is_empty() && self.live.is_empty() && self.wip.is_empty()
    }
}

/// The success and failure evidence for one leaf verb.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerbTally {
    pub success: Lanes,
    pub failure: Lanes,
}

/// What a whole corpus says about every leaf verb.
#[derive(Debug, Default)]
pub struct Tally {
    pub verbs: BTreeMap<Vec<String>, VerbTally>,
    pub unattributed: Vec<Unattributed>,
    /// Asserted runs that only asked for `--help`, which count as neither.
    pub help_only: usize,
}

#[derive(Clone)]
pub(crate) struct Step {
    line: usize,
    /// `true` for `When` (or an `And`/`But`/`*` after one), `false` for
    /// `Then`; `None` for `Given`.
    pub(crate) is_when: Option<bool>,
    pub(crate) text: String,
}

struct Scenario {
    line: usize,
    name: String,
    tags: Vec<String>,
    steps: Vec<Step>,
    outline: bool,
    /// Per `Examples:` block: its tags and its table, header first.
    examples: Vec<(Vec<String>, Vec<Vec<String>>)>,
}

fn tags_of(line: &str) -> impl Iterator<Item = String> + '_ {
    line.split_whitespace()
        .take_while(|token| !token.starts_with('#'))
        .filter(|token| token.starts_with('@'))
        .map(str::to_string)
}

fn table_cells(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
    inner
        .split('|')
        .map(|cell| cell.trim().to_string())
        .collect()
}

/// Every scenario instance of a feature file — one per example row for an
/// outline — with the background steps in front of its own.
pub(crate) fn scenario_instances(
    file: &str,
    contents: &str,
) -> Vec<(String, Vec<String>, Vec<Step>)> {
    let mut feature_tags = Vec::new();
    let mut rule_tags = Vec::new();
    let mut pending = Vec::new();
    let mut feature_background: Vec<Step> = Vec::new();
    let mut background: Vec<Step> = Vec::new();
    let mut in_background = false;
    let mut scenarios: Vec<Scenario> = Vec::new();
    let mut in_rule = false;
    let mut in_examples = false;
    let mut last_is_when = None;

    for (index, raw) in contents.lines().enumerate() {
        let line = index + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('@') {
            pending.extend(tags_of(trimmed));
            continue;
        }
        if trimmed.starts_with("Feature:") {
            feature_tags = std::mem::take(&mut pending);
            continue;
        }
        if trimmed.starts_with("Rule:") {
            rule_tags = std::mem::take(&mut pending);
            background = feature_background.clone();
            in_rule = true;
            in_background = false;
            continue;
        }
        if trimmed.starts_with("Background:") {
            in_background = true;
            in_examples = false;
            continue;
        }
        let outline = ["Scenario Outline:", "Scenario Template:"]
            .iter()
            .find_map(|keyword| trimmed.strip_prefix(keyword));
        let plain = ["Scenario:", "Example:"]
            .iter()
            .find_map(|keyword| trimmed.strip_prefix(keyword));
        if let Some(name) = outline.or(plain) {
            in_background = false;
            in_examples = false;
            let mut tags = feature_tags.clone();
            tags.extend(rule_tags.iter().cloned());
            tags.append(&mut pending);
            scenarios.push(Scenario {
                line,
                name: name.trim().to_string(),
                tags,
                steps: background.clone(),
                outline: outline.is_some(),
                examples: Vec::new(),
            });
            continue;
        }
        if trimmed.starts_with("Examples:") || trimmed.starts_with("Scenarios:") {
            in_examples = true;
            if let Some(scenario) = scenarios.last_mut() {
                scenario
                    .examples
                    .push((std::mem::take(&mut pending), Vec::new()));
            }
            continue;
        }
        if trimmed.starts_with('|') {
            // A table outside `Examples:` is a step's data table.
            if in_examples
                && let Some(scenario) = scenarios.last_mut()
                && let Some((_, rows)) = scenario.examples.last_mut()
            {
                rows.push(table_cells(trimmed));
            }
            continue;
        }
        let Some((keyword, text)) = trimmed.split_once(' ') else {
            continue;
        };
        let is_when = match keyword {
            "Given" => None,
            "When" => Some(true),
            "Then" => Some(false),
            "And" | "But" | "*" => last_is_when,
            _ => continue,
        };
        last_is_when = is_when;
        let step = Step {
            line,
            is_when,
            text: text.trim().to_string(),
        };
        if in_background {
            if !in_rule {
                feature_background.push(step.clone());
            }
            background.push(step);
        } else if let Some(scenario) = scenarios.last_mut() {
            scenario.steps.push(step);
        }
    }

    let mut instances = Vec::new();
    for scenario in scenarios {
        let mut row_number = 0;
        let id = format!("{file}:{} {}", scenario.line, scenario.name);
        if !scenario.outline {
            instances.push((id, scenario.tags, scenario.steps));
            continue;
        }
        for (block_tags, table) in &scenario.examples {
            let Some((header, rows)) = table.split_first() else {
                continue;
            };
            for row in rows {
                row_number += 1;
                let mut tags = scenario.tags.clone();
                tags.extend(block_tags.iter().cloned());
                let steps = scenario
                    .steps
                    .iter()
                    .map(|step| {
                        let mut text = step.text.clone();
                        for (name, value) in header.iter().zip(row) {
                            text = text.replace(&format!("<{name}>"), value);
                        }
                        Step {
                            line: step.line,
                            is_when: step.is_when,
                            text,
                        }
                    })
                    .collect();
                instances.push((format!("{id} [example {row_number}]"), tags, steps));
            }
        }
    }
    instances
}

/// The first double-quoted cucumber `{string}` argument, `\"` unescaped.
pub(crate) fn first_quoted(text: &str) -> Option<String> {
    let (_, rest) = text.split_once('"')?;
    let mut value = String::new();
    let mut chars = rest.chars();
    while let Some(character) = chars.next() {
        match character {
            '\\' => value.push(chars.next()?),
            '"' => return Some(value),
            other => value.push(other),
        }
    }
    None
}

fn recognised_run(text: &str) -> Option<(Channel, Vec<String>)> {
    let (_, channel, prefix, quoted) = RUN_STEPS
        .iter()
        .find(|(phrase, ..)| text.starts_with(phrase))?;
    let mut argv: Vec<String> = prefix.iter().map(|word| (*word).to_string()).collect();
    if *quoted == Quoted::Args {
        argv.extend(tokenize(&first_quoted(text)?));
    }
    Some((*channel, argv))
}

fn recognised_assert(text: &str) -> Option<(Channel, Outcome)> {
    let outcome = |code: &str| match code.trim().parse::<i64>() {
        Ok(0) => Some(Outcome::Success),
        Ok(_) => Some(Outcome::Failure),
        Err(_) => None,
    };
    if let Some(code) = text.strip_prefix("the command exits with code ") {
        return outcome(code).map(|outcome| (Channel::Cli, outcome));
    }
    if let Some(code) = text.strip_prefix("the launch exits with code ") {
        return outcome(code).map(|outcome| (Channel::Launch, outcome));
    }
    match text {
        "the launch succeeds" => Some((Channel::Launch, Outcome::Success)),
        "the launch fails" => Some((Channel::Launch, Outcome::Failure)),
        _ => None,
    }
}

/// Whether the step's own words, not its quoted arguments, name an outcome.
fn names_an_outcome(text: &str) -> bool {
    text.split('"')
        .step_by(2)
        .flat_map(|part| part.split(|character: char| !character.is_ascii_alphanumeric()))
        .any(|word| OUTCOME_WORDS.contains(&word.to_ascii_lowercase().as_str()))
}

/// Every asserted run in a feature file, and every step that could not be
/// tied to one.
#[must_use]
pub fn feature_evidence(file: &str, contents: &str) -> (Vec<Evidence>, Vec<Unattributed>) {
    let mut evidence = Vec::new();
    let mut unattributed = Vec::new();
    for (scenario, tags, steps) in scenario_instances(file, contents) {
        let live = tags.iter().any(|tag| tag == "@live");
        let wip = tags.iter().any(|tag| tag == "@wip");
        let mut last: BTreeMap<Channel, Vec<String>> = BTreeMap::new();
        for step in &steps {
            let missing = |reason| Unattributed {
                scenario: scenario.clone(),
                step: format!("line {}: {}", step.line, step.text),
                reason,
            };
            if let Some((channel, argv)) = recognised_run(&step.text) {
                last.insert(channel, argv);
                continue;
            }
            if let Some((channel, outcome)) = recognised_assert(&step.text) {
                match last.get(&channel) {
                    Some(argv) => evidence.push(Evidence {
                        scenario: scenario.clone(),
                        argv: argv.clone(),
                        outcome,
                        live,
                        wip,
                    }),
                    None => unattributed.push(missing(Reason::AssertWithoutRun)),
                }
                continue;
            }
            match step.is_when {
                Some(true) => {
                    unattributed.push(missing(Reason::UnrecognisedRunStep));
                    last.clear();
                }
                Some(false) if names_an_outcome(&step.text) => {
                    unattributed.push(missing(Reason::UnrecognisedAssertStep));
                }
                Some(false) | None => {}
            }
        }
    }
    (evidence, unattributed)
}

fn is_help_only(argv: &[String]) -> bool {
    argv.first().is_some_and(|word| word == "help")
        || argv
            .iter()
            .take_while(|word| *word != "--")
            .any(|word| word == "--help" || word == "-h")
}

/// Credit each asserted run to the leaf verb it resolves to.
///
/// `paths` maps every spelling the CLI accepts for a command path, aliases
/// included, to the command's canonical path.
#[must_use]
pub fn tally(paths: &BTreeMap<Vec<String>, Vec<String>>, evidence: &[Evidence]) -> Tally {
    let spellings: Vec<Vec<String>> = paths.keys().cloned().collect();
    let canonical: BTreeSet<&Vec<String>> = paths.values().collect();
    let is_leaf = |path: &Vec<String>| {
        !canonical
            .iter()
            .any(|other| other.len() > path.len() && other.starts_with(path))
    };
    let mut tally = Tally {
        verbs: canonical
            .iter()
            .filter(|path| is_leaf(path))
            .map(|path| ((*path).clone(), VerbTally::default()))
            .collect(),
        ..Tally::default()
    };
    for item in evidence {
        if is_help_only(&item.argv) {
            tally.help_only += 1;
            continue;
        }
        let path = paths
            .get(&command_path_in(&item.argv, &spellings))
            .cloned()
            .unwrap_or_default();
        let reason = if path.is_empty() {
            Reason::UnresolvedCommand
        } else {
            Reason::GroupNotLeaf
        };
        let Some(verb) = tally.verbs.get_mut(&path) else {
            tally.unattributed.push(Unattributed {
                scenario: item.scenario.clone(),
                step: item.argv.join(" "),
                reason,
            });
            continue;
        };
        match item.outcome {
            Outcome::Success => verb.success.insert(item),
            Outcome::Failure => verb.failure.insert(item),
        }
    }
    tally
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known() -> BTreeMap<Vec<String>, Vec<String>> {
        let words = |path: &[&str]| path.iter().map(|word| (*word).to_string()).collect();
        [
            (&["machine"][..], &["machine"][..]),
            (&["machine", "run"], &["machine", "run"]),
            (&["machine", "ps"], &["machine", "ps"]),
            (&["machine", "ls"], &["machine", "ps"]),
            (&["run"], &["run"]),
            (&["audit"], &["audit"]),
        ]
        .iter()
        .map(|(spelled, canonical)| (words(spelled), words(canonical)))
        .collect()
    }

    fn argvs(evidence: &[Evidence]) -> Vec<(String, Outcome)> {
        evidence
            .iter()
            .map(|item| (item.argv.join(" "), item.outcome))
            .collect()
    }

    #[test]
    fn exit_assertion_applies_to_the_run_before_it() {
        let feature = r#"Feature: f
  Scenario: two runs
    When I run mvmctl with "machine ls"
    Then the command exits with code 0
    When I run mvmctl in the isolated mvm home with "machine run --bad"
    Then the error output contains "nope"
    And the command exits with code 2
"#;
        let (evidence, unattributed) = feature_evidence("f.feature", feature);
        assert_eq!(
            argvs(&evidence),
            [
                ("machine ls".to_string(), Outcome::Success),
                ("machine run --bad".to_string(), Outcome::Failure)
            ]
        );
        assert!(unattributed.is_empty(), "{unattributed:?}");
    }

    #[test]
    fn launch_and_cli_channels_are_separate() {
        let feature = r#"Feature: f
  Scenario: s
    When I run mvmctl with "machine ls"
    And I launch "run --image alpine"
    Then the launch fails
    And the command exits with code 0
"#;
        let (evidence, _) = feature_evidence("f.feature", feature);
        assert_eq!(
            argvs(&evidence),
            [
                ("run --image alpine".to_string(), Outcome::Failure),
                ("machine ls".to_string(), Outcome::Success)
            ]
        );
    }

    #[test]
    fn step_definition_prefix_is_part_of_the_argv() {
        let feature = r#"Feature: f
  Scenario: s
    When I boot the signed artifact in the live home with "--prod"
    Then the command exits with code 1
"#;
        let (evidence, _) = feature_evidence("f.feature", feature);
        assert_eq!(evidence[0].argv, ["machine", "run", "--prod"]);
    }

    #[test]
    fn fixed_verb_steps_ignore_their_quoted_values() {
        let feature = r#"Feature: f
  Scenario: s
    When I execute shell command "echo hi" in machine "web"
    Then the command exits with code 0
"#;
        let (evidence, _) = feature_evidence("f.feature", feature);
        assert_eq!(evidence[0].argv, ["machine", "exec"]);
    }

    #[test]
    fn quoted_text_does_not_make_a_step_an_outcome_assertion() {
        let feature = r#"Feature: f
  Scenario: s
    When I run mvmctl with "machine ls"
    Then the error output contains "refused"
    And the command exits with code 1
"#;
        let (evidence, unattributed) = feature_evidence("f.feature", feature);
        assert_eq!(evidence.len(), 1);
        assert!(unattributed.is_empty(), "{unattributed:?}");
    }

    #[test]
    fn escaped_quotes_stay_inside_the_command() {
        let feature = r#"Feature: f
  Scenario: s
    When I run mvmctl with "machine run -- sh -c 'echo \"a b\"'"
    Then the command exits with code 0
"#;
        let (evidence, _) = feature_evidence("f.feature", feature);
        assert_eq!(
            evidence[0].argv.last().map(String::as_str),
            Some("echo \"a b\"")
        );
    }

    #[test]
    fn outline_rows_expand_and_inherit_examples_tags() {
        let feature = r#"Feature: f
  Scenario Outline: refused source
    When I run mvmctl with "machine run <source>"
    Then the command exits with code 1

    Examples:
      | source  |
      | --a     |
    @live
    Examples:
      | source  |
      | --b     |
"#;
        let (evidence, _) = feature_evidence("f.feature", feature);
        assert_eq!(evidence.len(), 2);
        assert_eq!(evidence[0].argv, ["machine", "run", "--a"]);
        assert!(!evidence[0].live);
        assert_eq!(evidence[1].argv, ["machine", "run", "--b"]);
        assert!(evidence[1].live);
        assert_ne!(evidence[0].scenario, evidence[1].scenario);
    }

    #[test]
    fn background_runs_before_every_scenario() {
        let feature = r#"Feature: f
  Background:
    When I run mvmctl with "machine ls"

  Scenario: one
    Then the command exits with code 0

  Scenario: two
    Then the command exits with code 3
"#;
        let (evidence, unattributed) = feature_evidence("f.feature", feature);
        assert_eq!(
            argvs(&evidence),
            [
                ("machine ls".to_string(), Outcome::Success),
                ("machine ls".to_string(), Outcome::Failure)
            ]
        );
        assert!(unattributed.is_empty());
    }

    #[test]
    fn live_and_wip_come_from_feature_and_scenario_tags_exactly() {
        let feature = r#"@live
Feature: f
  @wip @ci_live
  Scenario: w
    When I run mvmctl with "machine ls"
    Then the command exits with code 0
"#;
        let (evidence, _) = feature_evidence("f.feature", feature);
        assert!(evidence[0].live && evidence[0].wip);

        let ci_only = "Feature: f\n  @ci_live\n  Scenario: c\n    When I run mvmctl with \"machine ls\"\n    Then the command exits with code 0\n";
        let (evidence, _) = feature_evidence("f.feature", ci_only);
        assert!(!evidence[0].live && !evidence[0].wip);
    }

    #[test]
    fn unrecognised_steps_are_listed_and_detach_the_assertion() {
        let feature = r#"Feature: f
  Scenario: s
    Given an isolated mvm home
    When I run mvmctl with "machine ls"
    And I run the conformance runner with "--list"
    Then the command exits with code 0
    And the claim is refused and no child is forked
    And the output contains "x"
"#;
        let (evidence, unattributed) = feature_evidence("f.feature", feature);
        assert!(evidence.is_empty());
        let reasons: Vec<Reason> = unattributed.iter().map(|item| item.reason).collect();
        assert_eq!(
            reasons,
            [
                Reason::UnrecognisedRunStep,
                Reason::AssertWithoutRun,
                Reason::UnrecognisedAssertStep
            ]
        );
    }

    #[test]
    fn run_step_without_a_quoted_command_is_unrecognised() {
        let feature = "Feature: f\n  Scenario: s\n    When I run mvmctl bare\n    Then the command exits with code 0\n";
        let (evidence, unattributed) = feature_evidence("f.feature", feature);
        assert!(evidence.is_empty());
        assert_eq!(unattributed[0].reason, Reason::UnrecognisedRunStep);
        assert_eq!(unattributed[1].reason, Reason::AssertWithoutRun);
    }

    #[test]
    fn tally_credits_leaves_and_lists_what_does_not_resolve() {
        let feature = r#"Feature: f
  Scenario: ok
    When I run mvmctl with "machine ls --json"
    Then the command exits with code 0
    When I run mvmctl with "machine ls"
    Then the command exits with code 0
  @live
  Scenario: refused live
    When I run mvmctl with "run --prod"
    Then the command exits with code 1
  Scenario: help
    When I run mvmctl with "machine run --help"
    Then the command exits with code 0
    When I run mvmctl with "help machine"
    Then the command exits with code 0
  Scenario: unresolved
    When I run mvmctl with "nonsense verb"
    Then the command exits with code 2
    When I run mvmctl with "machine"
    Then the command exits with code 2
"#;
        let (evidence, _) = feature_evidence("f.feature", feature);
        let tally = tally(&known(), &evidence);
        let leaves: Vec<&Vec<String>> = tally.verbs.keys().collect();
        assert_eq!(
            leaves.len(),
            4,
            "machine is a group, not a leaf: {leaves:?}"
        );

        let ls = &tally.verbs[&vec!["machine".to_string(), "ps".to_string()]];
        assert_eq!(
            ls.success.standard.len(),
            1,
            "an alias, one scenario, counted once"
        );
        assert!(ls.failure.is_empty());

        let run = &tally.verbs[&vec!["run".to_string()]];
        assert!(run.success.is_empty());
        assert!(run.failure.standard.is_empty());
        assert_eq!(run.failure.live.len(), 1);

        assert_eq!(tally.help_only, 2);
        let reasons: Vec<Reason> = tally.unattributed.iter().map(|item| item.reason).collect();
        assert_eq!(reasons, [Reason::UnresolvedCommand, Reason::GroupNotLeaf]);
    }
}

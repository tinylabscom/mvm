//! Report, per leaf `mvmctl` verb, whether a BDD scenario proves it succeeds
//! and whether one proves it fails. Prints only; gates nothing.
//!
//! `just test bdd-verbs`

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use mvm_conformance::verb_coverage::{Lanes, Reason, feature_evidence, tally};

/// Every spelling of every command path, aliases included, mapped to its
/// canonical path; and the canonical paths hidden from help.
fn walk(
    command: &clap::Command,
    spelled: &[String],
    canonical: &[String],
    hidden: bool,
    paths: &mut BTreeMap<Vec<String>, Vec<String>>,
    hidden_paths: &mut BTreeSet<Vec<String>>,
) {
    for sub in command.get_subcommands() {
        let mut path = canonical.to_vec();
        path.push(sub.get_name().to_string());
        let hidden = hidden || sub.is_hide_set();
        if hidden {
            hidden_paths.insert(path.clone());
        }
        for name in std::iter::once(sub.get_name()).chain(sub.get_all_aliases()) {
            let mut spelling = spelled.to_vec();
            spelling.push(name.to_string());
            paths.insert(spelling.clone(), path.clone());
            walk(sub, &spelling, &path, hidden, paths, hidden_paths);
        }
    }
}

fn feature_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
            .path();
        if path.is_dir() {
            feature_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "feature") {
            out.push(path);
        }
    }
}

fn lanes(lanes: &Lanes) -> String {
    format!(
        "{}/{}/{}",
        lanes.standard.len(),
        lanes.live.len(),
        lanes.wip.len()
    )
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (mut paths, mut hidden) = (BTreeMap::new(), BTreeSet::new());
    let command = mvm_cli::commands::cli_command();
    walk(&command, &[], &[], false, &mut paths, &mut hidden);

    let mut files = Vec::new();
    feature_files(&root.join("features"), &mut files);
    files.sort();
    let mut evidence = Vec::new();
    let mut unattributed = Vec::new();
    for file in &files {
        let contents = std::fs::read_to_string(file)
            .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        let relative = file
            .strip_prefix(&root)
            .unwrap_or(file)
            .display()
            .to_string();
        let (found, missing) = feature_evidence(&relative, &contents);
        evidence.extend(found);
        unattributed.extend(missing);
    }
    let mut report = tally(&paths, &evidence);
    unattributed.append(&mut report.unattributed);

    let (mut both, mut success_only, mut failure_only, mut neither, mut gated_only) =
        (0, 0, 0, 0, 0);
    println!("status\tverb\tsuccess std/live/wip\tfailure std/live/wip");
    for (path, verb) in &report.verbs {
        let success = !verb.success.standard.is_empty();
        let failure = !verb.failure.standard.is_empty();
        let status = match (success, failure) {
            (true, true) => {
                both += 1;
                "both"
            }
            (true, false) => {
                success_only += 1;
                "success-only"
            }
            (false, true) => {
                failure_only += 1;
                "failure-only"
            }
            (false, false) if !verb.success.is_empty() || !verb.failure.is_empty() => {
                neither += 1;
                gated_only += 1;
                "live/wip-only"
            }
            (false, false) => {
                neither += 1;
                "none"
            }
        };
        let flag = if hidden.contains(path) {
            " (hidden)"
        } else {
            ""
        };
        println!(
            "{status}\t{}{flag}\t{}\t{}",
            path.join(" "),
            lanes(&verb.success),
            lanes(&verb.failure)
        );
    }

    let mut by_reason: BTreeMap<Reason, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    for item in &unattributed {
        // Group by the step's shape so the list reads as phrasings, not lines.
        let text = item
            .step
            .split_once(": ")
            .map_or(item.step.as_str(), |(_, text)| text);
        let shape = text
            .split('"')
            .enumerate()
            .map(|(index, part)| if index % 2 == 1 { "…" } else { part })
            .collect::<Vec<_>>()
            .join("\"");
        by_reason
            .entry(item.reason)
            .or_default()
            .entry(shape)
            .or_default()
            .push(item.scenario.clone());
    }
    println!("\nunattributed ({}):", unattributed.len());
    for (reason, shapes) in &by_reason {
        let count: usize = shapes.values().map(Vec::len).sum();
        println!("  {reason:?} ({count}):");
        for (shape, scenarios) in shapes {
            println!(
                "    {:>4}  {shape}  [first: {}]",
                scenarios.len(),
                scenarios[0]
            );
        }
    }

    println!(
        "\nleaf verbs: {} ({} hidden)\n  standard lane, success and failure: {both}\n  \
         success only: {success_only}\n  failure only: {failure_only}\n  neither: {neither} \
         ({gated_only} of them covered only by @live/@wip)\nasserted runs: {} ({} --help only, \
         not counted)\nunattributed: {}",
        report.verbs.len(),
        report
            .verbs
            .keys()
            .filter(|path| hidden.contains(*path))
            .count(),
        evidence.len(),
        report.help_only,
        unattributed.len()
    );
}

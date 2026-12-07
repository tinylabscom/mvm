//! Report, per guest request, host service, host-library method, `MvmClient`
//! call and C ABI symbol, whether a scenario or a test proves it succeeds and
//! whether one proves it refuses. Prints only; gates nothing.
//!
//! `just test bdd-ops`

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use mvm_conformance::operation_coverage::{Operation, OperationTally, Surface, tally};
use mvm_conformance::verb_coverage::VerbTally;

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

/// `success std/gated, refusal std/gated`
fn counts(tally: &VerbTally) -> String {
    let side = |lanes: &mvm_conformance::verb_coverage::Lanes| {
        format!(
            "{}/{}",
            lanes.standard.len(),
            lanes.live.len() + lanes.wip.len()
        )
    };
    format!("{} {}", side(&tally.success), side(&tally.failure))
}

/// Operations with no run shape to look for, so "no evidence" says nothing.
fn attributable(operation: &Operation) -> bool {
    operation.surface != Surface::CAbiSymbol
        && !["host.actor.", "host.mailbox ", "host.cost."]
            .iter()
            .any(|prefix| operation.name.starts_with(prefix))
}

fn status(operation: &Operation, entry: &OperationTally) -> &'static str {
    let gated = [&entry.scenarios, &entry.tests]
        .iter()
        .any(|t| !t.success.is_empty() || !t.failure.is_empty());
    match entry.proven() {
        (true, true) => "both",
        (true, false) => "success-only",
        (false, true) => "refusal-only",
        (false, false) if gated => "gated-only",
        (false, false) if !entry.unverified.is_empty() => "unverified",
        (false, false) if !attributable(operation) => "unattributed",
        (false, false) => "none",
    }
}

/// Why a surface has operations this method cannot attribute.
fn limit(surface: Surface) -> &'static str {
    match surface {
        Surface::GuestRequest => {
            "no scenario names the request its mvmctl run sends, so scenarios count for nothing; \
             tests count only when a dispatch or gate call's GuestResponse is asserted. Loops over \
             many requests and handler functions called directly are not credited"
        }
        Surface::HostService => {
            "mailbox and actor verbs travel as typed enums through several layers and have no one \
             call shape; host.cost.v1 has no built-in handler; controller-proxied services have \
             dynamic verbs and are not listed; the live guest fixtures do not name their verbs"
        }
        Surface::HostlibMethod => {
            "SDK fixtures do not name the method they reach, and Python and TypeScript tests are \
             not read; loops over a METHODS table are not credited"
        }
        Surface::ClientMethod => {
            "the receiver type is not resolved; tests naming MockBackend are not credited"
        }
        Surface::CAbiSymbol => {
            "raw status and pointer returns have no one outcome shape; every symbol is listed only"
        }
    }
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    feature_files(&root.join("features"), &mut files);
    files.sort();
    let features: Vec<(String, String)> = files
        .iter()
        .map(|file| {
            let contents = std::fs::read_to_string(file)
                .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
            let relative = file.strip_prefix(&root).unwrap_or(file);
            (relative.display().to_string(), contents)
        })
        .collect();
    let report = tally(&root, &features).unwrap_or_else(|e| panic!("{e}"));
    // `--evidence <name>` lists what stands behind one operation.
    let wanted: Vec<String> = std::env::args().skip(1).collect();
    if let [flag, name] = &wanted[..]
        && flag == "--evidence"
    {
        for (operation, entry) in report.iter().filter(|(op, _)| op.name == *name) {
            println!("{:?} {}\n{entry:#?}", operation.surface, operation.name);
        }
        return;
    }

    let mut totals: BTreeMap<Surface, BTreeMap<&str, usize>> = BTreeMap::new();
    let mut scenario_proven: BTreeMap<Surface, usize> = BTreeMap::new();
    println!(
        "surface\tstatus\toperation\tscenarios (ok std/gated, refused std/gated)\ttests (same)\tunverified tests"
    );
    for (operation, entry) in &report {
        let status = status(operation, entry);
        *totals
            .entry(operation.surface)
            .or_default()
            .entry(status)
            .or_default() += 1;
        if !entry.scenarios.success.is_empty() || !entry.scenarios.failure.is_empty() {
            *scenario_proven.entry(operation.surface).or_default() += 1;
        }
        let tier = if operation.dev_only { " (DevOnly)" } else { "" };
        println!(
            "{:?}\t{status}\t{}{tier}\t{}\t{}\t{}",
            operation.surface,
            operation.name,
            counts(&entry.scenarios),
            counts(&entry.tests),
            entry.unverified.len()
        );
    }
    println!("\ntotals (standard lane, scenarios and tests together):");
    for (surface, statuses) in &totals {
        let count: usize = statuses.values().sum();
        let detail: Vec<String> = statuses.iter().map(|(s, n)| format!("{s} {n}")).collect();
        println!(
            "  {surface:?}: {count} operations; {}; with any scenario evidence {}\n    limit: {}",
            detail.join(", "),
            scenario_proven.get(surface).unwrap_or(&0),
            limit(*surface)
        );
    }
}

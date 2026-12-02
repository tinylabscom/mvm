//! `xtask check-fips-watch [--quiet]`
//!
//! The scheduled watch for the FIPS program's follow-ups, run daily by
//! `.github/workflows/fips-watch.yml`. Two machine signals and a checklist:
//!
//! 1. **Leftover call sites.** Production files still referencing
//!    `sha2`/`ed25519-dalek`/`hmac` directly, outside the funnel, the wasm
//!    seam arm, dev targets, and the guest crates the scope decision
//!    excludes. The count deliberately includes files that only name
//!    key-custody types (which stay by design), so its floor is nonzero:
//!    growth above the recorded baseline is the regression signal, and the
//!    per-crate trend in the digest is how the inventory's progress reads.
//!    A fall to zero would mean even custody types moved — celebrated, not
//!    expected.
//! 2. **The next module line.** When `aws-lc-rs` publishes 1.18.0 or later,
//!    the crate binding the next AWS-LC-FIPS module exists; a human then
//!    checks the CMVP certificate and scopes the unpin plus ML-DSA work.
//!
//! The checklist in `xtask/data/fips-watch.toml` carries what no machine can
//! verify (the Security Policy's image-only tables, lane existence, …); the
//! workflow's monthly digest posts whatever remains. Deleting an item is how
//! it is marked done, in the PR that does it.
//!
//! Exit status: nonzero only on an attention event, so the scheduled run can
//! open or update a tracking issue exactly like the kernel-pin watch. A
//! network failure reaching crates.io is reported and is NOT an attention
//! event — a flaky network must not page anyone.

use anyhow::{Context, Result};
use serde::Serialize;
use std::path::Path;

use crate::fs_walk::for_each_file;
use crate::rust_source::{blank_comments_and_strings, blank_ranges, cfg_test_item_ranges};

/// Where the checklist and the recorded baseline live.
const WATCH_FILE: &str = "xtask/data/fips-watch.toml";

/// The crate version at which the binding for the next module line ships.
const NEXT_MODULE_LINE: (u64, u64, u64) = (1, 18, 0);

/// Crates whose direct crypto is out of the watch's scope: the funnel itself,
/// the vendored platform code, and the guest-side crates the program's scope
/// decision excludes (guest crypto is outside the deployment boundary).
const EXCLUDED_CRATES: &[&str] = &["mvm-crypto", "mvm-agentd", "mvm-builder-guest"];

/// One attention-worthy event, rendered into the advisory and the issue.
#[derive(Debug, Serialize)]
struct Advisory {
    leftover_call_sites: Leftover,
    aws_lc_rs: AwsLcRs,
    checklist: Vec<String>,
    attention: Vec<String>,
}

#[derive(Debug, Serialize)]
struct Leftover {
    baseline_files: usize,
    current_files: usize,
    per_crate: Vec<(String, usize)>,
}

#[derive(Debug, Serialize)]
struct AwsLcRs {
    latest: Option<String>,
    next_module_line_available: bool,
    note: String,
}

/// The watch file's shape.
#[derive(serde::Deserialize)]
struct WatchFile {
    leftover_call_sites: Baseline,
    item: Vec<Item>,
}

#[derive(serde::Deserialize)]
struct Baseline {
    baseline_files: usize,
}

#[derive(serde::Deserialize)]
struct Item {
    title: String,
}

/// Whether `path` (workspace-relative) is a production source file the count
/// reads. Dev targets and the one seam file whose no_std arm names the direct
/// crates by design are excluded.
fn counted_file(rel: &str) -> bool {
    if !rel.starts_with("crates/") || !rel.ends_with(".rs") {
        return false;
    }
    let Some(crate_name) = rel.split('/').nth(1) else {
        return false;
    };
    if EXCLUDED_CRATES.contains(&crate_name) || crate_name == "deps" {
        return false;
    }
    if rel.contains("/tests/") || rel.contains("/benches/") || rel.contains("/examples/") {
        return false;
    }
    if rel.ends_with("tests.rs") || rel.ends_with("/test_support.rs") {
        return false;
    }
    // The seam's no_std arm references the direct crates deliberately: that
    // arm IS the wasm build's implementation, not an unmigrated call site.
    if rel == "crates/mvm-contract/src/crypto.rs" {
        return false;
    }
    true
}

/// Whether production code (comments, strings, and `#[cfg(test)]` items
/// blanked) references a direct crypto crate.
fn references_direct_crypto(source: &str) -> bool {
    let blanked = blank_comments_and_strings(source);
    let code = blank_ranges(&blanked, &cfg_test_item_ranges(&blanked));
    ["sha2", "ed25519_dalek", "hmac"].iter().any(|krate| {
        code.contains(&format!("use {krate}"))
            || code.contains(&format!("{krate}::"))
            || code.contains(&format!("{krate} ::"))
    })
}

/// Per-crate count of production files with direct crypto references.
fn count_direct_crypto_files(workspace: &Path) -> Result<Vec<(String, usize)>> {
    let mut per_crate: Vec<(String, usize)> = Vec::new();
    for_each_file(
        &workspace.join("crates"),
        Some("rs"),
        &mut |path, source| {
            let Ok(rel) = path.strip_prefix(workspace) else {
                return;
            };
            let rel = rel.to_string_lossy().replace('\\', "/");
            if !counted_file(&rel) || !references_direct_crypto(source) {
                return;
            }
            let crate_name = rel.split('/').nth(1).unwrap_or_default().to_string();
            match per_crate.iter_mut().find(|(name, _)| *name == crate_name) {
                Some((_, count)) => *count += 1,
                None => per_crate.push((crate_name, 1)),
            }
        },
    )?;
    per_crate.sort();
    Ok(per_crate)
}

/// Whether `version` is at or past the next module line's binding.
fn at_or_past_next_line(version: &str) -> bool {
    let mut parts = version
        .split('.')
        .map(|part| part.parse::<u64>().unwrap_or(0));
    let parsed = (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    );
    parsed >= NEXT_MODULE_LINE
}

/// The newest `aws-lc-rs` version crates.io reports, or `None` when the
/// network cannot answer (never an attention event by itself).
fn latest_aws_lc_rs() -> Option<String> {
    let out = std::process::Command::new("curl")
        .args([
            "-sSfL",
            "-A",
            "mvm-fips-watch (github.com/tinylabscom/mvm)",
            "https://crates.io/api/v1/crates/aws-lc-rs",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    json.pointer("/crate/max_stable_version")
        .or_else(|| json.pointer("/crate/max_version"))
        .and_then(|v| v.as_str())
        .map(str::to_owned)
}

pub(crate) fn run(workspace: &Path, args: &[String]) -> Result<()> {
    let quiet = args.iter().any(|a| a == "--quiet");
    let watch: WatchFile = toml::from_str(
        &std::fs::read_to_string(workspace.join(WATCH_FILE))
            .with_context(|| format!("reading {WATCH_FILE}"))?,
    )
    .with_context(|| format!("parsing {WATCH_FILE}"))?;

    let per_crate = count_direct_crypto_files(workspace)?;
    let current: usize = per_crate.iter().map(|(_, count)| count).sum();
    let baseline = watch.leftover_call_sites.baseline_files;

    let latest = latest_aws_lc_rs();
    let next_line = latest.as_deref().is_some_and(at_or_past_next_line);

    let mut attention = Vec::new();
    if current > baseline {
        attention.push(format!(
            "direct-crypto call sites grew: {current} files against a baseline of {baseline} — \
             new non-funnel crypto appeared; route it through mvm-crypto"
        ));
    }
    if current == 0 && baseline > 0 {
        attention.push(
            "no production file outside the funnel references the direct crypto crates at \
             all — even custody types moved; retire this signal"
                .to_string(),
        );
    }
    if next_line {
        attention.push(format!(
            "aws-lc-rs {} is published: the next AWS-LC-FIPS module line is bindable — check its \
             CMVP certificate, then unpin and scope ML-DSA",
            latest.as_deref().unwrap_or_default()
        ));
    }

    let advisory = Advisory {
        leftover_call_sites: Leftover {
            baseline_files: baseline,
            current_files: current,
            per_crate,
        },
        aws_lc_rs: AwsLcRs {
            next_module_line_available: next_line,
            note: match &latest {
                Some(_) => "crates.io answered".to_string(),
                None => "crates.io unreachable; version check skipped this run".to_string(),
            },
            latest,
        },
        checklist: watch.item.iter().map(|item| item.title.clone()).collect(),
        attention,
    };
    println!("{}", serde_json::to_string_pretty(&advisory)?);
    if !quiet {
        eprintln!(
            "check-fips-watch: {} leftover file(s) against baseline {}, {} checklist item(s), \
             {} attention event(s)",
            advisory.leftover_call_sites.current_files,
            advisory.leftover_call_sites.baseline_files,
            advisory.checklist.len(),
            advisory.attention.len(),
        );
    }
    if !advisory.attention.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_comparison_holds_the_module_line() {
        assert!(!at_or_past_next_line("1.17.4"));
        assert!(!at_or_past_next_line("1.17.999"));
        assert!(at_or_past_next_line("1.18.0"));
        assert!(at_or_past_next_line("1.21.3"));
        assert!(at_or_past_next_line("2.0.0"));
    }

    #[test]
    fn the_count_reads_production_code_only() {
        assert!(references_direct_crypto("use sha2::Sha256;\nfn f() {}"));
        assert!(references_direct_crypto("let d = sha2::Sha256::digest(b);"));
        assert!(references_direct_crypto("use hmac::Hmac;"));
        // Comments and strings do not count.
        assert!(!references_direct_crypto("// use sha2::Sha256;"));
        assert!(!references_direct_crypto(
            "let s = \"ed25519_dalek::SigningKey\";"
        ));
        // Test-only uses do not count.
        let test_only = "fn f() {}\n#[cfg(test)]\nmod tests {\n    use sha2::Sha256;\n}\n";
        assert!(!references_direct_crypto(test_only));
        // The funnel's own name does not count.
        assert!(!references_direct_crypto(
            "use mvm_crypto::backend::Selected;"
        ));
    }

    #[test]
    fn the_file_filter_excludes_the_right_things() {
        assert!(counted_file("crates/mvm-runtime/src/checkpoint/custody.rs"));
        assert!(!counted_file("crates/mvm-crypto/src/software.rs"));
        assert!(!counted_file("crates/mvm-agentd/src/vsock/framing.rs"));
        assert!(!counted_file("crates/deps/mvm-macho-sign/src/signature.rs"));
        assert!(!counted_file("crates/mvm-contract/src/crypto.rs"));
        assert!(!counted_file("crates/mvm-fs/tests/oracle.rs"));
        assert!(!counted_file("crates/mvm-fs/benches/in_memory_build.rs"));
        assert!(!counted_file("xtask/src/main.rs"));
        assert!(!counted_file("crates/mvm-fs/README.md"));
    }

    #[test]
    fn the_real_workspace_holds_at_or_below_its_baseline() {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let watch: WatchFile =
            toml::from_str(&std::fs::read_to_string(workspace.join(WATCH_FILE)).unwrap()).unwrap();
        let current: usize = count_direct_crypto_files(workspace)
            .unwrap()
            .iter()
            .map(|(_, count)| count)
            .sum();
        assert!(
            current <= watch.leftover_call_sites.baseline_files,
            "direct-crypto files grew to {current} (baseline {}); route new crypto \
             through the funnel",
            watch.leftover_call_sites.baseline_files
        );
    }
}

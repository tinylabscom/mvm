//! `xtask check-all` — every policy gate the lint lane runs, in one pass.
//!
//! These used to be sixty consecutive `cargo run -p xtask -- check-<name>`
//! steps in `ci.yml`'s lint-policy job. That shape had two costs. It ran
//! them serially and stopped at the first failure, so a branch breaking
//! four gates was fixed and re-pushed four times, each round trip paying a
//! full lane. And the list lived only in the YAML, so the only way to know
//! what CI enforced was to read the workflow — which is why more than one
//! session's notes say "derive the gate list by grepping the workflows".
//!
//! The list is here now, and [`main`](crate::main) dispatches individual
//! gates from the same table, so a gate cannot exist as a subcommand and
//! silently sit outside the lane.

use anyhow::{Result, bail};
use std::path::Path;

/// A gate: the subcommand name, and the function behind it.
pub(crate) type Gate = (&'static str, fn(&Path) -> Result<()>);

/// Read-only: `--write` regenerates the model and is a developer action.
fn conformance_read_only(workspace: &Path) -> Result<()> {
    crate::check_conformance::run(workspace, false)
}

fn stubs_match_schemas(workspace: &Path) -> Result<()> {
    crate::gen_stubs::check(workspace)
}

fn ir_fixtures_match_schemas(workspace: &Path) -> Result<()> {
    crate::ir_parity::check(workspace)
}

/// Every gate the lint lane enforces, in the order the lane ran them.
///
/// Order is presentation only — each gate reads the tree and writes
/// nothing — but keeping it makes a diff against the old workflow legible.
pub(crate) const GATES: &[Gate] = &[
    (
        "check-telemetry-inventory",
        crate::check_telemetry_inventory::run,
    ),
    ("check-adr-coverage", crate::check_adr_coverage::run),
    (
        "check-no-display-on-secret-types",
        crate::check_no_display_on_secret_types::run,
    ),
    ("check-audit-positional", crate::check_audit_positional::run),
    (
        "check-build-egress-callers",
        crate::check_build_egress_callers::run,
    ),
    (
        "check-verified-kernel-reads",
        crate::check_verified_kernel_reads::run,
    ),
    ("check-no-host-nix", crate::check_no_host_nix::run),
    ("check-no-vz", crate::check_no_vz::run),
    ("check-forbidden-deps", crate::check_forbidden_deps::run),
    (
        "check-core-module-ownership",
        crate::check_core_module_ownership::run,
    ),
    (
        "check-public-function-names",
        crate::check_public_function_names::run,
    ),
    ("check-doc-claims", crate::check_doc_claims::run),
    (
        "check-machine-doc-guards",
        crate::check_machine_doc_guards::run,
    ),
    ("check-no-overclaim", crate::check_no_overclaim::run),
    ("check-two-surfaces", crate::check_two_surfaces::run),
    (
        "check-no-spec-refs-in-comments",
        crate::check_no_spec_refs_in_comments::run,
    ),
    (
        "check-no-history-in-comments",
        crate::check_no_history_in_comments::run,
    ),
    (
        "check-no-string-backend-dispatch",
        crate::check_no_string_backend_dispatch::run,
    ),
    ("check-single-home", crate::check_single_home::run),
    (
        "check-test-home-isolation",
        crate::check_test_home_isolation::run,
    ),
    (
        "check-no-network-literals",
        crate::check_no_network_literals::run,
    ),
    (
        "check-cli-runtime-surface",
        crate::check_cli_runtime_surface::run,
    ),
    ("check-thin-cli", crate::check_thin_cli::run),
    (
        "check-cli-help-matches-docs",
        crate::check_cli_help_matches_docs::run,
    ),
    ("check-abi-layout", crate::check_abi_layout::run),
    ("check-claim-catalog", crate::check_claim_catalog::run),
    ("check-tier-matrix", crate::check_tier_matrix::run),
    ("check-sdk-cdylib-deps", crate::check_sdk_cdylib_deps::run),
    ("check-doc-links", crate::check_doc_links::run),
    (
        "check-witness-citations",
        crate::check_witness_citations::run,
    ),
    ("check-asserted-absence", crate::check_asserted_absence::run),
    ("check-pq-claims", crate::check_pq_claims::run),
    ("check-fips-claims", crate::check_fips_claims::run),
    ("check-documented-env", crate::check_documented_env::run),
    ("check-dormant-controls", crate::check_dormant_controls::run),
    ("check-conformance", conformance_read_only),
    ("check-deferrals", crate::check_deferrals::run),
    ("check-honesty", crate::check_honesty::run),
    ("check-image-lock", crate::check_image_lock::run),
    ("check-firecracker-pin", crate::check_firecracker_pin::run),
    ("check-trust-gradient", crate::check_trust_gradient::run),
    (
        "check-single-network-path",
        crate::check_single_network_path::run,
    ),
    (
        "check-single-display-path",
        crate::check_single_display_path::run,
    ),
    (
        "check-single-workspace-write-path",
        crate::check_single_workspace_write_path::run,
    ),
    ("check-no-virtio-fs", crate::check_no_virtio_fs::run),
    (
        "check-single-workload-env",
        crate::check_single_workload_env::run,
    ),
    (
        "check-no-guest-tool-client",
        crate::check_no_guest_tool_client::run,
    ),
    (
        "check-one-guest-protocol",
        crate::check_one_guest_protocol::run,
    ),
    (
        "check-single-exec-secs-writer",
        crate::check_single_exec_secs_writer::run,
    ),
    (
        "check-workload-dispatch",
        crate::check_workload_dispatch::run,
    ),
    ("check-seal-gate", crate::check_seal_gate::run),
    (
        "check-helper-env-hygiene",
        crate::check_helper_env_hygiene::run,
    ),
    (
        "check-single-host-predicate",
        crate::check_single_host_predicate::run,
    ),
    (
        "check-stream-redaction-seam",
        crate::check_stream_redaction_seam::run,
    ),
    (
        "check-guest-init-parity",
        crate::check_guest_init_parity::run,
    ),
    (
        "check-require-grant-token-allowlist",
        crate::check_require_grant_token_allowlist::run,
    ),
    (
        "check-mvm-host-binaries-sync",
        crate::check_mvm_host_binaries_sync::run,
    ),
    (
        "check-per-vm-host-binaries-sync",
        crate::check_per_vm_host_binaries_sync::run,
    ),
    (
        "check-compile-report-sync",
        crate::check_compile_report_sync::run,
    ),
    (
        "check-core-runtime-free",
        crate::check_core_runtime_free::run,
    ),
    ("check-no-cli-shellout", crate::check_no_cli_shellout::run),
    (
        "check-no-mvmd-dependency",
        crate::check_no_mvmd_dependency::run,
    ),
    (
        "check-sdk-transport-free",
        crate::check_sdk_transport_free::run,
    ),
    (
        "check-content-address-determinism",
        crate::check_content_address_determinism::run,
    ),
    (
        "check-image-reproducibility",
        crate::check_image_reproducibility::run,
    ),
    ("check-closure-budget", crate::check_closure_budget::run),
    ("check-publish-readiness", crate::publish_plan::run_check),
    (
        "check-workspace-dep-inheritance",
        crate::check_workspace_dep_inheritance::run,
    ),
    (
        "check-feature-closure-budget",
        crate::check_feature_closure_budget::run,
    ),
    ("check-duplicate-majors", crate::check_duplicate_majors::run),
    (
        "check-single-syn",
        crate::report_compile_units::check_single_syn,
    ),
    (
        "check-deny-ignore-expiry",
        crate::check_deny_ignore_expiry::run,
    ),
    ("check-spec-hygiene", crate::check_spec_hygiene::run),
    ("check-root-layout", crate::check_root_layout::run),
    ("check-workflow-paths", crate::check_workflow_paths::run),
    (
        "check-guest-agent-runtime-free",
        crate::check_guest_agent_runtime_free::run,
    ),
    (
        "check-guest-agent-in-all-images",
        crate::check_guest_agent_in_all_images::run,
    ),
    (
        "check-guest-images-no-builder-tools",
        crate::check_guest_images_no_builder_tools::run,
    ),
    (
        "check-guest-binary-lists",
        crate::check_guest_binary_lists::run,
    ),
    (
        "check-bundle-trust-sites",
        crate::check_bundle_trust_sites::run,
    ),
    ("check-epoch-gate", crate::check_epoch_gate::run),
    (
        "check-builder-shell-job-sites",
        crate::check_builder_shell_job_sites::run,
    ),
    (
        "check-guest-entropy-seed",
        crate::check_guest_entropy_seed::run,
    ),
    ("check-ci-coverage", crate::check_ci_coverage::run),
    (
        "check-text-reading-tests",
        crate::check_text_reading_tests::run,
    ),
    ("check-file-size", crate::check_file_size::run),
    ("check-rust-footprint", crate::check_rust_footprint::run),
    ("check-stubs", stubs_match_schemas),
    ("check-ir-parity", ir_fixtures_match_schemas),
    // Not in the lint lane before this table existed, and in no other
    // workflow either: they were reachable as subcommands and run by
    // nothing. All three pass on a clean tree, so they were not excluded
    // for failing — they were simply never wired in, which is the failure
    // mode the completeness test below now makes impossible.
    (
        "check-backend-resource-controls",
        crate::check_backend_resource_controls::run,
    ),
    ("check-vcpu-ceilings", crate::check_vcpu_ceilings::run),
    (
        "check-private-diagnostic-files",
        crate::check_private_diagnostic_files::run,
    ),
    ("check-private-mvm-dirs", crate::check_private_mvm_dirs::run),
    (
        "check-single-fixture-corpus",
        crate::check_single_fixture_corpus::run,
    ),
    (
        "check-single-grants-projection",
        crate::check_single_grants_projection::run,
    ),
];

/// Gates deliberately outside `check-all`, each with the reason.
///
/// The list is exhaustive and asserted against `main.rs` below, so a
/// new gate cannot be added as a subcommand and quietly run nowhere —
/// which is exactly what had happened to three of the entries above.
pub(crate) const NOT_IN_LINT_LANE: &[(&str, &str)] = &[
    ("check-all", "this driver"),
    (
        "check-agent-notes",
        "validates `.agent-memory/notes/`, which is gitignored and local to \
         a checkout; in CI the directory does not exist and the gate has \
         nothing to check. Run it yourself when you write a note",
    ),
    (
        "check-diff-coverage",
        "needs lcov files from a coverage run of the test suite; run it with \
         `just check diff-coverage`. No workflow runs it",
    ),
    (
        "check-binary-size",
        "needs a release binary; runs in release.yml",
    ),
    (
        "check-claim-witness-freshness",
        "asks whether scheduled lanes ran; has its own workflow",
    ),
    (
        "check-declared-backing",
        "runs --self-test alongside itself, so it stays a step of its own",
    ),
    (
        "check-vendored-advisories",
        "needs the freshly fetched advisory database and the crates.io index; runs \
         after cargo-audit in the cargo-audit jobs of security.yml and supply-chain.yml",
    ),
    (
        "check-kernel-pin-freshness",
        "queries upstream over the network; has its own scheduled workflow",
    ),
    (
        "check-fips-watch",
        "queries crates.io over the network and exits nonzero on attention events; has its own scheduled workflow",
    ),
    (
        "check-nextest-groups",
        "needs cargo-nextest and the compiled suite; runs in CI's merge-queue workspace extras",
    ),
    (
        "check-release-evidence",
        "asks whether a two-hour documented-surface run covered this exact \
         tree, which is a release-time question and false for every PR by \
         construction; runs in e2e-docs.yml's evidence job",
    ),
];

/// Run every gate, and report all of them.
///
/// Deliberately not fail-fast. The point of the change that introduced this
/// is that a contributor should learn about all four broken gates in one
/// run, not one per push.
pub(crate) fn run_all(workspace: &Path) -> Result<()> {
    let mut failed: Vec<(&str, String)> = Vec::new();

    for (name, gate) in GATES {
        match gate(workspace) {
            Ok(()) => eprintln!("  ok   {name}"),
            Err(error) => {
                eprintln!("  FAIL {name}");
                failed.push((name, format!("{error:#}")));
            }
        }
    }

    if !failed.is_empty() {
        let detail = failed
            .iter()
            .map(|(name, error)| format!("── {name} ───────────────\n{error}"))
            .collect::<Vec<_>>()
            .join("\n\n");
        bail!(
            "check-all: {} of {} gate(s) failed:\n\n{}\n\n\
             Each is reproducible on its own with `cargo run -p xtask -- <gate>`.",
            failed.len(),
            GATES.len(),
            detail
        );
    }

    eprintln!("check-all: {} gate(s) clean", GATES.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dispatched_gates() -> Vec<String> {
        let src = include_str!("main.rs");
        let mut found: Vec<String> = src
            .match_indices("Some(\"check-")
            .filter_map(|(i, _)| {
                let rest = &src[i + "Some(\"".len()..];
                rest.find('"').map(|end| rest[..end].to_string())
            })
            .collect();
        found.sort();
        found.dedup();
        found
    }

    /// Every gate is either in the lane or excluded on the record.
    #[test]
    fn every_dispatched_gate_is_in_the_lane_or_excluded_with_a_reason() {
        let excluded: Vec<&str> = NOT_IN_LINT_LANE.iter().map(|(n, _)| *n).collect();
        let in_lane: Vec<&str> = GATES.iter().map(|(n, _)| *n).collect();

        for gate in dispatched_gates() {
            let known = in_lane.contains(&gate.as_str()) || excluded.contains(&gate.as_str());
            assert!(
                known,
                "{gate} is dispatched by main.rs but is in neither check-all's \
                 GATES nor NOT_IN_LINT_LANE — a gate that runs nowhere is not \
                 a gate. Add it to the table, or exclude it with a reason."
            );
        }
    }

    /// The exclusion list may not outlive the gates it names.
    #[test]
    fn every_exclusion_names_a_real_gate() {
        let dispatched = dispatched_gates();
        for (gate, reason) in NOT_IN_LINT_LANE {
            assert!(
                dispatched.iter().any(|d| d == gate),
                "{gate} is excluded from the lint lane ({reason}) but main.rs \
                 no longer dispatches it — drop the exclusion"
            );
        }
    }

    /// No gate is in the table twice, and none is both in and out.
    #[test]
    fn the_table_and_the_exclusions_are_disjoint_and_unique() {
        let mut names: Vec<&str> = GATES.iter().map(|(n, _)| *n).collect();
        let before = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(before, names.len(), "a gate appears twice in GATES");

        for (excluded, _) in NOT_IN_LINT_LANE {
            assert!(
                !names.contains(excluded),
                "{excluded} is both in GATES and excluded from the lane"
            );
        }
    }

    /// Gate names a workflow invokes through `xtask`, as `xtask -- check-x`
    /// or `xtask check-x`.
    fn workflow_gate_references() -> Vec<(String, String)> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows");
        let mut refs = Vec::new();
        for entry in std::fs::read_dir(&dir).expect("read .github/workflows") {
            let path = entry.expect("dir entry").path();
            if path.extension().is_none_or(|e| e != "yml") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read workflow");
            let file = path.file_name().unwrap().to_string_lossy().into_owned();
            for (i, _) in text.match_indices("xtask") {
                let rest = text[i + "xtask".len()..].trim_start_matches([' ', '-']);
                if let Some(tail) = rest.strip_prefix("check-") {
                    let end = tail
                        .find(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
                        .unwrap_or(tail.len());
                    let name = tail[..end].trim_end_matches('-');
                    if !name.is_empty() {
                        refs.push((file.clone(), format!("check-{name}")));
                    }
                }
            }
        }
        refs
    }

    /// A workflow cannot name a gate that no longer exists.
    #[test]
    fn every_gate_a_workflow_runs_is_dispatched() {
        let dispatched = dispatched_gates();
        for (file, gate) in workflow_gate_references() {
            assert!(
                dispatched.contains(&gate),
                "{file} runs `xtask {gate}`, which main.rs does not dispatch"
            );
        }
    }

    /// The `invariant()` steps of the Justfile's `lint` recipe, which
    /// ci.yml's lint-policy job runs as `just lint invariant`.
    fn justfile_invariant_steps() -> String {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let justfile = std::fs::read_to_string(root.join("Justfile")).unwrap();
        justfile
            .split_once("\n    invariant() {")
            .expect("lint invariant steps")
            .1
            .split_once("\n    }")
            .expect("lint invariant steps end")
            .0
            .to_owned()
    }

    /// An exclusion that says "runs in workflow X" must be run by one, so
    /// the gate is not left outside both `check-all` and CI.
    #[test]
    fn every_exclusion_is_run_by_a_workflow() {
        let referenced: Vec<String> = workflow_gate_references()
            .into_iter()
            .map(|(_, g)| g)
            .collect();
        let invariant = justfile_invariant_steps();
        for (gate, reason) in NOT_IN_LINT_LANE {
            if matches!(
                *gate,
                "check-all" | "check-agent-notes" | "check-diff-coverage"
            ) {
                continue;
            }
            assert!(
                referenced.iter().any(|r| r == gate)
                    || invariant.contains(&format!("xtask -- {gate}\n")),
                "{gate} is excluded from check-all ({reason}) but no workflow runs it"
            );
        }
    }

    /// `just lint` (and so `just ci`) must run the same driver CI does.
    #[test]
    fn local_lint_runs_check_all() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let justfile = std::fs::read_to_string(root.join("Justfile")).unwrap();
        let lint = justfile
            .split_once("\nlint SUBSET=\"all\":")
            .expect("lint recipe")
            .1
            .split_once("\n    esac")
            .expect("lint recipe body")
            .0;
        assert!(lint.contains("policy() { cargo run -p xtask -- check-all; }"));
        let all = lint.split_once("\n      all)").expect("lint all arm").1;
        assert!(all.contains("\n        policy\n"));
    }
}

#![deny(unreachable_pub)]
use anyhow::Result;
use std::path::PathBuf;

// Only the gen-man path (gated behind `man`) uses these.
#[cfg(feature = "man")]
use anyhow::Context;
#[cfg(feature = "man")]
use std::path::Path;

mod check_abi_layout;
mod check_adr_coverage;
mod check_agent_notes;
mod check_all;
mod check_asserted_absence;
mod check_audit_positional;
mod check_backend_resource_controls;
mod check_binary_size;
mod check_build_egress_callers;
mod check_builder_shell_job_sites;
mod check_bundle_trust_sites;
mod check_ci_coverage;
mod check_claim_catalog;
mod check_claim_witness_freshness;
mod check_cli_help_matches_docs;
mod check_cli_runtime_surface;
mod check_closure_budget;
mod check_compile_report_sync;
mod check_conformance;
mod check_content_address_determinism;
mod check_core_module_ownership;
mod check_core_runtime_free;
mod check_declared_backing;
mod check_deferrals;
mod check_deny_ignore_expiry;
mod check_diff_coverage;
mod check_doc_claims;
mod check_doc_links;
mod check_documented_env;
mod check_dormant_controls;
mod check_duplicate_majors;
mod check_epoch_gate;
mod check_feature_closure_budget;
mod check_file_size;
mod check_fips_claims;
mod check_fips_watch;
mod check_firecracker_pin;
mod check_forbidden_deps;
mod check_guest_agent_in_all_images;
mod check_guest_agent_runtime_free;
mod check_guest_binary_lists;
mod check_guest_entropy_seed;
mod check_guest_images_no_builder_tools;
mod check_guest_init_parity;
mod check_helper_env_hygiene;
mod check_honesty;
mod check_image_lock;
mod check_image_reproducibility;
mod check_kernel_pin_freshness;
mod check_machine_doc_guards;
mod check_mvm_host_binaries_sync;
mod check_nextest_groups;
mod check_no_cli_shellout;
mod check_no_display_on_secret_types;
mod check_no_guest_tool_client;
mod check_no_history_in_comments;
mod check_no_host_nix;
mod check_no_mvmd_dependency;
mod check_no_network_literals;
mod check_no_overclaim;
mod check_no_spec_refs_in_comments;
mod check_no_string_backend_dispatch;
mod check_no_virtio_fs;
mod check_no_vz;
mod check_one_guest_protocol;
mod check_per_vm_host_binaries_sync;
mod check_pq_claims;
mod check_private_diagnostic_files;
mod check_private_mvm_dirs;
mod check_public_function_names;
mod check_require_grant_token_allowlist;
mod check_root_layout;
mod check_rust_footprint;
mod check_sdk_cdylib_deps;
mod check_sdk_transport_free;
mod check_seal_gate;
mod check_single_display_path;
mod check_single_exec_secs_writer;
mod check_single_fixture_corpus;
mod check_single_grants_projection;
mod check_single_home;
mod check_single_host_predicate;
mod check_single_network_path;
mod check_single_workload_env;
mod check_single_workspace_write_path;
mod check_spec_hygiene;
mod check_stream_redaction_seam;
mod check_telemetry_inventory;
mod check_telemetry_sources;
mod check_test_home_isolation;
mod check_text_reading_tests;
mod check_thin_cli;
mod check_tier_matrix;
mod check_trust_gradient;
mod check_two_surfaces;
mod check_vcpu_ceilings;
mod check_vendored_advisories;
mod check_verified_kernel_reads;
mod check_witness_citations;
mod check_workflow_paths;
#[path = "check_template_restore_boundary.rs"]
mod check_workload_dispatch;
mod check_workspace_dep_inheritance;
mod claims_ledger;
mod cli_self_reach;
mod fs_walk;
mod gen_sdk_surface;
mod gen_stubs;
mod image_source_ref;
mod ir_parity;
pub(crate) mod kernel_config_budget;
mod perf;
mod prose_citations;
mod publish_plan;
mod release_boot_image;
mod release_evidence;
mod repin_image_lock;
mod tier_matrix;
// Shared by path with the payload producers; `pub` at the crate root is what
// keeps the shared file's own `pub` items reachable.
#[path = "../../crates/mvm-build/src/embed_toolchain.rs"]
#[allow(dead_code)] // the report reads the pin; the compile/probe arms serve the producers
pub mod embed_toolchain;
use mvm_core::env_hygiene::helper_command;
mod report_compile_units;
mod rust_source;
mod telemetry_baseline;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("gen-man") => {
            #[cfg(feature = "man")]
            {
                let output_dir = parse_output_dir(&args).unwrap_or_else(default_man_dir);
                gen_man(&output_dir)
            }
            // Man-page generation pulls mvm-cli (and its heavy build.rs), so it
            // lives behind the off-by-default `man` feature. release.yml is the
            // only caller and builds with `--features man`.
            #[cfg(not(feature = "man"))]
            {
                let _ = &args;
                anyhow::bail!(
                    "gen-man requires the `man` feature: cargo run -p xtask --features man -- gen-man"
                )
            }
        }
        Some("emit-backend-components-tsv") => {
            // Same gating as gen-man: the text renders mvm-cli's component
            // table, and release.yml is the only caller.
            #[cfg(feature = "man")]
            {
                print!(
                    "{}",
                    mvm_cli::host_binaries::backend_components::render_components_tsv()
                );
                Ok(())
            }
            #[cfg(not(feature = "man"))]
            {
                let _ = &args;
                anyhow::bail!(
                    "emit-backend-components-tsv requires the `man` feature: cargo run -p xtask --features man -- emit-backend-components-tsv"
                )
            }
        }
        Some("check-adr-coverage") => {
            let workspace = workspace_root();
            check_adr_coverage::run(&workspace)
        }
        Some("check-no-display-on-secret-types") => {
            let workspace = workspace_root();
            check_no_display_on_secret_types::run(&workspace)
        }
        Some("check-audit-positional") => {
            let workspace = workspace_root();
            check_audit_positional::run(&workspace)
        }
        Some("check-build-egress-callers") => {
            let workspace = workspace_root();
            check_build_egress_callers::run(&workspace)
        }
        Some("check-verified-kernel-reads") => {
            let workspace = workspace_root();
            check_verified_kernel_reads::run(&workspace)
        }
        Some("check-no-host-nix") => {
            let workspace = workspace_root();
            check_no_host_nix::run(&workspace)
        }
        Some("check-no-vz") => {
            let workspace = workspace_root();
            check_no_vz::run(&workspace)
        }
        Some("check-doc-claims") => {
            let workspace = workspace_root();
            check_doc_claims::run(&workspace)
        }
        Some("check-cli-help-matches-docs") => {
            let workspace = workspace_root();
            check_cli_help_matches_docs::run(&workspace)
        }
        Some("check-machine-doc-guards") => {
            let workspace = workspace_root();
            check_machine_doc_guards::run(&workspace)
        }
        Some("check-forbidden-deps") => {
            let workspace = workspace_root();
            check_forbidden_deps::run(&workspace)
        }
        Some("check-core-runtime-free") => {
            let workspace = workspace_root();
            check_core_runtime_free::run(&workspace)
        }
        Some("check-core-module-ownership") => {
            let workspace = workspace_root();
            check_core_module_ownership::run(&workspace)
        }
        Some("check-public-function-names") => {
            let workspace = workspace_root();
            check_public_function_names::run(&workspace)
        }
        Some("check-content-address-determinism") => {
            let workspace = workspace_root();
            check_content_address_determinism::run(&workspace)
        }
        Some("check-image-reproducibility") => {
            let workspace = workspace_root();
            check_image_reproducibility::run(&workspace)
        }
        Some("check-deferrals") => {
            let workspace = workspace_root();
            check_deferrals::run(&workspace)
        }
        Some("check-image-lock") => {
            let workspace = workspace_root();
            check_image_lock::run(&workspace)
        }
        Some("check-firecracker-pin") => {
            let workspace = workspace_root();
            check_firecracker_pin::run(&workspace)
        }
        Some("check-honesty") => {
            let workspace = workspace_root();
            check_honesty::run(&workspace)
        }
        Some("check-bundle-trust-sites") => {
            let workspace = workspace_root();
            check_bundle_trust_sites::run(&workspace)
        }
        Some("check-epoch-gate") => {
            let workspace = workspace_root();
            check_epoch_gate::run(&workspace)
        }
        Some("check-builder-shell-job-sites") => {
            let workspace = workspace_root();
            check_builder_shell_job_sites::run(&workspace)
        }
        Some("check-guest-entropy-seed") => {
            let workspace = workspace_root();
            check_guest_entropy_seed::run(&workspace)
        }
        Some("check-closure-budget") => {
            let workspace = workspace_root();
            check_closure_budget::run(&workspace)
        }
        Some("publish-plan") => {
            let workspace = workspace_root();
            publish_plan::run_plan(&workspace)
        }
        Some("check-publish-readiness") => {
            let workspace = workspace_root();
            publish_plan::run_check(&workspace)
        }
        Some("check-workspace-dep-inheritance") => {
            let workspace = workspace_root();
            check_workspace_dep_inheritance::run(&workspace)
        }
        Some("check-feature-closure-budget") => {
            let workspace = workspace_root();
            check_feature_closure_budget::run(&workspace)
        }
        Some("check-deny-ignore-expiry") => {
            let workspace = workspace_root();
            check_deny_ignore_expiry::run(&workspace)
        }
        Some("check-duplicate-majors") => {
            let workspace = workspace_root();
            check_duplicate_majors::run(&workspace)
        }
        Some("check-vendored-advisories") => {
            let workspace = workspace_root();
            check_vendored_advisories::run(&workspace)
        }
        Some("check-guest-agent-runtime-free") => {
            let workspace = workspace_root();
            check_guest_agent_runtime_free::run(&workspace)
        }
        Some("check-no-cli-shellout") => {
            let workspace = workspace_root();
            check_no_cli_shellout::run(&workspace)
        }
        Some("check-no-mvmd-dependency") => {
            let workspace = workspace_root();
            check_no_mvmd_dependency::run(&workspace)
        }
        Some("check-sdk-transport-free") => {
            let workspace = workspace_root();
            check_sdk_transport_free::run(&workspace)
        }
        Some("check-guest-agent-in-all-images") => {
            let workspace = workspace_root();
            check_guest_agent_in_all_images::run(&workspace)
        }
        Some("check-guest-images-no-builder-tools") => {
            let workspace = workspace_root();
            check_guest_images_no_builder_tools::run(&workspace)
        }
        Some("check-guest-binary-lists") => {
            let workspace = workspace_root();
            check_guest_binary_lists::run(&workspace)
        }
        Some("check-no-overclaim") => {
            let workspace = workspace_root();
            check_no_overclaim::run(&workspace)
        }
        Some("check-two-surfaces") => {
            let workspace = workspace_root();
            check_two_surfaces::run(&workspace)
        }
        Some("check-single-grants-projection") => {
            let workspace = workspace_root();
            check_single_grants_projection::run(&workspace)
        }
        Some("check-helper-env-hygiene") => {
            let workspace = workspace_root();
            check_helper_env_hygiene::run(&workspace)
        }
        Some("check-seal-gate") => {
            let workspace = workspace_root();
            check_seal_gate::run(&workspace)
        }
        Some("check-single-exec-secs-writer") => {
            let workspace = workspace_root();
            check_single_exec_secs_writer::run(&workspace)
        }
        Some("check-workload-dispatch" | "check-template-restore-boundary") => {
            let workspace = workspace_root();
            check_workload_dispatch::run(&workspace)
        }
        Some("check-single-host-predicate") => {
            let workspace = workspace_root();
            check_single_host_predicate::run(&workspace)
        }
        Some("check-backend-resource-controls") => {
            let workspace = workspace_root();
            check_backend_resource_controls::run(&workspace)
        }
        Some("check-no-spec-refs-in-comments") => {
            let workspace = workspace_root();
            check_no_spec_refs_in_comments::run(&workspace)
        }
        Some("check-no-history-in-comments") => {
            let workspace = workspace_root();
            if args.get(2).map(String::as_str) == Some("--write-baseline") {
                check_no_history_in_comments::write_baseline(&workspace)
            } else {
                check_no_history_in_comments::run(&workspace)
            }
        }
        Some("check-no-string-backend-dispatch") => {
            let workspace = workspace_root();
            check_no_string_backend_dispatch::run(&workspace)
        }
        Some("record-release-evidence") => {
            let workspace = workspace_root();
            let usage = || anyhow::anyhow!("usage: record-release-evidence <lane> <suite-log>");
            let lane = args.get(2).ok_or_else(usage)?;
            let log = args.get(3).ok_or_else(usage)?;
            release_evidence::record(&workspace, lane, std::path::Path::new(log))
        }
        Some("check-release-evidence") => {
            let workspace = workspace_root();
            let lanes: Vec<String> = args[2..]
                .iter()
                .filter(|a| !a.starts_with('-'))
                .cloned()
                .collect();
            release_evidence::check(&workspace, &lanes)
        }
        Some("release-boot-image") => release_boot_image::run(&args[2..]),
        Some("repin-image-lock") => repin_image_lock::run(&args[2..]),
        Some("image-source-ref") => image_source_ref::run(&workspace_root(), &args[2..]),
        Some("check-single-fixture-corpus") => {
            let workspace = workspace_root();
            check_single_fixture_corpus::run(&workspace)
        }
        Some("check-single-home") => {
            let workspace = workspace_root();
            check_single_home::run(&workspace)
        }
        Some("check-test-home-isolation") => {
            let workspace = workspace_root();
            check_test_home_isolation::run(&workspace)
        }
        Some("check-no-network-literals") => {
            let workspace = workspace_root();
            check_no_network_literals::run(&workspace)
        }
        Some("check-cli-runtime-surface") => {
            let workspace = workspace_root();
            check_cli_runtime_surface::run(&workspace)
        }
        Some("check-thin-cli") => {
            let workspace = workspace_root();
            check_thin_cli::run(&workspace)
        }
        Some("check-abi-layout") => {
            let workspace = workspace_root();
            check_abi_layout::run(&workspace)
        }
        Some("check-claim-witness-freshness") => {
            let workspace = workspace_root();
            // Reporting-chain checks are for the scheduled run; see the
            // module docs for why a pull request must not fail on them.
            let reporting = args.iter().any(|a| a == "--check-reporting");
            check_claim_witness_freshness::run(&workspace, reporting)
        }
        Some("check-sdk-cdylib-deps") => {
            let workspace = workspace_root();
            check_sdk_cdylib_deps::run(&workspace)
        }
        Some("check-witness-citations") => {
            let workspace = workspace_root();
            check_witness_citations::run(&workspace)
        }
        Some("check-doc-links") => {
            let workspace = workspace_root();
            check_doc_links::run(&workspace)
        }
        Some("check-asserted-absence") => {
            let workspace = workspace_root();
            check_asserted_absence::run(&workspace)
        }
        Some("check-pq-claims") => {
            let workspace = workspace_root();
            check_pq_claims::run(&workspace)
        }
        Some("check-fips-claims") => {
            let workspace = workspace_root();
            check_fips_claims::run(&workspace)
        }
        Some("check-fips-watch") => {
            let workspace = workspace_root();
            check_fips_watch::run(&workspace, &args[2..])
        }
        Some("check-agent-notes") => {
            let workspace = workspace_root();
            check_agent_notes::run(&workspace)
        }
        Some("check-declared-backing") => {
            let workspace = workspace_root();
            if std::env::args().any(|a| a == "--self-test") {
                check_declared_backing::self_test()
            } else {
                check_declared_backing::run(&workspace)
            }
        }
        Some("check-diff-coverage") => check_diff_coverage::run(&workspace_root(), &args[2..]),
        Some("check-documented-env") => {
            let workspace = workspace_root();
            check_documented_env::run(&workspace)
        }
        Some("check-dormant-controls") => {
            let workspace = workspace_root();
            check_dormant_controls::run(&workspace)
        }
        Some("check-claim-catalog") => {
            let workspace = workspace_root();
            check_claim_catalog::run(&workspace)
        }
        Some("check-tier-matrix") => {
            let workspace = workspace_root();
            check_tier_matrix::run(&workspace)
        }
        Some("check-nextest-groups") => {
            let workspace = workspace_root();
            check_nextest_groups::run(&workspace)
        }
        Some("check-conformance") => {
            let workspace = workspace_root();
            let write = args.iter().any(|a| a == "--write");
            check_conformance::run(&workspace, write)
        }
        Some("check-trust-gradient") => {
            let workspace = workspace_root();
            check_trust_gradient::run(&workspace)
        }
        Some("check-one-guest-protocol") => {
            let workspace = workspace_root();
            check_one_guest_protocol::run(&workspace)
        }
        Some("check-no-guest-tool-client") => {
            let workspace = workspace_root();
            check_no_guest_tool_client::run(&workspace)
        }
        Some("check-no-virtio-fs") => {
            let workspace = workspace_root();
            check_no_virtio_fs::run(&workspace)
        }
        Some("check-single-network-path") => {
            let workspace = workspace_root();
            check_single_network_path::run(&workspace)
        }
        Some("check-single-display-path") => {
            let workspace = workspace_root();
            check_single_display_path::run(&workspace)
        }
        Some("check-single-workspace-write-path") => {
            let workspace = workspace_root();
            check_single_workspace_write_path::run(&workspace)
        }
        Some("check-vcpu-ceilings") => {
            let workspace = workspace_root();
            check_vcpu_ceilings::run(&workspace)
        }
        Some("check-private-diagnostic-files") => {
            let workspace = workspace_root();
            check_private_diagnostic_files::run(&workspace)
        }
        Some("check-private-mvm-dirs") => {
            let workspace = workspace_root();
            check_private_mvm_dirs::run(&workspace)
        }
        Some("check-guest-init-parity") => {
            let workspace = workspace_root();
            check_guest_init_parity::run(&workspace)
        }
        Some("check-single-workload-env") => {
            let workspace = workspace_root();
            check_single_workload_env::run(&workspace)
        }
        Some("check-stream-redaction-seam") => {
            let workspace = workspace_root();
            check_stream_redaction_seam::run(&workspace)
        }
        Some("check-require-grant-token-allowlist") => {
            let workspace = workspace_root();
            check_require_grant_token_allowlist::run(&workspace)
        }
        Some("check-mvm-host-binaries-sync") => {
            let workspace = workspace_root();
            check_mvm_host_binaries_sync::run(&workspace)
        }
        Some("check-per-vm-host-binaries-sync") => {
            let workspace = workspace_root();
            check_per_vm_host_binaries_sync::run(&workspace)
        }
        Some("check-compile-report-sync") => {
            let workspace = workspace_root();
            check_compile_report_sync::run(&workspace)
        }
        Some("check-telemetry-inventory") => check_telemetry_inventory::run(&workspace_root()),
        Some("check-text-reading-tests") => check_text_reading_tests::run(&workspace_root()),
        Some("check-ci-coverage") => {
            let workspace = workspace_root();
            check_ci_coverage::run(&workspace)
        }
        Some("check-workflow-paths") => {
            let workspace = workspace_root();
            check_workflow_paths::run(&workspace)
        }
        Some("check-root-layout") => check_root_layout::run(&workspace_root()),
        Some("check-spec-hygiene") => {
            let workspace = workspace_root();
            check_spec_hygiene::run(&workspace)
        }
        Some("check-rust-footprint") => check_rust_footprint::run(&workspace_root()),
        Some("check-file-size") => {
            let workspace = workspace_root();
            check_file_size::run(&workspace)
        }
        Some("check-binary-size") => check_binary_size::run(&args[2..]),
        Some("report-compile-units") => report_compile_units::run(&args[2..]),
        Some("check-single-syn") => report_compile_units::check_single_syn(&workspace_root()),
        Some("check-kernel-pin-freshness") => {
            let workspace = workspace_root();
            check_kernel_pin_freshness::run(&workspace, &args[2..])
        }
        Some("perf") => perf::run(&args[2..]),
        Some("telemetry-baseline") => telemetry_baseline::run(&args[2..]),
        Some("gen-stubs") => {
            let workspace = workspace_root();
            gen_stubs::generate(&workspace)
        }
        Some("check-stubs") => {
            let workspace = workspace_root();
            gen_stubs::check(&workspace)
        }
        Some("gen-ir-parity") => {
            let workspace = workspace_root();
            ir_parity::generate(&workspace)
        }
        Some("check-ir-parity") => {
            let workspace = workspace_root();
            ir_parity::check(&workspace)
        }
        Some("check-all") => {
            let workspace = workspace_root();
            check_all::run_all(&workspace)
        }
        Some(other) => anyhow::bail!(
            "Unknown xtask: {:?}. Available: gen-man, emit-backend-components-tsv, check-all, check-adr-coverage, check-no-display-on-secret-types, check-audit-positional, check-doc-claims, check-doc-links, check-machine-doc-guards, check-forbidden-deps, check-core-module-ownership, check-public-function-names, check-core-runtime-free, check-no-cli-shellout, check-no-mvmd-dependency, check-sdk-transport-free, check-sdk-cdylib-deps, check-content-address-determinism, check-deferrals, check-honesty, check-image-lock, check-firecracker-pin, check-closure-budget, publish-plan, check-publish-readiness, check-workspace-dep-inheritance, check-duplicate-majors, check-deny-ignore-expiry, check-vendored-advisories, check-binary-size, report-compile-units, check-single-syn, check-compile-report-sync, check-kernel-pin-freshness, check-builder-shell-job-sites, check-bundle-trust-sites, check-epoch-gate, check-guest-entropy-seed, check-guest-agent-runtime-free, check-guest-agent-in-all-images, check-guest-images-no-builder-tools, check-guest-binary-lists, check-no-overclaim, check-two-surfaces, check-no-spec-refs-in-comments, check-no-history-in-comments, check-no-string-backend-dispatch, check-spec-hygiene, check-root-layout, record-release-evidence, check-release-evidence, release-boot-image, repin-image-lock, image-source-ref, check-single-home, check-single-fixture-corpus, check-test-home-isolation, check-no-network-literals, check-cli-runtime-surface, check-thin-cli, check-cli-help-matches-docs, check-claim-catalog, check-tier-matrix, check-documented-env, check-dormant-controls, check-witness-citations, check-asserted-absence, check-pq-claims, check-fips-claims, check-fips-watch, check-agent-notes, check-declared-backing, check-diff-coverage, check-claim-witness-freshness, check-abi-layout, check-nextest-groups, check-conformance, check-trust-gradient, check-single-network-path, check-single-display-path, check-single-workspace-write-path, check-no-virtio-fs, check-no-guest-tool-client, check-one-guest-protocol, check-single-workload-env, check-build-egress-callers, check-verified-kernel-reads, check-stream-redaction-seam, check-guest-init-parity, check-require-grant-token-allowlist, check-mvm-host-binaries-sync, check-per-vm-host-binaries-sync, check-telemetry-inventory, check-workflow-paths, check-ci-coverage, check-text-reading-tests, check-single-grants-projection, check-single-exec-secs-writer, check-seal-gate, check-helper-env-hygiene, check-single-host-predicate, check-backend-resource-controls, check-vcpu-ceilings, perf, telemetry-baseline, gen-stubs, check-stubs, gen-ir-parity, check-ir-parity, check-template-restore-boundary",
            other
        ),
        None => {
            eprintln!("Usage: cargo xtask <task>");
            eprintln!("Available tasks:");
            eprintln!(
                "  gen-man [--output-dir DIR]              Generate man pages into DIR (default: man/) — build with --features man"
            );
            eprintln!(
                "  check-adr-coverage                      Report ADRs with no code references"
            );
            eprintln!(
                "  check-no-display-on-secret-types        Plan 63 W2 lint: reject Debug/Display on secret-named types"
            );
            eprintln!(
                "  check-audit-positional                  Plan 60 Phase 4 lint: reject positional audit::emit / event-chain calls"
            );
            eprintln!(
                "  check-doc-claims                        Plan 74 W0 lint: reject gated marketing phrases in public docs"
            );
            eprintln!(
                "  check-cli-help-matches-docs             Hold `mvmctl --help` and the CLI reference to the same verb set"
            );
            eprintln!(
                "  check-machine-doc-guards                Plan 200 lint: require machine use-case/limitations docs and reject beginner overclaims"
            );
            eprintln!(
                "  check-forbidden-deps                    Reject sea-*/mysql in Cargo.lock + sigstore/opendal/pgp in mvmctl's default closure"
            );
            eprintln!(
                "  check-core-runtime-free                 Plan 126 B5: assert mvm-core's default build pulls no tokio"
            );
            eprintln!(
                "  check-core-module-ownership             Keep retired modules out of mvm-core and single-consumer modules with their owners"
            );
            eprintln!(
                "  check-public-function-names            Ratchet public f/f_with_* sibling pairs down module by module"
            );
            eprintln!(
                "  check-no-cli-shellout                   Assert no SDK source spawns a process or resolves mvmctl to run it"
            );
            eprintln!(
                "  check-no-mvmd-dependency                Assert no manifest names an mvmd package and no crates/ source imports mvmd_*"
            );
            eprintln!(
                "  check-sdk-transport-free              Assert mvm-sdk's default build (the cdylib closure) pulls no mvm-http/rustls/ring/tokio"
            );
            eprintln!(
                "  check-content-address-determinism       Assert serde_json in mvm-core/mvm-contract has no preserve_order (stable key order → deterministic plan_id/checkpoint digests)"
            );
            eprintln!(
                "  check-image-reproducibility             Assert the Nix image recipes pin every mkfs UUID/hash seed, verity UUID and cpio inode"
            );
            eprintln!(
                "  check-deferrals                         Verify no deferred TODO/FIXME/unimplemented!/placeholder markers"
            );
            eprintln!(
                "  check-honesty                         Verify no open/some-true claim is asserted as established in docs"
            );
            eprintln!(
                "  check-image-lock                        Assert every workflow, script and test reads the boot image pin from images.lock rather than copying it"
            );
            eprintln!(
                "  check-deny-ignore-expiry                Assert every deny.toml advisory ignore names an issue and an unexpired `expires YYYY-MM-DD`"
            );
            eprintln!(
                "  check-firecracker-pin                   Assert the Firecracker version, reader and remote runner agree with firecracker.lock, and no unlisted file downloads Firecracker"
            );
            eprintln!(
                "  check-bundle-trust-sites               Assert every application-bundle verification site composes the pinned author keys, and freeze the raw-store sites"
            );
            eprintln!(
                "  check-epoch-gate                       Assert no host service compares execution epochs outside the epoch gate, and freeze the record-agreement sites"
            );
            eprintln!(
                "  check-builder-shell-job-sites          Plan 204 WS-D: freeze the set of files that construct a legacy builder shell-job request"
            );
            eprintln!(
                "  check-guest-entropy-seed                Every VMM boot path must seed the guest CSPRNG via /chosen/rng-seed"
            );
            eprintln!(
                "  check-closure-budget                    Plan 200: assert mvmctl's default linux + macOS closures stay within their crate budgets"
            );
            eprintln!(
                "  check-duplicate-majors                  Plan 200: assert no new crate resolves at two incompatible majors"
            );
            eprintln!(
                "  check-vendored-advisories               match the crates vendored under third_party/ against RustSec and crates.io yanks, as cargo audit skips path dependencies"
            );
            eprintln!(
                "  check-binary-size --path P --budget-bytes N  Plan 200: assert a built release binary stays within a byte budget"
            );
            eprintln!(
                "  report-compile-units --build L=ARGS [--asset P]  Print compilation units per cargo build (payload builds included) and why packages compile twice"
            );
            eprintln!(
                "  check-single-syn                        assert the workspace build compiles syn, quote and proc-macro2 once"
            );
            eprintln!(
                "  check-compile-report-sync               assert release.yml's compile report mirrors its build steps"
            );
            eprintln!(
                "  check-guest-agent-runtime-free          Plan 124 A: assert mvm-guest's Linux closure pulls no tokio/async-trait/rtnetlink"
            );
            eprintln!(
                "  check-guest-agent-in-all-images         assert CLI runtime supplies every VM's agent, not base/application images"
            );
            eprintln!(
                "  check-guest-images-no-builder-tools     assert mkGuest never bakes mvmctl / mvm-builderd into workload guest images"
            );
            eprintln!(
                "  check-guest-binary-lists                assert the OCI guest-binary name lists agree and name real [[bin]]s"
            );
            eprintln!(
                "  check-no-overclaim                      Plan 75 W0 lint: refuse gated phrases from claim frontmatter embedded in specs/adrs/ outside exempt paths"
            );
            eprintln!(
                "  check-no-spec-refs-in-comments         Reject plan/PR/ADR/sprint/workstream citations in source comments"
            );
            eprintln!(
                "  check-no-history-in-comments           Ratchet: history narration in source comments may only shrink (--write-baseline to lower it)"
            );
            eprintln!(
                "  check-no-string-backend-dispatch       Reject backend.name() == \"…\" / matches!(…name()…) dispatch — use VmBackend::kind()"
            );
            eprintln!(
                "  check-single-home                      Reject host-path derivations that bypass mvm-core::config's single MVM_HOME root"
            );
            eprintln!(
                "  check-test-home-isolation              Reject tests that move MVM_HOME but not HOME in files that can reach the MVM_HOME-ignoring default cache"
            );
            eprintln!(
                "  check-cli-runtime-surface              Reject mvm_runtime::vm::name_registry + AnyBackend reaches in mvm-cli drive-a-machine code — route through the mvm-client facade"
            );
            eprintln!(
                "  check-thin-cli                         Reject new mvm_hostd / mvm_runtime / mvm_build reaches in mvm-cli outside a shrink-only allowlist — land logic in mvm-client"
            );
            eprintln!(
                "  check-no-network-literals              Reject baked IPs/ports/tmp-sockets — route through mvm-core::dev_network / guest_netd"
            );
            eprintln!(
                "  check-abi-layout                       Verify every #[repr(C)] type carries a compile-time size + alignment contract"
            );
            eprintln!(
                "  check-claim-catalog                    Verify the claims ledger embedded in specs/adrs/001-microvm-security-posture.md — witnesses still exist in the tree"
            );
            eprintln!(
                "  check-tier-matrix                      Derive the per-backend tier matrix in specs/adrs/001-microvm-security-posture.md from security_profile() and fail on drift"
            );
            println!(
                "  check-sdk-cdylib-deps                  mvm-sdk's default closure carries no host HTTP/TLS/async stack"
            );
            eprintln!(
                "  check-witness-citations                Prose that names a witness must name one that exists"
            );
            eprintln!(
                "  check-doc-links                        Resolve repository files, same-repo GitHub links, and internal documentation routes"
            );
            println!(
                "  check-asserted-absence                 Prose that says a name was never written must stay right about that"
            );
            println!(
                "  check-pq-claims                        The security posture's \"not implemented\" post-quantum sentence must match Cargo.lock"
            );
            println!(
                "  check-fips-claims                      FIPS prose must never claim mvm itself is validated, and the posture's FIPS sentence must match the deployment surface"
            );
            println!(
                "  check-fips-watch                       The FIPS follow-up watch: leftover call-site count and the next module line (scheduled workflow)"
            );
            println!(
                "  check-agent-notes                      Committed agent findings parse, are dated, and link to notes that exist"
            );
            println!(
                "  check-declared-backing                 Claim-bearing prose declares what backs it (--self-test)"
            );
            println!(
                "  check-documented-env                   Every MVM_* name a public page documents is referenced outside prose, or allowlisted with a reason; the allowlist may only shrink"
            );
            println!(
                "  check-diff-coverage                    Changed production lines must be executed in the given lcov files, or excused (needs a coverage run; see `just check diff-coverage`)"
            );
            println!(
                "  check-dormant-controls                 Security-relevant controls declare whether they have a production caller; the dormant list may only shrink"
            );
            println!(
                "  check-nextest-groups                   Verify every cargo-nextest test-group override still matches at least one test"
            );
            eprintln!(
                "  check-conformance                      Verify model/*.toml is the single source and model/CONFORMANCE.md is up to date"
            );
            eprintln!(
                "  check-trust-gradient                   Verify trust-gradient ledger: monotonic tiers, workload forbidden authorities, witnesses"
            );
            eprintln!(
                "  check-stream-redaction-seam            Assert StreamRedaction stays newtype-sealed over the curated ruleset and every StreamBroker is built through it"
            );
            eprintln!(
                "  check-require-grant-token-allowlist     assert mvm.require_grant=1 appears only in the four backend builders + mvm-guest/vsock.rs"
            );
            eprintln!(
                "  check-mvm-host-binaries-sync            Plan 115 / ADR-004: assert Rust manifest and Nix attrset agree"
            );
            eprintln!(
                "  check-per-vm-host-binaries-sync         assert release.yml builds+packages every spawnable per-VM binary"
            );
            eprintln!(
                "  check-telemetry-inventory              classify every Cargo binary without claiming runtime coverage"
            );
            eprintln!(
                "  telemetry-baseline                     measure emit-path baselines (hardware-dependent; not a gate)"
            );
            eprintln!(
                "  check-single-network-path              assert one endpoint, one NetworkFlow channel, no guest NIC/L3 path, and one workload socket owner"
            );
            eprintln!(
                "  check-single-display-path              assert one view-only vsock display channel and a tokenized loopback viewer"
            );
            eprintln!(
                "  check-single-workspace-write-path      assert the workspace apply store is reached only through the signed apply engine"
            );
            eprintln!(
                "  check-workload-dispatch                enforce typed fresh authority and exactly two same-identity owners"
            );
            eprintln!(
                "  check-vcpu-ceilings                    assert no backend derives its declared vCPU ceiling from a wire type's MAX"
            );
            println!(
                "  check-no-virtio-fs                     ratchet the virtio-fs attach surface: builder VM and FFI only, may shrink but never grow"
            );
            eprintln!(
                "  check-text-reading-tests               fail when a test that reads workflow, recipe, script or source text has no allowlist entry naming its owned gate"
            );
            eprintln!(
                "  check-ci-coverage                      assert each CI coverage class keeps its owning job and every workflow xtask gate is run"
            );
            eprintln!(
                "  check-workflow-paths                    assert every workflow working-directory and cargo-fuzz target still exists"
            );
            eprintln!(
                "  perf <subcommand>                       Plan 60 Phase 9 perf gates (rootfs-size, boot)"
            );
            eprintln!(
                "  gen-stubs                               Regenerate the workload-IR + host↔guest-protocol JSON schemas and their Python/TS SDK types"
            );
            eprintln!(
                "  check-root-layout                       CI gate — fail on a tracked root entry that is not allow-listed"
            );
            eprintln!(
                "  record-release-evidence <lane> <log>    Record that a documented-surface lane ran clean against this tree"
            );
            eprintln!(
                "  check-release-evidence [lane...]        CI gate — fail unless each lane's evidence covers the current tree"
            );
            eprintln!(
                "  release-boot-image tag                  Print the image-set tag embedded in the CLI"
            );
            eprintln!(
                "  repin-image-lock <image-set.json>       Advance images.lock to a verified image-set root"
            );
            eprintln!(
                "  image-source-ref [--manifest <file>]    Print the mvm-images commit that produced the locked image set"
            );
            eprintln!(
                "  check-single-fixture-corpus             CI gate — fail if the golden machine-fixtures corpus is shadowed"
            );
            println!(
                "  check-stubs                             CI gate — fail if any generated schema/stub is stale"
            );
            eprintln!(
                "  gen-ir-parity                          Regenerate Python/TypeScript shared IR fixtures"
            );
            eprintln!(
                "  check-ir-parity                        Re-run SDK fixtures and fail on IR drift"
            );
            std::process::exit(1);
        }
    }
}

/// Resolve the workspace root from the xtask manifest dir. xtask's
/// `CARGO_MANIFEST_DIR` resolves to `<workspace>/xtask/`, so the
/// workspace root is the parent directory. The compile-time value, not the
/// runtime variable: under `cargo run`/`cargo test` the two are the same, and
/// a directly invoked binary has no runtime variable to read — the checks are
/// bound to the tree the binary was built from either way.
fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|parent| parent.to_path_buf())
        .expect("xtask lives one level below the workspace root")
}

#[cfg(feature = "man")]
fn parse_output_dir(args: &[String]) -> Option<PathBuf> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--output-dir" {
            return iter.next().map(PathBuf::from);
        }
    }
    None
}

#[cfg(feature = "man")]
fn default_man_dir() -> PathBuf {
    workspace_root().join("man")
}

#[cfg(test)]
mod guest_init_tests {
    fn workload_stdin_is_isolated(source: &str) -> bool {
        let code = crate::rust_source::strip_cfg_test_items(
            &crate::rust_source::blank_comments_and_strings(source),
        );
        let Some((_, spawn)) = code.split_once("let mut cmd = Command::new(&program);") else {
            return false;
        };
        let Some((command, _)) = spawn.split_once("let write_raw") else {
            return false;
        };
        command.contains(".stdin(Stdio::piped())")
            && !command.contains(".stdin(Stdio::inherit())")
            && code.contains("child.stdin.take()")
            && code.contains("pipe.write_all(stdin_data)")
    }

    fn entrypoint_source() -> String {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crates/mvm-agentd/src/entrypoint.rs"
        );
        std::fs::read_to_string(path).expect("read agent entrypoint runner")
    }

    #[test]
    fn guest_init_detaches_workload_stdin_from_console() {
        // Workloads receive authenticated host input through a dedicated pipe,
        // never the input-less serial console inherited by the agent.
        assert!(
            workload_stdin_is_isolated(&entrypoint_source()),
            "agent entrypoint runner must pipe host input without inheriting console stdin"
        );
    }

    #[test]
    fn workload_stdin_gate_rejects_inheritance_and_commented_witnesses() {
        let source = entrypoint_source();
        for replacement in [
            ".stdin(Stdio::inherit())",
            "",
            "/* .stdin(Stdio::piped()) */",
            "/* outer /* .stdin(Stdio::piped()) */ still a comment */",
            "// .stdin(Stdio::piped())",
        ] {
            assert!(!workload_stdin_is_isolated(
                &source.replace(".stdin(Stdio::piped())", replacement)
            ));
        }
        assert!(!workload_stdin_is_isolated(
            &source.replace("pipe.write_all(stdin_data)", "pipe.write_all(&[])")
        ));
    }
}

#[cfg(feature = "man")]
pub fn gen_man(output_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(output_dir).with_context(|| {
        format!(
            "Failed to create output directory: {}",
            output_dir.display()
        )
    })?;

    let cmd = mvm_cli::commands::cli_command();
    generate_man_pages(&cmd, output_dir)?;

    println!("Man pages written to: {}", output_dir.display());
    Ok(())
}

/// Generate man pages for `cmd` and each of its subcommands.
///
/// Top-level page: `<cmd_name>.1`
/// Subcommand pages: `<cmd_name>-<sub>.1`
#[cfg(feature = "man")]
fn generate_man_pages(cmd: &clap::Command, output_dir: &Path) -> Result<()> {
    let cmd_name = cmd.get_name().to_string();

    // Generate top-level man page.
    write_man_page(cmd, &output_dir.join(format!("{cmd_name}.1")))?;

    // Generate one page per direct subcommand.
    for sub in cmd.get_subcommands() {
        let sub_page_name = format!("{cmd_name}-{}", sub.get_name());
        write_man_page(sub, &output_dir.join(format!("{sub_page_name}.1")))?;
    }

    Ok(())
}

#[cfg(feature = "man")]
fn write_man_page(cmd: &clap::Command, path: &Path) -> Result<()> {
    let mut file = std::fs::File::create(path)
        .with_context(|| format!("Failed to create {}", path.display()))?;
    clap_mangen::Man::new(cmd.clone())
        .render(&mut file)
        .with_context(|| format!("Failed to render man page for {}", cmd.get_name()))?;
    println!("  {}", path.display());
    Ok(())
}

// All tests here exercise gen-man, which only exists under the `man` feature.
#[cfg(all(test, feature = "man"))]
mod tests {
    use super::*;

    #[test]
    fn gen_man_creates_main_page() {
        let tmp = tempfile::tempdir().unwrap();
        gen_man(tmp.path()).unwrap();

        let main_page = tmp.path().join("mvmctl.1");
        assert!(main_page.exists(), "mvmctl.1 should be generated");

        let content = std::fs::read_to_string(&main_page).unwrap();
        assert!(
            content.contains("mvmctl"),
            "man page should contain the command name"
        );
        assert!(content.contains(".TH"), "man page should have a .TH header");
    }

    #[test]
    fn gen_man_creates_subcommand_pages() {
        let tmp = tempfile::tempdir().unwrap();
        gen_man(tmp.path()).unwrap();

        // At least one subcommand page should be generated.
        let entries: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("mvmctl-"))
            .collect();
        assert!(
            !entries.is_empty(),
            "at least one subcommand man page should be generated"
        );
    }
}

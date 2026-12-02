//! Pin the CLI release workflow to what the shipped binary expects of it.
//!
//! A release is the binary archives, one signed checksum manifest over them and
//! a signed SBOM. Boot images are not part of it: they are members of the
//! signed image set `crates/mvm-core/images.lock` pins, published by
//! mvm-images. These tests keep the release publishing exactly that, gated the
//! way the installer and `mvmctl update` need it gated.
//!
//! Classification (each test reads a workflow, recipe or script as text):
//! - Owned gate: `release.yml`, `release-smoke.yml`, `distro-packages.yml`,
//!   `workers.yml`, `update-image-pin.yml` and the `Justfile` run only on a
//!   tag, a cron or a dispatch. Nothing executes them on a pull request, so
//!   this file is the PR-time check that their wiring (job order, signing
//!   flags, what a publication waits for) still holds. A test is deleted with
//!   the job it pins, never kept alone.
//!   Each test states the contract it pins in its doc comment or an
//!   `// Owned gate:` line.
//! - Behavioural, not text: `image_contract_reader_agrees_with_the_checked_lock`
//!   runs `scripts/locked-image-tag.sh`; the checksum helpers recompute SHA-256.

use std::fs;
use std::path::Path;
use std::process::Command;

use sha2::{Digest, Sha256};

fn release_workflow() -> String {
    let path = Path::new(".github/workflows/release.yml");
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

/// The first-run lanes `release.yml` calls after publishing a tag, and a
/// maintainer dispatches against a candidate before tagging.
fn first_run_smoke_workflow() -> String {
    let path = Path::new(".github/workflows/release-smoke.yml");
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

fn justfile() -> String {
    fs::read_to_string("Justfile")
        .unwrap_or_else(|error| panic!("failed to read Justfile: {error}"))
}

/// The body of the `release` recipe, where the version bump is prepared.
fn release_recipe() -> String {
    let justfile = justfile();
    let start = justfile
        .find("\nrelease *ARGS:")
        .expect("the release recipe must exist");
    justfile[start..].to_string()
}

/// Manual validation cannot issue tag-bound proof or create a release.
///
/// Candidate proof requires the real tag-push identity and successful input
/// validation. A dispatch, even with dry_run=false, cannot enter publication.
/// Existing defensive draft cleanup remains checked, but is unreachable from
/// that manual route; it is not evidence of a successful signing rehearsal.
#[test]
fn manual_rehearsal_cannot_reach_tag_bound_publication() {
    let workflow = release_workflow();

    let release = workflow
        .split("\n  release:\n")
        .nth(1)
        .expect("release job exists");
    let condition = release
        .lines()
        .find(|line| line.trim_start().starts_with("if:"))
        .expect("release job has an explicit condition");
    assert!(
        condition.contains("github.event_name == 'push'")
            && condition.contains("github.ref_type == 'tag'")
            && condition.contains("needs.runtime-proof-candidate.result == 'success'")
            && !condition.contains("workflow_dispatch")
            && !condition.contains("inputs.dry_run"),
        "no manual validation, including dry_run=false, may reach release creation"
    );

    let create = workflow
        .find("gh release create \"${publish_tag}\"")
        .expect("the publish step must create the release under a computed tag");

    assert!(
        workflow.contains("publish_tag=\"dry-run-${GITHUB_RUN_ID}\""),
        "a dry run must publish under a scratch tag, never the real one"
    );
    assert!(
        workflow.contains("draft=(--draft)"),
        "a dry run must publish a draft — a draft is not listed and is not \
         resolved by /releases/latest, so `mvmctl update` cannot see it"
    );

    let cleanup = workflow
        .find("name: Delete the dry-run draft release")
        .expect("a dry run must delete the draft it created");
    assert!(
        create < cleanup,
        "the draft must be deleted after it is created, not before"
    );
    assert!(
        workflow[cleanup..].starts_with("name: Delete the dry-run draft release")
            && workflow[cleanup..cleanup + 400].contains("always()"),
        "cleanup must run even when the publish failed, or a create that fails \
         part-way through its uploads leaves the draft behind"
    );

    // A dry run runs from a branch, so anything minting or verifying a keyless
    // signature pinned to `refs/tags/*` has to stay on the tag path.
    for step in [
        "Sign release tarballs, checksum manifests, and SBOM",
        "Attest build provenance for the release tarballs (release-provenance)",
    ] {
        let at = workflow
            .find(step)
            .unwrap_or_else(|| panic!("{step} must exist"));
        let window = &workflow[at..(at + 300).min(workflow.len())];
        assert!(
            window.contains("github.event_name == 'push'"),
            "{step} must be gated to tag pushes: a dry run cannot mint a \
             refs/tags identity, and must not publish or trigger anything real"
        );
    }
    assert!(
        !workflow.contains("gh workflow run publish-crates.yml"),
        "registry publication must remain separate from release creation"
    );
}

/// The release must not carry a signing step for per-variant image manifests.
///
/// Nothing writes a `*-image-*.manifest.json`, and nothing reads one: the
/// per-variant verifier was retired in favour of image sets. A step signing that
/// glob always took its empty branch and reported success, which reads like a
/// signature the release does not make. Image sets are signed where they are
/// published, not here.
#[test]
fn the_release_does_not_sign_image_manifests_nothing_produces() {
    let workflow = release_workflow();
    assert!(
        !workflow.contains("-image-*.manifest.json"),
        "release.yml signs or publishes `*-image-*.manifest.json`, which no job \
         produces; a step over that glob always succeeds having signed nothing"
    );
}

/// The published asset list must not name the same file twice.
///
/// A catch-all such as `artifacts/*.tar.gz` matches every tarball, including
/// any a narrower entry beside it also names. Passing a duplicate to `gh release create` makes GitHub accept the first upload and
/// reject the second with `ReleaseAsset.name already exists` — HTTP 422,
/// arriving *after* the release has been created, so the run goes red having
/// published a half-populated release.
///
/// This is checked as an overlap between the glob patterns rather than as the
/// presence of the `sort -u` that fixes it, so removing the overlap a different
/// way keeps the test honest, and re-introducing an overlapping catch-all
/// without deduplicating fails it.
///
/// Nor may a re-run upload an asset the release already carries. That same
/// partial publish used to leave a release a second `gh release create` refuses
/// with "release already exists". A re-run now takes the guarded resume, which
/// uploads only the missing assets, and only to a staged release of this tag
/// at this commit. `--clobber` would let a re-run replace bytes a user may
/// already have downloaded, so it appears nowhere. The guard's behaviour is
/// exercised by `nix/packaging/release/resume-release-upload.test.sh`.
#[test]
fn the_release_never_uploads_one_asset_twice() {
    let workflow = release_workflow();

    let start = workflow
        .find("assets=(")
        .expect("the publish step must build an assets array");
    let len = workflow[start..]
        .find("\n          )")
        .expect("the assets array must be closed");
    let body = &workflow[start..start + len];

    let patterns: Vec<&str> = body
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert!(
        patterns.len() > 5,
        "parsed {} asset patterns — the parse broke, and a test that checks \
         nothing passes forever",
        patterns.len()
    );

    // A catch-all `dir/*.suffix` subsumes any `dir/prefix-*.suffix` beside it:
    // both expand over the same directory and end in the same suffix.
    let mut overlaps = Vec::new();
    for broad in &patterns {
        let Some((dir, suffix)) = broad.split_once("/*") else {
            continue;
        };
        for narrow in &patterns {
            if narrow == broad {
                continue;
            }
            if narrow.starts_with(&format!("{dir}/")) && narrow.ends_with(suffix) {
                overlaps.push(format!("{broad} also matches {narrow}"));
            }
        }
    }

    if !overlaps.is_empty() {
        assert!(
            workflow.contains(r#"mapfile -t assets < <(printf '%s\n' "${assets[@]}" | sort -u)"#),
            "the asset list has overlapping globs and is not deduplicated, so \
             `gh release create` uploads a file twice and GitHub refuses the \
             second with a 422 after creating the release:\n  {}",
            overlaps.join("\n  ")
        );

        let dedupe = workflow.find("| sort -u)").expect("checked above");
        // The invocation, not the phrase: `gh release create` also appears in
        // the comment above the array, which precedes the dedupe and would make
        // this ordering check fail against correct code.
        let create = workflow
            .find("gh release create \"${publish_tag}\"")
            .expect("the publish step must create the release under a computed tag");
        assert!(
            dedupe < create,
            "the list must be deduplicated before the release is created"
        );
    }

    let release = job_block(&workflow, "release");

    let probe = release
        .find(r#"gh release view "${publish_tag}""#)
        .expect("the publish step must look for an earlier attempt's release");
    let resume = release
        .find(r#"bash nix/packaging/release/resume-release-upload.sh "${publish_tag}" "${GITHUB_SHA}" "${assets[@]}""#)
        .expect("an existing release must go through the guarded resume, with the built commit and the full asset list");
    let create = release
        .find("gh release create \"${publish_tag}\"")
        .expect("a release that does not exist yet is still created");
    assert!(
        probe < resume && resume < create,
        "the publish step must check for an existing release and resume it before reaching the create"
    );
    assert!(
        release[probe.saturating_sub(120)..probe].contains(r#"[ "${DRY_RUN}" != "true" ]"#),
        "only a tag push may resume a release; a rehearsal always creates its own scratch draft"
    );
    assert!(
        !workflow.contains("--clobber"),
        "release.yml must never replace a published asset"
    );

    let script = fs::read_to_string("nix/packaging/release/resume-release-upload.sh")
        .expect("the resume script exists");
    for guard in [
        r#""$(field .author.login)" = "github-actions[bot]""#,
        r#"[ "$(field .isDraft)" != true ] && [ "$(field .isPrerelease)" != true ]"#,
        r#"[ "$tagged" = "$commit" ]"#,
        r#"[ "${digest_of[$name]}" != "$want" ] || continue"#,
        "this run did not produce it",
    ] {
        assert!(
            script.contains(guard),
            "resume-release-upload.sh lost a guard: {guard}"
        );
    }
    assert!(
        !script.contains("--clobber"),
        "the resume must never replace an asset"
    );
}

/// The release prep must test the tree it pushes, not the tree before it.
///
/// The recipe once ran the workspace suite and only *then* changed the
/// version, so the suite green-lit the pre-bump tree while the bumped tree — the
/// one that becomes the release — was never run.
///
/// That is not hypothetical: a version parser that could not read a
/// pre-release suffix reached CI on v0.18.0-rc.1 because no published version
/// had ever carried one, making the defect unreachable until the bump.
#[test]
fn the_release_prep_runs_the_suite_after_the_version_is_bumped() {
    let recipe = release_recipe();
    let body = recipe.as_str();

    let bump = body
        .find("/version = \\\"$V\\\"/")
        .expect("the release recipe must rewrite the workspace version");
    let suite = body
        .find("cargo nextest run --workspace")
        .expect("the release recipe must run the workspace suite against the bumped tree");
    let commit = body
        .find(r#"git commit -m "release: v$V""#)
        .expect("the release recipe must commit the bump");

    assert!(
        bump < suite,
        "the suite must run after the version is rewritten, or it witnesses the \
         tree as it was before the release"
    );
    assert!(
        suite < commit,
        "the suite must gate the commit, or a failing bumped tree is still pushed"
    );
}

/// A version bump invalidates every detached fuzz lockfile, so the bump has to
/// fix them.
///
/// The cargo-fuzz crates are separate workspaces pinning the internal `mvm-*`
/// crates by version, and `ci.yml` checks them with `cargo check --locked`. The
/// step sits behind a change-detector and `check-all` cannot see detached
/// lockfiles, so nothing on the PR evaluates them — v0.18.0-rc.1 was 13-green
/// on its PR and was evicted from the merge queue three times.
#[test]
fn the_release_prep_refreshes_the_detached_fuzz_lockfiles() {
    let recipe = release_recipe();
    let body = recipe.as_str();

    assert!(
        body.contains("crates/*/fuzz*/Cargo.toml"),
        "the release recipe must walk the fuzz manifests, or their locks keep naming \
         the previous version and the merge queue rejects the release"
    );
    assert!(
        body.contains("crates/deps/*/fuzz*/Cargo.toml"),
        "the fuzz crate under crates/deps must be refreshed too — ci.yml globs \
         both paths, so covering one leaves the gate red"
    );

    let refresh = body
        .find("cargo metadata --manifest-path")
        .expect("the release recipe must re-resolve each fuzz lock");
    let commit = body
        .find(r#"git commit -m "release: v$V""#)
        .expect("the release recipe must commit the bump");
    assert!(
        refresh < commit,
        "the locks must be refreshed before the commit, or the release PR \
         carries the stale ones"
    );
}

/// Every cross-compiled release target must have its std installed by the
/// toolchain this repo actually pins.
///
/// `release.yml` passes `targets:` to `dtolnay/rust-toolchain`, which installs
/// them for *the action's* toolchain. `rust-toolchain.toml` then overrides
/// which toolchain cargo uses, and the override does not inherit those targets.
/// A target listed only in the workflow therefore has no `core`/`std` at build
/// time, and the build fails with E0463.
///
/// It failed exactly once and only in the worst place: no PR lane builds
/// `aarch64-unknown-linux-gnu`, so the first evidence was a tagged release
/// pipeline going red. That is what this test replaces.
///
/// A target that is its runner's native triple is exempt — its std ships with
/// the toolchain, and listing every host triple here would make each
/// contributor install std for platforms they never build.
#[test]
fn every_cross_compiled_release_target_is_pinned_by_the_toolchain_file() {
    let workflow = release_workflow();
    let toolchain_file =
        fs::read_to_string("rust-toolchain.toml").expect("rust-toolchain.toml must be readable");

    // Only the `targets = [...]` array counts. Searching the whole file would
    // match the comment above that array, which names the very target it
    // explains — the first draft of this test passed with the target removed,
    // for exactly that reason.
    let targets_start = toolchain_file
        .find("targets = [")
        .expect("rust-toolchain.toml must declare a targets array");
    let targets_len = toolchain_file[targets_start..]
        .find(']')
        .expect("the targets array must be closed");
    let toolchain = &toolchain_file[targets_start..targets_start + targets_len];

    // Runner image -> the triple its rustc is native to.
    let native = [
        ("macos-latest", "aarch64-apple-darwin"),
        ("ubuntu-24.04", "x86_64-unknown-linux-gnu"),
        ("ubuntu-24.04-arm", "aarch64-unknown-linux-gnu"),
    ];

    // The build matrix entries. `target` is the stable release-asset contract;
    // `build_target` is the Rust ABI that actually goes into that archive.
    // Installation-only matrices do not compile a Rust target.
    let mut pairs = Vec::new();
    let lines: Vec<&str> = job_block(&workflow, "build").lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let Some(target) = line.trim().strip_prefix("- target: ") else {
            continue;
        };
        let build_target = lines[i + 1..]
            .iter()
            .take(6)
            .find_map(|l| l.trim().strip_prefix("build_target: "))
            .unwrap_or_else(|| panic!("matrix entry {target} names no build target"));
        let os = lines[i + 1..]
            .iter()
            .take(6)
            .find_map(|l| l.trim().strip_prefix("os: "))
            .unwrap_or_else(|| panic!("matrix entry {target} names no runner"));
        pairs.push((build_target.trim().to_string(), os.trim().to_string()));
    }

    assert!(
        !pairs.is_empty(),
        "no build matrix entries found — the parse broke, and a test that \
         checks nothing passes forever"
    );

    for (target, os) in &pairs {
        let is_native = native
            .iter()
            .any(|(runner, triple)| runner == os && triple == target);
        if is_native {
            continue;
        }
        assert!(
            toolchain.contains(target),
            "{target} is cross-compiled on {os} but rust-toolchain.toml does not \
             pin it, so the pinned toolchain has no std for it and the release \
             build fails with `can't find crate for core`"
        );
    }
}

/// Linux release payloads must be static musl binaries, while their published
/// archive names stay on the historical `*-unknown-linux-gnu` contract so an
/// older installed mvmctl can still discover and download its update.
#[test]
fn linux_release_assets_keep_their_names_but_build_musl_payloads() {
    let workflow = release_workflow();

    for (asset_target, build_target) in [
        ("x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl"),
        ("aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl"),
    ] {
        let entry = format!("- target: {asset_target}\n            build_target: {build_target}");
        assert!(
            workflow.contains(&entry),
            "release asset {asset_target} must be built from {build_target}"
        );
    }

    assert!(
        workflow.contains("cargo zigbuild --profile release-min --target \"${BUILD_TARGET}\""),
        "Linux musl release binaries must use cargo-zigbuild"
    );
    assert!(
        workflow.contains("ARCHIVE_NAME=\"mvmctl-${TARGET}\""),
        "the public archive name must remain based on the compatibility target"
    );
    assert!(
        workflow.contains("target/${BUILD_TARGET}/release-min/${BIN_NAME}"),
        "packaging must copy the binary from the musl build target"
    );
    assert!(
        workflow.contains("name: Verify Linux release payloads are statically linked")
            && workflow.contains("if: endsWith(matrix.build_target, '-unknown-linux-musl')")
            && workflow.contains("description=\"$(file --brief \"${binary}\")\"")
            && workflow.contains("*\"statically linked\"*"),
        "the release must fail closed if mvmctl or an embedded Linux helper regains a glibc dependency"
    );
}

fn ci_workflow() -> String {
    let path = Path::new(".github/workflows/ci-main.yml");
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

fn website_deploy_workflow() -> String {
    let path = Path::new(".github/workflows/workers.yml");
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

fn website_workflow() -> String {
    let path = Path::new(".github/workflows/website.yml");
    fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()))
}

fn verify_checksum_manifest(directory: &Path) {
    let manifest_path = directory.join("SHA256SUMS");
    let manifest = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", manifest_path.display()));
    for line in manifest.lines() {
        let (expected, name) = line.split_once("  ").unwrap_or_else(|| {
            panic!(
                "malformed checksum line in {}: {line}",
                manifest_path.display()
            )
        });
        let artifact_path = directory.join(name);
        let bytes = fs::read(&artifact_path)
            .unwrap_or_else(|error| panic!("failed to read {}: {error}", artifact_path.display()));
        assert_eq!(
            hex::encode(Sha256::digest(bytes)),
            expected,
            "{} does not match its published checksum",
            artifact_path.display()
        );
    }
}

// Owned gate: release.yml public CVE corpus publication.
#[test]
fn public_cve_corpus_is_integrity_checked_and_non_certifying() {
    let root = Path::new("public/public/security/cve-corpus");
    verify_checksum_manifest(root);

    for cve in ["CVE-2021-21315", "CVE-2025-55182"] {
        let directory = root.join(cve);
        verify_checksum_manifest(&directory);
        let page = fs::read_to_string(directory.join("index.html")).expect("read CVE page");
        assert!(page.contains("Tier 2 was not attempted"));
        assert!(page.contains("Containment is not proven"));
    }

    let guide = fs::read_to_string("public/src/content/docs/security/cve-demonstrations.md")
        .expect("read CVE demonstration guide");
    assert!(guide.contains("/security/cve-corpus/"));
    assert!(guide.contains("non-certifying"));
}

/// The `cosign sign-blob` invocations in a workflow, each with every flag up to
/// and including the line that ends its shell continuation.
fn sign_blob_invocations(workflow: &str) -> Vec<String> {
    workflow
        .match_indices("cosign sign-blob")
        .map(|(offset, _)| {
            let mut invocation = Vec::new();
            for line in workflow[offset..].lines() {
                invocation.push(line);
                if !line.trim_end().ends_with('\\') {
                    break;
                }
            }
            invocation.join("\n")
        })
        .collect()
}

/// Every blob signed for the in-binary verifier uses the one bundle format this
/// project ships: `--new-bundle-format`.
///
/// The in-binary Rust sigstore stack parses only that shape, and
/// `cosign verify-blob --bundle` documents it as the preferred input — so a
/// single format serves both consumers and there is no legacy fallback to keep
/// in step. A bare `--bundle` left behind would sign an artifact the in-binary
/// verifier cannot read, and nothing surfaces that until a consumer fetches it.
///
/// Two workflows feed that verifier: the tagged CLI release, and the rolling
/// commit-addressed host helpers `mvmctl bootstrap` installs into a source
/// build. The second once signed with a bare `--bundle`, and every source-built
/// bootstrap on a host without a local helper build refused the result.
#[test]
fn every_signed_release_blob_uses_the_one_bundle_format() {
    for workflow_path in [
        ".github/workflows/release.yml",
        ".github/workflows/source-host-helpers.yml",
    ] {
        let workflow = fs::read_to_string(workflow_path)
            .unwrap_or_else(|error| panic!("failed to read {workflow_path}: {error}"));
        let invocations = sign_blob_invocations(&workflow);
        assert!(
            !invocations.is_empty(),
            "expected {workflow_path} to sign its artifacts with `cosign sign-blob`"
        );
        for invocation in invocations {
            assert!(
                invocation.contains("--new-bundle-format"),
                "every `cosign sign-blob` in {workflow_path} must use --new-bundle-format; \
                 found one without it:\n{invocation}"
            );
        }
    }
}

// Owned gate: release.yml source-helper publication.
#[test]
fn source_helper_publication_is_commit_addressed_and_immutable() {
    let workflow = fs::read_to_string(".github/workflows/source-host-helpers.yml").unwrap();
    assert!(workflow.contains("source-host-helpers-${{ inputs.source_sha || github.sha }}"));
    assert!(workflow.contains("--commit \"${SOURCE_SHA}\""));
    assert!(workflow.contains("scripts/resolve-source-helper-commit.py"));
    assert!(workflow.contains("ref: ${{ needs.source.outputs.sha }}"));
    assert!(workflow.contains("scripts/publish-source-host-helpers.py"));
    assert!(!workflow.contains("--clobber"));
    let publisher = fs::read_to_string("scripts/publish-source-host-helpers.py").unwrap();
    assert!(publisher.contains("tag = f\"source-builds-{commit}\""));
    assert!(publisher.contains("\"target_commitish\": commit"));
    assert!(publisher.contains("\"prerelease\": True"));
    assert!(publisher.contains("\"make_latest\": \"false\""));
    let ci = fs::read_to_string(".github/workflows/ci.yml").unwrap();
    assert!(ci.contains("python3 scripts/test_publish_source_host_helpers.py"));
    assert!(ci.contains("python3 scripts/test_resolve_source_helper_commit.py"));
}

// Owned gate: the sign-blob scanner used by the bundle-format test (self-test of the parser).
#[test]
fn sign_blob_invocations_include_single_line_and_final_continuation_flags() {
    let workflow = "run: |\n  cosign sign-blob --yes --bundle a.bundle a\n  cosign sign-blob \\\n    --yes \\\n    --bundle b.bundle b --new-bundle-format\n  echo done\n";
    let invocations = sign_blob_invocations(workflow);
    assert_eq!(invocations.len(), 2);
    assert!(!invocations[0].contains("--new-bundle-format"));
    assert!(invocations[1].contains("--new-bundle-format"));
    assert!(!invocations[1].contains("echo done"));
}

/// Build provenance must cover the artifacts the release signs directly, and be
/// recorded before the release is published.
///
/// The signature and the attestation answer different questions — who published
/// this, versus what went into it — but they have to cover the same subject set.
/// If the signing loop grows a tarball the attest step never sees, a downstream
/// consumer that requires provenance starts rejecting an artifact this pipeline
/// considers fully released, and nothing here would say so.
#[test]
fn the_release_attests_build_provenance_for_the_signed_tarballs() {
    let workflow = release_workflow();

    assert!(
        workflow.contains("attestations: write"),
        "the release workflow must grant `attestations: write`; \
         actions/attest-build-provenance records nothing without it"
    );

    let attest = workflow
        .find("actions/attest-build-provenance")
        .expect("the release job must attest build provenance");

    let step: String = workflow[attest..]
        .lines()
        .take(7)
        .collect::<Vec<_>>()
        .join("\n");
    for subject in ["artifacts/*.tar.gz", "artifacts/*.deb", "artifacts/*.rpm"] {
        assert!(
            step.contains(subject),
            "provenance must cover {subject}, which the signing loop signs directly, found:\n{step}"
        );
    }

    let publish = workflow
        .find("gh release create")
        .expect("the release job must publish the tag");
    assert!(
        attest < publish,
        "provenance must be attested before `gh release create`, not after"
    );
}

/// The combined checksum manifest must be signed, and its bundle published.
///
/// It is what the installer and `mvmctl update` anchor on: they hash the
/// archive and compare against the manifest, so an unsigned one lets whoever
/// can swap an archive swap its recorded digest too and the comparison still
/// passes.
///
/// Dropping the manifest from the signing loop, or signing it and forgetting to
/// attach the bundle, both fail the same way: the download still succeeds, still
/// "verifies", and nothing surfaces it until a real release ships. Hence a gate.
#[test]
fn the_combined_checksum_manifest_is_signed_and_its_bundle_attached() {
    let workflow = release_workflow();
    let sign_step = workflow
        .split("- name: Sign release tarballs")
        .nth(1)
        .expect("release.yml must have a signing step");
    let sign_loop = sign_step
        .split("done")
        .next()
        .expect("the signing loop is non-empty");
    let assets = workflow
        .split("assets=(")
        .nth(1)
        .expect("release.yml must list release assets")
        .split(')')
        .next()
        .expect("the asset list is non-empty");

    let manifest = "artifacts/checksums-sha256.txt";
    assert!(
        sign_loop.contains(manifest),
        "{manifest} must be cosign-signed; every archive digest in it inherits its trust"
    );
    assert!(
        assets.contains(&format!("{manifest}.bundle")),
        "{manifest}.bundle must be attached to the release, or the verifier 404s"
    );
}

/// The .deb and .rpm are release assets on the same footing as the tarballs:
/// built from the tarballs this run produced, installed and run before the
/// release job may publish, signed directly, listed in the signed manifest,
/// and published with their signature bundles.
///
/// A package step that rebuilt the binaries would ship bytes no tarball
/// digest vouches for; a package left out of the signing loop or the asset
/// list would publish an artifact that installs and cannot be verified.
#[test]
fn distro_packages_are_built_from_the_tarballs_and_signed_like_them() {
    let workflow = release_workflow();

    let job = job_block(&workflow, "distro-packages");
    assert!(
        job.contains("needs: [build, guest-runtime]")
            && job.contains("uses: ./.github/workflows/distro-packages.yml")
            && job.contains("tarballs: build"),
        "the release must package the tarballs its own build job produced:\n{job}"
    );

    let sign_loop = workflow
        .split("- name: Sign release tarballs")
        .nth(1)
        .expect("release.yml must have a signing step")
        .split("done")
        .next()
        .expect("the signing loop is non-empty");
    let assets = workflow
        .split("assets=(")
        .nth(1)
        .expect("release.yml must list release assets")
        .split(')')
        .next()
        .expect("the asset list is non-empty");
    for package in ["artifacts/*.deb", "artifacts/*.rpm"] {
        assert!(
            sign_loop.contains(package),
            "{package} must be cosign-signed"
        );
        assert!(
            assets.contains(package) && assets.contains(&format!("{package}.bundle")),
            "{package} and its bundle must be attached to the release"
        );
    }

    let packages = fs::read_to_string(".github/workflows/distro-packages.yml")
        .expect("distro-packages.yml must exist");
    let cosign = packages
        .split("uses: sigstore/cosign-installer@")
        .nth(1)
        .expect("packaging installs the verified signer")
        .split("\n      - ")
        .next()
        .expect("the installer step is present");
    assert!(
        cosign.contains("cosign-release: v2.5.2"),
        "packaging must use installer v3's verified bootstrap: cosign v3 binaries lack the detached .sig it requires"
    );
    assert!(
        packages.contains("bash scripts/build-distro-packages.sh")
            && !packages.contains("cargo build")
            && !packages.contains("cargo zigbuild"),
        "distro-packages.yml must package the tarballs, never rebuild the binaries"
    );
    assert!(
        packages.contains("sh /scripts/distro-package-smoke.sh"),
        "every package must be installed and run before it is published"
    );
    let script = fs::read_to_string("scripts/build-distro-packages.sh")
        .expect("scripts/build-distro-packages.sh must exist");
    assert!(
        script.contains("--no-build") && script.contains("--no-strip"),
        "cargo-deb must neither build nor strip: the packaged bytes are the tarball's"
    );
}

/// The packaging dry run runs independently of a tag push. It must not mistake
/// source-build, SDK, draft, or pre-release assets for the stable CLI release
/// whose tarballs it verifies and repackages.
#[test]
fn distro_packages_discover_an_exact_stable_cli_release_across_all_pages() {
    let packages = fs::read_to_string(".github/workflows/distro-packages.yml")
        .expect("distro-packages.yml must exist");
    let downloader = packages
        .split("- name: Download a published release's tarballs")
        .nth(1)
        .expect("distro-packages.yml must download published release tarballs")
        .split("- name: Download and authenticate the published packages")
        .next()
        .expect("published tarball downloader must end before package download");

    assert!(
        downloader
            .contains("gh api --paginate \"repos/${GITHUB_REPOSITORY}/releases?per_page=100\""),
        "release discovery must exhaust every releases API page, not inspect a fixed window"
    );
    assert!(
        !downloader.contains("gh api --paginate --slurp") && !downloader.contains("--slurp"),
        "gh api does not support combining --slurp with --jq; aggregate the paginated JSON with jq"
    );
    assert!(
        downloader.contains("| jq -rs"),
        "release discovery must emit the selected tag as raw text for gh release download"
    );
    assert!(
        downloader.contains(
            "select((.draft | not) and (.prerelease | not) and (.tag_name | test(\"^v[0-9]+\\\\.[0-9]+\\\\.[0-9]+$\")))"
        ),
        "release discovery must use release metadata and accept only exact stable vX.Y.Z CLI tags"
    );
    assert!(
        !downloader.contains("gh release list"),
        "the fixed-size release-list command misses stable CLI releases after source-build pages"
    );
}

/// The CLI release carries no image. Images are built and signed in
/// mvm-images, and every consumer verifies them against the signed root the
/// lock pins; a CLI release that rebuilt, mirrored or re-signed one would be a
/// second producer under a second identity, which is what moving images out
/// of this repository ended.
///
/// The guest runtime is not an image and is admitted by name: it is the
/// guest programs and libraries built from this tree, and the CLI release is
/// the one place it ships from.
#[test]
fn the_cli_release_carries_no_image() {
    let workflow = release_workflow();
    for image_asset in [
        "nix/images",
        "artifacts/runtime-overlay",
        "artifacts/sdk-sidecar",
        "artifacts/initramfs",
        "artifacts/builder-vm",
        "artifacts/default-microvm",
        "vmlinux",
        "pack-manifest.json",
        "release-boot-image",
        "kernel-build.yml",
    ] {
        assert!(
            !workflow.contains(image_asset),
            "release.yml names {image_asset:?}; images ship from mvm-images, not from a CLI release"
        );
    }
    assert!(
        workflow.contains("artifacts/mvm-guest-bins-v*.tar.gz"),
        "the guest runtime is the one guest artifact a CLI release carries, by name"
    );
}

/// The guest runtime is built and validated before tag-bound proof issuance.
/// Publication retains that exact quartet, lists its checksum, and attests
/// its archive without issuing replacement signatures.
#[test]
fn the_cli_release_ships_its_guest_runtime_signed_and_listed() {
    let workflow = release_workflow();

    let job = job_block(&workflow, "guest-runtime");
    assert!(
        job.contains("uses: ./.github/workflows/guest-bins.yml"),
        "the release must build its guest runtime with the guest-bins workflow:\n{job}"
    );
    let lane = fs::read_to_string(".github/workflows/guest-bins.yml").expect("guest-bins.yml");
    assert!(
        lane.contains("  workflow_call:\n")
            && lane.contains("dev guest-bins --out dist")
            && lane.contains("name: mvm-guest-bins-attempt-${{ github.run_attempt }}"),
        "guest-bins.yml must be callable and upload the archive under the name the release reads"
    );

    let release = job_block(&workflow, "release");
    assert!(
        release.contains("guest-runtime, runtime-proof-candidate, release-archive-smoke")
            && release.contains("needs.guest-runtime.result == 'success'"),
        "publication must wait for the guest runtime build and require it to succeed"
    );
    assert!(
        release.contains(r#"artifacts/mvm-guest-bins-${TAG_NAME}.tar.gz"#),
        "a tag must publish the guest runtime named for its own version"
    );
    assert!(
        release.contains("guest-runtime job one for its archive")
            && release.contains("cat ./*.sha256 | sed 's/~/./g' > checksums-sha256.txt"),
        "the runtime's sidecar must join the manifest with published prerelease asset names"
    );

    let sign_loop = workflow
        .split("- name: Sign release tarballs")
        .nth(1)
        .expect("release.yml must have a signing step")
        .split("done")
        .next()
        .expect("the signing loop is non-empty");
    assert!(sign_loop.contains("artifacts/*.tar.gz"));
    assert!(
        sign_loop.contains(
            r#"if [[ "$blob" == "artifacts/mvm-guest-bins-${GITHUB_REF_NAME}.tar.gz" ]]; then"#
        ) && sign_loop.contains("continue")
            && !sign_loop.contains("artifacts/mvm-guest-bins-v*.tar.gz.sha256"),
        "the retained runtime quartet must never be re-signed by the final collector"
    );
    let candidate = job_block(&workflow, "runtime-proof-candidate");
    assert!(
        candidate.contains("stage-signing")
            && candidate.contains("seal-candidate")
            && candidate.contains("cosign sign-blob")
            && release.contains("collect-release")
            && release.contains("verify-collected"),
        "the tag-bound producer signs once; publication verifies and retains those exact subjects"
    );
    let assets = workflow
        .split("assets=(")
        .nth(1)
        .expect("release.yml must list release assets")
        .split(')')
        .next()
        .expect("the asset list is non-empty");
    for asset in [
        "artifacts/*.tar.gz",
        "artifacts/*.tar.gz.bundle",
        "artifacts/mvm-guest-bins-v*.tar.gz.sha256",
        "artifacts/mvm-guest-bins-v*.tar.gz.sha256.bundle",
    ] {
        assert!(
            assets.contains(asset),
            "{asset} must be attached to the release"
        );
    }

    let attest = workflow
        .find("actions/attest-build-provenance")
        .expect("the release job must attest build provenance");
    assert!(
        workflow[attest..]
            .lines()
            .take(7)
            .any(|line| line.trim() == "artifacts/*.tar.gz"),
        "build provenance must cover the guest runtime with the tarballs"
    );

    let verify = fs::read_to_string("nix/packaging/release/verify-release-assets.sh")
        .expect("verify-release-assets.sh");
    assert!(
        verify.contains("check_guest_runtime\n")
            && verify.contains(r#"mvm-guest-bins-v${EXPECT_VERSION}.tar.gz"#),
        "the post-publish verifier must require the guest runtime of the tag's version"
    );
}

/// The archive smoke stages the guest runtime its release run built beside
/// the unpublished mvmctl, so the CLI and the runtime it ships with are paired
/// before anything is published.
#[test]
fn the_archive_smoke_pairs_mvmctl_with_its_unpublished_guest_runtime() {
    let lane =
        fs::read_to_string(".github/workflows/release-smoke.yml").expect("release-smoke.yml");
    let smoke = job_block(&lane, "release-archive-smoke");
    for attempt in ["github.run_attempt", "inputs.run_attempt"] {
        assert!(
            smoke.contains(&format!(
                "name: mvm-guest-bins-attempt-${{{{ {attempt} }}}}"
            )),
            "each download path must bind the runtime to its explicit producer attempt"
        );
    }
    assert!(
        smoke.contains(r#"sha256sum --check "${runtimes[0]}.sha256""#)
            && smoke
                .contains("MVM_SMOKE_GUEST_RUNTIME: ${{ steps.guest-runtime.outputs.archive }}"),
        "the smoke must stage the checked runtime beside the unpacked mvmctl"
    );
    let script = fs::read_to_string("scripts/smoke-fresh-install.sh").expect("smoke script");
    assert!(
        script.contains("ready (installed beside mvmctl)"),
        "the smoke must require bootstrap to adopt the staged runtime"
    );
    assert!(
        script.contains("assembled from release guest runtime $runtime_name")
            && script.contains("release archive $runtime_name"),
        "the smoke must require the launch pieces to come from the staged runtime"
    );
}

// Owned gate: release.yml archive smoke jobs.
#[test]
fn every_release_archive_is_installed_and_its_hostlib_loaded_natively() {
    let workflow = release_workflow();
    let smoke = job_block(&workflow, "archive-install-smoke");
    for target in [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
    ] {
        assert!(smoke.contains(target), "{target} needs an installed smoke");
    }
    for runner in ["ubuntu-24.04", "ubuntu-24.04-arm", "macos-26"] {
        assert!(
            smoke.contains(runner),
            "{runner} must run its native payload"
        );
    }
    assert!(smoke.contains("ctypes.CDLL(str(path))"));
    assert!(smoke.contains("library.mvm_hostlib_abi_version()"));
    assert!(smoke.contains("\"${prefix}/bin/mvmctl\" --version"));
    assert!(
        job_block(&workflow, "release").contains("needs.archive-install-smoke.result == 'success'"),
        "publishing must require every installed platform smoke"
    );
}

// Owned gate: release.yml macOS signing order.
#[test]
fn macos_release_signing_precedes_archive_checksums() {
    let workflow = release_workflow();
    let build = job_block(&workflow, "build");
    let stage = build.find("name: Stage binary and helpers").unwrap();
    let sign = build
        .find("name: Sign and notarize the staged macOS release")
        .unwrap();
    let package = build
        .find("name: Package binary and generate checksums")
        .unwrap();
    assert!(stage < sign && sign < package);
    let signing = &build[sign..package];
    assert!(signing.contains("github.ref_type == 'tag'"));
    assert!(signing.contains("matrix.target == 'aarch64-apple-darwin'"));
    assert!(signing.contains("scripts/release/sign_macos.py"));
    assert!(signing.contains("--payload staging/mvmctl-aarch64-apple-darwin"));
    assert!(signing.contains("macos-notarization.json"));
    assert!(
        signing.contains("--skip-unconfigured"),
        "a tag build without Apple credentials must ship ad-hoc signed, not fail"
    );
    assert!(
        build.contains("--features mvm-client/release-channel"),
        "the published host library must acquire the matching signed runtime"
    );
}

// Owned gate: release.yml Homebrew publication jobs.
#[test]
fn the_release_observes_homebrew_install_and_publication_results() {
    let workflow = release_workflow();
    let channel = job_block(&workflow, "homebrew-channel");
    assert!(channel.contains("needs: [promote-release]"));
    assert!(channel.contains("needs.promote-release.result == 'success'"));
    assert!(channel.contains("uses: ./.github/workflows/update-homebrew-tap.yml"));
    assert!(channel.contains("tag: ${{ github.ref_name }}"));
    let updater = fs::read_to_string(".github/workflows/update-homebrew-tap.yml").unwrap();
    assert!(updater.contains("workflow_call:"));
    assert!(job_block(&updater, "update-tap").contains("needs: [resolve, smoke]"));
}

/// Slice one job's block out of a workflow — from its key to the next line at
/// job indentation.
///
/// A comment sitting between two jobs documents the one below it, so this
/// over-reads a trailing comment at worst. It never truncates a job's own
/// steps, which is the direction that would make an assertion pass by looking
/// at nothing.
fn job_block<'a>(workflow: &'a str, job: &str) -> &'a str {
    let key = format!("\n  {job}:\n");
    let start = workflow
        .find(&key)
        .unwrap_or_else(|| panic!("no job named {job:?} in this workflow"))
        + key.len();
    let rest = &workflow[start..];
    let mut end = rest.len();
    let mut offset = 0usize;
    for line in rest.split_inclusive('\n') {
        if let Some(tail) = line.strip_prefix("  ")
            && !tail.starts_with([' ', '#', '\n'])
        {
            end = offset;
            break;
        }
        offset += line.len();
    }
    &rest[..end]
}

/// The tag patterns a workflow's `push` trigger fires on.
fn push_tag_patterns(workflow: &str) -> Vec<String> {
    let tags = workflow
        .split("    tags:\n")
        .nth(1)
        .expect("the workflow must have a push tag trigger");
    tags.lines()
        .map_while(|line| line.strip_prefix("      - "))
        .map(|pattern| pattern.trim().trim_matches('"').to_string())
        .collect()
}

/// The CLI release fires on its own version tag and nothing else — in
/// particular not on the image-set tag the lock pins, which names a release in
/// another repository.
///
/// GitHub tag globs anchor at the start and do not cross `/`, but that is a
/// claim about someone else's matcher, so what is asserted here is the thing we
/// control: the pattern itself, and that the image-set tag fails its literal
/// prefix.
#[test]
fn the_cli_release_fires_on_its_own_tag_alone() {
    assert_eq!(
        push_tag_patterns(&release_workflow()),
        vec!["v*".to_string()],
        "release.yml must fire on the CLI version tag and nothing else"
    );

    let image_tag = mvmctl::core::config::default_boot_image_tag();
    let prefix = |pattern: &str| pattern.split('*').next().unwrap_or_default().to_string();
    assert!(
        !image_tag.starts_with(&prefix("v*")),
        "{image_tag} must not match the CLI train's pattern"
    );
}

// Owned gate: workers.yml demo build.
#[test]
fn workers_workflow_installs_every_wasm_target_used_by_the_demo() {
    let workflow = website_deploy_workflow();
    assert!(
        workflow.contains("targets: wasm32-unknown-unknown, wasm32-wasip1"),
        "workers.yml must install both the browser and guest WASM targets"
    );
}

// Owned gate: workers.yml deploy trigger.
#[test]
fn workers_deploys_website_updates_merged_to_main() {
    let workflow = website_deploy_workflow();
    assert!(
        workflow.contains("  push:\n    branches:\n      - main\n"),
        "workers.yml must deploy website changes after they merge to main"
    );
    for path in [
        "public/**",
        "web/mvm-demo/**",
        "web/mvm-demo-guest/**",
        ".github/workflows/workers.yml",
    ] {
        assert!(
            workflow.contains(&format!("      - \"{path}\"")),
            "workers.yml must deploy main-branch updates to {path}"
        );
    }
}

// Owned gate: workers.yml installer hash bake.
#[test]
fn workers_bakes_a_trusted_archive_hash_for_every_installer_target() {
    let workflow = website_deploy_workflow();
    let installer = fs::read_to_string("install.sh").expect("read install.sh");
    let pin = fs::read_to_string("scripts/pin-installer-default.sh").expect("read the pin script");

    assert!(
        workflow.contains(
            r#"run: sh scripts/pin-installer-default.sh "${INSTALL_VERSION}" install.sh"#
        ) && workflow.contains("sigstore/cosign-installer"),
        "the stable-site deployment must bake the installer through the pin script, with cosign available to it"
    );
    assert!(
        pin.contains("--pattern 'checksums-sha256.txt*'")
            && pin.contains("checksums-sha256.txt.bundle")
            && pin.contains("cosign verify-blob")
            && pin.contains("release.yml@refs/tags/$TAG"),
        "the pin must authenticate the published release's checksum manifest under the exact release-workflow tag identity"
    );

    for (target, variable) in [
        (
            "aarch64-apple-darwin",
            "DEFAULT_ARCHIVE_SHA256_AARCH64_APPLE_DARWIN",
        ),
        (
            "x86_64-unknown-linux-gnu",
            "DEFAULT_ARCHIVE_SHA256_X86_64_UNKNOWN_LINUX_GNU",
        ),
        (
            "aarch64-unknown-linux-gnu",
            "DEFAULT_ARCHIVE_SHA256_AARCH64_UNKNOWN_LINUX_GNU",
        ),
    ] {
        assert!(
            installer.contains(&format!("{variable}=\"")),
            "install.sh must carry the {target} trust-anchor sentinel"
        );
        assert!(
            pin.contains(&format!("{target}:{variable}")),
            "the pin script must bake the {target} archive hash into {variable}"
        );
    }
}

// Owned gate: update-image-pin.yml CI dispatch.
#[test]
fn promoted_prebuilt_pin_pr_dispatches_ci_for_its_branch() {
    let workflow = release_workflow();
    let job = workflow
        .split("  propose-prebuilt-pin:\n")
        .nth(1)
        .expect("release workflow must propose a prebuilt pin");

    assert!(job.contains("gh pr create --base main --head \"$branch\""));
    assert!(job.contains("      actions: write"));
    assert!(
        job.contains("gh workflow run ci.yml --ref \"$branch\""),
        "a PR opened by the workflow token needs an explicit CI dispatch"
    );
}

/// The installer's offline fallback has one writer.
///
/// The release recipe used to set `DEFAULT_VERSION` to the version it was
/// preparing — a tag that did not exist yet — while leaving the previous
/// release's archive hashes beside it, so a fresh install falling back to it
/// either found no release or refused the archive as a hash mismatch. The pin
/// script writes the version and its hashes together, from a promoted
/// release's signed manifest, and nothing else touches those lines.
#[test]
fn the_installer_default_is_written_only_by_the_pin_script() {
    let recipe = release_recipe();
    let body = recipe.as_str();
    assert!(
        body.contains("./scripts/pin-installer-default.sh --newest install.sh"),
        "the release PR must pin the newest promoted release, not the one it prepares"
    );

    // A `sed` naming the pinned variables is a writer unless it only prints
    // (`sed -n ... /p`), which is how the compat lanes read the default.
    let writes_the_pin = |text: &str| {
        text.lines().any(|line| {
            line.contains("sed")
                && !line.contains("sed -n")
                && (line.contains("DEFAULT_VERSION") || line.contains("DEFAULT_ARCHIVE_SHA256"))
        })
    };
    let mut files = vec![Path::new("Justfile").to_path_buf()];
    for dir in [".github/workflows", "scripts", "scripts/installer-compat"] {
        files.extend(
            fs::read_dir(dir)
                .expect("read dir")
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.is_file()),
        );
    }
    let writers: Vec<String> = files
        .iter()
        .filter(|path| !path.ends_with("pin-installer-default.sh"))
        .filter(|path| writes_the_pin(&fs::read_to_string(path).unwrap_or_default()))
        .map(|path| path.display().to_string())
        .collect();
    assert!(
        writers.is_empty(),
        "only scripts/pin-installer-default.sh may rewrite the installer default, found: {writers:?}"
    );
}

// Owned gate: installer bootstrap verifier pins (release/workers).
#[test]
fn installer_pins_a_legacy_bootstrap_verifier_for_every_target() {
    let installer = fs::read_to_string("install.sh").expect("read install.sh");

    assert!(
        installer.contains("COSIGN_VERSION=\"v3.1.3\""),
        "the temporary verifier version must be explicit and reviewable"
    );
    for variable in [
        "COSIGN_SHA256_AARCH64_APPLE_DARWIN",
        "COSIGN_SHA256_X86_64_UNKNOWN_LINUX_GNU",
        "COSIGN_SHA256_AARCH64_UNKNOWN_LINUX_GNU",
    ] {
        let prefix = format!("{variable}=\"");
        let value = installer
            .lines()
            .find_map(|line| line.strip_prefix(&prefix)?.strip_suffix('"'))
            .unwrap_or_else(|| panic!("install.sh has no {variable}"));
        assert_eq!(value.len(), 64, "{variable} must be a SHA-256");
        assert!(
            value.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{variable} must contain only hexadecimal digits"
        );
    }
}

// Owned gate: website validation path filters.
#[test]
fn website_validation_covers_demo_guest_and_deploy_workflow_changes() {
    let workflow = website_workflow();
    for path in ["web/mvm-demo-guest/**", ".github/workflows/workers.yml"] {
        assert!(
            workflow.contains(&format!("      - \"{path}\"")),
            "website.yml must validate pull requests that update {path}"
        );
    }
}

/// `gh` has no `-r` flag. Passing one consumes `--jq`'s value, demoting the
/// real expression to a positional argument, and gh rejects the whole
/// invocation with `unknown command "<the entire jq program>"`.
#[test]
fn release_lookups_pass_the_filter_directly_to_gh_jq() {
    let mut workflows = Vec::new();
    for entry in fs::read_dir(".github/workflows").expect("read the workflows directory") {
        let path = entry.expect("read a workflow entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("yml") {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            workflows.push((name, fs::read_to_string(&path).expect("read a workflow")));
        }
    }
    let jq_lookups = workflows
        .iter()
        .filter(|(_, workflow)| workflow.contains("--jq"))
        .collect::<Vec<_>>();
    assert!(
        !jq_lookups.is_empty(),
        "the fixture must include at least one gh --jq lookup"
    );

    for (name, workflow) in jq_lookups {
        assert!(
            workflow.contains("--jq '"),
            "{name} must pass its filter expression directly to gh --jq"
        );
        assert!(
            !workflow.contains("--jq -r"),
            "{name} must pass the filter directly to gh --jq; -r is a standalone jq flag"
        );
    }
}

/// The deployed WebLinux pack must come from the tag `images.lock` pins, not
/// from whichever image release happens to be newest when the job runs.
#[test]
fn the_website_deployment_takes_its_runtime_pack_from_the_locked_tag() {
    let workflow = website_deploy_workflow();
    let downloader = fs::read_to_string("scripts/download-qemu-wasm-smoke-pack.sh")
        .expect("read WebLinux downloader");
    assert!(
        workflow.contains("download-qemu-wasm-smoke-pack.sh")
            && downloader.contains(r#"LOCKED_TAG="$("$SCRIPT_DIR/locked-image-tag.sh")""#),
        "workers.yml must delegate to a downloader that reads the image-set tag from images.lock"
    );
    assert!(
        !workflow.contains("gh release list"),
        "enumerating published releases and taking the highest is a `latest` \
         selection, which makes what the site deploys a property of whoever \
         published last"
    );
}

// Owned gate: workers.yml deploy config.
#[test]
fn workers_deployment_uses_the_checked_in_wrangler_config() {
    let workflow = website_deploy_workflow();
    let account_job = job_block(&workflow, "cloudflare-account");
    let package = fs::read_to_string("public/package.json").expect("read site package manifest");
    let config = fs::read_to_string("public/wrangler.toml").expect("read Wrangler config");

    assert!(
        workflow.contains("cloudflare-account:")
            && account_job.contains("runs-on: ubuntu-latest")
            && workflow.contains("needs: cloudflare-account")
            && account_job.contains("command: whoami"),
        "the Workers workflow must verify its Cloudflare credentials before building"
    );
    assert!(
        workflow.contains("uses: pnpm/action-setup@73e46992e05b19abd31f2f3c20e0e7370d762115"),
        "the Workers workflow must use the Node 24-compatible pnpm setup action"
    );
    assert!(
        workflow.contains("workingDirectory: public")
            && workflow.contains("command: deploy")
            && !workflow.contains("command: pages "),
        "the Workers action must deploy from public/ so Wrangler reads the checked-in config"
    );
    assert!(
        config.contains("name = \"mvm\"")
            && config.contains("[assets]")
            && config.contains("directory = \"./dist\"")
            && config.contains("not_found_handling = \"404-page\"")
            && !config.contains("pages_build_output_dir"),
        "Wrangler must deploy the Astro output as mvm Worker static assets"
    );
    assert!(
        !config.contains("account_id"),
        "deployment identity must come from the workflow secret, not site config"
    );
    assert!(
        package.contains("\"wrangler\": \"^4.127.0\"")
            && package.contains("\"check:deploy-assets\":")
            && package.contains(
                "\"deploy\": \"pnpm build && pnpm check:deploy-assets && wrangler deploy\""
            )
            && package.contains(
                "\"deploy:preview\": \"pnpm build && pnpm check:deploy-assets && wrangler versions upload\""
            )
            && package.contains(
                "\"preview:cloudflare\": \"pnpm build && pnpm check:deploy-assets && wrangler dev\""
            ),
        "the site must pin Wrangler and validate assets in its Worker deploy and preview commands"
    );
}

// Owned gate: workers.yml weblinux bundle check.
#[test]
fn workers_deployment_refuses_an_incomplete_weblinux_bundle() {
    let workflow = website_deploy_workflow();
    let validator = fs::read_to_string("public/scripts/check-weblinux-deploy-assets.mjs")
        .expect("read WebLinux deployment validator");

    assert!(
        workflow.contains("node public/scripts/check-weblinux-deploy-assets.mjs public/dist"),
        "Workers must run the shared WebLinux bundle validator before publishing"
    );

    for asset in [
        "demo/weblinux/demo.js",
        "demo/weblinux/worker.js",
        "demo/weblinux/qemu-system-x86_64.js",
        "demo/weblinux/qemu-system-x86_64.wasm.gz",
        "demo/weblinux/pack/kernel.img",
        "demo/weblinux/pack/rootfs.bin",
    ] {
        assert!(
            validator.contains(asset),
            "the shared deployment validator must require {asset}"
        );
    }
}

/// Site deployment fetches the browser QEMU pack the image set publishes; it
/// never rebuilds it.
#[test]
fn qemu_wasm_site_pack_is_fetched_from_the_image_set_not_rebuilt() {
    let workers = website_deploy_workflow();
    let downloader = fs::read_to_string("scripts/download-qemu-wasm-smoke-pack.sh")
        .expect("read WebLinux downloader");

    let asset = "qemu-wasm-smoke-pack.tar.gz";
    assert!(
        downloader.contains(asset),
        "the Workers downloader must acquire and verify {asset} instead of rebuilding QEMU"
    );
    assert!(
        !workers.contains("nix build ./nix#qemu-wasm-smoke-pack"),
        "site deployment must not rebuild the published QEMU-WASM pack"
    );
    assert!(
        !workers.contains("nix-installer-action"),
        "site deployment does not need Nix once the QEMU-WASM pack is published"
    );
    assert!(
        downloader.contains("cosign verify-blob")
            && downloader.contains("image_set workflow")
            && downloader.contains("image_set tag_ref")
            && downloader.contains("sha256sum -c expected.txt"),
        "site deployment must verify the locked root identity and member digest"
    );
    assert!(
        workers.contains("download-qemu-wasm-smoke-pack.sh") && downloader.contains("LOCKED_TAG"),
        "site deployment must take the pack from the release images.lock pins"
    );
    assert!(
        workers.contains("./web/weblinux-demo/build.sh qemu-wasm-smoke-pack"),
        "site deployment must stage the verified pack with the current demo shell"
    );
}

// Owned gate: the Justfile's qemu-wasm local tools recipes.
#[test]
fn qemu_wasm_local_tools_use_the_published_pack() {
    let recipes = justfile();
    let downloader = fs::read_to_string("scripts/download-qemu-wasm-smoke-pack.sh")
        .expect("read QEMU-WASM pack downloader");

    for retired in [
        "scripts/build-qemu-wasm-smoke-pack.sh",
        "scripts/run-qemu-wasm-demo-chromium.py",
        "scripts/run-qemu-wasm-smoke-suite.py",
        "scripts/run-qemu-wasm-smoke-chromium.py",
        "scripts/serve-qemu-wasm-smoke-pack.py",
    ] {
        assert!(
            !Path::new(retired).exists(),
            "retired QEMU-WASM tool must stay deleted: {retired}"
        );
    }
    assert!(
        !recipes.contains("qemu-wasm-pack"),
        "the docs recipe must not offer the retired Lima-backed build recipe"
    );
    assert!(
        recipes.contains("qemu-pack) ./scripts/download-qemu-wasm-smoke-pack.sh")
            && downloader.contains("locked-image-tag.sh")
            && downloader.contains("qemu-wasm-smoke-pack.tar.gz"),
        "local QEMU-WASM setup must use the tree-pinned published pack"
    );
    assert!(
        !downloader.contains("NOT currently published")
            && !downloader.contains("build-qemu-wasm-smoke-pack.sh"),
        "the downloader must not direct users back to the retired build path"
    );
}

// Owned gate: workers.yml Cloudflare asset size limit.
#[test]
fn weblinux_qemu_module_is_staged_below_the_cloudflare_asset_file_limit() {
    let build =
        fs::read_to_string("web/weblinux-demo/build.sh").expect("read WebLinux build script");
    let worker = fs::read_to_string("web/weblinux-demo/worker.js").expect("read WebLinux worker");

    assert!(
        build.contains("gzip -9 -n \"$DEST_DIR/qemu-system-x86_64.wasm\""),
        "the oversized QEMU-WASM module must be compressed while staging"
    );
    assert!(
        worker.contains("qemu-system-x86_64.wasm.gz")
            && worker.contains("new DecompressionStream(\"gzip\")")
            && worker.contains("self.Module.wasmBinary = await loadCompressedWasm()"),
        "the worker must explicitly decompress the staged module before Emscripten starts"
    );
}

/// The compiled-in boot image tag must name the release the workflow creates.
///
/// The tag is spliced straight into a download URL, so a drift between the two
/// is not a type error or a failed test anywhere else — it is a 404 on a fresh
/// install's first boot, which is the worst place to discover it.
#[test]
fn the_boot_image_tag_composes_the_url_the_workflow_uploads_to() {
    let tag = mvmctl::core::config::default_boot_image_tag();
    let lock = mvmctl::core::image_set::image_train_lock();
    assert_eq!(tag, lock.image_set.release_tag.as_str());
    assert_eq!(lock.repository.as_str(), "tinylabscom/mvm-images");
    let url = lock.manifest_url();
    assert!(
        url.contains("/tinylabscom/mvm-images/releases/download/image-set/v"),
        "the composed URL must sit under the external image-set release: {url}"
    );
}

/// No tag is published as GitHub's "Latest" release by the step that creates
/// it.
///
/// `mvmctl update` resolves `/repos/<repo>/releases/latest` and install.sh
/// installs the newest non-prerelease, so a release published as a full one
/// reaches every user who did not ask for anything newer. A release candidate
/// must never; a stable tag must not until a fresh install of it has booted a
/// microVM. `gh release create` marks a release latest unless told otherwise,
/// so the create step passes `--prerelease` for every tag, and only
/// `promote-release` undoes it.
#[test]
fn every_tag_is_published_as_a_prerelease_until_it_is_promoted() {
    let workflow = release_workflow();
    let release = job_block(&workflow, "release");

    let create = release
        .find("gh release create \"${publish_tag}\"")
        .expect("release.yml must create the release under a computed tag");
    assert!(
        release.contains("publish_tag=\"${TAG_NAME}\""),
        "the computed tag must default to the pushed tag, or a real release \
         publishes under something other than the tag that triggered it"
    );
    let staged = release
        .find("          prerelease=(--prerelease)\n")
        .expect("every tag must be staged as a prerelease, unconditionally");
    assert!(
        staged < create,
        "the prerelease decision must be made before the release is created"
    );
    assert!(
        !release[..create].contains("prerelease=()\n          if [[ \"${TAG_NAME#v}\""),
        "a stable tag must not be exempted from staging: it would reach every \
         user before its first-run smoke ran"
    );
    assert!(
        release[create..].contains(r#""${prerelease[@]}""#),
        "`gh release create` must expand the prerelease array, or deciding it \
         changes nothing about what gets published"
    );
    assert!(
        !release.contains("--latest") && !release.contains("workers.yml"),
        "the release job must neither mark a release latest nor publish the \
         installer default; only promote-release may"
    );
}

/// A fresh install of the published tag must boot a microVM on each backend
/// before the tag is promoted.
///
/// `verify-release` proves the asset set is complete and signed, and nothing
/// before this proved a user could run it: v0.17.0 is a published, signed
/// release whose first `machine run` cannot start a microVM on a fresh host.
#[test]
fn a_stable_tag_is_promoted_only_after_a_fresh_install_boots() {
    let workflow = release_workflow();

    let gate = job_block(&workflow, "first-run-smoke");
    assert!(
        gate.contains("    needs: [verify-release]\n"),
        "the smoke must wait for verify-release, which waits for the kernels a \
         first run downloads"
    );
    assert!(
        gate.contains("github.event_name == 'push' && needs.verify-release.result == 'success'"),
        "the smoke runs for a pushed tag whose asset set verified"
    );
    assert!(
        gate.contains("    uses: ./.github/workflows/release-smoke.yml\n")
            && gate.contains("      lane: first-run\n")
            && gate.contains("      tag: ${{ github.ref_name }}\n"),
        "the release must run the shared first-run lanes against exactly the \
         tag being released"
    );

    let lanes = first_run_smoke_workflow();
    let lanes_on = lanes
        .split("\npermissions:")
        .next()
        .expect("release-smoke.yml has an `on:` block");
    assert!(
        lanes_on.contains("  workflow_call:\n")
            && lanes_on.contains("  workflow_dispatch:\n")
            && lanes_on.matches("      tag:\n").count() == 2
            && lanes_on.matches("      lane:\n").count() == 2,
        "the lanes must be callable by the release and dispatchable against a \
         published candidate, each selecting its lane and taking a tag"
    );
    let smoke = job_block(&lanes, "first-run-smoke");
    assert!(
        smoke.contains("if: inputs.lane == 'first-run'")
            && smoke.contains(r#"test -n "$TAG_NAME""#),
        "the first-run lane runs only when selected and still refuses an empty tag"
    );
    assert!(
        smoke.contains(r#"run: sh scripts/smoke-fresh-install.sh "${TAG_NAME}""#)
            && smoke.contains("TAG_NAME: ${{ inputs.tag }}"),
        "the smoke must install exactly the tag it was given"
    );
    let e2e = fs::read_to_string(".github/workflows/e2e-docs.yml").expect("e2e-docs workflow");
    let macos_runner = "runs-on: [self-hosted, macOS, ARM64, m1]";
    assert!(
        e2e.contains(macos_runner),
        "e2e-docs.yml no longer names the Apple Silicon runner this test expects"
    );
    assert!(
        smoke.contains("runner: [self-hosted, macOS, ARM64, m1]"),
        "the macOS lane must run on the self-hosted runner that boots guests — \
         no hosted macOS runner can"
    );
    assert!(
        smoke.contains("runner: ubuntu-24.04") && smoke.contains("sudo chmod 666 /dev/kvm"),
        "the Linux lane must boot through KVM on a hosted runner"
    );
    assert!(
        smoke.contains("fail-fast: false"),
        "one backend's failure must not hide the other's transcript"
    );
    let upload = smoke
        .find("- name: Upload the transcript")
        .expect("the smoke must upload its transcript");
    assert!(
        smoke[upload..].contains("if: always()")
            && smoke[upload..].contains("uses: actions/upload-artifact@"),
        "the transcript matters most when the smoke fails"
    );

    let installed_boot = job_block(&workflow, "published-installed-boot");
    assert!(
        installed_boot.contains("needs: [verify-release, first-run-smoke]")
            && installed_boot.contains("github.event_name == 'push'")
            && installed_boot.contains("startsWith(github.ref, 'refs/tags/')")
            && installed_boot.contains("scripts/published-installed-boot.py aggregate")
            && installed_boot.contains("pattern: installed-boot-lane-*"),
        "authoritative installed boot evidence requires both successful published lanes"
    );
    assert!(
        installed_boot.contains("uses: actions/attest-build-provenance@")
            && installed_boot.contains(
                "subject-path: ${{ runner.temp }}/published-installed-boot/installed-boot.json"
            )
            && installed_boot.contains("steps.boot-attestation.outputs.bundle-path")
            && installed_boot.contains("installed-boot.json.bundle")
            && installed_boot.contains("name: published-installed-boot-v1")
            && installed_boot.contains("if-no-files-found: error"),
        "the aggregate report must be attested and uploaded under its stable consumer contract"
    );
    assert!(
        smoke.contains("scripts/published-installed-boot.py lane")
            && smoke.contains("target: x86_64-unknown-linux-gnu")
            && smoke.contains("target: aarch64-apple-darwin")
            && smoke.contains("name: installed-boot-lane-${{ matrix.target }}")
            && smoke
                .contains("github.event_name != 'push' || !startsWith(github.ref, 'refs/tags/')"),
        "tag lanes emit installed-byte evidence; standalone dispatch remains diagnostic"
    );

    let promote = job_block(&workflow, "promote-release");
    assert!(
        !workflow.contains("gh workflow run publish-crates.yml"),
        "creating a GitHub release must not publish crates before installed-release gates"
    );
    assert!(
        promote.contains(
            "    needs: [e2e-docs, published-installed-boot, published-package-smoke, recipe-install-smoke]\n"
        ) && promote.contains("needs.published-installed-boot.result == 'success'")
            && promote.contains("needs.published-package-smoke.result == 'success'")
            && promote.contains("needs.recipe-install-smoke.result == 'success'"),
        "promotion must require the attested installed-boot and package installation witnesses"
    );
    assert!(
        promote.contains("if [[ \"${TAG_NAME#v}\" == *-* ]]; then"),
        "a release candidate must stay a prerelease after its smoke passes"
    );
    let edit = promote
        .find("gh release edit \"${TAG_NAME}\"")
        .expect("promotion must edit the pushed tag's release");
    assert!(
        promote[edit..].contains("--prerelease=false --latest"),
        "promotion must make the tag a full release and GitHub's latest"
    );
    let dispatch = promote
        .find("gh workflow run workers.yml")
        .expect("promotion must publish the installer default");
    assert!(
        edit < dispatch && promote[dispatch..].contains("-f install_version=\"${TAG_NAME}\""),
        "the site must bake the tag only after it is promoted: its baking \
         script refuses a prerelease"
    );
}

/// The Linux archive is booted, egress included, before anything is
/// published.
///
/// Every other pre-publish lane builds mvmctl and its host binaries from the
/// tree against the runner's glibc. The release ships static musl binaries, and
/// v0.22.0's network endpoint made a syscall under musl that its seccomp filter
/// did not allow, so every run that granted egress failed on the shipped
/// release while every lane was green. Only a lane that boots the archive the
/// build uploaded, and grants egress, reaches that endpoint.
#[test]
fn the_release_publishes_only_an_archive_whose_first_run_egress_passed() {
    let workflow = release_workflow();

    let gate = job_block(&workflow, "release-archive-smoke");
    assert!(
        gate.contains("    needs: [build, guest-runtime, runtime-proof-candidate]\n")
            && gate.contains("    uses: ./.github/workflows/release-smoke.yml\n")
            && gate.contains("      lane: release-archive\n"),
        "the archive smoke must run the shared lane on what `build` uploaded"
    );
    assert!(
        gate.contains("runtime_candidate_artifact_id: ${{ needs.runtime-proof-candidate.outputs.candidate_artifact_id }}"),
        "the smoke must boot with the signed runtime candidate, which a launch can authenticate"
    );
    assert!(
        gate.contains("tag: ${{ github.event_name == 'push' && github.ref_name || '' }}"),
        "a tag's archive must report the tag's version; a dry run has none to check"
    );
    let release = job_block(&workflow, "release");
    assert!(
        release.contains("needs.release-archive-smoke.result == 'success'"),
        "publication must require the archive smoke to pass"
    );
    let build = job_block(&workflow, "build");
    assert!(
        build.contains("- target: x86_64-unknown-linux-gnu\n            build_target: x86_64-unknown-linux-musl\n")
            && build.contains("name: mvmctl-${{ matrix.target }}"),
        "the smoke downloads the x86_64 Linux archive by the name the build uploads it under"
    );

    let path = Path::new(".github/workflows/release-smoke.yml");
    let lane = fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", path.display()));
    let lane_on = lane
        .split("\npermissions:")
        .next()
        .expect("release-smoke.yml has an `on:` block");
    assert!(
        lane_on.contains("  workflow_call:\n") && lane_on.contains("  workflow_dispatch:\n"),
        "the lane must be callable by the release and dispatchable against an earlier run"
    );
    let smoke = job_block(&lane, "release-archive-smoke");
    assert!(
        smoke.contains("runs-on: ubuntu-24.04") && smoke.contains("sudo chmod 666 /dev/kvm"),
        "the archive must boot through KVM on a hosted runner"
    );
    for attempt in ["github.run_attempt", "inputs.run_attempt"] {
        assert!(
            smoke.contains(&format!(
                "name: mvmctl-x86_64-unknown-linux-gnu-attempt-${{{{ {attempt} }}}}"
            )),
            "each download path must bind the Linux archive to its explicit producer attempt"
        );
    }
    assert!(
        smoke.contains("sha256sum --check mvmctl-x86_64-unknown-linux-gnu.tar.gz.sha256"),
        "the archive must be the one the build recorded a checksum for"
    );
    assert!(
        smoke.contains(
            "MVM_SMOKE_ARCHIVE: ${{ runner.temp }}/release-archive/mvmctl-x86_64-unknown-linux-gnu.tar.gz"
        ) && smoke.contains(r#"run: sh scripts/smoke-fresh-install.sh ${TAG_NAME:+"$TAG_NAME"}"#),
        "the lane must run the fresh-install smoke on the downloaded archive"
    );
    let upload = smoke
        .find("uses: actions/upload-artifact@")
        .expect("the lane must upload its transcript");
    assert!(
        smoke[..upload].contains("if: always()"),
        "the transcript matters most when the smoke fails"
    );

    let script = fs::read_to_string("scripts/smoke-fresh-install.sh").expect("smoke script");
    assert!(
        script
            .contains(r#"mvmctl machine run --image "$EGRESS_IMAGE" --allow-host "$EGRESS_HOST""#),
        "the smoke must boot a workload granted egress, or the endpoint never starts"
    );
}

/// The merge-queue boot witness must validate the bytes a fresh install
/// requests. It reads the pin rather than carrying a copy, so what is asserted
/// here is the read: a literal would be a second place to advance by hand, and
/// advancing only one of two makes CI validate an image users never receive.
#[test]
fn the_ci_boot_witness_resolves_the_locked_boot_image_tag() {
    let workflow = ci_workflow();
    let resolve = workflow
        .find(r#"echo "IMAGE_TAG=$(./scripts/locked-image-tag.sh)""#)
        .expect("the boot witness must resolve IMAGE_TAG from images.lock");
    let fetch = workflow
        .find("- name: Fetch and verify the pinned bootable image")
        .expect("the boot witness must fetch the pinned image");
    assert!(
        resolve < fetch,
        "IMAGE_TAG must be resolved before the step that splices it into a \
         download URL, or the fetch runs against an empty tag"
    );
    assert!(
        !workflow.contains(&format!(
            "IMAGE_TAG: {}",
            mvmctl::core::config::default_boot_image_tag()
        )),
        "the tag must be read from images.lock, not copied into the workflow"
    );
}

// Owned gate: release/CI zigbuild installer pin.
#[test]
fn the_cross_compile_installers_share_a_cortex_flag_compatible_zigbuild() {
    let workspace = fs::read_to_string("Cargo.toml").expect("read workspace manifest");
    let version = workspace
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("cargo-zigbuild = \"")
                .and_then(|value| value.strip_suffix('"'))
        })
        .expect("workspace cargo-zigbuild pin");
    let parts = version
        .split('.')
        .map(|part| part.parse::<u32>().expect("numeric cargo-zigbuild version"))
        .collect::<Vec<_>>();
    assert!(
        parts.as_slice() >= &[0, 23, 0],
        "cargo-zigbuild {version} forwards Rust's AArch64 cortex workaround to Zig, which rejects it"
    );

    let action_path = ".github/actions/install-zigbuild/action.yml";
    let action = fs::read_to_string(action_path).expect("read install-zigbuild action");
    assert!(
        action.contains(&format!("VERSION={version}")),
        "{action_path} must install the workspace cargo-zigbuild pin {version}"
    );
}

/// Every workflow that can mint an identity a shipped binary trusts must be
/// gated on a protected environment, so the ref allowed to produce a valid
/// signature is constrained by that environment's tag policy rather than by
/// whoever can trigger the workflow.
///
/// This is not theoretical. `release.yml` — which mints the one identity
/// `RELEASE_IDENTITY_TEMPLATES` names, the identity every installed mvmctl
/// verifies against — once declared no environment at all.
///
/// The environments' tag policies live in repository settings and cannot be
/// asserted from here. What is assertable, and what regressed, is that the
/// declaration exists at all.
#[test]
fn workflows_minting_trusted_identities_are_gated_on_an_environment() {
    for (path, expected_env) in [
        (".github/workflows/release.yml", "release-signing"),
        (".github/workflows/revocations.yml", "revocations-signing"),
    ] {
        let body = fs::read_to_string(Path::new(path))
            .unwrap_or_else(|e| panic!("{path} must be readable: {e}"));
        assert!(
            body.contains(&format!("environment: {expected_env}")),
            "{path} mints an identity in mvm_core::release_trust, so it must \
             declare `environment: {expected_env}`. Without it any ref that can \
             trigger the workflow can mint a signature the shipped verifier \
             accepts."
        );
    }
}

// Owned gate: update-image-pin.yml PR evidence.
#[test]
fn image_pin_updates_open_evidence_bearing_prs_without_merging_them() {
    let workflow = fs::read_to_string(".github/workflows/update-image-pin.yml")
        .expect("image pin workflow must be readable");
    for evidence in [
        "root manifest SHA-256",
        "producer source commit",
        "compatibility",
        "keyless signature",
    ] {
        assert!(
            workflow.contains(evidence),
            "pin update PR body must record {evidence}"
        );
    }
    assert!(workflow.contains("gh pr create"), "workflow must open a PR");
    assert!(
        !workflow.contains("gh pr merge")
            && !workflow.contains("--auto")
            && !workflow.contains("enablePullRequestAutoMerge"),
        "pin update workflow must never merge or enable auto-merge"
    );
}

/// The lock rewrite is the xtask that re-parses what it wrote. An inline
/// rewrite once named sections the lock does not have and failed every run
/// before proposing anything, which is invisible until the weekly schedule
/// fires.
#[test]
fn image_pin_updates_rewrite_the_lock_through_the_checked_parser() {
    let workflow = fs::read_to_string(".github/workflows/update-image-pin.yml")
        .expect("image pin workflow must be readable");
    assert!(
        workflow.contains("xtask -- repin-image-lock candidate/image-set.json"),
        "the pin update must rewrite images.lock through xtask repin-image-lock"
    );
    assert!(
        !workflow.contains("python3"),
        "the pin update must not carry a second, untested lock writer"
    );
}

// Owned gate: scripts/locked-image-tag.sh against images.lock (behavioural).
#[test]
fn image_contract_reader_agrees_with_the_checked_lock() {
    let output = Command::new("./scripts/locked-image-tag.sh")
        .args(["compatibility", "builder_cache_contract"])
        .output()
        .expect("run image-lock reader");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let printed = String::from_utf8(output.stdout).expect("reader prints UTF-8");
    let expected = mvmctl::core::image_set::image_train_lock()
        .compatibility
        .builder_cache_contract;
    assert_eq!(printed.trim(), expected.to_string());

    let wrong_section = Command::new("./scripts/locked-image-tag.sh")
        .args(["image_set", "builder_cache_contract"])
        .output()
        .expect("run image-lock reader with the wrong section");
    assert!(!wrong_section.status.success());
}

// Owned gate: remote image-contract checks in workflows.
#[test]
fn remote_image_contract_checks_follow_the_locked_version() {
    let ci = fs::read_to_string(".github/workflows/ci-main.yml").expect("ci workflow");
    let downloader = fs::read_to_string("scripts/download-qemu-wasm-smoke-pack.sh")
        .expect("WebLinux downloader");
    let pin_update =
        fs::read_to_string(".github/workflows/update-image-pin.yml").expect("image pin workflow");
    assert!(ci.contains("locked-image-tag.sh compatibility builder_cache_contract"));
    assert!(ci.contains(".compatibility.builder_cache_contract == $contract"));
    assert!(downloader.contains("locked-image-tag.sh\" compatibility builder_cache_contract"));
    assert!(downloader.contains(".compatibility.builder_cache_contract == $contract"));
    assert!(pin_update.contains(".compatibility.builder_cache_contract == 5"));
}

/// The shell consumers of the signed root check the base-image contract with
/// the same window `mvmctl` boots, reading an absent declaration as the legacy
/// contract 0, and none of them consults the retired guest-agent range.
#[test]
fn remote_base_image_contract_checks_follow_the_cli_window() {
    let supported = mvmctl::core::image_set::BaseImageContractRange::SUPPORTED;
    assert_eq!(
        supported.min(),
        mvmctl::core::image_set::BaseImageContract::LEGACY
    );
    let check = format!(
        "(.compatibility.base_image_contract // 0) <= {}",
        supported.max()
    );
    for path in [
        ".github/workflows/ci-main.yml",
        ".github/workflows/update-image-pin.yml",
        "scripts/download-qemu-wasm-smoke-pack.sh",
    ] {
        let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert!(text.contains(&check), "{path} must check `{check}`");
        assert!(
            !text.contains("guest_agent_protocol"),
            "{path} must not consult the retired guest-agent range"
        );
    }
}

// Owned gate: workflow consumers of the single image lock.
#[test]
fn remote_image_consumers_resolve_the_publisher_from_the_single_lock() {
    let ci = fs::read_to_string(".github/workflows/ci-main.yml").expect("ci workflow");
    let workers = fs::read_to_string(".github/workflows/workers.yml").expect("workers workflow");
    let downloader = fs::read_to_string("scripts/download-qemu-wasm-smoke-pack.sh")
        .expect("WebLinux downloader");
    assert!(
        ci.contains("locked-image-tag.sh image_set repository")
            && ci.contains("locked-image-tag.sh image_set manifest_sha256")
            && ci.contains("check")
    );
    assert!(workers.contains("download-qemu-wasm-smoke-pack.sh"));
    for field in [
        "image_set repository",
        "image_set manifest_asset",
        "image_set manifest_sha256",
        "image_set workflow",
        "image_set tag_ref",
    ] {
        assert!(
            downloader.contains(field),
            "WebLinux downloader must resolve {field} from images.lock"
        );
    }
}

/// Only a CLI release may become GitHub's "Latest".
///
/// `mvmctl update` follows that marker, and `gh release create` sets it on
/// every non-prerelease it creates unless told otherwise — so the boot image
/// train took it (`boot-image/v0.1.5` was "Latest" while the newest CLI release
/// was v0.17.0), and an update would have gone looking for an mvmctl archive
/// on a release that has none. Images now ship from mvm-images, so the one
/// other release this repository creates is the revocations channel.
#[test]
fn only_a_cli_release_can_become_the_latest_release() {
    let revocations =
        fs::read_to_string(".github/workflows/revocations.yml").expect("revocations workflow");
    let create = revocations
        .find("gh release create revocations")
        .expect("the revocations channel creates its release");
    assert!(
        revocations[create..create + 200].contains("--latest=false"),
        "the revocations release must never be marked latest"
    );
}

/// Pull requests compile `mvmctl` with the exact feature set the release
/// builds it with.
///
/// v0.18.0-rc.2's tag died at compile time in its macOS documented-surface
/// lane: an item gated for one release feature and used under another built in
/// every partial combination CI checked, and only the full set broke. The step
/// reads the set out of release.yml, so it cannot drift from what ships.
#[test]
fn pull_requests_compile_mvmctl_with_the_release_feature_set() {
    let release = release_workflow();
    let features: Vec<&str> = release
        .lines()
        .find_map(|line| line.strip_prefix("  MVMCTL_RELEASE_FEATURES: "))
        .expect("release.yml must declare MVMCTL_RELEASE_FEATURES as a workflow env line")
        .trim()
        .split(',')
        .collect();
    assert!(
        features.contains(&"embed-host-bins") && features.contains(&"release-artifact-bootstrap"),
        "the parsed set no longer looks like the release's: {features:?}"
    );
    assert!(
        !features.contains(&"template-registry-s3"),
        "the general release must not carry the fleet-only S3 registry backend: {features:?}"
    );

    let ci = ci_workflow();
    let lane = job_block(&ci, "lint-features-embed");
    assert!(
        lane.contains(
            "features=\"$(sed -n 's/^  MVMCTL_RELEASE_FEATURES: *//p' .github/workflows/release.yml)\""
        ),
        "the CI step must read the feature set from release.yml, not carry a copy"
    );
    assert!(
        lane.contains(r#"cargo check --locked -p mvmctl --bins --features "$features""#),
        "the CI step must compile the mvmctl binary with that set"
    );
    assert!(
        lane.contains("uses: ./.github/actions/install-zigbuild"),
        "`embed-host-bins` cross-compiles the host payload, which needs the pinned zig"
    );
    let aggregate = job_block(&ci, "test-main");
    assert!(
        aggregate.contains("lint-features-embed"),
        "the lane must feed the required Test aggregate"
    );
}

/// `just e2e smoke-fresh-install` runs the same script the release gate runs, so a
/// maintainer can reproduce a red first-run lane locally.
#[test]
fn the_fresh_install_smoke_recipe_runs_the_release_gate_script() {
    assert!(
        justfile().contains("smoke-fresh-install) ./scripts/smoke-fresh-install.sh \"$@\" ;;\n"),
        "the recipe must run the release gate's script with an optional version"
    );
}

/// Every `lane:` a `release.yml` caller hands `release-smoke.yml` must be one the
/// file defines, or all its jobs skip and the call reads as success. The
/// accepted set is read from the file's own lane conditions and its guard.
#[test]
fn every_release_smoke_caller_names_a_lane_the_file_defines() {
    let smoke = first_run_smoke_workflow();
    let defined: Vec<String> = smoke
        .lines()
        .filter_map(|l| l.trim().strip_prefix("if: inputs.lane == '"))
        .map(|l| l.trim_end_matches('\'').to_string())
        .collect();
    assert_eq!(
        defined.len(),
        3,
        "one lane condition per smoke job: {defined:?}"
    );
    let guard = job_block(&smoke, "unknown-lane");
    for lane in &defined {
        assert!(
            guard.contains(&format!("\"{lane}\"")),
            "the unknown-lane guard must accept {lane}"
        );
    }
    let accepted = guard
        .lines()
        .find(|l| l.contains("fromJSON"))
        .unwrap_or_default();
    assert_eq!(
        accepted.matches('"').count() / 2,
        defined.len(),
        "guard lanes match job lanes"
    );
    assert!(guard.contains("exit 1"), "the guard must fail the run");

    let workflow = release_workflow();
    let mut callers = 0;
    for (at, _) in workflow.match_indices("uses: ./.github/workflows/release-smoke.yml\n") {
        callers += 1;
        let lane = workflow[at..]
            .lines()
            .find_map(|l| l.trim().strip_prefix("lane: "))
            .expect("a release-smoke caller must pass lane");
        assert!(defined.iter().any(|d| d == lane), "unknown lane {lane:?}");
    }
    assert_eq!(callers, defined.len(), "each lane has exactly one caller");
}

/// The archive and recipes lanes run only when selected, and the recipes lane
/// refuses an empty tag.
#[test]
fn the_archive_and_recipes_lanes_are_selected_by_lane_and_recipes_needs_a_tag() {
    let smoke = first_run_smoke_workflow();
    assert!(
        job_block(&smoke, "release-archive-smoke")
            .contains("    if: inputs.lane == 'release-archive'\n")
    );
    let recipes = job_block(&smoke, "install");
    assert!(recipes.contains("    if: inputs.lane == 'release-recipes'\n"));
    assert!(
        recipes.contains(r#"test -n "$TAG_NAME""#),
        "an empty tag must be refused"
    );
    let workflow = release_workflow();
    let release = job_block(&workflow, "recipe-install-smoke");
    assert!(release.contains("      lane: release-recipes\n"));
}

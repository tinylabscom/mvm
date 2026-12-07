//! `xtask check-guest-binary-lists`
//!
//! CI lint — the guest runtime binaries baked into an OCI `run --image` rootfs
//! are named in two hand-maintained lists that must stay in lockstep:
//!
//! - `crates/mvm-build/src/guest_agent_build.rs` — the sealed and addons
//!   `cargo build --bin` invocations that actually build them.
//! - `crates/mvm-build/src/oci_runtime_inject.rs` — the `MvmRuntimeBinaries`
//!   struct whose field docs name each bin.
//!
//! The check asserts those two sets are identical to each other AND that every
//! name is a real `[[bin]]` of `mvm-agentd`. A drift — a
//! renamed bin, a list left behind, or a name that no longer maps to a bin —
//! fails here instead of silently shipping a rootfs missing (or misnaming) a
//! guest binary. It separately asserts that `mvm-cli/build.rs` has no guest
//! `--bin` list: workload binaries belong to the initramfs/runtime artifacts,
//! never the host CLI executable.
//!
//! A second section ([`check_overlay_parity`]) holds the runtime overlay's
//! own binary lists — the two overlay build lists (sealed bins, and the
//! `addons` bins built in their own invocation), the `install_one` pairs, the
//! guest-runtime archive's member names (`artifacts()`), and the table that
//! stages archive members into the overlay — in the same lockstep, and rejects
//! an orphaned `--bin` flag left behind by a removed binary name. It also
//! holds the split itself: the `addons` list must be exactly the overlay bins
//! whose `[[bin]]` requires `addons`, and only that invocation may enable the
//! feature, so cargo's feature unification cannot hand the sealed agent an
//! async runtime. The initramfs agent is the same split's third leg: it must
//! be a sealed overlay bin, built in its own invocation with no features.
//! The staging table also carries the guest runtime's other executables —
//! those `guest_bins/extras.rs` builds from their own packages, such as
//! `mvm-setpriv` — and must stage every one of them, under its name without
//! the `mvm-` prefix.

use anyhow::{Context, Result, bail};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const GUEST_AGENT_BUILD: &str = "crates/mvm-build/src/guest_agent_build.rs";
const CLI_BUILD_RS: &str = "crates/mvm-cli/build.rs";
const OCI_INJECT: &str = "crates/mvm-build/src/oci_runtime_inject.rs";
const RUNTIME_OVERLAY_RS: &str = "crates/mvm-build/src/runtime_overlay.rs";
const GUEST_BINS_EXTRAS: &str = "crates/mvm-build/src/guest_bins/extras.rs";
const GUEST_BINS_MEMBER: &str = "crates/mvm-build/src/guest_bins/member.rs";

pub(crate) fn run(workspace: &Path) -> Result<()> {
    let universe = guest_bin_universe(workspace)?;

    let lists = [
        (
            "guest_agent_build.rs argv",
            extract_guest_agent_build_argv(workspace, GUEST_AGENT_BUILD)?,
        ),
        (
            "oci_runtime_inject.rs MvmRuntimeBinaries",
            extract_runtime_struct(workspace, OCI_INJECT)?,
        ),
    ];

    // Every list must be non-empty — an empty extraction means a refactor moved
    // the list and this check silently stopped guarding it.
    for (label, set) in &lists {
        if set.is_empty() {
            bail!(
                "no guest binary names extracted from {label}; the list moved — update this check"
            );
        }
    }

    // All lists identical.
    let canonical = &lists[0].1;
    for (label, set) in &lists[1..] {
        if set != canonical {
            bail!(
                "guest-binary name lists drift:\n  {} = {:?}\n  {} = {:?}\n\n\
                 Fix: keep every guest runtime binary list identical to {}.",
                lists[0].0,
                canonical,
                label,
                set,
                GUEST_AGENT_BUILD,
            );
        }
    }

    let cli_guest_bins = extract_bin_flags_from_file(workspace, CLI_BUILD_RS)?;
    if !cli_guest_bins.is_empty() {
        bail!(
            "mvm-cli/build.rs embeds workload guest binaries {:?}; build them through the initramfs/runtime artifacts instead",
            cli_guest_bins,
        );
    }

    // Every listed name is a real guest `[[bin]]` — catches an invalid drift.
    let invalid: BTreeSet<&String> = canonical.difference(&universe).collect();
    if !invalid.is_empty() {
        bail!(
            "guest-binary lists reference names that are not `[[bin]]`s of \
             mvm-agentd: {:?}\n  known bins: {:?}",
            invalid,
            universe,
        );
    }

    let overlay = check_overlay_parity(workspace, &universe)?;

    eprintln!(
        "check-guest-binary-lists: {} artifact lists agree on {} guest binaries; overlay lists agree on {overlay}; mvm-cli embeds none",
        lists.len(),
        canonical.len()
    );
    Ok(())
}

/// The read-only runtime overlay's binary set is maintained in three places:
/// the overlay `cargo build` bin list plus its `install_one` pairs and the
/// archive member names (`guest_agent_build.rs`), and the table that stages
/// those archive members into the overlay root (`runtime_overlay.rs`). Lists
/// like these drifted once — an image
/// shipped `display-bridge` but not `ping` while the Rust builder did the
/// reverse, so `/bin/ping` mediation silently no-oped — and an orphaned
/// `--bin` flag survived a bin removal because cargo happened to absorb the
/// malformed pair. This section keeps the lists in lockstep and rejects a
/// `--bin` flag not followed by a binary name.
fn check_overlay_parity(workspace: &Path, universe: &BTreeSet<String>) -> Result<usize> {
    let gab = read(workspace, GUEST_AGENT_BUILD)?;
    let orphan = Regex::new(r#""--bin"(?:\.to_string\(\))?\s*,\s*"--bin""#).unwrap();
    if orphan.is_match(&gab) {
        bail!(
            "orphaned `--bin` flag in {GUEST_AGENT_BUILD}: a `\"--bin\"` is immediately \
             followed by another `\"--bin\"`, so a binary name was removed without its flag"
        );
    }

    let sealed_bins = extract_const_names(&gab, SEALED_BINS_CONST)?;
    let addon_bins = extract_const_names(&gab, ADDON_BINS_CONST)?;
    check_overlay_invocations(&gab)?;
    if let Some(both) = sealed_bins.intersection(&addon_bins).next() {
        bail!(
            "{both} is in both {SEALED_BINS_CONST} and {ADDON_BINS_CONST}; it would be built \
             twice, once with `addons`"
        );
    }
    let requires_addons = addon_bin_universe(workspace)?;
    let overlay_bins: BTreeSet<String> = sealed_bins.union(&addon_bins).cloned().collect();
    let expected_addons: BTreeSet<String> = overlay_bins
        .intersection(&requires_addons)
        .cloned()
        .collect();
    if addon_bins != expected_addons {
        bail!(
            "{ADDON_BINS_CONST} = {addon_bins:?}, but the overlay bins whose `[[bin]]` requires \
             `addons` are {expected_addons:?}. Only those may be built with the feature: cargo \
             unifies features across an invocation, so a sealed bin listed there links tokio, \
             and an addon bin listed with the sealed set does not build"
        );
    }

    // `install_one(&output_dir.join("mvm-x"), &layout.field)` — bin ↔ field.
    // Whitespace-tolerant: rustfmt wraps a long call across lines.
    let install_re = Regex::new(
        r#"install_one\(\s*&output_dir\.join\("(mvm-[a-z0-9-]+)"\),\s*&layout\.([a-z_]+),?\s*\)"#,
    )
    .unwrap();
    let bin_to_field: BTreeMap<String, String> = install_re
        .captures_iter(argv_block_to_end(&gab))
        .map(|c| (c[1].to_string(), c[2].to_string()))
        .collect();

    // The archive's member names: `("mvm-x", self.field.as_path())`.
    let artifacts_re =
        Regex::new(r#"\(\s*"(mvm-[a-z0-9-]+)",\s*self\.([a-z_]+)\.as_path\(\),?\s*\)"#).unwrap();
    let artifacts_block = slice_between(&gab, ARTIFACTS_FN, "\n    }\n", GUEST_AGENT_BUILD)?;
    let archived: BTreeMap<String, String> = artifacts_re
        .captures_iter(artifacts_block)
        .map(|c| (c[1].to_string(), c[2].to_string()))
        .collect();

    // Overlay staging: `("mvm-x", "staged")` — archive member ↔ overlay name.
    let overlay_rs = read(workspace, RUNTIME_OVERLAY_RS)?;
    let staging_re = Regex::new(r#"\(\s*"(mvm-[a-z0-9-]+)",\s*"([a-z0-9-]+)",?\s*\)"#).unwrap();
    let staging_block = slice_between(&overlay_rs, STAGING_TABLE, "];", RUNTIME_OVERLAY_RS)?;
    let bin_to_staged: BTreeMap<String, String> = staging_re
        .captures_iter(staging_block)
        .map(|c| (c[1].to_string(), c[2].to_string()))
        .collect();

    let extra_exes = extract_extra_executables(workspace)?;
    if let Some(both) = extra_exes.intersection(&overlay_bins).next() {
        bail!(
            "{both} is built both by the overlay invocations and as an extra in \
             {GUEST_BINS_EXTRAS}; the archive would carry it twice"
        );
    }
    let staged_expected: BTreeSet<String> = overlay_bins.union(&extra_exes).cloned().collect();

    for (label, len) in [
        ("overlay build lists", overlay_bins.len()),
        ("install_one pairs", bin_to_field.len()),
        ("archive member names", archived.len()),
        ("runtime_overlay.rs staging table", bin_to_staged.len()),
    ] {
        if len == 0 {
            bail!(
                "no overlay binary names extracted from the {label}; the list moved — update this check"
            );
        }
    }

    for (label, set) in [
        (
            "install_one bin set",
            bin_to_field.keys().cloned().collect::<BTreeSet<_>>(),
        ),
        (
            "archive member names",
            archived.keys().cloned().collect::<BTreeSet<_>>(),
        ),
    ] {
        if set != overlay_bins {
            bail!(
                "runtime-overlay binary lists drift:\n  overlay build lists = {overlay_bins:?}\n  {label} = {set:?}"
            );
        }
    }
    let staged: BTreeSet<String> = bin_to_staged.keys().cloned().collect();
    if staged != staged_expected {
        bail!(
            "runtime-overlay binary lists drift:\n  overlay build lists = {overlay_bins:?}\n  \
             extra executables = {extra_exes:?}\n  runtime_overlay.rs staging table = {staged:?}"
        );
    }
    for exe in &extra_exes {
        let want = exe.trim_start_matches("mvm-");
        if bin_to_staged[exe] != want {
            bail!(
                "extra executable {exe} is staged as {:?}; it must stage as {want:?}",
                bin_to_staged[exe]
            );
        }
    }
    if archived != bin_to_field {
        bail!(
            "archive member names map to other layout fields than install_one:\n  artifacts() = {archived:?}\n  install_one = {bin_to_field:?}"
        );
    }

    // Every bin stages under the name its compile-cache field spells.
    for (bin, field) in &bin_to_field {
        let staged = &bin_to_staged[bin];
        if field.replace('_', "-") != *staged {
            bail!(
                "overlay bin {bin} is cached as layout field {field} but staged as {staged:?}; field and staged name must correspond"
            );
        }
    }

    check_initramfs_agent_is_sealed(workspace, &sealed_bins)?;

    let invalid: BTreeSet<&String> = overlay_bins.difference(universe).collect();
    if !invalid.is_empty() {
        bail!(
            "runtime-overlay lists reference names that are not `[[bin]]`s of mvm-agentd: {invalid:?}"
        );
    }

    Ok(overlay_bins.len())
}

const ARTIFACTS_FN: &str = "pub fn artifacts(&self)";
const EXTRA_EXECUTABLE_RE: &str =
    r#"GuestBinsMember::executable\(\s*arch,\s*"(mvm-[a-z0-9-]+)"\s*\)"#;
const STAGING_TABLE: &str = "const GUEST_RUNTIME_OVERLAY_BINARIES:";
const INITRAMFS_AGENT_FN: &str = "fn initramfs_agent_build(";
const SEALED_BINS_CONST: &str = "RUNTIME_OVERLAY_SEALED_BINS";
const ADDON_BINS_CONST: &str = "RUNTIME_OVERLAY_ADDON_BINS";
const ADDONS_FEATURE_CONST: &str = "MVM_AGENTD_ADDONS_FEATURE";
const OVERLAY_ARGS_FN: &str = "fn runtime_overlay_build_args";

/// The initramfs agent is PID 1 of every rootfs boot and has to be the sealed,
/// tokio-free build: its `[[bin]]` must be one of the sealed overlay bins, and
/// the extra build that compiles it must enable no feature at all.
fn check_initramfs_agent_is_sealed(workspace: &Path, sealed: &BTreeSet<String>) -> Result<()> {
    let member = read(workspace, GUEST_BINS_MEMBER)?;
    let name_re =
        Regex::new(r#"pub const INITRAMFS_AGENT_NAME: &str = "(mvm-[a-z0-9-]+)";"#).unwrap();
    let name = name_re
        .captures(&member)
        .map(|c| c[1].to_string())
        .with_context(|| format!("INITRAMFS_AGENT_NAME not found in {GUEST_BINS_MEMBER}"))?;
    if !sealed.contains(&name) {
        bail!(
            "the initramfs agent builds [[bin]] {name}, which is not in {SEALED_BINS_CONST}; \
             the initramfs agent must be the sealed, tokio-free build"
        );
    }
    let extras = read(workspace, GUEST_BINS_EXTRAS)?;
    let body = slice_between(&extras, INITRAMFS_AGENT_FN, "\n}\n", GUEST_BINS_EXTRAS)?;
    if !body.contains("INITRAMFS_AGENT_NAME") {
        bail!("{INITRAMFS_AGENT_FN} no longer selects INITRAMFS_AGENT_NAME — update this check");
    }
    for feature_token in ["--features", "\"addons\"", ADDONS_FEATURE_CONST] {
        if body.contains(feature_token) {
            bail!(
                "{INITRAMFS_AGENT_FN} enables a feature ({feature_token}); the initramfs agent \
                 is built with none, so cargo cannot unify an async runtime into PID 1"
            );
        }
    }
    Ok(())
}

/// The executables `guest_bins/extras.rs` builds outside the overlay
/// invocations, by their `GuestBinsMember::executable(arch, "mvm-x")` member.
fn extract_extra_executables(workspace: &Path) -> Result<BTreeSet<String>> {
    let extras = read(workspace, GUEST_BINS_EXTRAS)?;
    let re = Regex::new(EXTRA_EXECUTABLE_RE).unwrap();
    Ok(re
        .captures_iter(&extras)
        .map(|c| c[1].to_string())
        .collect())
}

/// The quoted `mvm-*` names in `pub const <name>: [&str; N] = [ ... ];`.
fn extract_const_names(src: &str, name: &str) -> Result<BTreeSet<String>> {
    let block = slice_between(src, &format!("pub const {name}:"), "];", GUEST_AGENT_BUILD)?;
    let re = Regex::new(r#""(mvm-[a-z0-9-]+)""#).unwrap();
    let names: BTreeSet<String> = re.captures_iter(block).map(|c| c[1].to_string()).collect();
    if names.is_empty() {
        bail!("no binary names extracted from {name}; the list moved — update this check");
    }
    Ok(names)
}

/// The overlay's argument builder must build each list in its own invocation
/// and enable `addons` in exactly one of them; which one is pinned by
/// `mvm-build`'s own test of that function.
fn check_overlay_invocations(src: &str) -> Result<()> {
    let body = slice_between(src, OVERLAY_ARGS_FN, "\n}\n", GUEST_AGENT_BUILD)?;
    for list in [SEALED_BINS_CONST, ADDON_BINS_CONST] {
        if body.matches(&format!("&{list}")).count() != 1 {
            bail!("{OVERLAY_ARGS_FN} must build {list} exactly once, in its own invocation");
        }
    }
    let features = body.matches(ADDONS_FEATURE_CONST).count();
    if features != 1 {
        bail!(
            "{OVERLAY_ARGS_FN} enables {ADDONS_FEATURE_CONST} {features} times; exactly one \
             invocation (the addon bins') may enable it"
        );
    }
    if !src.contains(&format!(
        "for args in {}(",
        OVERLAY_ARGS_FN.trim_start_matches("fn ")
    )) {
        bail!("the overlay build no longer runs every invocation {OVERLAY_ARGS_FN} returns");
    }
    Ok(())
}

/// The tail of `guest_agent_build.rs` from the overlay build function on, so
/// the `install_one` extraction cannot match the unrelated OCI install block.
fn argv_block_to_end(src: &str) -> &str {
    src.find("fn build_runtime_overlay_guest_binaries_into_cache")
        .map(|start| &src[start..])
        .unwrap_or(src)
}

fn slice_between<'a>(
    src: &'a str,
    start_marker: &str,
    end_marker: &str,
    rel: &str,
) -> Result<&'a str> {
    let start = src
        .find(start_marker)
        .with_context(|| format!("start marker {start_marker:?} not found in {rel}"))?;
    let rest = &src[start..];
    let end = rest
        .find(end_marker)
        .with_context(|| format!("end marker {end_marker:?} not found in {rel}"))?;
    Ok(&rest[..end])
}

/// The set of every `[[bin]]` name declared by `mvm-agentd` — the universe a
/// listed guest binary must belong to.
fn guest_bin_universe(workspace: &Path) -> Result<BTreeSet<String>> {
    let path = workspace.join("crates/mvm-agentd/Cargo.toml");
    let src = std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    Ok(parse_bin_names(&src))
}

/// `mvm-agentd` `[[bin]]`s that declare `required-features` naming `addons`.
fn addon_bin_universe(workspace: &Path) -> Result<BTreeSet<String>> {
    let path = workspace.join("crates/mvm-agentd/Cargo.toml");
    let src = std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    Ok(parse_bins_requiring(&src, "addons"))
}

/// `[[bin]]` names whose `required-features` list includes `feature`.
fn parse_bins_requiring(manifest: &str, feature: &str) -> BTreeSet<String> {
    let name_re = Regex::new(r#"^\s*name\s*=\s*"([^"]+)""#).unwrap();
    let mut out = BTreeSet::new();
    let mut in_bin = false;
    let mut name: Option<String> = None;
    let quoted = format!("\"{feature}\"");
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_bin = t == "[[bin]]";
            name = None;
            continue;
        }
        if !in_bin {
            continue;
        }
        if let Some(c) = name_re.captures(line) {
            name = Some(c[1].to_string());
        } else if t.starts_with("required-features")
            && t.contains(&quoted)
            && let Some(name) = &name
        {
            out.insert(name.clone());
        }
    }
    out
}

/// `[[bin]] name = "..."` names in a Cargo.toml. A `name =` line counts only when
/// the most recent section header was `[[bin]]` (skips the `[package] name`).
fn parse_bin_names(manifest: &str) -> BTreeSet<String> {
    let name_re = Regex::new(r#"^\s*name\s*=\s*"([^"]+)""#).unwrap();
    let mut out = BTreeSet::new();
    let mut in_bin = false;
    for line in manifest.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_bin = t == "[[bin]]";
            continue;
        }
        if in_bin && let Some(c) = name_re.captures(line) {
            out.insert(c[1].to_string());
            in_bin = false;
        }
    }
    out
}

/// Names passed as `--bin <name>` in a guest Cargo argv. Handles both the
/// plain `"--bin", "name"` (build.rs) and the `"--bin".to_string(),
/// "name".to_string()` (guest_agent_build.rs) forms. Only `mvm-*` literals count
/// — a `--bin <variable>` (host-bin loops) carries no literal and is skipped.
fn extract_bin_flags(src: &str) -> BTreeSet<String> {
    let re = Regex::new(r#""--bin"(?:\.to_string\(\))?\s*,\s*"(mvm-[a-z0-9-]+)""#).unwrap();
    re.captures_iter(src).map(|c| c[1].to_string()).collect()
}

/// The OCI guest-runtime list across separate sealed and addons invocations.
/// The shared overlay has other binaries, so inspect only these two builders.
fn extract_guest_agent_build_argv(workspace: &Path, rel: &str) -> Result<BTreeSet<String>> {
    let src = read(workspace, rel)?;
    let sealed = slice_between(
        &src,
        "pub fn argv(&self) -> Vec<String> {",
        "\n    }\n",
        rel,
    )?;
    let addons = slice_between(
        &src,
        "fn addons_argv(&self) -> Vec<String> {",
        "\n    }\n",
        rel,
    )?;
    if sealed.contains(ADDONS_FEATURE_CONST) || !addons.contains(ADDONS_FEATURE_CONST) {
        bail!("OCI sealed/addons invocation feature boundary drifted in {rel}");
    }
    let sealed_bins = extract_bin_flags(sealed);
    let addon_bins = extract_bin_flags(addons);
    if let Some(duplicate) = sealed_bins.intersection(&addon_bins).next() {
        bail!("OCI binary {duplicate} is built in both sealed and addons invocations");
    }
    let combined: BTreeSet<String> = sealed_bins.union(&addon_bins).cloned().collect();
    let requires_addons = addon_bin_universe(workspace)?;
    let expected_addons: BTreeSet<String> =
        combined.intersection(&requires_addons).cloned().collect();
    if addon_bins != expected_addons {
        bail!(
            "OCI addon bins {addon_bins:?} do not match required-feature bins {expected_addons:?}"
        );
    }
    Ok(combined)
}

fn extract_bin_flags_from_file(workspace: &Path, rel: &str) -> Result<BTreeSet<String>> {
    let src = read(workspace, rel)?;
    Ok(extract_bin_flags(&src))
}

/// Guest binary names named in the `MvmRuntimeBinaries` struct field docs — each
/// field carries exactly one `` `mvm-…` `` backtick reference.
fn extract_runtime_struct(workspace: &Path, rel: &str) -> Result<BTreeSet<String>> {
    let src = read(workspace, rel)?;
    let start = src
        .find("pub struct MvmRuntimeBinaries {")
        .with_context(|| format!("MvmRuntimeBinaries struct not found in {rel}"))?;
    let rest = &src[start..];
    let end = rest
        .find("\n}")
        .with_context(|| format!("MvmRuntimeBinaries struct has no closing brace in {rel}"))?;
    let block = &rest[..end];
    let re = Regex::new(r"`(mvm-[a-z0-9-]+)`").unwrap();
    Ok(re.captures_iter(block).map(|c| c[1].to_string()).collect())
}

fn read(workspace: &Path, rel: &str) -> Result<String> {
    let path = workspace.join(rel);
    std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn workspace_root() -> PathBuf {
        let manifest = std::env::var("CARGO_MANIFEST_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::current_dir().unwrap_or_default());
        manifest
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or(manifest)
    }

    #[test]
    fn parse_bin_names_skips_package_name() {
        let manifest = r#"
[package]
name = "mvm-agentd"

[[bin]]
name = "mvm-guest-agent"

[[bin]]
name = "mvm-oci-entrypoint"
"#;
        let bins = parse_bin_names(manifest);
        assert!(bins.contains("mvm-guest-agent"));
        assert!(bins.contains("mvm-oci-entrypoint"));
        assert!(
            !bins.contains("mvm-agentd"),
            "package name must not be a bin"
        );
    }

    #[test]
    fn extract_bin_flags_handles_both_argv_forms() {
        // The plain build.rs form and the `.to_string()` guest_agent_build form.
        let build_rs =
            r#"cmd.args(["zigbuild", "--bin", "mvm-oci-entrypoint", "--bin", "mvm-guest-agent"]);"#;
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a.rs"), build_rs).unwrap();
        let got = extract_bin_flags_from_file(tmp.path(), "a.rs").unwrap();
        assert_eq!(
            got,
            BTreeSet::from([
                "mvm-oci-entrypoint".to_string(),
                "mvm-guest-agent".to_string()
            ])
        );

        let gab = r#"vec!["--bin".to_string(), "mvm-seccomp-apply".to_string()]"#;
        std::fs::write(tmp.path().join("b.rs"), gab).unwrap();
        let got = extract_bin_flags_from_file(tmp.path(), "b.rs").unwrap();
        assert_eq!(got, BTreeSet::from(["mvm-seccomp-apply".to_string()]));
    }

    #[test]
    fn the_artifact_lists_agree_and_cli_embeds_no_guest_bins() {
        // The real gate over the current tree.
        run(&workspace_root()).expect("guest-binary lists must be in sync");
    }

    #[test]
    fn artifact_extractors_each_find_the_four_runtime_bins() {
        let root = workspace_root();
        let expected = BTreeSet::from([
            "mvm-oci-entrypoint".to_string(),
            "mvm-guest-agent".to_string(),
            "mvm-guest-netinit".to_string(),
            "mvm-egress-client".to_string(),
        ]);
        assert_eq!(
            extract_guest_agent_build_argv(&root, GUEST_AGENT_BUILD).unwrap(),
            expected
        );
        assert_eq!(extract_runtime_struct(&root, OCI_INJECT).unwrap(), expected);
        assert!(
            extract_bin_flags_from_file(&root, CLI_BUILD_RS)
                .unwrap()
                .is_empty(),
            "mvm-cli must not cross-compile workload guest binaries"
        );
    }

    #[test]
    fn oci_extractor_checks_both_builds_and_the_addons_boundary() {
        let tmp = tempfile::tempdir().unwrap();
        for (rel, text) in [
            ("crates/mvm-agentd/Cargo.toml", FIXTURE_MANIFEST),
            (
                GUEST_AGENT_BUILD,
                "pub fn argv(&self) -> Vec<String> {\n\
                 vec![\"--bin\", \"mvm-guest-agent\"]\n    }\n\
                 fn addons_argv(&self) -> Vec<String> {\n\
                 let feature = MVM_AGENTD_ADDONS_FEATURE;\n\
                 vec![\"--bin\", \"mvm-egress-client\", feature]\n    }\n",
            ),
        ] {
            let path = tmp.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        assert_eq!(
            extract_guest_agent_build_argv(tmp.path(), GUEST_AGENT_BUILD).unwrap(),
            BTreeSet::from([
                "mvm-guest-agent".to_string(),
                "mvm-egress-client".to_string(),
            ])
        );
        let path = tmp.path().join(GUEST_AGENT_BUILD);
        let src = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            src.replace(
                "let feature = MVM_AGENTD_ADDONS_FEATURE;",
                "let feature = \"no addons\";",
            ),
        )
        .unwrap();
        assert!(
            extract_guest_agent_build_argv(tmp.path(), GUEST_AGENT_BUILD).is_err(),
            "addon invocation without its feature must fail"
        );
    }

    const FIXTURE_MANIFEST: &str = r#"
[package]
name = "mvm-agentd"

[[bin]]
name = "mvm-guest-agent"

[[bin]]
name = "mvm-ping"

[[bin]]
name = "mvm-egress-client"
required-features = ["addons"]
"#;

    const FIXTURE_ARGS_FN: &str = "fn runtime_overlay_build_args(triple: &str) -> [Vec<String>; 2] {\n\
         let mut addons = package_bin_args(\"mvm-agentd\", &RUNTIME_OVERLAY_ADDON_BINS);\n\
         addons.push(MVM_AGENTD_ADDONS_FEATURE.to_string());\n\
         [release(package_bin_args(\"mvm-agentd\", &RUNTIME_OVERLAY_SEALED_BINS)), release(addons)]\n\
         }\n";

    const FIXTURE_SEALED: &str = r#""mvm-guest-agent", "mvm-ping""#;
    const FIXTURE_ADDONS: &str = r#""mvm-egress-client""#;
    const FIXTURE_INSTALLS: &str = "install_one(&output_dir.join(\"mvm-guest-agent\"), &layout.agent)?;\n\
         install_one(&output_dir.join(\"mvm-ping\"), &layout.ping)?;\n\
         install_one(&output_dir.join(\"mvm-egress-client\"), &layout.egress_client)?;\n";
    const FIXTURE_ARTIFACTS: &str = r#"("mvm-guest-agent", self.agent.as_path()), ("mvm-ping", self.ping.as_path()), ("mvm-egress-client", self.egress_client.as_path())"#;
    const FIXTURE_STAGING: &str = r#"("mvm-guest-agent", "agent"), ("mvm-ping", "ping"), ("mvm-egress-client", "egress-client"), ("mvm-setpriv", "setpriv")"#;
    const FIXTURE_EXTRAS: &str =
        "member: member(GuestBinsMember::executable(arch, \"mvm-setpriv\"))?,";
    const FIXTURE_INITRAMFS_AGENT: &str = "mvm-guest-agent";
    const FIXTURE_INITRAMFS_BUILD: &str =
        "selection: package_bin_args(\"mvm-agentd\", &[super::member::INITRAMFS_AGENT_NAME]),";

    /// The sources the overlay section reads, each overridable on its own so a
    /// test changes exactly the list it is about.
    struct OverlayFixture {
        sealed: &'static str,
        addons: &'static str,
        args_fn: String,
        installs: &'static str,
        artifacts: &'static str,
        staging: &'static str,
        initramfs_agent: &'static str,
        initramfs_build: String,
        extras: &'static str,
    }

    impl Default for OverlayFixture {
        fn default() -> Self {
            Self {
                sealed: FIXTURE_SEALED,
                addons: FIXTURE_ADDONS,
                args_fn: FIXTURE_ARGS_FN.to_string(),
                installs: FIXTURE_INSTALLS,
                artifacts: FIXTURE_ARTIFACTS,
                staging: FIXTURE_STAGING,
                initramfs_agent: FIXTURE_INITRAMFS_AGENT,
                initramfs_build: FIXTURE_INITRAMFS_BUILD.to_string(),
                extras: FIXTURE_EXTRAS,
            }
        }
    }

    impl OverlayFixture {
        fn write(&self, root: &Path) {
            let write = |rel: &str, text: &str| {
                let path = root.join(rel);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            };
            write(
                GUEST_AGENT_BUILD,
                &format!(
                    "impl RuntimeOverlayGuestBinaries {{\n\
                     pub fn artifacts(&self) -> [(&'static str, &Path); 3] {{\n\
                     [{artifacts}]\n    }}\n}}\n\
                     pub const RUNTIME_OVERLAY_SEALED_BINS: [&str; 2] = [{sealed}];\n\
                     pub const RUNTIME_OVERLAY_ADDON_BINS: [&str; 1] = [{addons}];\n\
                     {args_fn}\
                     fn build_runtime_overlay_guest_binaries_into_cache() {{\n\
                     for args in runtime_overlay_build_args(spec.target_triple()) {{\n\
                     run_guest_cargo(&lock, &spec, &args, &[])?;\n}}\n\
                     {installs}}}\n",
                    artifacts = self.artifacts,
                    sealed = self.sealed,
                    addons = self.addons,
                    args_fn = self.args_fn,
                    installs = self.installs,
                ),
            );
            write(
                RUNTIME_OVERLAY_RS,
                &format!(
                    "const GUEST_RUNTIME_OVERLAY_BINARIES: [(&str, &str); 4] = [{}];\n",
                    self.staging
                ),
            );
            write(
                GUEST_BINS_MEMBER,
                &format!(
                    "pub const INITRAMFS_AGENT_NAME: &str = \"{}\";\n",
                    self.initramfs_agent
                ),
            );
            write(
                GUEST_BINS_EXTRAS,
                &format!(
                    "fn setpriv_build(arch: GuestArch) -> ExtraBuild {{\n{}\n}}\n\
                     fn initramfs_agent_build(arch: GuestArch) -> ExtraBuild {{\n\
                     {}\n}}\n",
                    self.extras, self.initramfs_build
                ),
            );
            write("crates/mvm-agentd/Cargo.toml", FIXTURE_MANIFEST);
        }
    }

    fn fixture_universe() -> BTreeSet<String> {
        BTreeSet::from([
            "mvm-guest-agent".to_string(),
            "mvm-ping".to_string(),
            "mvm-egress-client".to_string(),
        ])
    }

    fn parity_result(fixture: &OverlayFixture) -> Result<usize> {
        let tmp = tempfile::tempdir().unwrap();
        fixture.write(tmp.path());
        check_overlay_parity(tmp.path(), &fixture_universe())
    }

    fn parity_error(fixture: &OverlayFixture) -> String {
        parity_result(fixture).unwrap_err().to_string()
    }

    #[test]
    fn rustfmt_wrapped_install_calls_are_still_extracted() {
        let fixture = OverlayFixture {
            installs: "install_one(&output_dir.join(\"mvm-guest-agent\"), &layout.agent)?;\n\
             install_one(\n    &output_dir.join(\"mvm-ping\"),\n    &layout.ping,\n)?;\n\
             install_one(&output_dir.join(\"mvm-egress-client\"), &layout.egress_client)?;\n",
            ..OverlayFixture::default()
        };
        assert_eq!(parity_result(&fixture).unwrap(), 3);
    }

    #[test]
    fn overlay_parity_passes_on_agreeing_lists() {
        assert_eq!(parity_result(&OverlayFixture::default()).unwrap(), 3);
    }

    #[test]
    fn orphaned_bin_flag_fails_by_name() {
        let fixture = OverlayFixture {
            installs: "install_one(&output_dir.join(\"mvm-guest-agent\"), &layout.agent)?;\n\
             install_one(&output_dir.join(\"mvm-ping\"), &layout.ping)?;\n\
             install_one(&output_dir.join(\"mvm-egress-client\"), &layout.egress_client)?;\n\
             vec![\"--bin\".to_string(), \"--bin\".to_string(), \"mvm-ping\".to_string()];\n",
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(error.contains("orphaned `--bin` flag"), "{error}");
    }

    #[test]
    fn a_built_bin_that_is_never_installed_is_drift() {
        let fixture = OverlayFixture {
            sealed: r#""mvm-guest-agent", "mvm-ping", "mvm-extra""#,
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(
            error.contains("runtime-overlay binary lists drift"),
            "{error}"
        );
    }

    /// A sealed bin moved into the addon invocation would link tokio.
    #[test]
    fn a_sealed_bin_built_with_addons_fails() {
        let fixture = OverlayFixture {
            sealed: r#""mvm-ping""#,
            addons: r#""mvm-egress-client", "mvm-guest-agent""#,
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(error.contains("requires `addons`"), "{error}");
    }

    #[test]
    fn an_addon_bin_in_the_sealed_list_fails() {
        let fixture = OverlayFixture {
            sealed: r#""mvm-guest-agent", "mvm-ping", "mvm-egress-client""#,
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(error.contains("in both"), "{error}");
    }

    /// One invocation building both lists is the unification this guards.
    #[test]
    fn building_both_lists_in_one_invocation_fails() {
        let fixture = OverlayFixture {
            args_fn: "fn runtime_overlay_build_args(triple: &str) -> [Vec<String>; 1] {\n\
             let mut all = package_bin_args(\"mvm-agentd\", &RUNTIME_OVERLAY_SEALED_BINS);\n\
             all.push(MVM_AGENTD_ADDONS_FEATURE.to_string());\n\
             [release(all)]\n\
             }\n"
            .to_string(),
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(
            error.contains("must build RUNTIME_OVERLAY_ADDON_BINS exactly once"),
            "{error}"
        );
    }

    #[test]
    fn enabling_addons_twice_fails() {
        let fixture = OverlayFixture {
            args_fn: FIXTURE_ARGS_FN.replace(
                "[release(package_bin_args",
                "let _ = MVM_AGENTD_ADDONS_FEATURE;\n[release(package_bin_args",
            ),
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(error.contains("2 times"), "{error}");
    }

    #[test]
    fn a_bin_the_overlay_never_stages_is_drift() {
        let fixture = OverlayFixture {
            staging: r#"("mvm-guest-agent", "agent"), ("mvm-ping", "ping")"#,
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(
            error.contains("staging table = "),
            "a bin missing from the staging table must be named: {error}"
        );
    }

    /// An extra the archive carries but the overlay does not stage leaves a
    /// root depending on a copy of its own.
    #[test]
    fn an_extra_executable_the_overlay_never_stages_is_drift() {
        let fixture = OverlayFixture {
            staging: r#"("mvm-guest-agent", "agent"), ("mvm-ping", "ping"), ("mvm-egress-client", "egress-client")"#,
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(error.contains("extra executables = "), "{error}");
    }

    #[test]
    fn a_staged_name_nothing_builds_is_drift() {
        let fixture = OverlayFixture {
            extras: "",
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(error.contains("staging table = "), "{error}");
    }

    #[test]
    fn an_extra_staged_under_another_name_fails() {
        let fixture = OverlayFixture {
            staging: r#"("mvm-guest-agent", "agent"), ("mvm-ping", "ping"), ("mvm-egress-client", "egress-client"), ("mvm-setpriv", "privdrop")"#,
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(error.contains("must stage as \"setpriv\""), "{error}");
    }

    #[test]
    fn the_real_extras_stage_setpriv() {
        let root = workspace_root();
        assert_eq!(
            extract_extra_executables(&root).unwrap(),
            BTreeSet::from(["mvm-setpriv".to_string()])
        );
    }

    #[test]
    fn a_bin_the_archive_never_carries_is_drift() {
        let fixture = OverlayFixture {
            artifacts: r#"("mvm-guest-agent", self.agent.as_path()), ("mvm-ping", self.ping.as_path())"#,
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(error.contains("archive member names = "), "{error}");
    }

    #[test]
    fn an_archive_name_bound_to_another_field_fails() {
        let fixture = OverlayFixture {
            artifacts: r#"("mvm-guest-agent", self.agent.as_path()), ("mvm-ping", self.egress_client.as_path()), ("mvm-egress-client", self.ping.as_path())"#,
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(error.contains("map to other layout fields"), "{error}");
    }

    #[test]
    fn a_bin_staged_under_another_name_fails() {
        let fixture = OverlayFixture {
            staging: r#"("mvm-guest-agent", "agent"), ("mvm-ping", "icmp"), ("mvm-egress-client", "egress-client"), ("mvm-setpriv", "setpriv")"#,
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(
            error.contains("field and staged name must correspond"),
            "{error}"
        );
    }

    #[test]
    fn an_initramfs_agent_outside_the_sealed_set_fails() {
        let fixture = OverlayFixture {
            initramfs_agent: "mvm-egress-client",
            ..OverlayFixture::default()
        };
        let error = parity_error(&fixture);
        assert!(error.contains("sealed, tokio-free build"), "{error}");
    }

    #[test]
    fn an_initramfs_agent_built_with_a_feature_fails() {
        for feature in [
            "args.push(\"--features\".to_string());",
            "args.push(MVM_AGENTD_ADDONS_FEATURE.to_string());",
            "let f = \"addons\";",
        ] {
            let fixture = OverlayFixture {
                initramfs_build: format!("{FIXTURE_INITRAMFS_BUILD}\n{feature}"),
                ..OverlayFixture::default()
            };
            let error = parity_error(&fixture);
            assert!(error.contains("enables a feature"), "{feature}: {error}");
        }
    }

    #[test]
    fn parse_bins_requiring_reads_required_features() {
        assert_eq!(
            parse_bins_requiring(FIXTURE_MANIFEST, "addons"),
            BTreeSet::from(["mvm-egress-client".to_string()])
        );
    }

    #[test]
    fn real_workspace_overlay_lists_agree_on_the_ten_binaries() {
        let root = workspace_root();
        let universe = guest_bin_universe(&root).unwrap();
        assert_eq!(check_overlay_parity(&root, &universe).unwrap(), 10);
        let gab = read(&root, GUEST_AGENT_BUILD).unwrap();
        let sealed = extract_const_names(&gab, SEALED_BINS_CONST).unwrap();
        for name in ["mvm-ping", "mvm-display-bridge", "mvm-guest-agent"] {
            assert!(
                sealed.contains(name),
                "{name} must be a sealed overlay binary"
            );
        }
        assert_eq!(
            extract_const_names(&gab, ADDON_BINS_CONST).unwrap(),
            BTreeSet::from(["mvm-egress-client".to_string(), "mvm-addon-dns".to_string()])
        );
    }

    #[test]
    fn universe_contains_the_runtime_bins() {
        let universe = guest_bin_universe(&workspace_root()).unwrap();
        for b in [
            "mvm-oci-entrypoint",
            "mvm-guest-agent",
            "mvm-guest-netinit",
            "mvm-egress-client",
        ] {
            assert!(universe.contains(b), "{b} must be a known guest [[bin]]");
        }
    }
}

//! `xtask check-per-vm-host-binaries-sync`
//!
//! CI lint — asserts the canonical `PER_VM_HOST_BINARIES` registry in
//! `crates/mvm-cli/src/host_binaries/manifest.rs`, the build commands in the
//! release workflow, and the tarball's `REQUIRED_HOSTBINS` list name the same
//! binaries; that the per-backend
//! component table in `crates/mvm-cli/src/host_binaries/backend_components.rs`
//! names only registered per-VM binaries as its `Binary` components and keeps
//! its data files in the release staging step; and that the workflow stages
//! the `components.tsv` the table generates for `install.sh`.
//!
//! Why this needs a gate rather than review: `resolve_subprocess_bin` finds
//! these binaries next to the executable, falling back to `target/{release,
//! debug}` — a path that exists only in a source checkout. So a binary present
//! for every contributor can be absent for every *user*, and the failure
//! surfaces as a spawn error on their machine long after the release is cut.
//! The release workflow runs on tags, so nothing on the PR that opens the gap
//! would otherwise notice.

use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::path::Path;

pub(crate) fn run(workspace: &Path) -> Result<()> {
    let registry = parse_registry(workspace)?;
    if registry.is_empty() {
        bail!(
            "no PER_VM_HOST_BINARIES entries parsed out of \
             crates/mvm-cli/src/host_binaries/manifest.rs — the registry moved \
             or was reshaped, and this gate is now vacuous"
        );
    }

    let release = workspace.join(".github/workflows/release.yml");
    let src =
        std::fs::read_to_string(&release).with_context(|| format!("read {}", release.display()))?;

    let built: BTreeSet<String> = bin_flags(&src);
    let packaged: BTreeSet<String> = required_hostbins(&src);

    let mut problems = Vec::new();

    let released: Vec<_> = registry
        .iter()
        .filter(|(_, scope)| included_in_standard_release(scope))
        .collect();

    for (name, _scope) in &released {
        if !built.contains(name) {
            problems.push(format!(
                "release build commands never build `{name}` (no `--bin {name}`)"
            ));
        }
        if !packaged.contains(name) {
            problems.push(format!(
                "release.yml never packages `{name}` (absent from REQUIRED_HOSTBINS)"
            ));
        }
    }

    let known: BTreeSet<&str> = released.iter().map(|(n, _)| n.as_str()).collect();
    for name in &packaged {
        if !known.contains(name.as_str()) {
            problems.push(format!(
                "release.yml packages `{name}`, which is not in PER_VM_HOST_BINARIES"
            ));
        }
    }

    problems.extend(package_list_problems(workspace, &registry));

    // The component table grows the same surface: its Binary components are
    // per-VM host binaries, its data files ship in the release staging step,
    // and the generated components.tsv must be staged for install.sh to read.
    problems.extend(component_table_problems(workspace, &src, &known));

    if !problems.is_empty() {
        bail!(
            "per-VM host binary lists have drifted:\n  {}\n\n\
             Fix: PER_VM_HOST_BINARIES in crates/mvm-cli/src/host_binaries/manifest.rs \
             is the source of truth. Update the release build commands and \
             .github/workflows/release.yml's REQUIRED_HOSTBINS to match it.",
            problems.join("\n  ")
        );
    }

    eprintln!(
        "check-per-vm-host-binaries-sync: {} standard-release registry entries built and packaged by release.yml",
        released.len()
    );
    Ok(())
}

/// The package recipes that name each host binary they install, and the text
/// that opens and closes that list.
const PACKAGE_LISTS: &[(&str, &str, char)] = &[
    ("nix/packaging/aur/render-packages.py", "HOST_BINS = (", ')'),
    (
        "nix/packaging/homebrew/mvmctl.rb.tmpl",
        "hostbins = %w[",
        ']',
    ),
    ("nix/packaging/homebrew/test-install.rb", "names = %w[", ']'),
];

/// Drift between the registry and the package recipes: a package must install
/// every binary every platform ships, and name nothing the registry does not.
fn package_list_problems(workspace: &Path, registry: &[(String, String)]) -> Vec<String> {
    let mut problems = Vec::new();
    for (file, open, close) in PACKAGE_LISTS {
        let src = match std::fs::read_to_string(workspace.join(file)) {
            Ok(src) => src,
            Err(error) => {
                problems.push(format!("read {file}: {error}"));
                continue;
            }
        };
        let listed = listed_binaries(&src, open, *close);
        for (name, scope) in registry {
            if scope == "Always" && !listed.contains(name.as_str()) {
                problems.push(format!("{file} never installs `{name}`"));
            }
        }
        for name in listed {
            if !registry.iter().any(|(known, _)| known == name) {
                problems.push(format!(
                    "{file} installs `{name}`, which is not in PER_VM_HOST_BINARIES"
                ));
            }
        }
    }
    problems
}

/// The `mvm-` names in the list that `open` starts and `close` ends.
fn listed_binaries<'a>(src: &'a str, open: &str, close: char) -> BTreeSet<&'a str> {
    src.split_once(open)
        .and_then(|(_, rest)| rest.split_once(close))
        .map(|(list, _)| {
            list.split(|c: char| c.is_whitespace() || c == '"' || c == ',')
                .filter(|name| name.starts_with("mvm-"))
                .collect()
        })
        .unwrap_or_default()
}

fn included_in_standard_release(_scope: &str) -> bool {
    true
}

/// `(path, is_binary)` for every `ComponentFile` entry in the backend
/// component table.
fn parse_component_files(root: &Path) -> Result<Vec<(String, bool)>> {
    let path = root.join("crates/mvm-cli/src/host_binaries/backend_components.rs");
    let src = std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let mut out = Vec::new();
    let mut pending_path: Option<String> = None;
    for line in src.lines() {
        if let Some(value) = extract_quoted_after(line, "path:") {
            pending_path = Some(value);
        }
        if let Some(rest) = line.trim().strip_prefix("kind: ComponentKind::")
            && let Some(path) = pending_path.take()
        {
            out.push((path, rest.starts_with("Binary")));
        }
    }
    if out.is_empty() {
        bail!(
            "no ComponentFile entries parsed out of {} — the table moved or was reshaped, \
             and this gate is now vacuous",
            path.display()
        );
    }
    Ok(out)
}

/// Drift between the component table and the release workflow.
fn component_table_problems(
    workspace: &Path,
    release_yml: &str,
    registry: &BTreeSet<&str>,
) -> Vec<String> {
    let mut problems = Vec::new();
    let components = match parse_component_files(workspace) {
        Ok(components) => components,
        Err(problem) => return vec![format!("{problem:#}")],
    };
    for (path, is_binary) in &components {
        if *is_binary && !registry.contains(path.as_str()) {
            problems.push(format!(
                "component table names `{path}` as a Binary component, but it is not in PER_VM_HOST_BINARIES"
            ));
        }
        if !is_binary && !release_yml.contains(path.as_str()) {
            problems.push(format!(
                "release.yml never stages component-table entry `{path}`"
            ));
        }
    }
    if !release_yml.contains("components.tsv") {
        problems.push(
            "release.yml never stages components.tsv — install.sh reads the generated \
             component table from the archive"
                .to_string(),
        );
    }
    problems
}

/// `(name, scope)` for every `PER_VM_HOST_BINARIES` entry.
fn parse_registry(root: &Path) -> Result<Vec<(String, String)>> {
    let path = root.join("crates/mvm-cli/src/host_binaries/manifest.rs");
    let src = std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    Ok(parse_registry_str(&src))
}

fn parse_registry_str(src: &str) -> Vec<(String, String)> {
    let Some(i) = src.find("PER_VM_HOST_BINARIES") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    for line in src[i..].lines() {
        if let Some(v) = extract_quoted_after(line, "name:") {
            name = Some(v);
        }
        if let Some(scope) = line.trim().strip_prefix("scope: PerVmScope::")
            && let Some(n) = name.take()
        {
            out.push((n, scope.trim_end_matches(',').trim().to_string()));
        }
        if line.starts_with("];") && !out.is_empty() {
            break;
        }
    }
    out
}

/// Every `--bin <name>` argument anywhere in the workflow.
fn bin_flags(src: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in src.lines() {
        let mut rest = line;
        while let Some(i) = rest.find("--bin ") {
            rest = &rest[i + "--bin ".len()..];
            let name = rest
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_end_matches('\\')
                .trim();
            if name.starts_with("mvm-") {
                out.insert(name.to_string());
            }
        }
    }
    out
}

/// Every binary named in a `REQUIRED_HOSTBINS=` assignment (the base list and
/// any target-conditional extension).
fn required_hostbins(src: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in src.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix("REQUIRED_HOSTBINS=") else {
            continue;
        };
        for tok in rest.trim_matches('"').split_whitespace() {
            let tok = tok.trim_matches('"');
            if tok.starts_with("mvm-") {
                out.insert(tok.to_string());
            }
        }
    }
    out
}

fn extract_quoted_after(line: &str, key: &str) -> Option<String> {
    let i = line.find(key)? + key.len();
    let rest = &line[i..];
    let q1 = rest.find('"')? + 1;
    let q2 = rest[q1..].find('"')?;
    Some(rest[q1..q1 + q2].to_string())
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
    fn registry_parses_names_and_scopes() {
        let got = parse_registry_str(
            r#"
pub const PER_VM_HOST_BINARIES: &[PerVmBinary] = &[
    PerVmBinary {
        package: "mvm-hostd",
        name: "mvm-network-endpoint",
        features: "",
        scope: PerVmScope::Always,
    },
    PerVmBinary {
        package: "mvm-hostd",
        name: "mvm-hvf-supervisor",
        features: "",
        scope: PerVmScope::MacOsAarch64,
    },
];
"#,
        );
        assert_eq!(
            got,
            vec![
                ("mvm-network-endpoint".to_string(), "Always".to_string()),
                ("mvm-hvf-supervisor".to_string(), "MacOsAarch64".to_string()),
            ]
        );
    }

    #[test]
    fn a_package_list_that_misses_or_invents_a_binary_is_reported() {
        let dir = tempfile::TempDir::new().unwrap();
        for (file, open, close) in PACKAGE_LISTS {
            let path = dir.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(
                path,
                format!("{open} mvmctl \"mvm-broker\", mvm-old {close}"),
            )
            .unwrap();
        }
        let registry = [
            ("mvm-broker".to_string(), "Always".to_string()),
            ("mvm-policy-coordinator".to_string(), "Always".to_string()),
            ("mvm-hvf-supervisor".to_string(), "MacOsAarch64".to_string()),
        ];

        let problems = package_list_problems(dir.path(), &registry);

        assert_eq!(problems.len(), 2 * PACKAGE_LISTS.len(), "{problems:?}");
        assert!(problems[0].contains("never installs `mvm-policy-coordinator`"));
        assert!(problems[1].contains("installs `mvm-old`"));
    }

    #[test]
    fn standard_release_includes_every_scope() {
        assert!(included_in_standard_release("Always"));
        assert!(included_in_standard_release("MacOsAarch64"));
    }

    #[test]
    fn component_file_parser_reads_paths_and_kinds() {
        let dir = tempfile::TempDir::new().unwrap();
        let module = dir.path().join("crates/mvm-cli/src/host_binaries");
        std::fs::create_dir_all(&module).unwrap();
        std::fs::write(
            module.join("backend_components.rs"),
            r#"
    ComponentFile {
        path: "mvm-libkrun-supervisor",
        kind: ComponentKind::Binary,
    },
    ComponentFile {
        path: "lib",
        kind: ComponentKind::Directory,
    },
"#,
        )
        .unwrap();
        assert_eq!(
            parse_component_files(dir.path()).unwrap(),
            vec![
                ("mvm-libkrun-supervisor".to_string(), true),
                ("lib".to_string(), false),
            ]
        );
    }

    #[test]
    fn bin_flags_reads_continued_lines() {
        let got = bin_flags(
            "cargo build -p mvm-hostd \\\n  --bin mvm-broker \\\n  --bin mvm-network-endpoint\n",
        );
        assert!(got.contains("mvm-broker"));
        assert!(got.contains("mvm-network-endpoint"));
    }

    #[test]
    fn required_hostbins_reads_base_and_extension() {
        let got = required_hostbins(
            "          REQUIRED_HOSTBINS=\"mvm-network-endpoint mvm-broker\"\n\
             REQUIRED_HOSTBINS=\"${REQUIRED_HOSTBINS} mvm-hvf-supervisor\"\n",
        );
        assert!(got.contains("mvm-network-endpoint"));
        assert!(got.contains("mvm-broker"));
        assert!(got.contains("mvm-hvf-supervisor"));
        assert!(!got.iter().any(|s| s.contains("REQUIRED")));
    }

    #[test]
    fn run_passes_on_current_workspace() {
        run(&workspace_root()).expect("registry and release.yml should agree");
    }
}

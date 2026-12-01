//! `xtask check-vendored-advisories`
//!
//! `cargo audit` and `cargo deny` skip a crate that Cargo resolves as a path
//! dependency: it has no `source` in `Cargo.lock`, so neither tool looks it
//! up in the advisory database. The crates vendored under `third_party/`
//! through `[patch.crates-io]` would therefore never fail on a new advisory,
//! an unmaintained notice or a yank.
//!
//! This gate lists every vendored crate from the patch table and its own
//! manifest, writes a throwaway lockfile that names each one as a crates.io
//! package at the vendored version, and scans that lockfile with
//! `cargo audit` against the advisory database and ignore list `deny.toml`
//! configures. It denies every warning class, matching `deny.toml`'s
//! `yanked = "deny"` and cargo-deny's default `unmaintained = "all"`.
//! It fetches the database and index like the `cargo-audit` job; with
//! `CARGO_NET_OFFLINE=true` it uses the local copies, and a yank it cannot
//! check there fails the gate rather than passing unseen.
//!
//! It also fails when `third_party/` holds a crate the patch table does not
//! name, so a crate that stops being patched cannot silently leave the scan,
//! and it first scans a known-vulnerable crate and fails if that passes, so
//! a scanner that stopped reporting cannot turn the gate green.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;

const VENDOR_DIR: &str = "third_party";
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
/// Flagged by RUSTSEC-2020-0071; the scan must reject it.
const CANARY: (&str, &str) = ("time", "0.1.43");

type Crate = (String, String);

fn str_at<'a>(table: &'a toml::Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .try_fold(table, |v, k| v.get(k))
        .and_then(toml::Value::as_str)
}

/// Name and version of every crate the root manifest patches in from
/// `third_party/`, or an error naming each vendored crate the table misses.
fn vendored(workspace: &Path) -> Result<Vec<Crate>> {
    let read = |p: PathBuf| -> Result<toml::Value> {
        let text =
            std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        text.parse()
            .with_context(|| format!("parsing {}", p.display()))
    };
    let root = read(workspace.join("Cargo.toml"))?;
    let mut patched = Vec::new();
    if let Some(table) = root
        .get("patch")
        .and_then(|p| p.get("crates-io"))
        .and_then(toml::Value::as_table)
    {
        for entry in table.values() {
            let Some(path) = entry.get("path").and_then(toml::Value::as_str) else {
                continue;
            };
            if Path::new(path).starts_with(VENDOR_DIR) {
                patched.push(workspace.join(path));
            }
        }
    }

    let mut unlisted = Vec::new();
    let dir = workspace.join(VENDOR_DIR);
    for entry in std::fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        if path.join("Cargo.toml").is_file() && !patched.contains(&path) {
            unlisted.push(path.display().to_string());
        }
    }
    if !unlisted.is_empty() {
        bail!(
            "check-vendored-advisories: {VENDOR_DIR}/ holds crates that no \
             [patch.crates-io] path entry names, so nothing scans them:\n  {}\n\
             Patch them in from the root Cargo.toml or delete the directory.",
            unlisted.join("\n  ")
        );
    }

    let mut crates = Vec::new();
    for dir in patched {
        let manifest = read(dir.join("Cargo.toml"))?;
        let field = |k| {
            str_at(&manifest, &["package", k])
                .map(String::from)
                .with_context(|| format!("{}: no literal package.{k}", dir.display()))
        };
        crates.push((field("name")?, field("version")?));
    }
    crates.sort();
    Ok(crates)
}

/// A lockfile listing `crates` as crates.io packages, which is what makes
/// the advisory scanner look them up at all.
fn lockfile(crates: &[Crate]) -> String {
    let mut out = String::from("version = 4\n");
    for (name, version) in crates {
        out.push_str(&format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"{CRATES_IO}\"\n"
        ));
    }
    out
}

/// The advisory ids `deny.toml` ignores.
fn ignored(deny_toml: &str) -> Result<Vec<String>> {
    let doc: toml::Value = deny_toml.parse().context("parsing deny.toml")?;
    Ok(doc
        .get("advisories")
        .and_then(|a| a.get("ignore"))
        .and_then(toml::Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|e| e.as_str().or_else(|| str_at(e, &["id"])))
        .map(String::from)
        .collect())
}

/// cargo-audit prints this and still exits 0 when it cannot read a crate's
/// index entry, which would pass a yanked crate unseen.
const YANK_UNKNOWN: &str = "couldn't check if the package is yanked";

/// The scan's verdict from cargo-audit's exit status and combined output.
fn verdict(success: bool, report: String) -> std::result::Result<(), String> {
    if success && !report.contains(YANK_UNKNOWN) {
        Ok(())
    } else {
        Err(report)
    }
}

/// `cargo audit` over `lock`, denying every warning class. Its default
/// database is `deny.toml`'s `db-path`, the one the `cargo-audit` job uses.
fn audit(lock: &Path, ignore: &[String], offline: bool) -> Command {
    let mut cmd = Command::new("cargo");
    cmd.args(["audit", "--deny", "warnings", "--file"])
        .arg(lock);
    if offline {
        cmd.arg("--no-fetch");
    }
    for id in ignore {
        cmd.args(["--ignore", id]);
    }
    cmd
}

/// Scan `crates` with `cargo audit`; the report on failure names each
/// crate, version and advisory id. `offline` uses the local advisory
/// database and index cache instead of fetching them.
fn scan(
    crates: &[Crate],
    ignore: &[String],
    offline: bool,
) -> Result<std::result::Result<(), String>> {
    let dir = tempfile::tempdir().context("creating a temporary directory")?;
    let lock = dir.path().join("Cargo.lock");
    std::fs::write(&lock, lockfile(crates)).context("writing the synthetic lockfile")?;
    let out = audit(&lock, ignore, offline)
        .output()
        .context("running `cargo audit` (install it with `cargo install --locked cargo-audit`)")?;
    Ok(verdict(
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    ))
}

pub(crate) fn run(workspace: &Path) -> Result<()> {
    let crates = vendored(workspace)?;
    let deny = workspace.join("deny.toml");
    let ignore = ignored(
        &std::fs::read_to_string(&deny).with_context(|| format!("reading {}", deny.display()))?,
    )?;
    let offline = std::env::var("CARGO_NET_OFFLINE").is_ok_and(|v| v == "true");

    let canary = [(CANARY.0.to_string(), CANARY.1.to_string())];
    match scan(&canary, &[], offline)? {
        Ok(()) => bail!(
            "check-vendored-advisories: `cargo audit` passed {} {}, which RUSTSEC-2020-0071 \
             covers; the scan is not working, so its verdict on {VENDOR_DIR}/ means nothing",
            CANARY.0,
            CANARY.1
        ),
        Err(report) if report.contains("error loading advisory database") => bail!(
            "check-vendored-advisories: no usable advisory database; run `cargo audit` \
             once online to fetch it.\n{report}"
        ),
        Err(_) => {}
    }
    if let Err(report) = scan(&crates, &ignore, offline)? {
        bail!(
            "check-vendored-advisories: a vendored crate fails the advisory policy. \
             Fix or replace the copy under {VENDOR_DIR}/; do not ignore it. A yank \
             status that could not be checked also fails: rerun online.\n{report}"
        );
    }
    let names: Vec<String> = crates.iter().map(|(n, v)| format!("{n} {v}")).collect();
    eprintln!(
        "check-vendored-advisories: {} vendored crate(s) clean: {}",
        crates.len(),
        names.join(", ")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A workspace whose patch table names `patched` and whose `third_party/`
    /// holds `present`, each as `(dir, name, version)`.
    fn fixture(patched: &[&str], present: &[(&str, &str, &str)]) -> tempfile::TempDir {
        let ws = tempfile::tempdir().unwrap();
        let mut root =
            String::from("[workspace]\n\n[patch.crates-io]\nserde = { version = \"1\" }\n");
        for dir in patched {
            root.push_str(&format!("\"{dir}\" = {{ path = \"third_party/{dir}\" }}\n"));
        }
        root.push_str("local = { path = \"crates/local\" }\n");
        std::fs::write(ws.path().join("Cargo.toml"), root).unwrap();
        std::fs::create_dir(ws.path().join(VENDOR_DIR)).unwrap();
        std::fs::write(ws.path().join(VENDOR_DIR).join("notes.md"), "").unwrap();
        for (dir, name, version) in present {
            let d = ws.path().join(VENDOR_DIR).join(dir);
            std::fs::create_dir(&d).unwrap();
            std::fs::write(
                d.join("Cargo.toml"),
                format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\n"),
            )
            .unwrap();
        }
        ws
    }

    #[test]
    fn a_vendored_vulnerable_crate_becomes_a_registry_package() {
        let ws = fixture(&["time-0.1.43"], &[("time-0.1.43", "time", "0.1.43")]);
        let crates = vendored(ws.path()).unwrap();
        assert_eq!(crates, [("time".into(), "0.1.43".into())]);
        let lock: toml::Value = lockfile(&crates).parse().unwrap();
        let pkg = &lock["package"][0];
        assert_eq!(pkg["name"].as_str(), Some("time"));
        assert_eq!(pkg["version"].as_str(), Some("0.1.43"));
        assert_eq!(pkg["source"].as_str(), Some(CRATES_IO));
        assert!(pkg.get("dependencies").is_none());
    }

    #[test]
    fn every_patched_crate_is_listed_and_others_are_not() {
        let ws = fixture(
            &["a", "b"],
            &[("a", "alpha", "1.2.3"), ("b", "beta", "0.4.0")],
        );
        let crates = vendored(ws.path()).unwrap();
        assert_eq!(
            crates,
            [
                ("alpha".into(), "1.2.3".into()),
                ("beta".into(), "0.4.0".into())
            ]
        );
    }

    #[test]
    fn a_vendored_crate_the_patch_table_drops_fails() {
        let ws = fixture(&["a"], &[("a", "alpha", "1.0.0"), ("b", "beta", "1.0.0")]);
        let err = format!("{:#}", vendored(ws.path()).unwrap_err());
        assert!(err.contains("third_party/b"), "{err}");
    }

    #[test]
    fn a_patch_entry_with_no_vendored_copy_fails() {
        let ws = fixture(&["a", "gone"], &[("a", "alpha", "1.0.0")]);
        assert!(vendored(ws.path()).is_err());
    }

    #[test]
    fn the_policy_reads_every_ignore_form() {
        let ignore = ignored(
            "[advisories]\n\
             ignore = [\"RUSTSEC-1\", { id = \"RUSTSEC-2\", reason = \"r\" }, { crate = \"x\" }]\n",
        )
        .unwrap();
        assert_eq!(ignore, ["RUSTSEC-1", "RUSTSEC-2"]);
    }

    #[test]
    fn an_unchecked_yank_fails_even_when_cargo_audit_exits_zero() {
        let report =
            format!("error: {YANK_UNKNOWN}: not found: No such crate in crates.io index: gix");
        assert!(verdict(true, report).is_err());
        assert!(verdict(true, "Scanning 6 crate dependencies".into()).is_ok());
        assert!(verdict(false, "ID: RUSTSEC-2020-0071".into()).is_err());
    }

    #[test]
    fn the_scan_denies_every_warning_and_applies_the_ignore_list() {
        let cmd = audit(Path::new("L"), &["RUSTSEC-1".into()], false);
        let args: Vec<_> = cmd.get_args().map(|a| a.to_string_lossy()).collect();
        assert_eq!(
            args,
            [
                "audit",
                "--deny",
                "warnings",
                "--file",
                "L",
                "--ignore",
                "RUSTSEC-1"
            ]
        );
        let offline = audit(Path::new("L"), &[], true);
        assert!(offline.get_args().any(|a| a == "--no-fetch"));
    }

    #[test]
    fn the_real_tree_vendors_what_the_patch_table_names() {
        let ws = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let crates = vendored(&ws).unwrap();
        assert!(crates.iter().any(|(n, _)| n == "gix"), "{crates:?}");
    }
}

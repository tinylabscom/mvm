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
//! configures, under a config file of its own so no user or runner
//! `audit.toml` can relax it. Any vulnerability, unmaintained, unsound,
//! notice or yanked finding on a vendored crate fails, matching `deny.toml`'s
//! `yanked = "deny"` and cargo-deny's default `unmaintained = "all"`. It
//! fetches the database and index like the `cargo-audit` job; with
//! `CARGO_NET_OFFLINE=true` it uses the local copies.
//!
//! It fails closed. The same scan carries two canaries, one only the
//! advisory database flags and one only the yank check flags, and the gate
//! fails unless both are reported, the package count is exact, the reported
//! settings are the controlled ones and cargo-audit printed no lookup
//! failure. It also fails when `third_party/` holds a crate the patch table
//! does not name, so a crate that stops being patched cannot silently leave
//! the scan.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;

const VENDOR_DIR: &str = "third_party";
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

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

/// Reported by the advisory database only.
const ADVISORY_CANARY: (&str, &str, &str) = ("time", "0.1.43", "RUSTSEC-2020-0071");
/// Yanked on crates.io and named by no RustSec advisory, so only the yank
/// check can report it.
const YANK_CANARY: (&str, &str) = ("serde", "1.0.95");

/// What cargo-audit 0.22 and 0.23 print when they could not consult the
/// crates.io index or the advisory database. Several still exit 0.
const LOOKUP_FAILURES: &[&str] = &[
    "couldn't update crates.io index",
    "couldn't open crates.io index",
    "couldn't check if the package is yanked",
    "couldn't fetch advisory database",
    "error loading advisory database",
];

/// cargo-audit reads `./.cargo/audit.toml` in preference to
/// `$CARGO_HOME/audit.toml`; written into the scan's working directory, this
/// replaces any user or runner config.
fn audit_toml(ignore: &[String], offline: bool) -> String {
    let ids: Vec<String> = ignore.iter().map(|id| format!("{id:?}")).collect();
    let fetch = !offline;
    format!(
        "[advisories]\nignore = [{}]\n\
         informational_warnings = [\"unmaintained\", \"unsound\", \"notice\"]\n\n\
         [database]\nfetch = {fetch}\nstale = false\n\n\
         [yanked]\nenabled = true\nupdate_index = {fetch}\n",
        ids.join(", ")
    )
}

/// The action that installs cargo-audit for CI, and so pins its version.
const ACTION: &str = ".github/actions/supply-chain-check/action.yml";

/// The `cargo-audit` binary on `PATH`, called directly rather than through
/// cargo so no cargo alias or config can stand in for it. It must be an
/// absolute path, neither it nor its directory world-writable, and its
/// version the one `ACTION` installs.
fn cargo_audit(workspace: &Path) -> Result<PathBuf> {
    let action = std::fs::read_to_string(workspace.join(ACTION))
        .with_context(|| format!("reading {ACTION}"))?;
    let pin = regex::Regex::new(r"package=cargo-audit; version=([0-9][0-9.]*)")
        .expect("static regex")
        .captures(&action)
        .map(|c| c[1].to_string())
        .with_context(|| format!("{ACTION} pins no cargo-audit version"))?;
    let install = format!("install it with `cargo install --locked --version ={pin} cargo-audit`");
    let bin = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join("cargo-audit"))
        .find(|p| p.is_file())
        .with_context(|| format!("cargo-audit is not on PATH; {install}"))?;
    if !bin.is_absolute() {
        bail!("refusing cargo-audit at relative path {}", bin.display());
    }
    for p in [bin.as_path(), bin.parent().unwrap_or(&bin)] {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(p)?.permissions().mode();
        if mode & 0o002 != 0 {
            bail!("refusing cargo-audit: {} is world-writable", p.display());
        }
    }
    let out = Command::new(&bin).arg("--version").env_clear().output()?;
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if version != format!("cargo-audit {pin}") {
        bail!(
            "{} reports `{version}`, not the pinned {pin}; {install}",
            bin.display()
        );
    }
    Ok(bin)
}

/// `bin audit` over `dir/Cargo.lock`, run in `dir` so `dir/.cargo/audit.toml`
/// is its config. The environment is cleared but for the variables that
/// locate the advisory database and index cache, so no `RUSTSEC_*`, proxy or
/// cargo override reaches it. `CARGO` is the absolute path of the running
/// cargo: cargo-audit runs `$CARGO -V` to find the index cache, and without
/// it would search `PATH`.
fn audit(bin: &Path, cargo: &Path, dir: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.args(["audit", "--json", "--file", "Cargo.lock"])
        .current_dir(dir)
        .env_clear()
        .env("CARGO", cargo);
    for key in ["HOME", "CARGO_HOME"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    cmd
}

/// The vendored crates that share a name and version with a canary, whose
/// findings the verdict would otherwise mistake for the canary's.
fn canary_collisions(crates: &[Crate]) -> Vec<String> {
    crates
        .iter()
        .filter(|(n, v)| {
            [(ADVISORY_CANARY.0, ADVISORY_CANARY.1), YANK_CANARY]
                .contains(&(n.as_str(), v.as_str()))
        })
        .map(|(n, v)| format!("{n} {v}"))
        .collect()
}

/// `(name, version, finding)` for every vulnerability and warning in a
/// cargo-audit JSON report.
fn findings(report: &serde_json::Value) -> Vec<(String, String, String)> {
    let s = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or_default().to_string();
    let vulns = report["vulnerabilities"]["list"]
        .as_array()
        .into_iter()
        .flatten();
    let warns = report["warnings"]
        .as_object()
        .into_iter()
        .flat_map(|w| w.values())
        .filter_map(serde_json::Value::as_array)
        .flatten();
    vulns
        .map(|v| (v, s(&v["advisory"], "id")))
        .chain(warns.map(|w| {
            let id = s(&w["advisory"], "id");
            (w, format!("{} {id}", s(w, "kind")).trim_end().to_string())
        }))
        .map(|(entry, what)| {
            (
                s(&entry["package"], "name"),
                s(&entry["package"], "version"),
                what,
            )
        })
        .collect()
}

/// The verdict on one scan of `crates` plus both canaries. Fails closed:
/// a lookup failure, a settings drift, a wrong package count or a canary
/// that was not reported all fail, as does any finding on a vendored crate.
fn verdict(
    stdout: &str,
    stderr: &str,
    crates: &[Crate],
    ignore: &[String],
) -> std::result::Result<(), String> {
    if let Some(f) = LOOKUP_FAILURES.iter().find(|f| stderr.contains(**f)) {
        return Err(format!(
            "cargo-audit reported `{f}`, so the scan is incomplete. Run `cargo audit` \
             once online to fetch the database and index.\n{stderr}"
        ));
    }
    let report: serde_json::Value = serde_json::from_str(stdout)
        .map_err(|e| format!("cargo-audit printed no JSON report ({e}):\n{stderr}"))?;
    let count = report["lockfile"]["dependency-count"].as_u64();
    if count != u64::try_from(crates.len() + 2).ok() {
        return Err(format!(
            "cargo-audit scanned {count:?} packages, expected {}",
            crates.len() + 2
        ));
    }
    let settings = &report["settings"];
    let informational = settings["informational_warnings"].to_string();
    if settings["ignore"] != serde_json::json!(ignore)
        || !informational.contains("\"unmaintained\"")
        || !informational.contains("\"unsound\"")
        || !settings["severity"].is_null()
        || settings["target_arch"] != serde_json::json!([])
        || settings["target_os"] != serde_json::json!([])
    {
        return Err(format!(
            "cargo-audit ran with settings other than the controlled config: {settings}"
        ));
    }
    let found = findings(&report);
    let has = |n: &str, v: &str, w: &str| {
        found
            .iter()
            .any(|f| (f.0.as_str(), f.1.as_str(), f.2.as_str()) == (n, v, w))
    };
    let (an, av, aid) = ADVISORY_CANARY;
    let (yn, yv) = YANK_CANARY;
    if !has(an, av, aid) || !has(yn, yv, "yanked") {
        return Err(format!(
            "cargo-audit did not report the canaries ({an} {av} {aid}, {yn} {yv} yanked); \
             the scan is not working, so its verdict on {VENDOR_DIR}/ means nothing"
        ));
    }
    // Only the one expected finding per canary is exempt.
    let bad: Vec<String> = found
        .iter()
        .filter(|(n, v, w)| {
            let f = (n.as_str(), v.as_str(), w.as_str());
            f != (an, av, aid) && f != (yn, yv, "yanked")
        })
        .map(|(n, v, w)| format!("{n} {v}: {w}"))
        .collect();
    if bad.is_empty() {
        Ok(())
    } else {
        Err(bad.join("\n"))
    }
}

/// Scan `crates` and both canaries in one cargo-audit run under the
/// controlled config.
fn scan(
    workspace: &Path,
    crates: &[Crate],
    ignore: &[String],
    offline: bool,
) -> Result<std::result::Result<(), String>> {
    use std::os::unix::fs::PermissionsExt;
    let bin = cargo_audit(workspace)?;
    let cargo = std::env::var_os("CARGO")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .context("CARGO is not an absolute path; run the gate with `cargo run -p xtask`")?;
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| workspace.join("target"), PathBuf::from);
    std::fs::create_dir_all(&target)?;
    // A fresh, randomly named 0700 directory: creation fails rather than reuse one.
    let dir = tempfile::Builder::new()
        .prefix("vendored-advisories-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(&target)
        .context("creating the scan directory")?;
    let mut all = crates.to_vec();
    all.push((ADVISORY_CANARY.0.into(), ADVISORY_CANARY.1.into()));
    all.push((YANK_CANARY.0.into(), YANK_CANARY.1.into()));
    std::fs::write(dir.path().join("Cargo.lock"), lockfile(&all))
        .context("writing the synthetic lockfile")?;
    std::fs::create_dir(dir.path().join(".cargo")).context("creating .cargo")?;
    std::fs::write(
        dir.path().join(".cargo/audit.toml"),
        audit_toml(ignore, offline),
    )
    .context("writing audit.toml")?;
    let out = audit(&bin, &cargo, dir.path())
        .output()
        .with_context(|| format!("running {}", bin.display()))?;
    Ok(verdict(
        &String::from_utf8_lossy(&out.stdout),
        &String::from_utf8_lossy(&out.stderr),
        crates,
        ignore,
    ))
}

pub(crate) fn run(workspace: &Path) -> Result<()> {
    let crates = vendored(workspace)?;
    let collisions = canary_collisions(&crates);
    if !collisions.is_empty() {
        bail!(
            "check-vendored-advisories: vendored {} share a name and version with a scan \
             canary, so their findings cannot be told apart; change the canary",
            collisions.join(", ")
        );
    }
    let deny = workspace.join("deny.toml");
    let ignore = ignored(
        &std::fs::read_to_string(&deny).with_context(|| format!("reading {}", deny.display()))?,
    )?;
    let offline = std::env::var("CARGO_NET_OFFLINE").is_ok_and(|v| v == "true");
    if let Err(report) = scan(workspace, &crates, &ignore, offline)? {
        bail!(
            "check-vendored-advisories: a vendored crate fails the advisory policy, or the \
             scan could not prove it ran. Fix or replace the copy under {VENDOR_DIR}/; do \
             not ignore it.\n{report}"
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

    /// A cargo-audit JSON report over `count` packages, the controlled
    /// settings with `ignore`, and `found` as `(name, version, id-or-yanked)`.
    fn report(count: usize, ignore: &[&str], found: &[(&str, &str, &str)]) -> String {
        let pkg = |n: &str, v: &str| serde_json::json!({ "name": n, "version": v });
        let vulns: Vec<_> = found
            .iter()
            .filter(|f| f.2 != "yanked")
            .map(|(n, v, id)| serde_json::json!({ "advisory": { "id": id }, "package": pkg(n, v) }))
            .collect();
        let yanked: Vec<_> = found
            .iter()
            .filter(|f| f.2 == "yanked")
            .map(|(n, v, _)| serde_json::json!({ "kind": "yanked", "advisory": null, "package": pkg(n, v) }))
            .collect();
        serde_json::json!({
            "lockfile": { "dependency-count": count },
            "settings": {
                "target_arch": [], "target_os": [], "severity": null, "ignore": ignore,
                "informational_warnings": ["unmaintained", "unsound", "notice"]
            },
            "vulnerabilities": { "list": vulns },
            "warnings": { "yanked": yanked },
        })
        .to_string()
    }

    const CANARIES: [(&str, &str, &str); 2] = [
        ("time", "0.1.43", "RUSTSEC-2020-0071"),
        ("serde", "1.0.95", "yanked"),
    ];

    fn one() -> Vec<Crate> {
        vec![("gix".into(), "0.87.1".into())]
    }

    #[test]
    fn a_clean_scan_with_both_canaries_reported_passes() {
        assert_eq!(verdict(&report(3, &[], &CANARIES), "", &one(), &[]), Ok(()));
    }

    #[test]
    fn every_lookup_failure_fails_even_with_a_clean_report() {
        // Copied from cargo-audit 0.23.0's source, not from LOOKUP_FAILURES.
        for f in [
            "warning: couldn't update crates.io index: timed out",
            "warning: couldn't open crates.io index: not found",
            "error: couldn't check if the package is yanked: not found",
            "error: couldn't fetch advisory database: offline",
            "error: error loading advisory database: I/O operation failed",
        ] {
            let stderr = f;
            let v = verdict(&report(3, &[], &CANARIES), stderr, &one(), &[]);
            assert!(v.is_err(), "{f}");
        }
    }

    #[test]
    fn a_missing_canary_fails() {
        for keep in CANARIES {
            let v = verdict(&report(3, &[], &[keep]), "", &one(), &[]);
            assert!(v.unwrap_err().contains("canaries"), "{keep:?}");
        }
    }

    #[test]
    fn an_unexpected_package_count_fails() {
        for n in [2, 4] {
            assert!(verdict(&report(n, &[], &CANARIES), "", &one(), &[]).is_err());
        }
    }

    #[test]
    fn a_finding_on_a_vendored_crate_fails_with_its_name_version_and_id() {
        let mut found = CANARIES.to_vec();
        found.push(("gix", "0.87.1", "RUSTSEC-2099-0001"));
        let err = verdict(&report(3, &[], &found), "", &one(), &[]).unwrap_err();
        assert_eq!(err, "gix 0.87.1: RUSTSEC-2099-0001");
        found.pop();
        found.push(("gix", "0.87.1", "yanked"));
        let err = verdict(&report(3, &[], &found), "", &one(), &[]).unwrap_err();
        assert_eq!(err, "gix 0.87.1: yanked");
    }

    #[test]
    fn a_vendored_crate_named_like_a_canary_fails() {
        let ws = fixture(
            &["t", "s", "g"],
            &[
                ("t", "time", "0.1.43"),
                ("s", "serde", "1.0.95"),
                ("g", "gix", "0.87.1"),
            ],
        );
        let crates = vendored(ws.path()).unwrap();
        assert_eq!(canary_collisions(&crates), ["serde 1.0.95", "time 0.1.43"]);
        assert!(canary_collisions(&one()).is_empty());
        let err = format!("{:#}", run(ws.path()).unwrap_err());
        assert!(err.contains("time 0.1.43"), "{err}");
    }

    #[test]
    fn an_extra_finding_on_a_canary_fails() {
        for extra in [
            ("time", "0.1.43", "yanked"),
            ("time", "0.1.43", "RUSTSEC-2099-0002"),
            ("serde", "1.0.95", "RUSTSEC-2099-0003"),
        ] {
            let mut found = CANARIES.to_vec();
            found.push(extra);
            let v = verdict(&report(3, &[], &found), "", &one(), &[]);
            assert!(v.is_err(), "{extra:?}");
        }
    }

    #[test]
    fn settings_that_differ_from_the_controlled_config_fail() {
        let extra_ignore = report(3, &["RUSTSEC-2020-0071"], &CANARIES);
        assert!(verdict(&extra_ignore, "", &one(), &[]).is_err());
        let no_unmaintained = report(3, &[], &CANARIES).replace("\"unmaintained\",", "");
        assert!(verdict(&no_unmaintained, "", &one(), &[]).is_err());
        assert!(verdict("not json", "", &one(), &[]).is_err());
    }

    #[test]
    fn the_controlled_config_enables_yanks_and_carries_the_ignore_list() {
        let online: toml::Value = audit_toml(&["RUSTSEC-1".into()], false).parse().unwrap();
        assert_eq!(online["yanked"]["enabled"].as_bool(), Some(true));
        assert_eq!(online["yanked"]["update_index"].as_bool(), Some(true));
        assert_eq!(online["database"]["fetch"].as_bool(), Some(true));
        assert_eq!(
            online["advisories"]["ignore"][0].as_str(),
            Some("RUSTSEC-1")
        );
        let offline: toml::Value = audit_toml(&[], true).parse().unwrap();
        assert_eq!(offline["yanked"]["enabled"].as_bool(), Some(true));
        assert_eq!(offline["yanked"]["update_index"].as_bool(), Some(false));
        assert_eq!(offline["database"]["fetch"].as_bool(), Some(false));
        let cmd = audit(
            Path::new("/bin/cargo-audit"),
            Path::new("/bin/cargo"),
            Path::new("D"),
        );
        assert_eq!(cmd.get_program(), "/bin/cargo-audit");
        assert_eq!(cmd.get_current_dir(), Some(Path::new("D")));
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args, ["audit", "--json", "--file", "Cargo.lock"]);
        assert!(
            cmd.get_envs()
                .all(|(k, _)| k == "HOME" || k == "CARGO_HOME" || k == "CARGO")
        );
        let cargo = cmd.get_envs().find(|(k, _)| *k == "CARGO");
        assert_eq!(
            cargo.and_then(|(_, v)| v),
            Some(Path::new("/bin/cargo").as_os_str())
        );
    }

    #[test]
    fn the_real_tree_vendors_what_the_patch_table_names() {
        let ws = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let crates = vendored(&ws).unwrap();
        assert!(crates.iter().any(|(n, _)| n == "gix"), "{crates:?}");
    }
}

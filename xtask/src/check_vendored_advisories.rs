//! `xtask check-vendored-advisories`
//!
//! `cargo audit` and `cargo deny` skip path dependencies, so the crates
//! patched in from `third_party/` are never looked up. This gate matches each
//! one against the local RustSec advisory database (the one the `cargo-audit`
//! job has just fetched) and asks the crates.io sparse index whether that
//! version is yanked. Every failure to decide fails the gate: a version the
//! matcher cannot read, an index lookup that errors, a database whose newest
//! advisory is older than [`MAX_DB_AGE_DAYS`], or a known advisory
//! ([`CANARY`]) that stops matching.

use crate::check_deny_ignore_expiry::Day;
use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

const VENDOR_DIR: &str = "third_party";
/// Must keep matching, or the database or the matcher has changed.
const CANARY: (&str, &str, &str) = ("time", "0.1.43", "RUSTSEC-2020-0071");
/// RustSec publishes several advisories a week, so a newest advisory older
/// than this means the database stopped updating.
const MAX_DB_AGE_DAYS: u64 = 30;

type Crate = (String, String);

fn str_at<'a>(table: &'a toml::Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .try_fold(table, |v, k| v.get(k))
        .and_then(toml::Value::as_str)
}

fn read_toml(path: &Path) -> Result<toml::Value> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    text.parse()
        .with_context(|| format!("parsing {}", path.display()))
}

/// Crate directories at any depth under `dir`, not descending into `patched` ones.
fn unlisted(dir: &Path, patched: &[PathBuf], out: &mut Vec<String>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        if !path.is_dir() || patched.contains(&path) {
            continue;
        }
        if path.join("Cargo.toml").is_file() {
            out.push(path.display().to_string());
        } else {
            unlisted(&path, patched, out)?;
        }
    }
    Ok(())
}

/// Name and version of every crate the root manifest patches in from
/// `third_party/`, or an error naming each vendored crate the table misses.
fn vendored(workspace: &Path) -> Result<Vec<Crate>> {
    let root = read_toml(&workspace.join("Cargo.toml"))?;
    let patched: Vec<PathBuf> = root
        .get("patch")
        .and_then(|p| p.get("crates-io"))
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(|t| t.values())
        .filter_map(|entry| entry.get("path").and_then(toml::Value::as_str))
        .filter(|path| Path::new(path).starts_with(VENDOR_DIR))
        .map(|path| workspace.join(path))
        .collect();
    let mut missed = Vec::new();
    unlisted(&workspace.join(VENDOR_DIR), &patched, &mut missed)?;
    if !missed.is_empty() {
        bail!(
            "check-vendored-advisories: {VENDOR_DIR}/ holds crates that no \
             [patch.crates-io] path entry names, so nothing scans them:\n  {}\n\
             Patch them in from the root Cargo.toml or delete the directory.",
            missed.join("\n  ")
        );
    }
    let mut crates = Vec::new();
    for dir in patched {
        let manifest = read_toml(&dir.join("Cargo.toml"))?;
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

/// The TOML front matter of a RustSec advisory file.
fn front_matter(path: &Path) -> Result<toml::Value> {
    let text = std::fs::read_to_string(path)?;
    text.split("```toml")
        .nth(1)
        .and_then(|s| s.split("```").next())
        .with_context(|| format!("{}: no TOML front matter", path.display()))?
        .parse()
        .with_context(|| format!("parsing {}", path.display()))
}

/// Ids of the advisories in `db` that cover `name` at `version`: every one
/// not withdrawn whose `patched` and `unaffected` requirements all miss it.
/// Informational ones (unmaintained, unsound) count, as `deny.toml` denies them.
fn advisories(db: &Path, name: &str, version: &semver::Version) -> Result<Vec<String>> {
    let Ok(entries) = std::fs::read_dir(db.join("crates").join(name)) else {
        return Ok(Vec::new());
    };
    let mut hits = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let doc = front_matter(&path)?;
        if doc
            .get("advisory")
            .and_then(|a| a.get("withdrawn"))
            .is_some()
        {
            continue;
        }
        let mut safe = false;
        for key in ["patched", "unaffected"] {
            let reqs = doc.get("versions").and_then(|v| v.get(key));
            for req in reqs.and_then(toml::Value::as_array).into_iter().flatten() {
                let req: semver::VersionReq = req
                    .as_str()
                    .context("non-string version requirement")?
                    .parse()
                    .with_context(|| format!("{}: unreadable requirement", path.display()))?;
                safe |= req.matches(version);
            }
        }
        if !safe {
            let id = str_at(&doc, &["advisory", "id"]);
            hits.push(
                id.with_context(|| format!("{}: no id", path.display()))?
                    .into(),
            );
        }
    }
    Ok(hits)
}

/// The newest advisory `date` in `db`. Not the git HEAD commit date: after a
/// clone that commit sits in a packfile, which cannot be read without a git
/// subprocess or a new dependency.
fn newest_advisory(db: &Path) -> Result<Day> {
    let date = regex::Regex::new(r#"(?m)^date = "(\d{4})-(\d{2})-(\d{2})""#).expect("static");
    let crates = db.join("crates");
    let mut newest = None;
    let dirs = std::fs::read_dir(&crates).with_context(|| {
        format!(
            "no advisory database at {}; run `cargo audit` once to fetch it",
            db.display()
        )
    })?;
    for krate in dirs {
        for file in std::fs::read_dir(krate?.path())? {
            let text = std::fs::read_to_string(file?.path())?;
            if let Some(c) = date.captures(&text) {
                let part = |i: usize| c[i].parse::<u32>().unwrap_or(0);
                newest = newest.max(Day::new(i64::from(part(1)), part(2), part(3)));
            }
        }
    }
    newest.with_context(|| format!("{} holds no dated advisory", crates.display()))
}

/// The sparse-index path of `name`, as crates.io lays it out.
fn index_path(name: &str) -> String {
    let n = name.to_lowercase();
    match n.len() {
        1 | 2 => format!("{}/{n}", n.len()),
        3 => format!("3/{}/{n}", &n[..1]),
        _ => format!("{}/{}/{n}", &n[..2], &n[2..4]),
    }
}

/// Whether the sparse-index `body` marks `version` yanked; an error if the
/// body is malformed or does not list that version.
fn yank_status(body: &str, version: &str) -> Result<bool> {
    for line in body.lines() {
        let entry: serde_json::Value =
            serde_json::from_str(line).context("the index returned a line that is not JSON")?;
        if entry["vers"] == version {
            return entry["yanked"]
                .as_bool()
                .context("the index entry has no boolean `yanked`");
        }
    }
    bail!("crates.io does not list version {version}")
}

/// One GET to the crates.io sparse index for `name`.
fn fetch_index(name: &str) -> Result<String> {
    let client = mvm_http::blocking::Client::builder()
        .user_agent("mvm-xtask")
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let url = format!("https://index.crates.io/{}", index_path(name));
    Ok(client.get(&url).send()?.error_for_status()?.text()?)
}

/// Every problem with `crates` against `db`. `cutoff` is the oldest
/// acceptable newest-advisory date.
fn findings(
    db: &Path,
    crates: &[Crate],
    ignore: &[String],
    cutoff: Day,
    index: impl Fn(&str) -> Result<String>,
) -> Result<Vec<String>> {
    let newest = newest_advisory(db)?;
    if newest < cutoff {
        bail!(
            "check-vendored-advisories: the newest advisory in {} is dated {}-{:02}-{:02}, \
             more than {MAX_DB_AGE_DAYS} days ago: the database stopped updating. Run \
             `cargo audit` to refresh it.",
            db.display(),
            newest.year,
            newest.month,
            newest.day
        );
    }
    let (cn, cv, cid) = CANARY;
    if !advisories(db, cn, &cv.parse()?)?.iter().any(|id| id == cid) {
        bail!(
            "check-vendored-advisories: {cid} no longer matches {cn} {cv} in {}: the \
             advisory was withdrawn or edited, or the database format changed. Check \
             the matcher, then pick a new CANARY.",
            db.display()
        );
    }
    let mut bad = Vec::new();
    for (name, version) in crates {
        let v: semver::Version = version
            .parse()
            .with_context(|| format!("{name}: `{version}` is not a version"))?;
        if !v.pre.is_empty() || !v.build.is_empty() {
            bad.push(format!(
                "{name} {version}: pre-release or build metadata, which this gate does not match"
            ));
            continue;
        }
        for id in advisories(db, name, &v)? {
            if !ignore.contains(&id) {
                bad.push(format!("{name} {version}: {id}"));
            }
        }
        match index(name).and_then(|body| yank_status(&body, version)) {
            Ok(true) => bad.push(format!("{name} {version}: yanked")),
            Ok(false) => {}
            Err(e) => bad.push(format!(
                "{name} {version}: yank status unknown ({e:#}); a crate not on crates.io \
                 cannot pass"
            )),
        }
    }
    Ok(bad)
}

pub(crate) fn run(workspace: &Path) -> Result<()> {
    let crates = vendored(workspace)?;
    let ignore = ignored(&std::fs::read_to_string(workspace.join("deny.toml"))?)?;
    let home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cargo")))
        .context("neither CARGO_HOME nor HOME is set")?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let cutoff = Day::from_unix_secs(now.as_secs().saturating_sub(MAX_DB_AGE_DAYS * 86_400));
    let bad = findings(
        &home.join("advisory-db"),
        &crates,
        &ignore,
        cutoff,
        fetch_index,
    )?;
    if !bad.is_empty() {
        bail!(
            "check-vendored-advisories: fix or replace the copy under {VENDOR_DIR}/; do not \
             ignore it:\n{}",
            bad.join("\n")
        );
    }
    eprintln!(
        "check-vendored-advisories: {} vendored crate(s) clean",
        crates.len()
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
        let mut root = String::from("[patch.crates-io]\nserde = { version = \"1\" }\n");
        for dir in patched {
            root.push_str(&format!("\"{dir}\" = {{ path = \"third_party/{dir}\" }}\n"));
        }
        std::fs::write(ws.path().join("Cargo.toml"), root).unwrap();
        std::fs::create_dir(ws.path().join(VENDOR_DIR)).unwrap();
        std::fs::write(ws.path().join(VENDOR_DIR).join("notes.md"), "").unwrap();
        for (dir, name, version) in present {
            let d = ws.path().join(VENDOR_DIR).join(dir);
            std::fs::create_dir_all(&d).unwrap();
            let manifest = format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\n");
            std::fs::write(d.join("Cargo.toml"), manifest).unwrap();
        }
        ws
    }

    #[test]
    fn every_patched_crate_is_listed_and_unlisted_ones_fail_at_any_depth() {
        let ws = fixture(
            &["a", "b"],
            &[("a", "alpha", "1.2.3"), ("b", "beta", "0.4.0")],
        );
        let expected: Vec<Crate> = vec![
            ("alpha".into(), "1.2.3".into()),
            ("beta".into(), "0.4.0".into()),
        ];
        assert_eq!(vendored(ws.path()).unwrap(), expected);
        let nested = fixture(&["a"], &[("a", "alpha", "1.0.0"), ("x/y", "deep", "1.0.0")]);
        let err = format!("{:#}", vendored(nested.path()).unwrap_err());
        assert!(err.contains("third_party/x/y"), "{err}");
        let inside = fixture(
            &["a"],
            &[("a", "alpha", "1.0.0"), ("a/fuzz", "fuzz", "0.0.0")],
        );
        assert!(vendored(inside.path()).is_ok());
        assert!(vendored(fixture(&["a", "gone"], &[("a", "alpha", "1.0.0")]).path()).is_err());
    }

    #[test]
    fn the_policy_reads_every_ignore_form() {
        let deny =
            "[advisories]\nignore = [\"RUSTSEC-1\", { id = \"RUSTSEC-2\" }, { crate = \"x\" }]\n";
        assert_eq!(ignored(deny).unwrap(), ["RUSTSEC-1", "RUSTSEC-2"]);
    }

    fn cutoff() -> Day {
        Day::new(2026, 11, 1).unwrap()
    }

    /// An advisory file in `db` for `krate`.
    fn advisory(db: &Path, krate: &str, id: &str, date: &str, extra: &str) {
        let dir = db.join("crates").join(krate);
        std::fs::create_dir_all(&dir).unwrap();
        let body = format!(
            "```toml\n[advisory]\nid = \"{id}\"\npackage = \"{krate}\"\ndate = \"{date}\"\n{extra}```\n\n# Title\n"
        );
        std::fs::write(dir.join(format!("{id}.md")), body).unwrap();
    }

    /// A database holding the canary as RustSec publishes it, dated recently.
    fn db() -> tempfile::TempDir {
        let db = tempfile::tempdir().unwrap();
        let canary =
            "[versions]\npatched = [\">= 0.2.23\"]\nunaffected = [\"= 0.2.0\", \"= 0.2.1\"]\n";
        advisory(db.path(), "time", "RUSTSEC-2020-0071", "2026-11-30", canary);
        db
    }

    fn listed(_: &str) -> Result<String> {
        Ok("{\"vers\":\"1.0.0\",\"yanked\":false}\n{\"vers\":\"0.87.1\",\"yanked\":false}".into())
    }

    fn one(name: &str, version: &str) -> Vec<Crate> {
        vec![(name.into(), version.into())]
    }

    #[test]
    fn an_affected_version_fails_with_its_advisory_id_and_others_pass() {
        let db = db();
        let versions = "[versions]\npatched = [\">= 0.88.0\"]\nunaffected = [\"< 0.80.0\"]\n";
        advisory(
            db.path(),
            "gix",
            "RUSTSEC-2099-0001",
            "2026-11-01",
            versions,
        );
        let found = findings(db.path(), &one("gix", "0.87.1"), &[], cutoff(), listed).unwrap();
        assert_eq!(found, ["gix 0.87.1: RUSTSEC-2099-0001"]);
        for clean in ["0.88.0", "0.79.0"] {
            let index = |_: &str| Ok(format!("{{\"vers\":\"{clean}\",\"yanked\":false}}"));
            let found = findings(db.path(), &one("gix", clean), &[], cutoff(), index).unwrap();
            assert!(found.is_empty(), "{clean}: {found:?}");
        }
        let ignore = ["RUSTSEC-2099-0001".to_string()];
        let found = findings(db.path(), &one("gix", "0.87.1"), &ignore, cutoff(), listed).unwrap();
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn a_withdrawn_advisory_is_skipped_and_an_unmaintained_one_counts() {
        let db = db();
        let withdrawn = "withdrawn = \"2026-11-02\"\n";
        advisory(
            db.path(),
            "gix",
            "RUSTSEC-2099-0002",
            "2026-11-01",
            withdrawn,
        );
        let unmaintained = "informational = \"unmaintained\"\n[versions]\npatched = []\n";
        advisory(
            db.path(),
            "alpha",
            "RUSTSEC-2099-0003",
            "2026-11-01",
            unmaintained,
        );
        let found = findings(db.path(), &one("gix", "0.87.1"), &[], cutoff(), listed).unwrap();
        assert!(found.is_empty(), "{found:?}");
        let found = findings(db.path(), &one("alpha", "1.0.0"), &[], cutoff(), listed).unwrap();
        assert_eq!(found, ["alpha 1.0.0: RUSTSEC-2099-0003"]);
    }

    #[test]
    fn a_yanked_version_fails_and_an_undecidable_lookup_fails_closed() {
        let db = db();
        let yanked = |_: &str| Ok("{\"vers\":\"1.0.0\",\"yanked\":true}".to_string());
        let found = findings(db.path(), &one("alpha", "1.0.0"), &[], cutoff(), yanked).unwrap();
        assert_eq!(found, ["alpha 1.0.0: yanked"]);
        let failing: [fn(&str) -> Result<String>; 4] = [
            |_| bail!("connection refused"),
            |_| Ok("<html>".into()),
            |_| Ok("{\"vers\":\"1.0.0\"}".into()),
            |_| Ok("{\"vers\":\"2.0.0\",\"yanked\":false}".into()),
        ];
        for index in failing {
            let found = findings(db.path(), &one("alpha", "1.0.0"), &[], cutoff(), index).unwrap();
            assert_eq!(found.len(), 1, "{found:?}");
            assert!(found[0].contains("yank status unknown"), "{found:?}");
        }
    }

    #[test]
    fn a_pre_release_or_build_metadata_version_is_refused() {
        let db = db();
        for version in ["1.0.0-rc.1", "1.0.0+local"] {
            let found = findings(db.path(), &one("alpha", version), &[], cutoff(), listed).unwrap();
            assert_eq!(found.len(), 1, "{found:?}");
            assert!(
                found[0].contains("pre-release or build metadata"),
                "{found:?}"
            );
        }
    }

    #[test]
    fn a_stale_database_or_a_canary_that_stops_matching_is_refused() {
        let stale = tempfile::tempdir().unwrap();
        advisory(stale.path(), "time", "RUSTSEC-2020-0071", "2026-10-31", "");
        let err = findings(stale.path(), &[], &[], cutoff(), listed).unwrap_err();
        assert!(format!("{err:#}").contains("stopped updating"), "{err:#}");
        let earlier = Day::new(2026, 10, 31).unwrap();
        assert!(findings(stale.path(), &[], &[], earlier, listed).is_ok());

        let no_canary = tempfile::tempdir().unwrap();
        advisory(
            no_canary.path(),
            "other",
            "RUSTSEC-2099-0004",
            "2026-11-30",
            "",
        );
        let err = findings(no_canary.path(), &[], &[], cutoff(), listed).unwrap_err();
        assert!(format!("{err:#}").contains("pick a new CANARY"), "{err:#}");
        let patched = tempfile::tempdir().unwrap();
        let fixed = "[versions]\npatched = [\">= 0.1.0\"]\n";
        advisory(
            patched.path(),
            "time",
            "RUSTSEC-2020-0071",
            "2026-11-30",
            fixed,
        );
        assert!(findings(patched.path(), &[], &[], cutoff(), listed).is_err());
        assert!(
            findings(db().path(), &[], &[], cutoff(), listed)
                .unwrap()
                .is_empty()
        );
        assert!(findings(Path::new("/nonexistent"), &[], &[], cutoff(), listed).is_err());
    }

    #[test]
    fn index_paths_follow_the_crates_io_layout() {
        assert_eq!(index_path("a"), "1/a");
        assert_eq!(index_path("io"), "2/io");
        assert_eq!(index_path("gix"), "3/g/gix");
        assert_eq!(index_path("Serde"), "se/rd/serde");
    }

    #[test]
    fn the_real_tree_vendors_what_the_patch_table_names() {
        let ws = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let crates = vendored(&ws).unwrap();
        assert!(crates.iter().any(|(n, _)| n == "gix"), "{crates:?}");
    }
}

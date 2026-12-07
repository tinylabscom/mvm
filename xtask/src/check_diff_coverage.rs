//! `xtask check-diff-coverage --base <rev> --lcov <file> [--lcov <file> ...] [--report]`
//!
//! A ratchet on test coverage: every production line a change adds or
//! modifies must be executed by the tests, or be excused with a reason in
//! `xtask/data/diff-coverage-excuses.toml`. The change is merge-base(base,
//! HEAD) against the working tree, untracked Rust files included.
//!
//! Production means outside `tests/`, `benches/`, `examples/` and `fuzz*`
//! directories, outside `xtask` and `mvm-conformance`, and outside items only
//! a test build compiles: `#[test]` functions, items under `cfg(test)` or
//! the `test-support` feature, and module files declared under
//! them. syn parses the file and decides; it cannot report lines here, because
//! `span-locations` would compile a second syn for the workspace, so the
//! shared lexer finds each item syn names, in source order.
//!
//! Several lcov files (one per platform, say) are merged: a line is executed
//! if any of them hit it. A changed line with a zero-hit `DA` record is a
//! finding; one with no record is not executable. A changed file with
//! function bodies that no lcov mentions is UNMEASURED, a finding too: it was
//! compiled out of every measured build. An unreadable or empty lcov, an lcov
//! none of whose paths map into this workspace, an unknown base and an
//! unparsable source are errors even under `--report`, which otherwise prints
//! the findings and exits 0.

use crate::rust_source::{blank_comments_and_strings, item_end};
use anyhow::{Context, Result, bail};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use syn::punctuated::Punctuated;
use syn::{Attribute, Expr, ImplItem, Item, Lit, Meta, Token, TraitItem};

const EXCUSES: &str = "xtask/data/diff-coverage-excuses.toml";

pub(crate) fn run(workspace: &Path, args: &[String]) -> Result<()> {
    let args = parse_args(args)?;
    let findings = check(workspace, &args.base, &args.lcovs)?;
    for finding in &findings {
        println!("{finding}");
    }
    if findings.is_empty() {
        eprintln!("check-diff-coverage: every changed production line is executed or excused");
    } else if args.report {
        eprintln!(
            "check-diff-coverage: {} finding(s), report only",
            findings.len()
        );
    } else {
        bail!("check-diff-coverage: {} finding(s)", findings.len());
    }
    Ok(())
}

struct Args {
    base: String,
    lcovs: Vec<PathBuf>,
    report: bool,
}

fn parse_args(args: &[String]) -> Result<Args> {
    let mut base = None;
    let mut lcovs = Vec::new();
    let mut report = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--base" => base = iter.next().cloned(),
            "--lcov" => lcovs.extend(iter.next().map(PathBuf::from)),
            "--report" => report = true,
            other => bail!("check-diff-coverage: unknown argument {other:?}"),
        }
    }
    let usage =
        "usage: check-diff-coverage --base <rev> --lcov <file> [--lcov <file> ...] [--report]";
    let Some(base) = base else { bail!("{usage}") };
    if lcovs.is_empty() {
        bail!("{usage}");
    }
    Ok(Args {
        base,
        lcovs,
        report,
    })
}

/// Every finding, one line per uncovered range or stale excuse.
fn check(workspace: &Path, base: &str, lcovs: &[PathBuf]) -> Result<Vec<String>> {
    let coverage = read_lcovs(workspace, lcovs)?;
    let merge_base = git(workspace, &["merge-base", base, "HEAD"])
        .with_context(|| format!("unknown base {base:?}"))?;
    let merge_base = merge_base.trim();
    let mut modules: HashMap<PathBuf, HashMap<PathBuf, bool>> = HashMap::new();
    let mut findings = Vec::new();
    for (file, lines) in changed_lines(workspace, merge_base)? {
        if !is_production_path(&file) {
            continue;
        }
        let path = workspace.join(&file);
        let crate_dir = crate_dir(workspace, &path);
        if !modules.contains_key(&crate_dir) {
            modules.insert(crate_dir.clone(), module_files(&crate_dir)?);
        }
        if modules[&crate_dir].get(&path) == Some(&true) {
            continue;
        }
        let source = std::fs::read_to_string(&path).with_context(|| format!("reading {file}"))?;
        let outline = outline(&source).with_context(|| format!("parsing {file}"))?;
        findings.extend(judge(&file, &lines, &outline, coverage.get(&file)));
    }
    apply_excuses(workspace, merge_base, findings)
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Uncovered,
    Unmeasured,
}

struct Finding {
    file: String,
    first: usize,
    last: usize,
    item: String,
    kind: Kind,
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lines = if self.first == self.last {
            self.first.to_string()
        } else {
            format!("{}-{}", self.first, self.last)
        };
        let item = &self.item;
        let what = match self.kind {
            Kind::Uncovered => "never executed: add a test that runs it",
            Kind::Unmeasured => {
                "UNMEASURED, file absent from every lcov (cfg'd out or feature-gated): \
                 add an lcov from a platform or feature set that compiles it"
            }
        };
        write!(
            f,
            "{}:{lines} in `{item}`: {what}, or excuse `{item}` in {EXCUSES}",
            self.file
        )
    }
}

/// The findings in one file's changed lines. `da` is the merged hit count
/// per line, `None` when no lcov mentions the file.
fn judge(
    file: &str,
    lines: &BTreeSet<usize>,
    outline: &Outline,
    da: Option<&BTreeMap<usize, u64>>,
) -> Vec<Finding> {
    if outline.test_file {
        return Vec::new();
    }
    let mut findings: Vec<Finding> = Vec::new();
    let mut open = false;
    for &line in lines {
        let blank = outline.blank_lines.contains(&line);
        let innermost = outline.innermost(line);
        if blank || innermost.is_some_and(|i| i.test) {
            continue;
        }
        let in_fn = || {
            outline
                .items
                .iter()
                .any(|i| i.is_fn && (i.first..=i.last).contains(&line))
        };
        let kind = match da.map(|da| da.get(&line)) {
            None if in_fn() => Kind::Unmeasured,
            None => continue,
            Some(Some(0)) => Kind::Uncovered,
            Some(Some(_)) => {
                open = false;
                continue;
            }
            Some(None) => continue,
        };
        let item = innermost.map_or("(file scope)", |i| i.label.as_str());
        match findings.last_mut() {
            Some(last) if open && last.kind == kind && last.item == item => last.last = line,
            _ => findings.push(Finding {
                file: file.to_owned(),
                first: line,
                last: line,
                item: item.to_owned(),
                kind,
            }),
        }
        open = true;
    }
    findings
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExcuseFile {
    #[serde(default)]
    excuse: Vec<Excuse>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Excuse {
    file: String,
    item: String,
    reason: String,
}

fn parse_excuses(text: &str) -> Result<Vec<Excuse>> {
    let excuses = toml::from_str::<ExcuseFile>(text)?.excuse;
    for e in &excuses {
        if [&e.file, &e.item, &e.reason]
            .iter()
            .any(|v| v.trim().is_empty())
        {
            bail!(
                "an excuse needs a non-empty file, item and reason: {:?} {:?}",
                e.file,
                e.item
            );
        }
    }
    Ok(excuses)
}

/// Drop excused findings, and add one for each excuse this change added that
/// excuses nothing. Excuses already on the base are not re-judged.
fn apply_excuses(
    workspace: &Path,
    merge_base: &str,
    findings: Vec<Finding>,
) -> Result<Vec<String>> {
    let path = workspace.join(EXCUSES);
    let current = if path.exists() {
        std::fs::read_to_string(&path).with_context(|| format!("reading {EXCUSES}"))?
    } else {
        String::new()
    };
    let current = parse_excuses(&current).with_context(|| format!("parsing {EXCUSES}"))?;
    // A base without the file has no excuses.
    let base = git(workspace, &["show", &format!("{merge_base}:{EXCUSES}")]).unwrap_or_default();
    let base = parse_excuses(&base).with_context(|| format!("parsing {EXCUSES} at the base"))?;
    let excuses = |f: &Finding, e: &Excuse| {
        e.file == f.file && (f.item == e.item || f.item.starts_with(&format!("{}::", e.item)))
    };
    let mut out: Vec<String> = findings
        .iter()
        .filter(|f| !current.iter().any(|e| excuses(f, e)))
        .map(ToString::to_string)
        .collect();
    for e in &current {
        let added = !base.iter().any(|b| b.file == e.file && b.item == e.item);
        if added && !findings.iter().any(|f| excuses(f, e)) {
            out.push(format!(
                "{EXCUSES}: the excuse for {} `{}` added by this change excuses nothing: remove it",
                e.file, e.item
            ));
        }
    }
    Ok(out)
}

fn git(workspace: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(args)
        .output()
        .context("spawn git")?;
    if !out.status.success() {
        bail!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    String::from_utf8(out.stdout).context("git output is not UTF-8")
}

/// Added or modified lines per Rust file, working tree against `merge_base`.
fn changed_lines(workspace: &Path, merge_base: &str) -> Result<BTreeMap<String, BTreeSet<usize>>> {
    let diff = git(
        workspace,
        &[
            "-c",
            "core.quotePath=false",
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--find-renames",
            "-U0",
            merge_base,
            "--",
            "*.rs",
        ],
    )?;
    let mut changed = parse_diff(&diff);
    let untracked = git(
        workspace,
        &[
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
            "*.rs",
        ],
    )?;
    for file in untracked.split('\0').filter(|f| !f.is_empty()) {
        let text = std::fs::read_to_string(workspace.join(file))
            .with_context(|| format!("reading {file}"))?;
        changed.insert(file.to_owned(), (1..=text.lines().count()).collect());
    }
    Ok(changed)
}

fn parse_diff(diff: &str) -> BTreeMap<String, BTreeSet<usize>> {
    let mut changed: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut file = None;
    let mut previous = "";
    for line in diff.lines() {
        if previous.starts_with("--- ")
            && let Some(target) = line.strip_prefix("+++ ")
        {
            // `+++ /dev/null` is a deletion: nothing to judge.
            file = target.strip_prefix("b/").map(str::to_owned);
        } else if line.starts_with("@@ ")
            && let Some(file) = &file
            && let Some(added) = line
                .split_whitespace()
                .nth(2)
                .and_then(|t| t.strip_prefix('+'))
        {
            let (start, count) = added.split_once(',').unwrap_or((added, "1"));
            if let (Ok(start), Ok(count)) = (start.parse::<usize>(), count.parse::<usize>()) {
                changed
                    .entry(file.clone())
                    .or_default()
                    .extend(start..start + count);
            }
        }
        previous = line;
    }
    changed.retain(|_, lines| !lines.is_empty());
    changed
}

fn is_production_path(rel: &str) -> bool {
    let dirs: Vec<&str> = rel.split('/').rev().skip(1).collect();
    !(rel.starts_with("xtask/") || rel.starts_with("crates/mvm-conformance/"))
        && !dirs
            .iter()
            .any(|d| matches!(*d, "tests" | "benches" | "examples") || d.starts_with("fuzz"))
}

/// Merged hits per line per workspace-relative path.
fn read_lcovs(
    workspace: &Path,
    paths: &[PathBuf],
) -> Result<HashMap<String, BTreeMap<usize, u64>>> {
    let mut merged: HashMap<String, BTreeMap<usize, u64>> = HashMap::new();
    for path in paths {
        let shown = path.display();
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading lcov {shown}"))?;
        let records = parse_lcov(&text).with_context(|| format!("parsing lcov {shown}"))?;
        if records.is_empty() {
            bail!("lcov {shown} has no SF records");
        }
        let Some(prefix) = checkout_prefix(workspace, records.iter().map(|(sf, _)| sf.as_str()))
        else {
            bail!(
                "no SF path in lcov {shown} maps to a file in {}",
                workspace.display()
            );
        };
        for (sf, da) in records {
            let Some(rel) = sf.strip_prefix(&prefix) else {
                continue;
            };
            if !workspace.join(rel).is_file() {
                continue;
            }
            let lines = merged.entry(rel.to_owned()).or_default();
            for (line, hits) in da {
                let entry = lines.entry(line).or_default();
                *entry = (*entry).max(hits);
            }
        }
    }
    Ok(merged)
}

fn parse_lcov(text: &str) -> Result<Vec<(String, BTreeMap<usize, u64>)>> {
    let mut records: Vec<(String, BTreeMap<usize, u64>)> = Vec::new();
    let mut open = false;
    for line in text.lines().map(str::trim) {
        if let Some(sf) = line.strip_prefix("SF:") {
            records.push((sf.to_owned(), BTreeMap::new()));
            open = true;
        } else if let Some(da) = line.strip_prefix("DA:") {
            let mut fields = da.split(',');
            let parsed = fields
                .next()
                .and_then(|l| l.parse().ok())
                .zip(fields.next().and_then(|h| h.parse().ok()));
            let (Some((line_no, hits)), true, Some(record)) = (parsed, open, records.last_mut())
            else {
                bail!("bad DA record {line:?}");
            };
            let entry = record.1.entry(line_no).or_default();
            *entry = (*entry).max(hits);
        } else if line == "end_of_record" {
            open = false;
        }
    }
    Ok(records)
}

/// The directory the lcov's checkout lived in, `/`-terminated: the prefix
/// that, stripped from the most SF paths, leaves a file of this workspace.
fn checkout_prefix<'a>(workspace: &Path, sfs: impl Iterator<Item = &'a str>) -> Option<String> {
    let mut votes: HashMap<String, usize> = HashMap::new();
    for sf in sfs {
        let parts: Vec<&str> = sf.split('/').collect();
        if let Some(i) = (0..parts.len())
            .find(|&i| !parts[i].is_empty() && workspace.join(parts[i..].join("/")).is_file())
        {
            let prefix = parts[..i]
                .iter()
                .map(|p| format!("{p}/"))
                .collect::<String>();
            *votes.entry(prefix).or_default() += 1;
        }
    }
    votes
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then(a.0.len().cmp(&b.0.len())))
        .map(|(p, _)| p)
}

/// The nearest directory at or above `path` holding a `Cargo.toml`.
fn crate_dir(workspace: &Path, path: &Path) -> PathBuf {
    path.ancestors()
        .skip(1)
        .take_while(|dir| dir.starts_with(workspace))
        .find(|dir| dir.join("Cargo.toml").is_file())
        .unwrap_or(workspace)
        .to_path_buf()
}

/// Every module file reachable from the crate's roots, and whether only a
/// test build compiles it. A file reached both ways is production.
fn module_files(crate_dir: &Path) -> Result<HashMap<PathBuf, bool>> {
    let src = crate_dir.join("src");
    let mut stack: Vec<(PathBuf, bool, bool)> = Vec::new();
    for root in [
        src.join("lib.rs"),
        src.join("main.rs"),
        crate_dir.join("build.rs"),
    ] {
        stack.push((root, false, true));
    }
    if let Ok(bins) = std::fs::read_dir(src.join("bin")) {
        for bin in bins.flatten().map(|e| e.path()) {
            let root = if bin.is_dir() {
                bin.join("main.rs")
            } else {
                bin
            };
            stack.push((root, false, true));
        }
    }
    let mut files = HashMap::new();
    while let Some((file, test, mod_rs)) = stack.pop() {
        if !file.is_file() || files.get(&file).is_some_and(|&seen| seen <= test) {
            continue;
        }
        let source = std::fs::read_to_string(&file)
            .with_context(|| format!("reading {}", file.display()))?;
        let parsed =
            syn::parse_file(&source).with_context(|| format!("parsing {}", file.display()))?;
        let test = test || is_test(&parsed.attrs);
        files.insert(file.clone(), test);
        let dir = file.parent().unwrap_or(crate_dir).to_path_buf();
        let mod_dir = if mod_rs {
            dir.clone()
        } else {
            dir.join(file.file_stem().unwrap_or_default())
        };
        declared(&parsed.items, (&dir, &mod_dir), false, test, &mut stack);
    }
    Ok(files)
}

/// Push the files of the out-of-line modules `items` declare. `dirs` is the
/// declaring file's directory and the directory its children live in.
fn declared(
    items: &[Item],
    dirs: (&Path, &Path),
    inline: bool,
    test: bool,
    stack: &mut Vec<(PathBuf, bool, bool)>,
) {
    let (file_dir, mod_dir) = dirs;
    for item in items {
        let Item::Mod(module) = item else { continue };
        let test = test || is_test(&module.attrs);
        let name = module.ident.to_string();
        if let Some((_, inner)) = &module.content {
            declared(inner, (file_dir, &mod_dir.join(&name)), true, test, stack);
            continue;
        }
        let path_attr = module
            .attrs
            .iter()
            .find(|a| a.path().is_ident("path"))
            .and_then(|a| match &a.meta {
                Meta::NameValue(nv) => match &nv.value {
                    Expr::Lit(lit) => match &lit.lit {
                        Lit::Str(s) => Some(s.value()),
                        _ => None,
                    },
                    _ => None,
                },
                _ => None,
            });
        let (file, mod_rs) = match path_attr {
            Some(p) if inline => (mod_dir.join(p), true),
            Some(p) => (file_dir.join(p), true),
            None if mod_dir.join(format!("{name}.rs")).is_file() => {
                (mod_dir.join(format!("{name}.rs")), false)
            }
            None => (mod_dir.join(&name).join("mod.rs"), true),
        };
        stack.push((normalize(&file), test, mod_rs));
    }
}

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// `#[test]` (or any `…::test`), or a `cfg` only a test or `test-support`
/// build satisfies.
fn is_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if attr.path().is_ident("cfg") {
            attr.parse_args::<Meta>().is_ok_and(|m| test_cfg(&m))
        } else {
            attr.path()
                .segments
                .last()
                .is_some_and(|s| s.ident == "test")
        }
    })
}

fn test_cfg(meta: &Meta) -> bool {
    match meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::NameValue(nv) => {
            nv.path.is_ident("feature")
                && matches!(&nv.value, Expr::Lit(lit) if matches!(&lit.lit, Lit::Str(s) if s.value() == "test-support"))
        }
        Meta::List(list) => {
            let Ok(args) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            else {
                return false;
            };
            if list.path.is_ident("all") {
                args.iter().any(test_cfg)
            } else if list.path.is_ident("any") {
                !args.is_empty() && args.iter().all(test_cfg)
            } else {
                false
            }
        }
    }
}

/// One item's lines, its path label and whether it is test-only.
struct ItemLines {
    first: usize,
    last: usize,
    label: String,
    test: bool,
    is_fn: bool,
}

struct Outline {
    test_file: bool,
    items: Vec<ItemLines>,
    /// Lines with nothing but comments and whitespace.
    blank_lines: BTreeSet<usize>,
}

impl Outline {
    fn innermost(&self, line: usize) -> Option<&ItemLines> {
        self.items
            .iter()
            .filter(|i| (i.first..=i.last).contains(&line))
            .min_by_key(|i| i.last - i.first)
    }
}

fn outline(source: &str) -> Result<Outline> {
    let file = syn::parse_file(source)?;
    let blanked = blank_comments_and_strings(source);
    let blank_lines = blanked
        .lines()
        .enumerate()
        .filter(|(_, l)| l.trim().is_empty())
        .map(|(i, _)| i + 1)
        .collect();
    let mut locator = Locator {
        text: &blanked,
        newlines: blanked.match_indices('\n').map(|(i, _)| i).collect(),
        items: Vec::new(),
    };
    let views = file
        .items
        .iter()
        .map(View::item)
        .collect::<Result<Vec<_>>>()?;
    locator.walk(views, (0, blanked.len()), "", false)?;
    Ok(Outline {
        test_file: is_test(&file.attrs),
        items: locator.items,
        blank_lines,
    })
}

/// What the locator needs of an `Item`, `ImplItem` or `TraitItem`.
struct View<'a> {
    attrs: &'a [Attribute],
    needle: String,
    label: Option<String>,
    is_fn: bool,
    kids: Vec<View<'a>>,
}

fn word(keyword: &str, ident: &impl ToString) -> String {
    format!(r"\b{keyword}\s+{}\b", regex::escape(&ident.to_string()))
}

fn invocation(mac: &syn::Macro) -> String {
    let name = mac
        .path
        .segments
        .last()
        .map(|s| s.ident.to_string())
        .unwrap_or_default();
    format!(r"\b{}\s*!", regex::escape(&name))
}

impl<'a> View<'a> {
    fn new(attrs: &'a [Attribute], needle: String, label: Option<String>) -> Self {
        View {
            attrs,
            needle,
            label,
            is_fn: false,
            kids: Vec::new(),
        }
    }

    fn item(item: &'a Item) -> Result<Self> {
        let named = |kw: &str, ident: &syn::Ident| (word(kw, ident), Some(ident.to_string()));
        let (attrs, (needle, label)) = match item {
            Item::Const(i) => (&i.attrs, named("const", &i.ident)),
            Item::Enum(i) => (&i.attrs, named("enum", &i.ident)),
            Item::ExternCrate(i) => (&i.attrs, (r"\bextern\s+crate\b".into(), None)),
            Item::Fn(i) => {
                let (needle, label) = named("fn", &i.sig.ident);
                return Ok(View {
                    is_fn: true,
                    ..View::new(&i.attrs, needle, label)
                });
            }
            Item::ForeignMod(i) => (&i.attrs, (r"\bextern\b".into(), None)),
            Item::Impl(i) => {
                let kids = i.items.iter().map(View::impl_item).collect::<Result<_>>()?;
                let label = Some(type_name(&i.self_ty));
                return Ok(View {
                    kids,
                    ..View::new(&i.attrs, r"\bimpl\b".into(), label)
                });
            }
            Item::Macro(i) => match &i.ident {
                Some(name) => (
                    &i.attrs,
                    (word(r"macro_rules\s*!", name), Some(format!("{name}!"))),
                ),
                None => (&i.attrs, (invocation(&i.mac), None)),
            },
            Item::Mod(i) => {
                let (needle, label) = named("mod", &i.ident);
                let kids = match &i.content {
                    Some((_, items)) => items.iter().map(View::item).collect::<Result<_>>()?,
                    None => Vec::new(),
                };
                return Ok(View {
                    kids,
                    ..View::new(&i.attrs, needle, label)
                });
            }
            Item::Static(i) => (&i.attrs, named(r"static(?:\s+mut)?", &i.ident)),
            Item::Struct(i) => (&i.attrs, named("struct", &i.ident)),
            Item::Trait(i) => {
                let (needle, label) = named("trait", &i.ident);
                let kids = i
                    .items
                    .iter()
                    .map(View::trait_item)
                    .collect::<Result<_>>()?;
                return Ok(View {
                    kids,
                    ..View::new(&i.attrs, needle, label)
                });
            }
            Item::TraitAlias(i) => (&i.attrs, named("trait", &i.ident)),
            Item::Type(i) => (&i.attrs, named("type", &i.ident)),
            Item::Union(i) => (&i.attrs, named("union", &i.ident)),
            Item::Use(i) => (&i.attrs, (r"\buse\b".into(), None)),
            other => bail!("unsupported item: {}", quote::quote!(#other)),
        };
        Ok(View::new(attrs, needle, label))
    }

    fn impl_item(item: &'a ImplItem) -> Result<Self> {
        Ok(match item {
            ImplItem::Const(i) => {
                View::new(&i.attrs, word("const", &i.ident), Some(i.ident.to_string()))
            }
            ImplItem::Fn(i) => View {
                is_fn: true,
                ..View::new(
                    &i.attrs,
                    word("fn", &i.sig.ident),
                    Some(i.sig.ident.to_string()),
                )
            },
            ImplItem::Type(i) => {
                View::new(&i.attrs, word("type", &i.ident), Some(i.ident.to_string()))
            }
            ImplItem::Macro(i) => View::new(&i.attrs, invocation(&i.mac), None),
            other => bail!("unsupported impl item: {}", quote::quote!(#other)),
        })
    }

    fn trait_item(item: &'a TraitItem) -> Result<Self> {
        Ok(match item {
            TraitItem::Const(i) => {
                View::new(&i.attrs, word("const", &i.ident), Some(i.ident.to_string()))
            }
            TraitItem::Fn(i) => View {
                is_fn: i.default.is_some(),
                ..View::new(
                    &i.attrs,
                    word("fn", &i.sig.ident),
                    Some(i.sig.ident.to_string()),
                )
            },
            TraitItem::Type(i) => {
                View::new(&i.attrs, word("type", &i.ident), Some(i.ident.to_string()))
            }
            TraitItem::Macro(i) => View::new(&i.attrs, invocation(&i.mac), None),
            other => bail!("unsupported trait item: {}", quote::quote!(#other)),
        })
    }
}

fn type_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(p) => p
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default(),
        syn::Type::Reference(r) => type_name(&r.elem),
        other => quote::quote!(#other).to_string().replace(' ', ""),
    }
}

/// Finds syn's items in blanked text, each after the previous sibling.
struct Locator<'t> {
    text: &'t str,
    newlines: Vec<usize>,
    items: Vec<ItemLines>,
}

impl Locator<'_> {
    fn line(&self, offset: usize) -> usize {
        self.newlines.partition_point(|&n| n < offset) + 1
    }

    fn walk(
        &mut self,
        views: Vec<View<'_>>,
        range: (usize, usize),
        prefix: &str,
        test: bool,
    ) -> Result<()> {
        let (mut from, to) = range;
        let bytes = self.text.as_bytes();
        for view in views {
            let start = from + self.text[from..to].len() - self.text[from..to].trim_start().len();
            let needle = Regex::new(&view.needle).context("item needle")?;
            let label = match (&view.label, prefix) {
                (Some(name), "") => name.clone(),
                (Some(name), _) => format!("{prefix}::{name}"),
                (None, _) => prefix.to_owned(),
            };
            let Some(found) = needle.find_at(&self.text[..to], from) else {
                bail!("cannot find item `{label}` ({}) in the source", view.needle);
            };
            let end = item_end(&bytes[..to], found.start());
            let test = test || is_test(view.attrs);
            if !view.kids.is_empty() {
                let mut depth = 0usize;
                let open = (found.start()..end).find(|&i| {
                    match bytes[i] {
                        b'(' | b'[' => depth += 1,
                        b')' | b']' => depth = depth.saturating_sub(1),
                        _ => {}
                    }
                    bytes[i] == b'{' && depth == 0
                });
                let Some(open) = open else {
                    bail!("item `{label}` has no body")
                };
                self.walk(view.kids, (open + 1, end.saturating_sub(1)), &label, test)?;
            }
            self.items.push(ItemLines {
                first: self.line(start),
                last: self.line(end.saturating_sub(1)),
                label: if label.is_empty() {
                    "(file scope)".into()
                } else {
                    label
                },
                test,
                is_fn: view.is_fn,
            });
            from = end;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIB: &str = "\
pub fn covered() -> u32 {
    1
}
";

    /// A throwaway git repository with one committed crate.
    struct Repo {
        dir: tempfile::TempDir,
        lcov_dir: tempfile::TempDir,
    }

    impl Repo {
        fn new(files: &[(&str, &str)]) -> Repo {
            let repo = Repo {
                dir: tempfile::tempdir().unwrap(),
                lcov_dir: tempfile::tempdir().unwrap(),
            };
            repo.write("Cargo.toml", "[package]\nname = \"fixture\"\n");
            for (path, text) in files {
                repo.write(path, text);
            }
            repo.git(&["init", "-q"]);
            repo.git(&["add", "-A"]);
            repo.git(&["commit", "-q", "-m", "base"]);
            repo
        }

        fn root(&self) -> &Path {
            self.dir.path()
        }

        fn git(&self, args: &[&str]) {
            let status = Command::new("git")
                .arg("-C")
                .arg(self.root())
                .args([
                    "-c",
                    "user.name=fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                ])
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?}");
        }

        fn write(&self, path: &str, text: &str) {
            let path = self.root().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }

        /// An lcov whose SF paths sit under `checkout`, as if measured there.
        fn lcov(&self, name: &str, checkout: &str, records: &[(&str, &[(usize, u64)])]) -> PathBuf {
            let mut text = String::from("TN:\n");
            for (file, lines) in records {
                text.push_str(&format!("SF:{checkout}/{file}\n"));
                for (line, hits) in *lines {
                    text.push_str(&format!("DA:{line},{hits}\n"));
                }
                text.push_str("end_of_record\n");
            }
            let path = self.lcov_dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            path
        }

        fn own_lcov(&self, records: &[(&str, &[(usize, u64)])]) -> PathBuf {
            self.lcov("own.info", &self.root().display().to_string(), records)
        }

        fn check(&self, lcovs: &[PathBuf]) -> Result<Vec<String>> {
            check(self.root(), "HEAD", lcovs)
        }
    }

    fn change_body(repo: &Repo) {
        repo.write("src/lib.rs", "pub fn covered() -> u32 {\n    2\n}\n");
    }

    #[test]
    fn a_changed_line_with_zero_hits_is_a_finding_naming_its_item() {
        let repo = Repo::new(&[("src/lib.rs", LIB)]);
        change_body(&repo);
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(1, 1), (2, 0)])]);
        let findings = repo.check(&[lcov]).unwrap();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].starts_with("src/lib.rs:2 in `covered`: never executed"),
            "{findings:?}"
        );
        assert!(findings[0].contains(EXCUSES));
    }

    #[test]
    fn a_hit_in_any_lcov_covers_the_line() {
        let repo = Repo::new(&[("src/lib.rs", LIB)]);
        change_body(&repo);
        let linux = repo.lcov(
            "linux.info",
            "/home/runner/work/mvm/mvm",
            &[("src/lib.rs", &[(2, 0)])],
        );
        let macos = repo.own_lcov(&[("src/lib.rs", &[(2, 3)])]);
        assert_eq!(repo.check(std::slice::from_ref(&linux)).unwrap().len(), 1);
        assert_eq!(repo.check(&[linux, macos]).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn a_changed_line_without_a_da_record_is_not_executable() {
        let repo = Repo::new(&[("src/lib.rs", LIB)]);
        change_body(&repo);
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(1, 1)])]);
        assert!(repo.check(&[lcov]).unwrap().is_empty());
    }

    #[test]
    fn unchanged_uncovered_lines_are_not_judged() {
        let repo = Repo::new(&[("src/lib.rs", LIB)]);
        repo.write("src/lib.rs", &format!("{LIB}pub fn added() {{}}\n"));
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(2, 0), (4, 1)])]);
        assert!(repo.check(&[lcov]).unwrap().is_empty());
    }

    #[test]
    fn adjacent_uncovered_lines_in_one_item_are_one_range() {
        let repo = Repo::new(&[("src/lib.rs", LIB)]);
        repo.write(
            "src/lib.rs",
            "pub fn covered() -> u32 {\n    let a = 1;\n\n    a + 1\n}\nimpl S {\n    fn m() {\n        x();\n    }\n}\n",
        );
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(2, 0), (4, 0), (8, 0)])]);
        let findings = repo.check(&[lcov]).unwrap();
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(
            findings[0].starts_with("src/lib.rs:2-4 in `covered`"),
            "{findings:?}"
        );
        assert!(
            findings[1].starts_with("src/lib.rs:8 in `S::m`"),
            "{findings:?}"
        );
    }

    #[test]
    fn test_only_items_are_not_production() {
        let repo = Repo::new(&[("src/lib.rs", LIB)]);
        repo.write(
            "src/lib.rs",
            &format!(
                "{LIB}#[cfg(test)]\nmod tests {{\n    fn helper() {{ a(); }}\n}}\n\
                 #[test]\nfn t() {{ b(); }}\n\
                 #[cfg(any(test, feature = \"test-support\"))]\npub fn support() {{ c(); }}\n\
                 #[cfg(all(unix, test))]\nfn unix_test() {{ d(); }}\n\
                 #[cfg(any(test, feature = \"extra\"))]\npub fn extra() {{ e(); }}\n"
            ),
        );
        let zero: Vec<(usize, u64)> = (4..=15).map(|l| (l, 0)).collect();
        let lcov = repo.own_lcov(&[("src/lib.rs", &zero)]);
        let findings = repo.check(&[lcov]).unwrap();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].starts_with("src/lib.rs:14-15 in `extra`"),
            "{findings:?}"
        );
    }

    #[test]
    fn a_module_file_declared_under_cfg_test_is_not_production() {
        let repo = Repo::new(&[("src/lib.rs", "mod real;\n#[cfg(test)]\nmod helpers;\n")]);
        repo.write("src/helpers.rs", "pub fn h() { a(); }\n");
        repo.write("src/real.rs", "pub fn r() { a(); }\n");
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(1, 1)])]);
        let findings = repo.check(&[lcov]).unwrap();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].starts_with("src/real.rs:1 in `r`: UNMEASURED"),
            "{findings:?}"
        );
    }

    #[test]
    fn a_path_attributed_module_under_cfg_test_is_not_production() {
        let repo = Repo::new(&[(
            "src/lib.rs",
            "#[cfg(test)]\nmod t {\n    #[path = \"helpers/fixtures.rs\"]\n    mod fixtures;\n}\n",
        )]);
        repo.write("src/t/helpers/fixtures.rs", "pub fn h() { a(); }\n");
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(1, 1)])]);
        assert!(repo.check(&[lcov]).unwrap().is_empty());
    }

    #[test]
    fn test_and_tooling_paths_are_not_production() {
        let repo = Repo::new(&[("src/lib.rs", LIB)]);
        for path in [
            "tests/cli.rs",
            "crates/a/benches/b.rs",
            "crates/a/examples/e.rs",
            "crates/a/fuzz/fuzz_targets/f.rs",
            "xtask/src/x.rs",
            "crates/mvm-conformance/src/c.rs",
        ] {
            repo.write(path, "pub fn f() { a(); }\n");
        }
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(1, 1)])]);
        assert!(repo.check(&[lcov]).unwrap().is_empty());
    }

    #[test]
    fn a_file_absent_from_every_lcov_is_unmeasured_only_with_fn_bodies() {
        let repo = Repo::new(&[("src/lib.rs", "mod types;\nmod linux;\n")]);
        repo.write("src/types.rs", "pub struct T {\n    pub a: u8,\n}\n");
        repo.write("src/linux.rs", "pub fn only_on_linux() {\n    a();\n}\n");
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(1, 1)])]);
        let findings = repo.check(&[lcov]).unwrap();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].starts_with("src/linux.rs:1-3 in `only_on_linux`: UNMEASURED"),
            "{findings:?}"
        );
    }

    #[test]
    fn an_untracked_file_is_judged() {
        let repo = Repo::new(&[("src/lib.rs", "mod fresh;\n")]);
        repo.write("src/fresh.rs", "pub fn f() {\n    a();\n}\n");
        let lcov = repo.own_lcov(&[("src/fresh.rs", &[(2, 0)])]);
        let findings = repo.check(&[lcov]).unwrap();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].starts_with("src/fresh.rs:2 in `f`"),
            "{findings:?}"
        );
    }

    fn excuse(item: &str, reason: &str) -> String {
        format!("[[excuse]]\nfile = \"src/lib.rs\"\nitem = \"{item}\"\nreason = \"{reason}\"\n")
    }

    #[test]
    fn an_added_excuse_must_suppress_a_finding() {
        let repo = Repo::new(&[("src/lib.rs", LIB)]);
        change_body(&repo);
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(2, 0)])]);
        repo.write(EXCUSES, &excuse("covered", "needs hardware"));
        assert!(repo.check(std::slice::from_ref(&lcov)).unwrap().is_empty());

        repo.write(EXCUSES, &excuse("elsewhere", "needs hardware"));
        let findings = repo.check(&[lcov]).unwrap();
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(
            findings[1].contains("`elsewhere` added by this change excuses nothing"),
            "{findings:?}"
        );
    }

    #[test]
    fn an_excuse_for_an_enclosing_item_covers_its_members() {
        let repo = Repo::new(&[(
            "src/lib.rs",
            "impl S {\n    fn m() {\n        a();\n    }\n}\n",
        )]);
        repo.write(
            "src/lib.rs",
            "impl S {\n    fn m() {\n        b();\n    }\n}\n",
        );
        repo.write(EXCUSES, &excuse("S", "drives a device"));
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(3, 0)])]);
        assert!(repo.check(&[lcov]).unwrap().is_empty());
    }

    #[test]
    fn an_excuse_already_on_the_base_is_not_re_judged() {
        let repo = Repo::new(&[("src/lib.rs", LIB), (EXCUSES, &excuse("gone", "old"))]);
        change_body(&repo);
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(2, 1)])]);
        assert!(repo.check(&[lcov]).unwrap().is_empty());
    }

    #[test]
    fn an_excuse_without_a_reason_is_an_error() {
        let repo = Repo::new(&[("src/lib.rs", LIB)]);
        change_body(&repo);
        repo.write(EXCUSES, &excuse("covered", " "));
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(2, 0)])]);
        let error = format!("{:#}", repo.check(&[lcov]).unwrap_err());
        assert!(error.contains("non-empty file, item and reason"), "{error}");
    }

    #[test]
    fn report_prints_findings_and_succeeds_but_the_gate_fails() {
        let repo = Repo::new(&[("src/lib.rs", LIB)]);
        change_body(&repo);
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(2, 0)])]);
        let args = |report: bool| {
            let mut a = vec![
                "--base".to_owned(),
                "HEAD".into(),
                "--lcov".into(),
                lcov.display().to_string(),
            ];
            a.extend(report.then(|| "--report".to_owned()));
            a
        };
        assert!(run(repo.root(), &args(false)).is_err());
        run(repo.root(), &args(true)).unwrap();
    }

    /// Each hard error, under `--report` too.
    fn hard_error(repo: &Repo, base: &str, lcov: &Path) -> String {
        let args = [
            "--base",
            base,
            "--lcov",
            &lcov.display().to_string(),
            "--report",
        ]
        .map(String::from);
        format!("{:#}", run(repo.root(), &args).unwrap_err())
    }

    #[test]
    fn unreadable_empty_or_unmapped_lcov_fails_closed() {
        let repo = Repo::new(&[("src/lib.rs", LIB)]);
        let missing = repo.lcov_dir.path().join("missing.info");
        assert!(hard_error(&repo, "HEAD", &missing).contains("reading lcov"));
        let empty = repo.lcov_dir.path().join("empty.info");
        std::fs::write(&empty, "").unwrap();
        assert!(hard_error(&repo, "HEAD", &empty).contains("no SF records"));
        let foreign = repo.lcov(
            "foreign.info",
            "/elsewhere",
            &[("src/not_here.rs", &[(1, 1)])],
        );
        assert!(hard_error(&repo, "HEAD", &foreign).contains("maps to a file"));
        let bad = repo.lcov_dir.path().join("bad.info");
        std::fs::write(&bad, "SF:/x/src/lib.rs\nDA:one,1\n").unwrap();
        assert!(hard_error(&repo, "HEAD", &bad).contains("bad DA record"));
    }

    #[test]
    fn an_unknown_base_fails_closed() {
        let repo = Repo::new(&[("src/lib.rs", LIB)]);
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(1, 1)])]);
        assert!(hard_error(&repo, "no-such-rev", &lcov).contains("unknown base"));
    }

    #[test]
    fn an_unparsable_source_fails_closed() {
        let repo = Repo::new(&[("src/lib.rs", LIB)]);
        repo.write("src/lib.rs", "pub fn covered( {\n");
        let lcov = repo.own_lcov(&[("src/lib.rs", &[(1, 1)])]);
        assert!(hard_error(&repo, "HEAD", &lcov).contains("parsing"));
    }

    #[test]
    fn arguments_need_a_base_and_an_lcov() {
        let parse = |a: &[&str]| parse_args(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert!(parse(&["--lcov", "x"]).is_err());
        assert!(parse(&["--base", "main"]).is_err());
        assert!(parse(&["--base", "main", "--lcov", "x", "--bogus"]).is_err());
        let args = parse(&["--base", "main", "--lcov", "a", "--lcov", "b", "--report"]).unwrap();
        assert_eq!(
            (args.base.as_str(), args.lcovs.len(), args.report),
            ("main", 2, true)
        );
    }

    #[test]
    fn items_are_located_past_lookalikes_in_earlier_siblings() {
        let source = "macro_rules! m { () => { fn f() {} } }\nstatic S: L = L::new(|| { 1 });\nfn f() {\n    x();\n}\n";
        let outline = outline(source).unwrap();
        let f = outline.innermost(4).unwrap();
        assert_eq!((f.label.as_str(), f.first, f.last), ("f", 3, 5));
        assert_eq!(outline.innermost(2).unwrap().label, "S");
    }
}

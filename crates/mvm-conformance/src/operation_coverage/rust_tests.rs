//! Reads Rust test functions as text and ties each asserted outcome to the run
//! it asserts. A binding is followed from `let` to the later assertion; nothing
//! else is.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::derive::{Operation, RESPONSES, Surface};
use crate::verb_coverage::Outcome;

/// A source file with comments dropped and whitespace collapsed, and a mask of
/// the same length with literal contents blanked for structural scanning.
pub(super) struct Source {
    pub path: String,
    pub text: String,
    mask: String,
}

impl Source {
    pub fn new(path: String, contents: &str) -> Self {
        let (text, mask) = compact(contents);
        Self { path, text, mask }
    }

    pub fn read(root: &Path, relative: &str) -> Result<Self, String> {
        let path = root.join(relative);
        let contents =
            std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        Ok(Self::new(relative.to_string(), &contents))
    }

    /// Every `.rs` file under `relative`, which may not exist.
    pub fn tree(root: &Path, relative: &str) -> Result<Vec<Self>, String> {
        let mut files = Vec::new();
        rust_files(&root.join(relative), &mut files);
        files.sort();
        files
            .iter()
            .map(|file| {
                let relative = file.strip_prefix(root).unwrap_or(file);
                Self::read(root, &relative.to_string_lossy())
            })
            .collect()
    }
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for path in entries.flatten().map(|entry| entry.path()) {
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The end (exclusive) of a string or char literal starting at `at`, with the
/// offsets of its contents.
fn literal_at(chars: &[char], at: usize) -> Option<(usize, usize, usize)> {
    let get = |i: usize| chars.get(i).copied();
    if get(at) == Some('\'') {
        let end = match get(at + 1)? {
            '\\' => (at + 3..chars.len()).find(|&i| chars[i] == '\'')?,
            _ if get(at + 2) == Some('\'') => at + 2,
            _ => return None, // a lifetime
        };
        return Some((at + 1, end, end + 1));
    }
    if get(at) == Some('r') && (at == 0 || !is_word(chars[at - 1]) || chars[at - 1] == 'b') {
        let hashes = (at + 1..).take_while(|&i| get(i) == Some('#')).count();
        let open = at + 1 + hashes;
        if get(open) == Some('"') {
            let end = (open + 1..chars.len())
                .find(|&i| chars[i] == '"' && (1..=hashes).all(|h| get(i + h) == Some('#')))?;
            return Some((open + 1, end, end + 1 + hashes));
        }
    }
    if get(at) == Some('"') {
        let mut i = at + 1;
        while i < chars.len() && chars[i] != '"' {
            i += if chars[i] == '\\' { 2 } else { 1 };
        }
        return Some((at + 1, i.min(chars.len()), (i + 1).min(chars.len())));
    }
    None
}

/// Non-ASCII becomes `_` so byte offsets agree between text and mask.
fn ascii(c: char) -> char {
    if c.is_ascii() { c } else { '_' }
}

fn compact(contents: &str) -> (String, String) {
    let chars: Vec<char> = contents.chars().collect();
    let (mut text, mut mask) = (String::new(), String::new());
    let mut space = false;
    let mut i = 0;
    while i < chars.len() {
        let rest = (chars[i], chars.get(i + 1).copied());
        if rest == ('/', Some('/')) {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if rest == ('/', Some('*')) {
            i += 2;
            while i < chars.len() && (chars[i], chars.get(i + 1)) != ('*', Some(&'/')) {
                i += 1;
            }
            i += 2;
            continue;
        }
        if chars[i].is_whitespace() {
            space = true;
            i += 1;
            continue;
        }
        // Keep a space only where dropping it would join two words.
        if space && is_word(chars[i]) && text.ends_with(is_word) {
            text.push(' ');
            mask.push(' ');
        }
        space = false;
        if let Some((from, to, end)) = literal_at(&chars, i) {
            for (j, &c) in chars.iter().enumerate().take(end).skip(i) {
                text.push(ascii(c));
                mask.push(if (from..to).contains(&j) {
                    '_'
                } else {
                    ascii(c)
                });
            }
            i = end;
            continue;
        }
        text.push(ascii(chars[i]));
        mask.push(ascii(chars[i]));
        i += 1;
    }
    (text, mask)
}

/// The offset of the bracket closing the one at `open` in `mask`.
fn closing(mask: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, c) in mask.bytes().enumerate().skip(open) {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// The inside of the first brace block after `marker`, searching from `from`.
pub(super) fn block_after<'a>(source: &'a Source, marker: &str, from: usize) -> Option<&'a str> {
    let at = from + source.text.get(from..)?.find(marker)?;
    let open = at + source.mask[at..].find('{')?;
    source.text.get(open + 1..closing(&source.mask, open)?)
}

struct TestFn {
    id: String,
    gated: bool,
    body: Source,
}

fn test_functions(source: &Source) -> Vec<TestFn> {
    let mut found = Vec::new();
    for marker in ["#[test]", "#[tokio::test"] {
        for (at, _) in source.mask.match_indices(marker) {
            let Some(function) = source.mask[at..].find("fn ").map(|i| at + i) else {
                continue;
            };
            let name: String = source.text[function + 3..]
                .chars()
                .take_while(|c| is_word(*c))
                .collect();
            let Some(open) = source.mask[function..].find('{').map(|i| function + i) else {
                continue;
            };
            let Some(end) = closing(&source.mask, open) else {
                continue;
            };
            found.push(TestFn {
                id: format!("{}::{name}", source.path),
                gated: source.path.contains("live")
                    || source.mask[at..function].contains("#[ignore"),
                body: Source {
                    path: source.path.clone(),
                    text: source.text[open + 1..end].to_string(),
                    mask: source.mask[open + 1..end].to_string(),
                },
            });
        }
    }
    found
}

/// Byte ranges split at each `;` outside parentheses and brackets.
fn statements(mask: &str) -> Vec<(usize, usize)> {
    let (mut found, mut start, mut depth) = (Vec::new(), 0, 0i32);
    for (i, c) in mask.bytes().enumerate() {
        match c {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b';' if depth <= 0 => {
                found.push((start, i));
                start = i + 1;
            }
            _ => {}
        }
    }
    found.push((start, mask.len()));
    found
}

struct Call<'a> {
    callee: &'a str,
    method: bool,
    args: Vec<&'a str>,
    /// Offset just past the closing parenthesis, within the statement.
    end: usize,
    start: usize,
}

fn calls<'a>(text: &'a str, mask: &'a str) -> Vec<Call<'a>> {
    let mut found = Vec::new();
    for (open, _) in mask.match_indices('(') {
        let head = &mask[..open];
        let start = head.rfind(|c| !is_word(c)).map_or(0, |i| i + 1);
        let Some(close) = closing(mask, open) else {
            continue;
        };
        if start == open {
            continue;
        }
        let (mut args, mut from, mut depth) = (Vec::new(), open + 1, 0i32);
        for (i, c) in mask.bytes().enumerate().take(close).skip(open + 1) {
            match c {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => {
                    args.push(&text[from..i]);
                    from = i + 1;
                }
                _ => {}
            }
        }
        args.push(&text[from..close]);
        found.push(Call {
            callee: &text[start..open],
            method: head[..start].ends_with('.'),
            args,
            end: close + 1,
            start,
        });
    }
    found
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c| !is_word(c)).filter(|word| !word.is_empty())
}

fn unquoted(arg: &str) -> Option<&str> {
    arg.strip_prefix('"')?.strip_suffix('"')
}

/// How a run's outcome is read.
#[derive(Clone, Copy, PartialEq)]
enum Reads {
    /// A `Result`: unwrapped, or unwrapped as an error.
    Result,
    /// A service `Result`, which a test may also compare by error code.
    Service,
    /// A host-library status code.
    Status,
    /// A `GuestResponse` variant.
    Response,
}

const REFUSALS: &[&str] = &[
    "Error",
    "UnsupportedInProfile",
    "VerbNotAuthorized",
    "WorkloadPrivilegeRefused",
    "NotActivated",
    "ActivateEnvironmentError",
    "ProtocolMismatch",
    "DriveRefused",
    "ConsoleBusy",
];

/// The outcome asserted on a `Result` by the text following it.
fn result_suffix(suffix: &str) -> Option<Outcome> {
    let mut rest = suffix;
    loop {
        let shorter = rest
            .strip_prefix(".await")
            .or_else(|| rest.strip_prefix(')'));
        match shorter {
            Some(shorter) => rest = shorter,
            None => break,
        }
    }
    let starts = |options: &[&str]| options.iter().any(|option| rest.starts_with(option));
    if starts(&[".unwrap_err()", ".expect_err(", ".is_err()"]) {
        Some(Outcome::Failure)
    } else if starts(&[".unwrap()", ".expect(", ".is_ok()"]) {
        Some(Outcome::Success)
    } else {
        None
    }
}

fn service_outcome(statement: &str, suffix: &str) -> Option<Outcome> {
    let by_code =
        statement.contains("assert_eq!(code(") && statement.contains("ServiceErrorCode::");
    result_suffix(suffix).or(by_code.then_some(Outcome::Failure))
}

/// The outcome a status assertion states, if `statement` is one.
fn status_outcome(statement: &str) -> Option<Outcome> {
    let equal = statement.contains("assert_eq!(");
    let unequal = statement.contains("assert_ne!(");
    if !equal && !unequal {
        return None;
    }
    let ok = if let Some((_, rest)) = statement.split_once("MVM_HOSTLIB_") {
        words(rest).next() == Some("OK")
    } else {
        // `assert_eq!(x.status, 8)`
        let after = statement
            .split_once(".status,")
            .or_else(|| statement.split_once("status,"))?
            .1;
        words(after).next()?.parse::<i32>().ok()? == 0
    };
    match (equal, ok) {
        (true, true) => Some(Outcome::Success),
        (true, false) | (false, true) => Some(Outcome::Failure),
        (false, false) => None,
    }
}

/// The outcome the `GuestResponse` patterns of `statement` assert. Arms that
/// only panic are not assertions of that variant.
fn response_outcome(statement: &str) -> Option<Outcome> {
    let mut seen = BTreeSet::new();
    for (at, marker) in statement.match_indices("GuestResponse::") {
        let rest = &statement[at + marker.len()..];
        let arm = rest.split_once("=>").map(|(_, body)| body);
        if arm.is_some_and(|body| body.starts_with("panic!") || body.starts_with("unreachable!")) {
            continue;
        }
        let variant = words(rest).next()?;
        let refused = REFUSALS.contains(&variant) || statement.contains("success:false");
        seen.insert(refused);
    }
    match seen.into_iter().collect::<Vec<_>>()[..] {
        [true] => Some(Outcome::Failure),
        [false] => Some(Outcome::Success),
        _ => None,
    }
}

/// The names a `let` pattern ending before `at` binds.
fn bound_names(statement: &str, at: usize) -> Vec<String> {
    // Compaction leaves `let(a,b)=` without a space.
    let head = &statement[..at];
    let Some(from) = head.rfind("let ").max(head.rfind("let(")) else {
        return Vec::new();
    };
    let Some((pattern, _)) = statement[from + 3..at].trim_start().split_once('=') else {
        return Vec::new();
    };
    let pattern = if pattern.starts_with('(') {
        pattern
    } else {
        pattern.split(':').next().unwrap_or(pattern)
    };
    words(pattern)
        .filter(|word| *word != "mut" && *word != "_")
        .map(str::to_string)
        .collect()
}

type Runs<'a> = dyn Fn(&Call<'_>) -> Vec<&'a Operation> + 'a;

/// What one surface's runs look like in one file.
struct Matcher<'a> {
    reads: Reads,
    /// The operations a call runs.
    runs: Box<Runs<'a>>,
}

fn attribute<'a>(test: &TestFn, matcher: &Matcher<'a>) -> Vec<(&'a Operation, Option<Outcome>)> {
    let mut found = Vec::new();
    let mut bound: BTreeMap<String, Vec<&'a Operation>> = BTreeMap::new();
    let asserts = ["assert", "panic!", "_err("]
        .iter()
        .any(|marker| test.body.mask.contains(marker));
    for (from, to) in statements(&test.body.mask) {
        let (text, mask) = (&test.body.text[from..to], &test.body.mask[from..to]);
        let calls = calls(text, mask);
        let runs: Vec<(&Call<'_>, Vec<&Operation>)> = calls
            .iter()
            .map(|call| (call, (matcher.runs)(call)))
            .filter(|(_, operations)| !operations.is_empty())
            .collect();
        for (name, operations) in &bound {
            for (at, _) in mask.match_indices(name.as_str()) {
                let after = &mask[at + name.len()..];
                let before = &mask[..at];
                if before.ends_with(is_word) || before.ends_with('.') || after.starts_with(is_word)
                {
                    continue;
                }
                let outcome = match matcher.reads {
                    Reads::Result => result_suffix(after),
                    Reads::Service => service_outcome(text, after),
                    Reads::Status => status_outcome(text),
                    Reads::Response => response_outcome(text),
                };
                found.extend(operations.iter().map(|operation| (*operation, outcome)));
            }
        }
        // A rebinding ends what the name stood for.
        for (at, _) in mask.match_indices('=') {
            for name in bound_names(mask, at + 1) {
                bound.remove(&name);
            }
        }
        for (call, operations) in runs {
            let outcome = match matcher.reads {
                Reads::Result => result_suffix(&mask[call.end..]),
                Reads::Service => service_outcome(text, &mask[call.end..]),
                Reads::Status => status_outcome(text),
                Reads::Response => response_outcome(text),
            };
            let names = bound_names(mask, call.start);
            if outcome.is_none() && !names.is_empty() {
                for name in names {
                    bound.insert(name, operations.clone());
                }
            }
            found.extend(operations.iter().map(|operation| (*operation, outcome)));
        }
    }
    if !asserts {
        found.iter_mut().for_each(|(_, outcome)| *outcome = None);
    }
    // A test that proves an operation is not also an unverified mention of it.
    let proven: BTreeSet<&Operation> = found
        .iter()
        .filter(|(_, outcome)| outcome.is_some())
        .map(|(operation, _)| *operation)
        .collect();
    found.retain(|(operation, outcome)| outcome.is_some() || !proven.contains(operation));
    found
}

/// `const NAME: &str = "value";` declarations.
fn string_constants(source: &Source) -> BTreeMap<String, String> {
    source
        .text
        .split("const ")
        .skip(1)
        .filter_map(|declaration| {
            let (name, rest) = declaration.split_once(":&str=\"")?;
            let (value, _) = rest.split_once('"')?;
            Some((name.to_string(), value.to_string()))
        })
        .collect()
}

/// Helper functions that return one fixed `GuestRequest`.
fn request_helpers(source: &Source) -> BTreeMap<String, String> {
    source
        .text
        .split("fn ")
        .skip(1)
        .filter_map(|function| {
            let (name, rest) = function.split_once("()->GuestRequest{GuestRequest::")?;
            Some((name.to_string(), words(rest).next()?.to_string()))
        })
        .collect()
}

/// A test harness's per-verb methods: those returning the dispatch result.
fn service_helpers(source: &Source) -> BTreeSet<String> {
    source
        .text
        .split("fn ")
        .skip(1)
        .filter_map(|function| {
            let signature = function.split('{').next()?;
            signature
                .ends_with("->ServiceDispatchResult")
                .then(|| signature.chars().take_while(|c| is_word(*c)).collect())
        })
        .collect()
}

/// One test's word on one operation; no outcome means it only names it.
pub(super) struct Found {
    pub operation: Operation,
    pub outcome: Option<Outcome>,
    pub test: String,
    pub gated: bool,
}

/// Where each surface's tests live. `CAbiSymbol` has no entry: a raw status or
/// pointer return has no one outcome shape.
const ROOTS: &[(Surface, &[&str])] = &[
    (
        Surface::GuestRequest,
        &["crates/mvm-agentd/src", "crates/mvm-agentd/tests"],
    ),
    (
        Surface::HostService,
        &["crates/mvm-hostd/src/broker/handlers"],
    ),
    (
        Surface::HostlibMethod,
        &["crates/mvm-hostlib/src", "crates/mvm-hostlib/tests"],
    ),
    (
        Surface::ClientMethod,
        &["crates/mvm-client/src", "crates/mvm-client/tests"],
    ),
];

fn matcher<'a>(
    surface: Surface,
    source: &Source,
    operations: &'a [Operation],
    crate_constants: &BTreeMap<String, BTreeSet<String>>,
) -> Matcher<'a> {
    let named: BTreeMap<&'a str, &'a Operation> = operations
        .iter()
        .filter(|op| op.surface == surface)
        .map(|op| (op.name.as_str(), op))
        .collect();
    match surface {
        Surface::GuestRequest => {
            let helpers = request_helpers(source);
            Matcher {
                reads: Reads::Response,
                runs: Box::new(move |call| {
                    let dispatches = [
                        "call",
                        "send_request",
                        "gate_control_rpc",
                        "gate_control_rpc_with_profile",
                    ];
                    if !dispatches.contains(&call.callee) {
                        return Vec::new();
                    }
                    call.args
                        .iter()
                        .filter_map(|arg| {
                            let arg = arg.trim_start_matches('&');
                            let verb = match arg.split_once("GuestRequest::") {
                                Some((_, rest)) => words(rest).next()?,
                                None => helpers.get(arg.strip_suffix("()")?)?.as_str(),
                            };
                            named.get(verb).copied()
                        })
                        .collect()
                }),
            }
        }
        Surface::HostService => {
            // `…/host_kv_v1.rs` and `…/host_cell_v1_tests.rs`
            let service = source
                .path
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .trim_end_matches(".rs")
                .trim_end_matches("_tests")
                .replace('_', ".");
            let helpers = service_helpers(source);
            Matcher {
                reads: Reads::Service,
                runs: Box::new(move |call| {
                    let operation =
                        |verb: &str| named.get(format!("{service} {verb}").as_str()).copied();
                    if ["dispatch", "call", "call_on"].contains(&call.callee) {
                        return call
                            .args
                            .iter()
                            .filter_map(|arg| operation(unquoted(arg)?))
                            .collect();
                    }
                    if !call.method {
                        return Vec::new();
                    }
                    call.callee
                        .strip_prefix("handle_")
                        .or_else(|| helpers.contains(call.callee).then_some(call.callee))
                        .and_then(operation)
                        .into_iter()
                        .collect()
                }),
            }
        }
        Surface::HostlibMethod => {
            let mut constants: BTreeMap<String, String> = crate_constants
                .iter()
                .filter(|(_, values)| values.len() == 1)
                .filter_map(|(name, values)| Some((name.clone(), values.first()?.clone())))
                .collect();
            constants.extend(string_constants(source));
            Matcher {
                reads: Reads::Status,
                runs: Box::new(move |call| {
                    call.args
                        .iter()
                        .filter_map(|arg| {
                            let method = unquoted(arg).or_else(|| {
                                constants.get(arg.rsplit("::").next()?).map(String::as_str)
                            })?;
                            named.get(method).copied()
                        })
                        .collect()
                }),
            }
        }
        Surface::ClientMethod | Surface::CAbiSymbol => Matcher {
            reads: Reads::Result,
            runs: Box::new(move |call| {
                if !call.method {
                    return Vec::new();
                }
                named.get(call.callee).copied().into_iter().collect()
            }),
        },
    }
}

fn scan_source(
    surface: Surface,
    source: &Source,
    operations: &[Operation],
    constants: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<Found> {
    let matcher = matcher(surface, source, operations, constants);
    let mut found = Vec::new();
    for test in test_functions(source) {
        // The trait's mock proves nothing about the shipped client.
        let mock = surface == Surface::ClientMethod && test.body.mask.contains("MockBackend");
        let mut credited = attribute(&test, &matcher);
        // A guest test that only names a request is still worth listing.
        if surface == Surface::GuestRequest {
            let named: BTreeSet<&str> = test
                .body
                .mask
                .split("GuestRequest::")
                .skip(1)
                .filter_map(|rest| words(rest).next())
                .collect();
            let unclaimed: Vec<_> = operations
                .iter()
                .filter(|op| op.surface == surface && named.contains(op.name.as_str()))
                .filter(|op| !credited.iter().any(|(found, _)| *found == *op))
                .map(|op| (op, None))
                .collect();
            credited.extend(unclaimed);
        }
        found.extend(credited.into_iter().map(|(operation, outcome)| Found {
            operation: operation.clone(),
            outcome: outcome.filter(|_| !mock),
            test: test.id.clone(),
            gated: test.gated,
        }));
    }
    found
}

/// Every test's word on every operation.
pub(super) fn scan(root: &Path, operations: &[Operation]) -> Result<Vec<Found>, String> {
    // Read once so an unreadable response enum cannot pass as "no tests".
    Source::read(root, RESPONSES)?;
    let mut found = Vec::new();
    for (surface, directories) in ROOTS {
        let mut sources = Vec::new();
        for directory in *directories {
            sources.extend(Source::tree(root, directory)?);
        }
        let mut constants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for source in &sources {
            for (name, value) in string_constants(source) {
                constants.entry(name).or_default().insert(value);
            }
        }
        for source in &sources {
            found.extend(scan_source(*surface, source, operations, &constants));
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdicts(surface: Surface, path: &str, names: &[&str], code: &str) -> Vec<String> {
        let operations: Vec<Operation> = names
            .iter()
            .map(|name| Operation {
                surface,
                name: (*name).to_string(),
                dev_only: false,
            })
            .collect();
        let source = Source::new(path.to_string(), code);
        let mut found: Vec<String> = scan_source(surface, &source, &operations, &BTreeMap::new())
            .into_iter()
            .map(|item| format!("{} {:?}", item.operation.name, item.outcome))
            .collect();
        found.sort();
        found.dedup();
        found
    }

    #[test]
    fn a_status_assertion_credits_the_run_it_reads() {
        let code = r#"
const LIST: &str = "m.list";
const GET: &str = "m.get";
const RM: &str = "m.rm";
#[test]
fn t() {
    let outcome = run(dispatch(&c, LIST, b"{}"));
    assert_eq!(outcome.status, MVM_HOSTLIB_OK);
    let (status, _) = call(&ops, GET, json!({"a": ";)"}));
    assert_eq!(status, MVM_HOSTLIB_NOT_FOUND);
    // dispatch(RM) in a comment, and a mention without a status
    let outcome = dispatch(RM, b"{}");
    assert!(outcome.body.is_empty());
}
"#;
        assert_eq!(
            verdicts(
                Surface::HostlibMethod,
                "x.rs",
                &["m.list", "m.get", "m.rm"],
                code
            ),
            ["m.get Some(Failure)", "m.list Some(Success)", "m.rm None"]
        );
    }

    #[test]
    fn a_result_is_credited_by_how_it_is_unwrapped() {
        let code = r#"
#[tokio::test]
async fn t() {
    let put = decode(handler.dispatch(&ctx, "put", json!({})).await.expect("put"));
    let error = handler
        .dispatch(&ctx, "get", json!({}))
        .await
        .unwrap_err();
    let later = handler.dispatch(&ctx, "list", json!({})).await;
    assert!(later.is_err());
    let _ = handler.dispatch(&ctx, "delete", json!({})).await;
    assert_eq!(put.replaced, error.code);
}
fn helper() { handler.dispatch(&ctx, "delete", json!({})).unwrap(); }
"#;
        assert_eq!(
            verdicts(
                Surface::HostService,
                "h/host_kv_v1.rs",
                &[
                    "host.kv.v1 put",
                    "host.kv.v1 get",
                    "host.kv.v1 list",
                    "host.kv.v1 delete"
                ],
                code
            ),
            [
                "host.kv.v1 delete None",
                "host.kv.v1 get Some(Failure)",
                "host.kv.v1 list Some(Failure)",
                "host.kv.v1 put Some(Success)",
            ]
        );
    }

    #[test]
    fn a_guest_response_pattern_decides_the_outcome() {
        let code = r#"
fn flush() -> GuestRequest { GuestRequest::SleepPrep { secs: 1 } }
#[test]
fn t() {
    let response = fixture.call(&flush());
    assert!(matches!(response, GuestResponse::SleepPrepAck { success: true }));
    assert!(matches!(gate_control_rpc(&bs, &GuestRequest::Wake), Some(GuestResponse::VerbNotAuthorized { .. })));
    assert!(gate_control_rpc(&bs, &GuestRequest::Ping).is_none());
}
"#;
        assert_eq!(
            verdicts(
                Surface::GuestRequest,
                "x.rs",
                &["SleepPrep", "Wake", "Ping"],
                code
            ),
            ["Ping None", "SleepPrep Some(Success)", "Wake Some(Failure)"]
        );
    }

    #[test]
    fn the_mock_client_and_a_test_without_an_assertion_prove_nothing() {
        let code = r#"
#[test]
fn mocked() { let c = MockBackend::default(); c.stop_machine(&id).await.unwrap(); assert!(true); }
#[test]
fn bare() { c.remove_machine(&id).await.unwrap(); }
"#;
        assert_eq!(
            verdicts(
                Surface::ClientMethod,
                "x.rs",
                &["stop_machine", "remove_machine"],
                code
            ),
            ["remove_machine None", "stop_machine None"]
        );
    }
}

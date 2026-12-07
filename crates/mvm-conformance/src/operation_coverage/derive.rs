//! The operation lists, each parsed from the source that defines it.

use std::collections::BTreeSet;
use std::path::Path;

use super::rust_tests::{Source, block_after};

/// The surfaces below the CLI verbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Surface {
    /// A `GuestRequest` the host sends the agent over vsock.
    GuestRequest,
    /// A `<service> <verb>` a workload calls on the host.
    HostService,
    /// A dotted host-library method the language SDKs call.
    HostlibMethod,
    /// A `MvmClient` trait method.
    ClientMethod,
    /// An exported C symbol of the two shared libraries.
    CAbiSymbol,
}

/// One operation of one surface.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Operation {
    pub surface: Surface,
    pub name: String,
    /// Refused to a sealed, production-admitted machine.
    pub dev_only: bool,
}

pub(super) const RESPONSES: &str = "crates/mvm-agentd/src/vsock/response.rs";
const POLICY: &str = "crates/mvm-agentd/src/vsock/request_policy.rs";
const HANDLERS: &str = "crates/mvm-hostd/src/broker/handlers";
const GUEST_SERVICES: &str = "crates/mvm-host-services/src/lib.rs";
const MAILBOX: &str = "crates/mvm-agentd/src/host_mailbox.rs";
const ACTOR: &str = "crates/mvm-contract/src/protocol/workload_actor.rs";
// Generated from the hostlib registry; `check-stubs` fails on drift.
const HOSTLIB_METHODS: &str = "crates/mvm-sdk/sdks/python/mvm/_hostabi/methods.py";
const CLIENT: &str = "crates/mvm-core/src/client/mod.rs";
const C_ABI_CRATES: &[&str] = &["crates/mvm-hostlib/src", "crates/mvm-host-services/src"];

fn identifier(text: &str) -> String {
    text.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

/// The identifier after every occurrence of `marker`.
fn after<'a>(text: &'a str, marker: &'a str) -> impl Iterator<Item = String> + 'a {
    text.match_indices(marker)
        .map(move |(at, _)| identifier(&text[at + marker.len()..]))
        .filter(|name| !name.is_empty())
}

/// String literals used as match arms: `"x"=>` or `"x" if …=>`.
fn literal_arms(compact: &str) -> Vec<String> {
    let parts: Vec<&str> = compact.split('"').collect();
    (1..parts.len().saturating_sub(1))
        .step_by(2)
        .filter(|&i| parts[i + 1].starts_with("=>") || parts[i + 1].starts_with(" if "))
        .map(|i| parts[i].to_string())
        .collect()
}

/// Every `GuestRequest` verb, with whether the classifier calls it DevOnly.
fn guest_requests(root: &Path) -> Result<Vec<(String, bool)>, String> {
    let responses = Source::read(root, RESPONSES)?;
    let verbs = block_after(&responses, "pub enum Verb", 0)
        .ok_or_else(|| format!("no `Verb` enum in {RESPONSES}"))?;
    let policy = Source::read(root, POLICY)?;
    let class = block_after(&policy, "pub fn class(", 0)
        .ok_or_else(|| format!("no `class` in {POLICY}"))?;
    let mut dev_only = BTreeSet::new();
    let mut arm_start = 0;
    for (at, _) in class.match_indices("=>RequestClass::") {
        if identifier(&class[at + "=>RequestClass::".len()..]) == "DevOnly" {
            dev_only.extend(after(&class[arm_start..at], "GuestRequest::"));
        }
        arm_start = at + 1;
    }
    Ok(verbs
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|name| !name.is_empty())
        .map(|name| (name.to_string(), dev_only.contains(name)))
        .collect())
}

/// `<service> <verb>` for each built-in handler, and the verbs the guest
/// library, the mailbox and the actor channel offer.
fn host_services(root: &Path) -> Result<BTreeSet<String>, String> {
    let mut found = BTreeSet::new();
    let index = Source::read(root, &format!("{HANDLERS}/mod.rs"))?;
    for module in after(&index.text, "pub mod ") {
        let source = Source::read(root, &format!("{HANDLERS}/{module}.rs"))?;
        let service = module.replace('_', ".");
        let shipped = source.text.split("#[cfg(test)]").next().unwrap_or_default();
        let mut verbs = Vec::new();
        for (at, _) in shipped.match_indices("match verb{") {
            let body = block_after(&source, "match verb", at).unwrap_or_default();
            verbs.extend(literal_arms(body));
        }
        if verbs.is_empty() {
            return Err(format!("no verb found in the `{service}` handler"));
        }
        found.extend(verbs.into_iter().map(|verb| format!("{service} {verb}")));
    }
    for method in literal_arms(&Source::read(root, GUEST_SERVICES)?.text) {
        // `host.<service>.<verb>`
        if let Some((service, verb)) = method.strip_prefix("host.").and_then(|m| m.split_once('.'))
        {
            found.insert(format!("host.{service}.v1 {verb}"));
        }
    }
    for method in literal_arms(&Source::read(root, MAILBOX)?.text) {
        if let Some(verb) = method.strip_prefix("host.mailbox.") {
            found.insert(format!("host.mailbox {verb}"));
        }
    }
    let actor = Source::read(root, ACTOR)?;
    let body = block_after(&actor, "pub enum ActorOperation", 0)
        .ok_or_else(|| format!("no `ActorOperation` in {ACTOR}"))?;
    let mut depth = 0;
    let mut word = String::new();
    for c in body.chars() {
        match c {
            '{' => {
                if depth == 0 && !word.is_empty() {
                    found.insert(format!("host.actor.v1 {word}"));
                }
                depth += 1;
                word.clear();
            }
            '}' => depth -= 1,
            c if depth == 0 && c.is_ascii_alphanumeric() => word.push(c),
            _ => word.clear(),
        }
    }
    Ok(found)
}

fn hostlib_methods(root: &Path) -> Result<Vec<(String, bool)>, String> {
    let path = root.join(HOSTLIB_METHODS);
    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(text
        .lines()
        .filter_map(|line| {
            let (name, rest) = line.trim().strip_prefix('"')?.split_once("\": Method(")?;
            Some((name.to_string(), rest.contains("Classification.DEV_ONLY")))
        })
        .collect())
}

fn client_methods(root: &Path) -> Result<Vec<String>, String> {
    let source = Source::read(root, CLIENT)?;
    let body = block_after(&source, "pub trait MvmClient", 0)
        .ok_or_else(|| format!("no `MvmClient` trait in {CLIENT}"))?;
    Ok(after(body, "async fn ").collect())
}

fn c_abi_symbols(root: &Path) -> Result<BTreeSet<String>, String> {
    let mut found = BTreeSet::new();
    for dir in C_ABI_CRATES {
        for source in Source::tree(root, dir)? {
            let mut rest = source.text.as_str();
            while let Some((_, tail)) = rest.split_once("no_mangle)]") {
                let signature = tail.split('(').next().unwrap_or_default();
                if signature.contains("extern\"C\"") {
                    found.extend(after(tail, "fn ").next());
                }
                rest = tail;
            }
        }
    }
    Ok(found)
}

/// Every operation of every surface.
///
/// # Errors
///
/// A defining source is missing or yields nothing.
pub fn operations(root: &Path) -> Result<Vec<Operation>, String> {
    let plain = |surface, names: Vec<(String, bool)>| {
        if names.is_empty() {
            return Err(format!("{surface:?}: the derivation found no operation"));
        }
        Ok(names
            .into_iter()
            .map(move |(name, dev_only)| Operation {
                surface,
                name,
                dev_only,
            })
            .collect::<Vec<_>>())
    };
    let unclassified = |names: Vec<String>| names.into_iter().map(|name| (name, false)).collect();
    let mut all = plain(Surface::GuestRequest, guest_requests(root)?)?;
    all.extend(plain(
        Surface::HostService,
        unclassified(host_services(root)?.into_iter().collect()),
    )?);
    all.extend(plain(Surface::HostlibMethod, hostlib_methods(root)?)?);
    all.extend(plain(
        Surface::ClientMethod,
        unclassified(client_methods(root)?),
    )?);
    all.extend(plain(
        Surface::CAbiSymbol,
        unclassified(c_abi_symbols(root)?.into_iter().collect()),
    )?);
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<Operation> {
        operations(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
            .expect("derive the operations")
    }

    fn names(all: &[Operation], surface: Surface) -> BTreeSet<&str> {
        all.iter()
            .filter(|op| op.surface == surface)
            .map(|op| op.name.as_str())
            .collect()
    }

    #[test]
    fn guest_requests_match_the_compiled_enum_and_classifier() {
        let all = all();
        let compiled: BTreeSet<&str> = mvm_agentd::vsock::Verb::ALL
            .iter()
            .map(|verb| verb.name())
            .collect();
        assert_eq!(names(&all, Surface::GuestRequest), compiled);
        let prod_safe = all
            .iter()
            .filter(|op| op.surface == Surface::GuestRequest && !op.dev_only)
            .count();
        assert_eq!(
            prod_safe,
            mvm_agentd::vsock::GuestRequest::prod_safe_verb_names().len()
        );
        let exec = all.iter().find(|op| op.name == "Exec").expect("Exec");
        assert!(exec.dev_only);
    }

    #[test]
    fn every_surface_finds_its_known_operations() {
        let all = all();
        let expect = |surface, known: &[&str]| {
            let found = names(&all, surface);
            for name in known {
                assert!(found.contains(name), "{surface:?} misses {name}: {found:?}");
            }
        };
        expect(
            Surface::HostService,
            &[
                "host.kv.v1 get",
                "host.kv.v1 delete",
                "host.time.v1 now",
                "host.audit.v1 emit_batch",
                "host.beacon.v1 report",
                "host.assurance.v1 probe",
                "host.cell.v1 signal",
                "host.cost.v1 tenant",
                "host.mailbox ack_result",
                "host.actor.v1 Launch",
                "host.actor.v1 ReleaseChild",
            ],
        );
        expect(
            Surface::HostlibMethod,
            &["machine.run", "guest.fs.read", "secret.get"],
        );
        expect(
            Surface::ClientMethod,
            &["run_machine", "set_ttl", "telemetry_records"],
        );
        expect(
            Surface::CAbiSymbol,
            &[
                "mvm_hostlib_call",
                "mvm_hsvc_call",
                "mvm_hostlib_context_close",
            ],
        );
    }

    #[test]
    fn a_checkout_without_the_sources_is_an_error_not_an_empty_report() {
        let empty = tempfile::tempdir().expect("tempdir");
        assert!(operations(empty.path()).is_err());
    }
}

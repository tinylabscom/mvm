//! Opaque-flow classification: whether a raw flow to a destination must be
//! refused, or can be terminated and substituted, given the admitted secret
//! bindings and transform policies.

use std::collections::BTreeSet;
use std::sync::Arc;

use mvm_core::policy::network_policy::canonical_host;

use super::SubstitutionService;
use super::redaction::redaction_active;

/// Whether the policy's catch-all action explicitly opts every destination
/// into inspection beyond the curated baseline. `RedactionAction::default()`
/// remains compatible with ordinary opaque relay; it is applied when a caller
/// deliberately chooses the typed HTTP class. Non-default detector modes are
/// an admitted requirement and therefore make opaque relay dishonest.
fn explicit_default_redaction(action: &mvm_core::policy::RedactionAction) -> bool {
    action.pii.mode.is_some() || !matches!(action.secrets, mvm_core::policy::SecretAction::Block)
}

/// One upstream lookup of a ruled name.
pub(crate) type NameResolver = fn(&str) -> std::io::Result<Vec<std::net::IpAddr>>;

/// The endpoint's confined resolver, the one a live unrestricted decision uses.
pub(crate) fn resolve_rule_name(name: &str) -> std::io::Result<Vec<std::net::IpAddr>> {
    crate::supervisor::datapath::dns_resolver::resolve_hostname_ips(
        name,
        std::time::Duration::from_secs(3),
    )
}

/// How an opaque TCP flow could be terminated and re-forwarded rather than
/// spliced straight through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminationMode {
    /// The flow is on port 443. Termination mints a per-SNI leaf under the
    /// per-VM intermediate and decrypts from there.
    Tls,
    /// The flow's bytes are plaintext HTTP. Termination reads and rewrites
    /// the request directly, with no TLS leg.
    Cleartext,
}

/// Why an opaque flow to an audit-only destination is refused, told to the
/// guest so the cause and the fix are in the error the client prints.
const AUDIT_ONLY_OPAQUE_REFUSAL: &str = "destination is audit-only (--redact HOST=audit) and \
     an opaque tunnel cannot be audited; let the host read its requests with \
     --allow-endpoint for that host, or drop --redact";

/// Why an opaque flow to a destination with endpoint rules is refused.
pub(crate) const REASON_ENDPOINT_RULES_UNENFORCEABLE: &str = "endpoint_rules_unenforceable";

/// Why an address is refused when a name pinned to it has rules of its own.
pub(crate) const REASON_PINNED_NAME_REQUIRED: &str = "pinned_name_required";

/// What the guest is told for [`REASON_PINNED_NAME_REQUIRED`].
pub(crate) const PINNED_NAME_REQUIRED_REFUSAL: &str = "address belongs to a name with endpoint \
     rules, a secret binding or a transform profile; connect by that name";

/// An opaque flow cannot expose the method and path needed to choose a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EndpointRouteRefusal {
    pub route_id: String,
    pub reason: &'static str,
}

impl SubstitutionService {
    /// Explain why an opaque flow to `destination` cannot honestly satisfy the
    /// admitted transformation policy.
    ///
    /// Secret bindings and explicitly enabled replacement/redaction profiles
    /// are destination-bound. Letting the same destination use opaque TCP or
    /// UDP would silently bypass the only path that can inspect, substitute,
    /// or redact its bytes. The caller refuses before DNS resolution or socket
    /// creation. The curated default redaction action does not make every
    /// opaque destination transformed; only an explicit profile/default opt-in
    /// or a bound secret does.
    /// Why an opaque flow to `host:port` is refused because a route there
    /// has rules that cannot be decided without reading the request. The flow
    /// only reaches this when it was not terminated, so a route asking for
    /// inspection without an interception grant — or on an endpoint with no
    /// egress certificate — is refused rather than relayed unchecked.
    pub(crate) fn route_refusal(&self, host: &str, port: u16) -> Option<EndpointRouteRefusal> {
        self.egress_gate
            .inspection_route_id(host, port)
            .map(|route_id| EndpointRouteRefusal {
                route_id: route_id.to_string(),
                reason: REASON_ENDPOINT_RULES_UNENFORCEABLE,
            })
    }

    /// The lookups still owed before the address `host` can be matched to a
    /// ruled name: `None` for a name, an allow-list (pinned at start), a
    /// policy ruling no exact host, or once they have run. The job blocks.
    pub(crate) fn pending_rule_pins(&self, host: &str) -> Option<impl FnOnce() + Send + 'static> {
        let address = canonical_host(host)?.parse::<std::net::IpAddr>().is_ok();
        if !address || !self.egress_gate.wants_rule_pins() {
            return None;
        }
        let names = self.exact_ruled_names();
        if names.is_empty() {
            return None;
        }
        let gate = Arc::clone(&self.egress_gate);
        let resolve = self.rule_name_resolver;
        Some(move || gate.pin_rule_names(&names, resolve))
    }

    /// Every exact host name a route, secret binding or transform profile is
    /// written for. A wildcard names nothing that can be resolved.
    fn exact_ruled_names(&self) -> Vec<String> {
        let names: BTreeSet<String> = self
            .egress_gate
            .route_hosts()
            .chain(self.registry.as_map().allowed_hosts())
            .chain(
                self.redaction_policy
                    .profiles
                    .iter()
                    .map(|p| p.host.as_str()),
            )
            .chain(
                self.reversible_replacement_policy
                    .profiles
                    .iter()
                    .map(|p| p.host.as_str()),
            )
            .filter(|host| !host.contains('*'))
            .filter_map(canonical_host)
            .filter(|host| host.parse::<std::net::IpAddr>().is_err())
            .collect();
        names.into_iter().collect()
    }

    /// Whether `host` is an address pinned to a name whose own rules apply on
    /// `port`: endpoint rules, a bound secret, or a replacement or redaction
    /// profile. Those are keyed by name and would not be applied to the
    /// address. Any one such name refuses it: a shared address cannot say
    /// which name the guest means.
    pub(crate) fn pinned_name_has_rules(&self, host: &str, port: u16) -> bool {
        use crate::supervisor::endpoint::reversible_replacement::resolve_replacement;
        if let Some(pin) = self.pending_rule_pins(host) {
            pin();
        }
        let replacement_policy = &self.reversible_replacement_policy;
        self.egress_gate.names_pinned_to(host).any(|name| {
            let replacement = resolve_replacement(replacement_policy, name);
            self.egress_gate.inspection_route_id(name, port).is_some()
                || self.registry.host_is_bound(name)
                || (replacement.enabled
                    && replacement != resolve_replacement(replacement_policy, host))
                || crate::supervisor::inspection::redactor::matching_profile(
                    &self.redaction_policy,
                    name,
                )
                .is_some_and(|profile| redaction_active(&profile.action))
        })
    }

    pub(crate) fn opaque_refusal_reason(&self, destination: &str) -> Option<&'static str> {
        if self.registry.host_is_bound(destination) {
            return Some("destination requires secret substitution over typed HTTP");
        }

        if crate::supervisor::endpoint::reversible_replacement::resolve_replacement(
            &self.reversible_replacement_policy,
            destination,
        )
        .enabled
        {
            return Some("destination requires reversible replacement over typed HTTP");
        }

        let profile = crate::supervisor::inspection::redactor::matching_profile(
            &self.redaction_policy,
            destination,
        );
        // A matching profile, else the default, decides; an audit-only one
        // gets the reason that names its remedy.
        let action = profile.map_or(&self.redaction_policy.default, |profile| &profile.action);
        if !action.masks() && redaction_active(action) {
            return Some(AUDIT_ONLY_OPAQUE_REFUSAL);
        }
        let explicit_redaction = profile
            .map(|profile| redaction_active(&profile.action))
            .unwrap_or_else(|| explicit_default_redaction(&self.redaction_policy.default));
        explicit_redaction.then_some("destination requires redaction over typed HTTP")
    }

    /// Whether an opaque TCP flow to `host:port` could be terminated and
    /// substituted rather than refused outright.
    ///
    /// `None` means the existing refusal stands: `host` carries no bound
    /// secret, so there is nothing to substitute, or a secret is bound but
    /// this endpoint has no per-VM TLS intermediate to terminate under. A
    /// bound destination without a terminator fails closed rather than
    /// being spliced through untouched.
    pub(crate) fn terminable(&self, host: &str, port: u16) -> Option<TerminationMode> {
        // A bound secret needs the request read to substitute into it; a
        // route whose rules the plan grants interception for needs it read to
        // decide it. Nothing else is terminated.
        if !self.registry.host_is_bound(host) && !self.egress_gate.grants_interception(host, port) {
            return None;
        }
        self.tls_intermediate.as_ref()?;
        match port {
            443 => Some(TerminationMode::Tls),
            80 => Some(TerminationMode::Cleartext),
            _ => None,
        }
    }

    /// Whether the secret stored at keystore `address` may be sent to the
    /// destination whose canonical identity is `identity`. Its allowed hosts
    /// are compared as identities too, so no spelling of the same address or
    /// name slips past.
    /// An allowed host that names nothing binds the secret to nothing.
    pub(crate) fn secret_reaches(&self, address: &str, identity: &str) -> bool {
        use mvm_contract::policy::network_policy::canonical_pattern;
        self.registry.resolve_name(address).is_some_and(|secret| {
            let allowed: Vec<String> = secret
                .allowed_hosts
                .iter()
                .filter_map(|host| canonical_pattern(host))
                .collect();
            mvm_contract::ir::host_is_bound(&allowed, identity)
        })
    }

    /// The name of a secret this endpoint may send to some destination the
    /// host `pattern` covers, over every ref it recorded.
    pub(crate) fn secret_reaching_pattern(&self, pattern: &str) -> Option<&str> {
        self.registry.as_map().secret_reaching_pattern(pattern)
    }

    /// The per-VM egress intermediate a terminated flow mints its per-SNI leaf
    /// under. `None` on an endpoint that was never given one, which is what
    /// makes [`Self::terminable`] refuse rather than terminate.
    pub(crate) fn tls_intermediate(&self) -> Option<&Arc<mvm_core::crypto::egress_ca::VmEgressCa>> {
        self.tls_intermediate.as_ref()
    }
}

#[cfg(test)]
mod server_tests {
    use super::*;
    use crate::keyholder::{LocalResolver, SecretResolver, SubstitutionRegistry};
    use crate::supervisor::endpoint::network_endpoint_proxy::SubstitutionService;
    use crate::supervisor::endpoint::network_endpoint_proxy::test_support::{
        MockForwarder, bearer_ref, gate_admitting, service_with, service_with_policies,
    };
    use mvm_core::crypto::secret_store::{FileSecretStore, SecretStore};
    use secrecy::SecretBox;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;

    /// Every ref recorded under a secret's name counts: a destination one of
    /// them may reach is reachable, whichever ref a name lookup finds first.
    #[test]
    fn every_ref_of_a_secret_counts_toward_reaching_a_pattern() {
        let (_dir, resolver) = super::super::test_support::resolver_with("openai", "sk-live");
        let mut reg = SubstitutionRegistry::new();
        reg.mint(bearer_ref("openai", &["api.openai.com"]));
        reg.mint(bearer_ref("openai", &["files.openai.com"]));
        let service = SubstitutionService::new(
            Arc::new(reg),
            Arc::new(resolver),
            Arc::new(MockForwarder {
                seen: Mutex::new(None),
            }),
            gate_admitting(&[]),
        );
        for pattern in ["api.openai.com", "Files.OpenAI.com.", "*.openai.com"] {
            assert_eq!(
                service.secret_reaching_pattern(pattern),
                Some("openai"),
                "{pattern}"
            );
        }
        assert_eq!(service.secret_reaching_pattern("openai.com"), None);
        assert_eq!(service.secret_reaching_pattern("*.example.com"), None);
    }

    #[test]
    fn a_secret_bound_destination_requires_the_typed_transform_class() {
        let (service, _placeholder, _forwarder, _dir) =
            service_with("sk-live-zzz", &["api.openai.com"]);

        assert_eq!(
            service.opaque_refusal_reason("api.openai.com"),
            Some("destination requires secret substitution over typed HTTP")
        );
        assert_eq!(service.opaque_refusal_reason("example.com"), None);
    }

    /// Build a service bound to `hosts` via one minted secret, optionally
    /// carrying a per-VM TLS intermediate minted under a fresh host CA.
    fn service_with_termination(
        hosts: &[&str],
        attach_intermediate: bool,
    ) -> (Arc<SubstitutionService>, tempfile::TempDir) {
        let dir = tempdir().expect("create tempdir");
        let store = FileSecretStore::with_dir(dir.path());
        store
            .put(
                "local",
                "openai",
                &SecretBox::new(Box::new("sk-live-zzz".to_string())),
            )
            .expect("seed secret store");
        let resolver: Arc<dyn SecretResolver> =
            Arc::new(LocalResolver::new("local", Arc::new(store)));
        let mut reg = SubstitutionRegistry::new();
        let _placeholder = reg.mint(bearer_ref("openai", hosts));
        let forwarder = Arc::new(MockForwarder {
            seen: Mutex::new(None),
        });
        let admitted: Vec<(&str, u16)> = hosts.iter().map(|host| (*host, 443)).collect();
        let mut service = SubstitutionService::new(
            Arc::new(reg),
            resolver,
            forwarder,
            gate_admitting(&admitted),
        );
        if attach_intermediate {
            let intermediate = mvm_core::crypto::egress_ca::VmEgressCa::mint(hosts)
                .expect("mint the per-VM egress ca");
            service = service.with_tls_intermediate(intermediate);
        }
        (Arc::new(service), dir)
    }

    #[test]
    fn a_bound_host_with_an_intermediate_is_terminable_as_tls_on_443() {
        let (service, _dir) = service_with_termination(&["api.openai.com"], true);
        assert_eq!(
            service.terminable("api.openai.com", 443),
            Some(TerminationMode::Tls)
        );
    }

    #[test]
    fn a_bound_host_with_an_intermediate_is_terminable_as_cleartext_on_80() {
        let (service, _dir) = service_with_termination(&["api.openai.com"], true);
        assert_eq!(
            service.terminable("api.openai.com", 80),
            Some(TerminationMode::Cleartext)
        );
    }

    #[test]
    fn a_bound_host_without_an_intermediate_stays_refused() {
        let (service, _dir) = service_with_termination(&["api.openai.com"], false);
        assert_eq!(service.terminable("api.openai.com", 443), None);
    }

    #[test]
    fn an_unbound_host_is_not_terminable() {
        let (service, _dir) = service_with_termination(&["api.openai.com"], true);
        assert_eq!(service.terminable("example.com", 443), None);
    }

    #[test]
    fn explicit_redaction_and_replacement_require_the_typed_transform_class() {
        use mvm_core::policy::{
            RedactionAction, RedactionPolicy, RedactionProfile, ReversibleReplacementAction,
            ReversibleReplacementPolicy, ReversibleReplacementProfile,
        };

        let redaction = RedactionPolicy {
            profiles: vec![RedactionProfile {
                host: "redact.example".into(),
                action: RedactionAction::audit_only(),
            }],
            ..Default::default()
        };
        let replacement = ReversibleReplacementPolicy {
            profiles: vec![ReversibleReplacementProfile {
                host: "replace.example".into(),
                action: ReversibleReplacementAction {
                    enabled: true,
                    ..Default::default()
                },
            }],
            ..Default::default()
        };
        let (service, _placeholder, _forwarder, _dir) = service_with_policies(
            "sk-live-zzz",
            &["secret.example"],
            Some(redaction),
            Some(replacement),
        );

        assert_eq!(
            service.opaque_refusal_reason("redact.example"),
            Some(AUDIT_ONLY_OPAQUE_REFUSAL)
        );
        assert!(AUDIT_ONLY_OPAQUE_REFUSAL.contains("--allow-endpoint"));

        // The same rule decides a destination whose secrets mask but whose
        // PII is detect-only.
        let detect_pii = RedactionPolicy {
            profiles: vec![RedactionProfile {
                host: "pii.example".into(),
                action: RedactionAction {
                    pii: mvm_core::policy::PiiPolicy {
                        mode: Some("detect".into()),
                        categories: Vec::new(),
                    },
                    ..Default::default()
                },
            }],
            ..Default::default()
        };
        let (pii_service, _pii_placeholder, _pii_forwarder, _pii_dir) =
            service_with_policies("sk-live-zzz", &["secret.example"], Some(detect_pii), None);
        assert_eq!(
            pii_service.opaque_refusal_reason("pii.example"),
            Some(AUDIT_ONLY_OPAQUE_REFUSAL)
        );
        assert_eq!(
            service.opaque_refusal_reason("replace.example"),
            Some("destination requires reversible replacement over typed HTTP")
        );
        assert_eq!(service.opaque_refusal_reason("opaque.example"), None);
    }

    /// An audit-only default refuses an opaque tunnel with the audit-only
    /// reason and its `--allow-endpoint` remedy, as an audit-only profile does.
    #[test]
    fn an_audit_only_default_names_the_audit_only_remedy() {
        let redaction = mvm_core::policy::RedactionPolicy {
            default: mvm_core::policy::RedactionAction::audit_only(),
            profiles: Vec::new(),
        };
        let (service, _placeholder, _forwarder, _dir) =
            service_with_policies("sk-live-zzz", &["secret.example"], Some(redaction), None);
        assert_eq!(
            service.opaque_refusal_reason("anything.example"),
            Some(AUDIT_ONLY_OPAQUE_REFUSAL)
        );
    }

    #[test]
    fn curated_default_redaction_does_not_claim_to_transform_opaque_flows() {
        let (service, _placeholder, _forwarder, _dir) =
            service_with("sk-live-zzz", &["api.openai.com"]);

        assert_eq!(service.opaque_refusal_reason("opaque.example"), None);
    }
}

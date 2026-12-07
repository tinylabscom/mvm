//! Request preparation: the binding check that decides whether a placeholder
//! may be substituted for the destination a request will actually dial, and
//! the pre-connect decisions every request path shares.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use mvm_contract::ir::{AuthType, InjectionMode};
use mvm_contract::substitution::{
    LocatedPlaceholder, PlaceholderPosition, PrepareError, PreparedRequest, ProxyRequest,
    SubstitutionDriver, contains_minted_placeholder, locate_placeholders,
    prepare_request as prepare_request_core,
};
use mvm_core::substitution_wire::{WireRequest, WireResponse};
use url::Url;

use super::SubstitutionService;
use super::redaction::fail_closed_reason;
use super::sign::{SignRequest, sign_into_headers};
use crate::keyholder::{NetworkEndpoint, SignDispatchError, SubstituteError, SubstitutionRegistry};
use crate::supervisor::endpoint::reversible_replacement::ReplacementFlow;
use crate::supervisor::inspection::redactor::RedactionHits;

/// Errors from preparing a routed request for forwarding.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("request url `{0}` is not a valid absolute URL with a host")]
    BadUrl(String),
    #[error(transparent)]
    Substitute(#[from] SubstituteError),
    /// The signing path (SigV4/HMAC) refused or failed. Carries the
    /// bind-check refusal (`DestinationNotBound`), an unknown placeholder, the
    /// signer error, or a malformed/over-restricted request — every variant is
    /// fail-closed: `prepare_request` returns `Err` and nothing is forwarded.
    #[error(transparent)]
    Sign(#[from] SignDispatchError),
    /// A signing secret reached the forward path without the data the
    /// signature needs (e.g. a SigV4 secret with no `access_key_id`/`region`/
    /// `service` binding, or a request the canonical form can't be built from).
    /// Fail-closed: refuse rather than forward an unsigned request.
    #[error("refusing to forward: {0}")]
    Refused(String),
    #[error(
        "a secret placeholder is substituted only where its binding says; refusing one found here ({})",
        .0.refusal_label()
    )]
    PlaceholderOutOfPosition(PlaceholderPosition),
}

/// Substitute every placeholder in `req`'s headers against `endpoint`,
/// binding-checked to the request's destination host. Returns a request whose
/// headers carry the real credentials, ready to forward.
///
/// Refuses — before the request is forwarded — if a placeholder's destination
/// is not bound for that secret (claim 12) or the placeholder is unknown. The
/// destination host is taken from the request URL, so a guest can't point a
/// secret at `api.openai.com` in the binding but send the bytes elsewhere: the
/// bind-check uses the URL we will actually dial.
pub fn prepare_request(
    endpoint: &NetworkEndpoint<'_>,
    req: ProxyRequest,
) -> Result<PreparedRequest, ProxyError> {
    let dest = destination_host(&req.url)?;
    match prepare_request_core(endpoint, &dest, req) {
        Ok(prepared) => Ok(prepared),
        Err(PrepareError::MultipleSigningPlaceholders) => Err(ProxyError::Refused(
            "more than one signing placeholder in one request".into(),
        )),
        Err(PrepareError::MultiplePlaceholdersInField) => Err(ProxyError::Refused(
            "more than one secret placeholder in one request field".into(),
        )),
        Err(PrepareError::Driver(e)) => Err(e),
        Err(PrepareError::PlaceholderOutOfPosition(position)) => {
            Err(ProxyError::PlaceholderOutOfPosition(position))
        }
    }
}

impl<'a> SubstitutionDriver for NetworkEndpoint<'a> {
    type Error = ProxyError;

    fn auth_type(&self, placeholder: &str) -> Option<AuthType> {
        self.resolve_ref(placeholder).map(|r| r.auth_type)
    }

    fn inject_mode(&self, placeholder: &str) -> Option<InjectionMode> {
        self.resolve_ref(placeholder).map(|r| r.inject)
    }

    fn reflect(&self, placeholder: &str, guest: &str, wire: &str) {
        self.observe_wire_form(placeholder, guest, wire);
    }
    fn substitute(
        &self,
        placeholder: &str,
        destination: &str,
        text: &str,
    ) -> Result<String, ProxyError> {
        Ok(self
            .substitute_bound_credential(placeholder, destination, text)
            .map(|z| z.to_string())?)
    }

    fn sign(
        &self,
        placeholder: &str,
        destination: &str,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<Vec<(String, String)>, ProxyError> {
        let auth_type = self
            .resolve_ref(placeholder)
            .map(|r| r.auth_type)
            .ok_or(ProxyError::Substitute(SubstituteError::UnknownPlaceholder))?;
        let sign_req = SignRequest::builder()
            .with_placeholder(placeholder)
            .with_auth_type(auth_type)
            .with_dest(destination)
            .with_method(method)
            .with_url(url)
            .with_body(body)
            .build();
        let mut headers = headers.to_vec();
        sign_into_headers(self, &sign_req, &mut headers)?;
        Ok(headers)
    }
}

/// The destination host (no port) from an absolute URL.
pub(crate) fn destination_host(url: &str) -> Result<String, ProxyError> {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .ok_or_else(|| ProxyError::BadUrl(url.to_string()))
}

/// The `host:port` the egress gate decides on, using the scheme's default port
/// when the URL omits one. `None` when the URL has no parseable host or port —
/// which the caller treats as a claim-10 refusal (fail closed).
/// The host and port the forward leg will dial for `url`, keyed the way the
/// HTTP client asks its resolver.
fn url_host_and_port(url: &str) -> Option<(String, u16)> {
    let u = Url::parse(url).ok()?;
    Some((u.host_str()?.to_string(), u.port_or_known_default()?))
}

fn url_host_port(url: &str) -> Option<String> {
    let u = Url::parse(url).ok()?;
    match (u.host_str(), u.port_or_known_default()) {
        (Some(host), Some(port)) => Some(format!("{host}:{port}")),
        _ => None,
    }
}

/// The reason a peer destination is refused, as recorded in the chain.
const REASON_PEER_DESTINATION: &str = "peer_destination";
/// The reason a destination the network policy does not admit is refused.
/// The FlowMux connect path records the same word for the same decision.
const REASON_POLICY_DENIED: &str = "policy_denied";
/// The reason a production request for plain HTTP the policy did not opt into
/// is refused; the FlowMux connect path records the same word.
const REASON_CLEARTEXT_DENIED: &str = "cleartext_denied";

/// What the workload is told when production refuses its plain HTTP.
fn cleartext_refusal(host: &str, port: u16) -> WireResponse {
    let reason = mvm_runtime::vmm::egress_gate::DenyReason::CleartextNotAdmitted {
        host: host.to_string(),
        port,
    };
    WireResponse::Refused {
        message: reason.to_string(),
    }
}

/// The reason a request whose URL names no `host:port` is refused.
const REASON_MALFORMED: &str = "malformed";
/// What a refusal records as its destination when the URL names none.
pub(super) const UNPARSEABLE_DESTINATION: &str = "unparseable";
/// The reason a request carrying a placeholder in its body is refused.
pub(crate) const REASON_PLACEHOLDER_IN_BODY: &str = "placeholder_in_body";
/// What the workload is told when it sends a placeholder in a request body.
pub(crate) const PLACEHOLDER_IN_BODY_MESSAGE: &str =
    "a secret placeholder is never substituted in a request body; refusing the request";

/// Finds a minted placeholder in a body that arrives in chunks, including one
/// split across two chunks.
///
/// A placeholder that is not substituted would go to the destination as the
/// token itself, authenticated to nobody, so the request is refused instead.
/// The check sees each chunk before the streaming redactor, which holds back
/// far more than a placeholder's length, releases any of it.
pub(super) struct BodyPlaceholderScan {
    /// The last `SECRET_PLACEHOLDER_LEN - 1` bytes seen, the most of a
    /// placeholder that can end one chunk.
    carry: zeroize::Zeroizing<Vec<u8>>,
}

impl BodyPlaceholderScan {
    pub(super) fn new() -> Self {
        Self {
            carry: zeroize::Zeroizing::new(Vec::new()),
        }
    }

    /// Whether the body, extended by `chunk`, now contains a placeholder.
    ///
    /// A placeholder lies wholly inside `chunk`, or starts in the carried tail
    /// and ends within `chunk`'s first `SECRET_PLACEHOLDER_LEN - 1` bytes, so
    /// those two places are all that need checking.
    pub(super) fn found_in(&mut self, chunk: &[u8]) -> bool {
        use mvm_contract::substitution::{SECRET_PLACEHOLDER_LEN, contains_minted_placeholder};
        let reach = SECRET_PLACEHOLDER_LEN - 1;
        let head = &chunk[..chunk.len().min(reach)];
        let mut seam = zeroize::Zeroizing::new(Vec::with_capacity(self.carry.len() + head.len()));
        seam.extend_from_slice(&self.carry);
        seam.extend_from_slice(head);
        let found = contains_minted_placeholder(&seam) || contains_minted_placeholder(chunk);
        let tail = if chunk.len() >= reach {
            &chunk[chunk.len() - reach..]
        } else {
            &seam[seam.len().saturating_sub(reach)..]
        };
        self.carry = zeroize::Zeroizing::new(tail.to_vec());
        found
    }
}

/// Why the claim-10 gate refuses `target`, or `None` when it admits it.
///
/// `target` is the request's `host:port`, and `None` when the URL has no
/// parseable one. The returned label is chosen here from a fixed set, so the
/// chain entry built from it carries nothing the workload sent.
#[cfg(test)]
fn claim10_refusal(
    gate: &mvm_runtime::vmm::egress_gate::EgressGate,
    target: Option<&str>,
) -> Option<&'static str> {
    target
        .ok_or(REASON_MALFORMED)
        .and_then(|target| claim10_result(gate.decide_request(target)))
        .err()
}

/// The gate's decision for `target`: the addresses it admitted, or the fixed
/// label of why not. A restricted address records its class
/// (`cloud_metadata`, `private_range`), every other policy refusal
/// `policy_denied`.
fn claim10_result(
    verdict: mvm_runtime::vmm::egress_gate::EgressVerdict,
) -> Result<Vec<std::net::IpAddr>, &'static str> {
    use mvm_runtime::vmm::egress_gate::EgressVerdict;
    match verdict {
        EgressVerdict::Allow { ips, .. } => Ok(ips),
        EgressVerdict::Malformed => Err(REASON_MALFORMED),
        EgressVerdict::Deny(reason) => Err(match reason.audit_label() {
            "policy_denied" => REASON_POLICY_DENIED,
            label => label,
        }),
    }
}

const REASON_AUDIT_UNAVAILABLE: &str = "audit_unavailable";

fn claim10_with_resolver(
    gate: &mvm_runtime::vmm::egress_gate::EgressGate,
    sink: Option<&dyn mvm_core::audit_sink::AuditSink>,
    target: &str,
    resolve: impl Fn(&str) -> std::io::Result<Vec<std::net::IpAddr>>,
) -> Result<Vec<std::net::IpAddr>, &'static str> {
    let audit_failed = std::cell::Cell::new(false);
    let verdict = gate.decide_request_with(target, |name| {
        let recorded = sink
            .ok_or_else(|| std::io::Error::other("live DNS requires a bound audit sink"))
            .and_then(|sink| {
                sink.record(
                    "dns.admitted",
                    std::collections::BTreeMap::from([("qname".into(), name.into())]),
                )
            });
        if let Err(error) = recorded {
            tracing::warn!(%error, "HTTP live DNS refused before resolving");
            audit_failed.set(true);
            return Err(error);
        }
        resolve(name)
    });
    if audit_failed.get() {
        Err(REASON_AUDIT_UNAVAILABLE)
    } else {
        claim10_result(verdict)
    }
}

/// Capture per-secret audit metadata and the placeholder for every request
/// position carrying a known token, before substitution consumes the request.
/// `resolve_meta` touches no secret value.
pub(crate) fn collect_substituted_meta(
    endpoint: &NetworkEndpoint<'_>,
    placeholders: &[LocatedPlaceholder],
) -> Vec<SubstitutedSecret> {
    placeholders
        .iter()
        .filter_map(|located| {
            endpoint
                .resolve_meta(&located.placeholder)
                .map(|(name, auth_type)| SubstitutedSecret {
                    name,
                    auth_type,
                    placeholder: located.placeholder.clone(),
                })
        })
        .collect()
}

/// One substituted secret in a prepared flow.
pub(super) struct SubstitutedSecret {
    pub(super) name: String,
    pub(super) auth_type: AuthType,
    pub(super) placeholder: String,
}

/// Security state retained from request preparation through response
/// completion. It contains metadata and rewrite state, never an extra copy of
/// the request or a credential value.
pub(super) struct PreparedFlow {
    pub(super) request: Option<PreparedRequest>,
    pub(super) destination: Option<String>,
    pub(super) substituted: Vec<SubstitutedSecret>,
    pub(super) replacement_flow: ReplacementFlow,
    pub(super) replacement_proofs: Vec<mvm_core::policy::RewriteProofRecord>,
    pub(super) redaction_hits: RedactionHits,
    pub(super) redaction_action: mvm_core::policy::RedactionAction,
}

impl SubstitutionService {
    /// Hold a request that carries the placeholder of a secret bound with
    /// `approve = "ask"` until an approval backend answers. Only a placeholder
    /// that would actually be substituted here asks: one the destination is
    /// not bound for is refused later without bothering anyone.
    async fn approve_secret_use(
        &self,
        placeholders: &[LocatedPlaceholder],
        destination: Option<&str>,
    ) -> Result<(), &'static str> {
        if self.approval_required.is_empty() {
            return Ok(());
        }
        let Some(destination) = destination else {
            return Ok(());
        };
        let mut asked: Vec<&str> = Vec::new();
        for located in placeholders {
            let Some(secret) = self.registry.resolve(&located.placeholder) else {
                continue;
            };
            if !self.approval_required.contains(&secret.name)
                || !mvm_contract::ir::host_is_bound(&secret.allowed_hosts, destination)
                || located.position.mode().as_ref() != Some(&secret.inject)
                || asked.contains(&secret.name.as_str())
            {
                continue;
            }
            asked.push(&secret.name);
            let subject =
                crate::supervisor::endpoint::runtime_approval::ApprovalSubject::SecretUse {
                    secret: secret.name.clone(),
                    destination: destination.to_string(),
                };
            if let crate::supervisor::endpoint::runtime_approval::ApprovalVerdict::Denied {
                reason,
            } = self.approver.decide(&subject).await
            {
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Keep blocking DNS and its synchronous audit outside the async worker.
    async fn admitted_http_addresses(
        &self,
        target: Option<&str>,
    ) -> Result<Vec<std::net::IpAddr>, &'static str> {
        let target = target.ok_or(REASON_MALFORMED)?.to_owned();
        let sink = match &self.recorder {
            Some(recorder) => recorder.bound_audit_sink().map_err(|error| {
                tracing::warn!(%error, "HTTP bound audit sink unavailable");
                REASON_AUDIT_UNAVAILABLE
            })?,
            None => None,
        };
        let gate = std::sync::Arc::clone(&self.egress_gate);
        tokio::task::spawn_blocking(move || {
            claim10_with_resolver(&gate, sink.as_deref(), &target, |name| {
                crate::supervisor::datapath::dns_resolver::resolve_hostname_ips(
                    name,
                    std::time::Duration::from_secs(30),
                )
            })
        })
        .await
        .map_err(|error| {
            tracing::warn!(%error, "HTTP destination admission worker failed");
            "resolution_failed"
        })?
    }

    /// Apply each pre-connect decision before preparing the forwarded request.
    pub(super) async fn prepare_flow(
        &self,
        wire: WireRequest,
    ) -> Result<PreparedFlow, WireResponse> {
        let body = match B64.decode(wire.body_b64.as_bytes()) {
            Ok(b) => b,
            Err(e) => {
                self.audit_flow_refused(UNPARSEABLE_DESTINATION, REASON_MALFORMED)
                    .await;
                return Err(WireResponse::Refused {
                    message: format!("bad body encoding: {e}"),
                });
            }
        };
        let Some(url) = crate::supervisor::endpoint::canonical_url(wire.url) else {
            self.audit_flow_refused(UNPARSEABLE_DESTINATION, REASON_MALFORMED)
                .await;
            return Err(WireResponse::Refused {
                message: "the request URL host names no destination".into(),
            });
        };
        let req = ProxyRequest {
            method: wire.method,
            url,
            headers: wire.headers,
            body,
        };
        // Per-request endpoint: two refs, cheap; the registry is read-only
        // after admission minted its placeholders.
        let registry: &SubstitutionRegistry = &self.registry;
        let endpoint =
            NetworkEndpoint::new(registry, self.resolver.as_ref()).observed_by(&self.reflection);
        // Capture audit metadata (name + auth-type per substituted secret, and
        // the destination) before `prepare_request` consumes `req`.
        let destination = destination_host(&req.url).ok();
        // Claim-10: gate the full host:port against the VM's admitted network
        // policy before anything reaches the wire. Fail closed — a URL without a
        // parseable host:port, or a destination the policy doesn't admit, is
        // refused here, and the refusal is chain-signed so a workload probing
        // destinations it was not admitted to leaves a record.
        //
        // A peer name is refused here even when the plan binds it. Peer
        // traffic goes over FlowMux as raw TCP; this leg substitutes secrets
        // into outbound HTTP, and whether a peer request should receive a
        // substituted credential is a question nobody has answered. Refusing
        // is the conservative answer and, unlike falling through to
        // `decide_request`, it says so.
        if let Some(host) = destination.as_deref()
            && mvm_contract::peer::PeerName::is_peer_target(host)
        {
            self.audit_flow_refused(host, REASON_PEER_DESTINATION).await;
            return Err(WireResponse::Refused {
                message: "peer destinations are not reachable through the substitution proxy"
                    .into(),
            });
        }
        let target = url_host_port(&req.url);
        match self.admitted_http_addresses(target.as_deref()).await {
            Ok(ips) => {
                // The forward leg connects to exactly these; see `pinned_dns`.
                if let Some((host, port)) = url_host_and_port(&req.url) {
                    // The request leg knows the scheme a spliced flow hides,
                    // so it asks the gate about plain HTTP on any port.
                    if Url::parse(&req.url).is_ok_and(|u| u.scheme() == "http")
                        && self.egress_gate.refuses_cleartext(&host, port)
                    {
                        self.audit_flow_refused(&format!("{host}:{port}"), REASON_CLEARTEXT_DENIED)
                            .await;
                        return Err(cleartext_refusal(&host, port));
                    }
                    // Keep the blocking lookups off the async worker. A
                    // failed worker leaves them for the check below.
                    if let Some(pin) = self.pending_rule_pins(&host)
                        && let Err(error) = tokio::task::spawn_blocking(pin).await
                    {
                        tracing::warn!(%error, "ruled-name lookup worker failed");
                    }
                    if self.pinned_name_has_rules(&host, port) {
                        self.audit_flow_refused(
                            &format!("{host}:{port}"),
                            super::classify::REASON_PINNED_NAME_REQUIRED,
                        )
                        .await;
                        return Err(WireResponse::Refused {
                            message: super::classify::PINNED_NAME_REQUIRED_REFUSAL.into(),
                        });
                    }
                    self.admitted.record(&host, port, ips);
                    // Then what the request may do there. The path is the
                    // URL's own, the one the forward leg will send.
                    let path = Url::parse(&req.url)
                        .map(|u| u.path().to_string())
                        .unwrap_or_default();
                    if let Err(reason) = self.enforce_routes(&host, port, &req.method, &path).await
                    {
                        return Err(WireResponse::Refused {
                            message: format!(
                                "egress route refused {} {host}:{port} ({reason})",
                                super::routing::method_label(&req.method)
                            ),
                        });
                    }
                }
            }
            Err(reason) => {
                if reason == REASON_AUDIT_UNAVAILABLE {
                    return Err(WireResponse::Refused {
                        message: "destination audit unavailable".into(),
                    });
                }
                let recorded = target
                    .as_deref()
                    .or(destination.as_deref())
                    .unwrap_or(UNPARSEABLE_DESTINATION);
                self.audit_flow_refused(recorded, reason).await;
                if reason == REASON_CLEARTEXT_DENIED
                    && let Some((host, port)) = url_host_and_port(&req.url)
                {
                    return Err(cleartext_refusal(&host, port));
                }
                return Err(WireResponse::Refused {
                    message: "egress destination not admitted by network policy (claim-10)".into(),
                });
            }
        }
        // No binding substitutes into a request body. URL placeholders are
        // allowed only in the path/query positions their signed binding names;
        // `prepare_request` validates those positions below.
        if contains_minted_placeholder(&req.body) {
            self.audit_flow_refused(
                destination.as_deref().unwrap_or(UNPARSEABLE_DESTINATION),
                REASON_PLACEHOLDER_IN_BODY,
            )
            .await;
            return Err(WireResponse::Refused {
                message: PLACEHOLDER_IN_BODY_MESSAGE.into(),
            });
        }
        let placeholders = locate_placeholders(&req.url, &req.headers);
        let substituted = collect_substituted_meta(&endpoint, &placeholders);
        // Resolve the per-destination redaction action; clone so it outlives
        // `req` (which `redact_outbound` then `prepare_request` consume).
        let action = destination
            .as_deref()
            .map(|d| {
                crate::supervisor::inspection::redactor::resolve_redaction(
                    &self.redaction_policy,
                    d,
                )
                .clone()
            })
            .unwrap_or_default();
        let replacement_action = destination
            .as_deref()
            .map(|d| {
                crate::supervisor::endpoint::reversible_replacement::resolve_replacement(
                    &self.reversible_replacement_policy,
                    d,
                )
                .clone()
            })
            .unwrap_or_default();
        // Fail closed: a body we can't scan in cleartext is a silent bypass. A
        // compressed body, or one over the scan cap, to a redaction-opted-in
        // destination is refused before any forward leg runs.
        if let Some(reason) = fail_closed_reason(&req.headers, req.body.len(), &action) {
            self.audit_fail_closed(destination.as_deref(), reason).await;
            return Err(WireResponse::Refused {
                message: "egress redaction enabled for destination but body is \
                          compressed or over the scan cap; refusing (fail-closed)"
                    .into(),
            });
        }
        // Whether the request smuggled a host placeholder at all — decides if a
        // refusal is a claim-12 placeholder drop (audited) or a plain bad request.
        let carried_placeholder = !placeholders.is_empty();
        // Scrub undeclared secret-shaped / PII content before any
        // substitution. Runs first so a declared placeholder (not secret-shaped,
        // host-reserved) survives to be substituted, while an undeclared secret
        // the guest put in the body or a non-placeholder header is masked and
        // never reaches the wire.
        if let Err(reason) = self
            .approve_secret_use(&placeholders, destination.as_deref())
            .await
        {
            self.audit_flow_refused(
                destination.as_deref().unwrap_or(UNPARSEABLE_DESTINATION),
                reason,
            )
            .await;
            return Err(WireResponse::Refused {
                message: format!("use of a secret that needs approval was refused ({reason})"),
            });
        }
        let mut req = req;
        if self.registry.injects_a_credential() {
            // A value this VM substitutes can come back in a response, which
            // has to be readable to be scrubbed. Ask for it unencoded.
            super::reflection::request_identity_encoding(&mut req.headers);
        }
        let mut replacement_flow = self
            .replacement_engine
            .start_flow(&self.tenant, &replacement_action);
        let replacement_proofs = self.replace_outbound(&mut req, &mut replacement_flow);
        let (req, redaction_hits) = match self.redact_outbound(req, &action) {
            Ok(redacted) => redacted,
            Err(_) => {
                self.audit_fail_closed(destination.as_deref(), "fail_closed_detector")
                    .await;
                return Err(WireResponse::Refused {
                    message: "sensitive-data detector failed closed; refusing request".into(),
                });
            }
        };
        let prepared = match prepare_request(&endpoint, req) {
            Ok(p) => p,
            Err(ProxyError::PlaceholderOutOfPosition(position)) => {
                self.audit_flow_refused(
                    destination.as_deref().unwrap_or(UNPARSEABLE_DESTINATION),
                    position.refusal_label(),
                )
                .await;
                if carried_placeholder {
                    self.audit_placeholder_dropped(destination.as_deref()).await;
                }
                return Err(WireResponse::Refused {
                    message: ProxyError::PlaceholderOutOfPosition(position).to_string(),
                });
            }
            Err(e) => {
                // A placeholder-bearing request refused before forwarding is a
                // claim-12 drop — audit it (metadata only). A refusal with no
                // placeholder is a plain bad request and not secret-relevant.
                if carried_placeholder {
                    self.audit_placeholder_dropped(destination.as_deref()).await;
                }
                return Err(WireResponse::Refused {
                    message: e.to_string(),
                });
            }
        };
        Ok(PreparedFlow {
            request: Some(prepared),
            destination,
            substituted,
            replacement_flow,
            replacement_proofs,
            redaction_hits,
            redaction_action: action,
        })
    }
}

#[cfg(test)]
mod dns_audit_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyholder::SubstitutionRegistry;
    use crate::supervisor::endpoint::network_endpoint_proxy::test_support::{
        bearer_ref, resolver_with,
    };

    fn minted_placeholder() -> String {
        let mut reg = SubstitutionRegistry::new();
        reg.mint(bearer_ref("openai", &["api.openai.com"]))
            .as_str()
            .to_string()
    }

    fn policy_host(host: &str) -> Option<String> {
        destination_host(&format!("https://{host}/v1")).ok()
    }

    #[test]
    fn established_host_names_keep_their_ascii_form() {
        for (written, ascii) in [
            ("api.openai.com", "api.openai.com"),
            ("API.OpenAI.com", "api.openai.com"),
            ("b\u{fc}cher.example", "xn--bcher-kva.example"),
            ("B\u{dc}CHER.example", "xn--bcher-kva.example"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
            ("\u{4f8b}\u{3048}.jp", "xn--r8jz45g.jp"),
            ("\u{5d0}\u{5d1}.example", "xn--4dbc.example"),
        ] {
            assert_eq!(policy_host(written).as_deref(), Some(ascii), "{written:?}");
        }
    }

    /// The host-name tables stop at Unicode 16.0, so a label using a code
    /// point assigned later has no policy host: the request is refused as an
    /// unparseable destination instead of reaching a policy match.
    #[test]
    fn a_label_using_a_code_point_assigned_in_unicode_17_is_refused() {
        for host in [
            "\u{88f}.example",
            "a\u{c5c}.example",
            "\u{323b0}.example",
            // The same three labels already in their ASCII form.
            "xn--7xb.example",
            "xn--a-s7e.example",
            "xn--031o.example",
        ] {
            assert_eq!(policy_host(host), None, "{host:?}");
            assert!(matches!(
                destination_host(&format!("https://{host}/")),
                Err(ProxyError::BadUrl(_))
            ));
        }
    }

    #[test]
    fn invalid_labels_stay_refused() {
        for host in [
            "\u{301}a.example",  // leading combining mark
            "a\u{5d0}.example",  // left-to-right and right-to-left letters in one label
            "a\u{e000}.example", // private-use code point
            "a\u{378}.example",  // never assigned
            "xn--a-ecp.example", // ASCII form that does not round-trip
        ] {
            assert_eq!(policy_host(host), None, "{host:?}");
        }
    }

    #[test]
    fn substituted_metadata_covers_headers_basic_auth_and_url_positions() {
        let (_dir, resolver) = resolver_with("openai", "sk-live-zzz");
        let mut registry = SubstitutionRegistry::new();
        let placeholder = registry.mint(bearer_ref("openai", &["api.openai.com"]));
        let endpoint = NetworkEndpoint::new(&registry, &resolver);
        let token = placeholder.as_str();
        let url = format!("https://api.openai.com/{token}?key={token}");
        let basic = B64.encode(format!("user:{token}"));
        let headers = vec![
            ("authorization".into(), format!("Basic {basic}")),
            ("x-api-key".into(), token.to_string()),
        ];
        let located = locate_placeholders(&url, &headers);

        let substituted = collect_substituted_meta(&endpoint, &located);
        assert_eq!(substituted.len(), 4);
        for secret in substituted {
            assert_eq!(secret.name, "openai");
            assert_eq!(secret.auth_type, AuthType::Bearer);
            assert_eq!(secret.placeholder, token);
        }
    }

    /// A placeholder is found wherever the body is cut, including cuts that
    /// split it between two chunks.
    #[test]
    fn a_placeholder_split_at_any_offset_is_found() {
        let body = format!("{{\"text\":\"{}\"}}", minted_placeholder());
        for cut in 0..=body.len() {
            let mut scan = BodyPlaceholderScan::new();
            let (first, second) = body.as_bytes().split_at(cut);
            let found = scan.found_in(first) || scan.found_in(second);
            assert!(found, "missed a placeholder split at byte {cut}");
        }
    }

    /// Byte-at-a-time delivery is the worst case for the carry.
    #[test]
    fn a_placeholder_delivered_one_byte_at_a_time_is_found() {
        let body = format!("prefix {} suffix", minted_placeholder());
        let mut scan = BodyPlaceholderScan::new();
        assert!(body.as_bytes().iter().any(|byte| scan.found_in(&[*byte])));
    }

    /// A body that only mentions the prefix, even split the same way, passes.
    #[test]
    fn a_body_mentioning_the_prefix_is_not_refused() {
        let body = b"see mvm-secret-deadbeef and the mvm-secret- prefix in the docs";
        for cut in 0..=body.len() {
            let mut scan = BodyPlaceholderScan::new();
            let (first, second) = body.split_at(cut);
            assert!(!scan.found_in(first) && !scan.found_in(second), "{cut}");
        }
    }

    /// Each refusal is named by a fixed label, and an admitted destination is
    /// not a refusal at all. The label is all the chain entry says about why.
    #[test]
    fn a_claim10_refusal_is_named_by_a_fixed_label() {
        use crate::supervisor::endpoint::network_endpoint_proxy::test_support::gate_admitting;
        let gate = gate_admitting(&[("93.184.216.34", 443)]);

        assert_eq!(claim10_refusal(&gate, Some("93.184.216.34:443")), None);
        assert_eq!(
            claim10_refusal(&gate, Some("93.184.216.34:80")),
            Some(REASON_POLICY_DENIED)
        );
        assert_eq!(
            claim10_refusal(&gate, Some("elsewhere.example:443")),
            Some(REASON_POLICY_DENIED)
        );
        assert_eq!(
            claim10_refusal(&gate, Some("no-port")),
            Some(REASON_MALFORMED)
        );
        assert_eq!(claim10_refusal(&gate, None), Some(REASON_MALFORMED));
    }

    #[test]
    fn prepares_request_with_real_credential_for_a_bound_host() {
        let (_dir, resolver) = resolver_with("openai", "sk-live-zzz");
        let mut reg = SubstitutionRegistry::new();
        let ph = reg.mint(bearer_ref("openai", &["api.openai.com"]));
        let endpoint = NetworkEndpoint::new(&reg, &resolver);

        let req = ProxyRequest {
            method: "POST".into(),
            url: "https://api.openai.com/v1/chat".into(),
            headers: vec![
                ("authorization".into(), format!("Bearer {}", ph.as_str())),
                ("content-type".into(), "application/json".into()),
            ],
            body: b"{}".to_vec(),
        };
        let prepared = prepare_request(&endpoint, req).unwrap();
        assert_eq!(
            prepared.headers[0],
            ("authorization".into(), "Bearer sk-live-zzz".into())
        );
        // A header without a placeholder is untouched.
        assert_eq!(prepared.headers[1].1, "application/json");
    }

    #[test]
    fn refuses_a_request_to_an_unbound_host() {
        let (_dir, resolver) = resolver_with("openai", "sk-live-zzz");
        let mut reg = SubstitutionRegistry::new();
        let ph = reg.mint(bearer_ref("openai", &["api.openai.com"]));
        let endpoint = NetworkEndpoint::new(&reg, &resolver);

        let req = ProxyRequest {
            method: "POST".into(),
            url: "https://evil.example.com/x".into(),
            headers: vec![("authorization".into(), format!("Bearer {}", ph.as_str()))],
            body: vec![],
        };
        let err = prepare_request(&endpoint, req).unwrap_err();
        assert!(matches!(err, ProxyError::Substitute(_)));
    }

    #[test]
    fn passes_through_a_request_without_a_placeholder() {
        let (_dir, resolver) = resolver_with("openai", "sk-live-zzz");
        let reg = SubstitutionRegistry::new();
        let endpoint = NetworkEndpoint::new(&reg, &resolver);

        let req = ProxyRequest {
            method: "GET".into(),
            url: "https://api.openai.com/v1".into(),
            headers: vec![("authorization".into(), "Bearer ya29.real-token".into())],
            body: vec![],
        };
        let prepared = prepare_request(&endpoint, req.clone()).unwrap();
        assert_eq!(prepared.headers, req.headers);
    }

    #[test]
    fn rejects_a_url_without_a_host() {
        let (_dir, resolver) = resolver_with("openai", "sk-live-zzz");
        let reg = SubstitutionRegistry::new();
        let endpoint = NetworkEndpoint::new(&reg, &resolver);
        let req = ProxyRequest {
            method: "GET".into(),
            url: "not a url".into(),
            headers: vec![],
            body: vec![],
        };
        assert!(matches!(
            prepare_request(&endpoint, req).unwrap_err(),
            ProxyError::BadUrl(_)
        ));
    }
}

#[cfg(test)]
mod server_tests {
    use crate::framing::{read_json_frame, write_json_frame};
    use crate::supervisor::endpoint::network_endpoint_proxy::MAX_FRAME_BYTES;
    use crate::supervisor::endpoint::network_endpoint_proxy::test_support::{
        gate_admitting, service_with, service_with_gate,
    };
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;
    use mvm_core::substitution_wire::{WireRequest, WireResponse};
    use std::sync::Arc;
    use tokio::net::{UnixListener, UnixStream};

    /// A destination the gate admits is forwarded — the gate lets an admitted
    /// `host:port` through to the substitution + forward path unchanged.
    #[tokio::test]
    async fn vm_gate_allows_destination_bound_secret_without_tool_attribution() {
        // A public literal IP (loopback / private ranges are mandatory-deny at
        // decision time, so they can never stand in for an admitted destination).
        let (service, ph, forwarder, _dir) = service_with_gate(
            "sk-live-zzz",
            &["93.184.216.34"],
            gate_admitting(&[("93.184.216.34", 80)]),
        );
        let wire = WireRequest {
            method: "POST".into(),
            url: "http://93.184.216.34/v1".into(),
            headers: vec![("authorization".into(), format!("Bearer {ph}"))],
            body_b64: B64.encode(b"{}"),
        };
        let resp = service.process(wire).await;
        assert!(matches!(resp, WireResponse::Ok { .. }), "{resp:?}");
        let seen = forwarder.seen.lock().unwrap();
        let sent = seen.as_ref().expect("admitted destination forwarded");
        assert_eq!(
            sent.headers[0],
            ("authorization".into(), "Bearer sk-live-zzz".into())
        );
    }

    /// A destination the gate does NOT admit is refused before any forward — the
    /// mock forwarder never sees it, so no placeholder-substituted credential can
    /// cross to an unadmitted host.
    #[tokio::test]
    async fn gate_non_admitted_destination_is_refused_before_forward() {
        // The secret binding would allow the request host, proving the gate is the
        // outer fence: it refuses a destination the gate's allow-list omits even
        // though the credential is bound to it.
        // Gate admits a *different* public host than the request targets.
        let (service, ph, forwarder, _dir) = service_with_gate(
            "sk-live-zzz",
            &["93.184.216.34"],
            gate_admitting(&[("1.1.1.1", 443)]),
        );
        let wire = WireRequest {
            method: "POST".into(),
            url: "http://93.184.216.34/v1".into(),
            headers: vec![("authorization".into(), format!("Bearer {ph}"))],
            body_b64: B64.encode(b"{}"),
        };
        let resp = service.process(wire).await;
        match resp {
            WireResponse::Refused { message } => assert!(
                message.contains("claim-10"),
                "expected claim-10 refusal, got: {message}"
            ),
            WireResponse::Ok { .. } => panic!("unadmitted destination was forwarded"),
        }
        // The credential-bearing request never reached the forward leg.
        assert!(
            forwarder.seen.lock().unwrap().is_none(),
            "forwarder must not see a request the gate refused (no secret crosses)"
        );
    }

    /// A deny-all gate refuses even a destination the secret binding would allow —
    /// the gate is the outer claim-10 fence, applied before substitution/forward.
    #[tokio::test]
    async fn gate_deny_all_refuses_before_forward() {
        // A public address, so the refusal is the deny-all policy's and not the
        // mandatory-deny ranges', which would refuse loopback under any gate.
        let (service, ph, forwarder, _dir) = service_with_gate(
            "sk-live-zzz",
            &["93.184.216.34"],
            Arc::new(mvm_runtime::vmm::egress_gate::EgressGate::default_deny()),
        );
        let wire = WireRequest {
            method: "POST".into(),
            url: "http://93.184.216.34/v1".into(),
            headers: vec![("authorization".into(), format!("Bearer {ph}"))],
            body_b64: B64.encode(b"{}"),
        };
        let resp = service.process(wire).await;
        assert!(
            matches!(&resp, WireResponse::Refused { message } if message.contains("claim-10")),
            "{resp:?}"
        );
        assert!(
            forwarder.seen.lock().unwrap().is_none(),
            "deny-all must refuse before the forward leg"
        );
    }

    /// A production gate over `rules`, each address-literal host pinned.
    fn production_gate(
        rules: Vec<mvm_core::network_policy::HostPort>,
    ) -> Arc<mvm_runtime::vmm::egress_gate::EgressGate> {
        let now = mvm_core::util::time::utc_timestamp_now();
        let expires = (now
            .checked_add(std::time::Duration::from_secs(3600))
            .unwrap())
        .to_rfc3339_offset();
        let now = now.to_rfc3339_offset();
        let mut pins = mvm_core::policy::dns_pin::DnsPinRegistry::new();
        for rule in &rules {
            if let Ok(ip) = rule.host.parse::<std::net::IpAddr>()
                && pins.lookup(&rule.host).is_none()
            {
                pins.add(mvm_core::policy::dns_pin::DnsPin::at(
                    rule.host.as_str(),
                    vec![ip],
                    now.as_str(),
                    expires.as_str(),
                ));
            }
        }
        let policy = mvm_core::network_policy::NetworkPolicy::allow_list(rules);
        Arc::new(
            mvm_runtime::vmm::egress_gate::EgressGate::from_network_policy(&policy, &pins, &now)
                .refusing_cleartext(),
        )
    }

    fn get(url: &str) -> WireRequest {
        WireRequest {
            method: "GET".into(),
            url: url.into(),
            headers: Vec::new(),
            body_b64: String::new(),
        }
    }

    /// Under production an `http://` upstream is refused before the forward
    /// leg on any port the allow-list admits, not only port 80: the request
    /// leg knows the scheme, which a spliced flow does not.
    #[tokio::test]
    async fn production_refuses_an_http_upstream_before_forward() {
        use mvm_core::network_policy::HostPort;
        let (service, _ph, forwarder, _dir) = service_with_gate(
            "sk-live-zzz",
            &["93.184.216.34"],
            production_gate(vec![
                HostPort::new("93.184.216.34", 8080),
                HostPort::new("93.184.216.34", 80),
            ]),
        );
        for url in ["http://93.184.216.34:8080/v1", "http://93.184.216.34/v1"] {
            match service.process(get(url)).await {
                WireResponse::Refused { message } => assert!(
                    message.contains("--allow-host http://93.184.216.34:"),
                    "{url}: {message}"
                ),
                WireResponse::Ok { .. } => panic!("{url} was forwarded in production"),
            }
        }
        assert!(forwarder.seen.lock().unwrap().is_none());
    }

    /// The opt-in admits the `http://` upstream it names, and `https://` on
    /// the same admitted port never needed one.
    #[tokio::test]
    async fn production_forwards_an_opted_in_http_upstream_and_any_https_one() {
        use mvm_core::network_policy::HostPort;
        for (rule, url) in [
            (
                HostPort::new("93.184.216.34", 8080).with_cleartext(),
                "http://93.184.216.34:8080/v1",
            ),
            (
                HostPort::new("93.184.216.34", 8080),
                "https://93.184.216.34:8080/v1",
            ),
            // A URL carries an IPv6 host in brackets; the opt-in still matches.
            (
                HostPort::new("2606:4700:4700::1111", 80).with_cleartext(),
                "http://[2606:4700:4700::1111]/v1",
            ),
        ] {
            let (service, _ph, forwarder, _dir) = service_with_gate(
                "sk-live-zzz",
                &["93.184.216.34"],
                production_gate(vec![rule]),
            );
            let resp = service.process(get(url)).await;
            assert!(matches!(resp, WireResponse::Ok { .. }), "{url}: {resp:?}");
            assert!(forwarder.seen.lock().unwrap().is_some(), "{url}");
        }
    }

    /// The peer refusal holds on every service. It does not sit behind an
    /// optional gate, which would let a service built without one forward a peer name to
    /// the forward leg like any other host.
    #[tokio::test]
    async fn a_peer_destination_is_refused_by_every_service() {
        let (service, _ph, forwarder, _dir) = service_with("sk-live-zzz", &["api.openai.com"]);
        let wire = WireRequest {
            method: "GET".into(),
            url: "http://db.mvm.peer:5432/".into(),
            headers: Vec::new(),
            body_b64: String::new(),
        };
        let resp = service.process(wire).await;
        match resp {
            WireResponse::Refused { message } => assert_eq!(
                message,
                "peer destinations are not reachable through the substitution proxy"
            ),
            WireResponse::Ok { .. } => panic!("a peer destination was forwarded"),
        }
        assert!(forwarder.seen.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn endpoint_refuses_unbound_destination_and_never_forwards() {
        // The gate admits the unbound host too, so only the binding can refuse.
        let (service, ph, forwarder, dir) = service_with_gate(
            "sk-live-zzz",
            &["api.openai.com"],
            gate_admitting(&[("api.openai.com", 443), ("evil.example.com", 443)]),
        );
        let sock = dir.path().join("subst.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(Arc::clone(&service).serve(listener));

        let mut client = UnixStream::connect(&sock).await.unwrap();
        let wire = WireRequest {
            method: "POST".into(),
            url: "https://evil.example.com/x".into(),
            headers: vec![("authorization".into(), format!("Bearer {ph}"))],
            body_b64: String::new(),
        };
        write_json_frame(&mut client, &wire).await.unwrap();
        let resp: WireResponse = read_json_frame(&mut client, MAX_FRAME_BYTES).await.unwrap();

        assert!(
            matches!(&resp, WireResponse::Refused { message }
                if message.contains("not in the secret's allowed_hosts")),
            "expected the claim-12 binding refusal, got {resp:?}"
        );
        // claim 12: an unbound destination never reaches the forward leg.
        assert!(forwarder.seen.lock().unwrap().is_none());
        server.abort();
    }
}

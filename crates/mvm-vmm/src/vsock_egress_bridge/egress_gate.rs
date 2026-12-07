//! The host vsock egress gateway's allow/deny decision.
//!
//! Under the vsock-only invariant a workload guest has no NIC: it asks the host
//! to open an outbound connection over vsock, and this gate decides whether the
//! signed plan's network policy permits it. The decision reuses
//! [`CanonicalEgress`] — the *same* claim-10 function nftables / the
//! gateway-bridge enforce — so every backend agrees on one rule set. **Default is
//! deny:** an empty rule set permits nothing, and mandatory-deny / SSH flows are
//! refused regardless.
//!
//! This module is the pure decision; the vsock device calls it before opening any
//! host socket. The connect/proxy data path is the gateway's separate concern.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use mvm_contract::peer::{PeerBinding, PeerName};
use mvm_contract::policy::restricted_address::{RestrictedClass, classify, grant_readmits};
use mvm_contract::policy::routes::{RouteDecision, RouteSet};
use mvm_core::policy::dns_guard::dns_answer_forbidden;
use mvm_core::policy::dns_pin::{DnsPinRegistry, new_pin};
use mvm_core::policy::projection::{CanonicalEgress, Proto};
use mvm_core::protocol::dns::DnsRecordType;

/// The validity recorded on a rule-name pin, as on an admission pin.
const RULE_PIN_TTL: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// The plain-HTTP port a production workload is refused without an opt-in.
const HTTP_PORT: u16 = 80;

/// Which namespace a guest target was decided in.
///
/// Recorded on the audit entry so a reader can tell a peer dial from ordinary
/// egress without knowing the suffix rule, and so a flow that changed
/// namespaces would be visible in the chain rather than inferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// Resolved against the plan's admitted peer bindings.
    Peer,
    /// Decided against the plan's egress policy.
    Egress,
}

impl Route {
    /// Stable audit-label form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::Egress => "egress",
        }
    }
}

/// A decision plus the namespace it was made in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetDecision {
    /// Allow / deny / malformed.
    pub verdict: EgressVerdict,
    /// Which namespace decided it.
    pub route: Route,
}

/// Outcome of an egress request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressVerdict {
    /// The plan permits traffic to this destination. `ips` are every admitted
    /// address (a pinned host can carry both an A and an AAAA record), IPv4
    /// first; stream callers connect to them in order, while datagram callers
    /// may send to each and accept the first valid response.
    Allow { ips: Vec<IpAddr>, port: u16 },
    /// Refused — policy did not admit it (claim-10 default-deny / mandatory-deny).
    /// Carries which refusal it was, so a caller can tell the guest.
    Deny(DenyReason),
    /// The guest's connect request was malformed (not `<ip>:<port>` or `<hostname>:<port>`).
    Malformed,
}

impl EgressVerdict {
    /// Whether this verdict refuses the request, whatever the reason. For
    /// callers (and assertions) that care that the gate said no, not why.
    pub fn is_deny(&self) -> bool {
        matches!(self, Self::Deny(_))
    }
}

/// Which claim-10 refusal a [`EgressVerdict::Deny`] is.
///
/// The decision and its reason are one value because a caller that has to
/// explain the refusal cannot recompute it: the gate holds the pins and the
/// canonical rules, and by the time a 403 is being written they are gone. The
/// distinctions here are the ones a caller acts on differently — a host absent
/// from the allow-list is a different fix from the same host on an unadmitted
/// port, which is the pair a bare `--allow-host <host>` (meaning `<host>:443`)
/// most often lands a caller in.
///
/// This is deliberately about *policy shape*, not about the destination: it
/// names hosts and ports the operator already wrote on the command line, never
/// anything learned from the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenyReason {
    /// The workload admits no egress at all (claim-10 default-deny).
    NoEgressAdmitted,
    /// The destination host is not in the allow-list — no admission pin exists
    /// for it. `admitted_hosts` are the names that are pinned.
    HostNotAdmitted {
        /// The refused name, as the guest asked for it.
        host: String,
        /// Every host name the policy does admit.
        admitted_hosts: Vec<String>,
    },
    /// The host is admitted but not on this port. `admitted_ports` are the
    /// ports the policy admits for it.
    PortNotAdmitted {
        /// The admitted host.
        host: String,
        /// The refused port.
        port: u16,
        /// Ports the policy admits for `host`.
        admitted_ports: Vec<u16>,
    },
    /// A peer dial the plan does not admit — either the name is bound to no
    /// route, or it is bound on a different port. One variant covers both
    /// because a binding authorizes a `name:port` route rather than a peer,
    /// so "wrong port" is not a narrower miss than "wrong name".
    PeerNotAdmitted {
        /// The refused peer target as the guest asked for it (`name:port`).
        target: String,
        /// Every `name:port` route the plan admits for this workload.
        admitted_routes: Vec<String>,
    },
    /// A numeric destination outside every rule, or one under mandatory-deny
    /// (loopback / private / link-local) or a banned flow.
    AddressNotAdmitted {
        /// The refused address.
        ip: IpAddr,
        /// The refused port.
        port: u16,
    },
    /// An unrestricted gate could not resolve the name.
    ResolutionFailed {
        /// The name that would not resolve.
        host: String,
    },
    /// The destination is a restricted address — cloud metadata, loopback,
    /// link-local, a private range and the rest the shared classifier names —
    /// and no grant names it. An absolute class can never be named; a private
    /// one is named by a literal address or CIDR inside its range, or by an
    /// allow-listed host that resolved to it.
    RestrictedAddress {
        /// The refused address.
        ip: IpAddr,
        /// The refused port.
        port: u16,
        /// Why the address is restricted.
        class: RestrictedClass,
    },
    /// The process that owns the gate no longer admits the workload at all —
    /// its execution epoch was superseded or its unit quarantined — so no
    /// destination is decided.
    ExecutionNotAdmitted,
    /// A production workload asked for plain HTTP (a port-80 flow) to a
    /// destination the allow-list admits but did not opt into cleartext.
    CleartextNotAdmitted {
        /// The refused host or address, as the guest asked for it.
        host: String,
        /// The refused port.
        port: u16,
    },
}

impl DenyReason {
    /// The fixed word a chain entry records for this refusal. Every policy
    /// refusal is `policy_denied` except a restricted address, which records
    /// its class — `cloud_metadata`, `private_range` — so the chain says a
    /// workload reached for the metadata service, not merely that it was
    /// refused.
    #[must_use]
    pub fn audit_label(&self) -> &'static str {
        match self {
            Self::RestrictedAddress { class, .. } => class.label(),
            Self::CleartextNotAdmitted { .. } => "cleartext_denied",
            _ => "policy_denied",
        }
    }
}

impl std::fmt::Display for DenyReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoEgressAdmitted => {
                write!(f, "egress is deny-all for this workload")
            }
            Self::HostNotAdmitted {
                host,
                admitted_hosts,
            } if admitted_hosts.is_empty() => {
                write!(f, "{host} is not admitted; no hosts are admitted")
            }
            Self::HostNotAdmitted {
                host,
                admitted_hosts,
            } => {
                write!(
                    f,
                    "{host} is not admitted; allowed: {}",
                    admitted_hosts.join(", ")
                )
            }
            Self::PortNotAdmitted {
                host,
                port,
                admitted_ports,
            } if admitted_ports.is_empty() => {
                write!(f, "{host}:{port} is not admitted")
            }
            Self::PortNotAdmitted {
                host,
                port,
                admitted_ports,
            } => {
                let allowed = admitted_ports
                    .iter()
                    .map(|p| format!("{host}:{p}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(f, "{host}:{port} is not admitted; allowed: {allowed}")
            }
            Self::PeerNotAdmitted {
                target,
                admitted_routes,
            } if admitted_routes.is_empty() => {
                write!(f, "{target} is not admitted; no peers are admitted")
            }
            Self::PeerNotAdmitted {
                target,
                admitted_routes,
            } => {
                write!(
                    f,
                    "{target} is not admitted; allowed: {}",
                    admitted_routes.join(", ")
                )
            }
            Self::AddressNotAdmitted { ip, port } => {
                write!(f, "{ip}:{port} is not admitted")
            }
            Self::ResolutionFailed { host } => {
                write!(f, "could not resolve {host}")
            }
            Self::RestrictedAddress { ip, port, class } if class.readmittable() => {
                let host = match ip {
                    IpAddr::V4(v4) => v4.to_string(),
                    IpAddr::V6(v6) => format!("[{v6}]"),
                };
                write!(
                    f,
                    "{ip}:{port} is {} and denied by default; admit it by naming it \
                     (--allow-host {host}:{port})",
                    class.describe()
                )
            }
            Self::RestrictedAddress { ip, port, class } => write!(
                f,
                "{ip}:{port} is {} and is never reachable from a workload",
                class.describe()
            ),
            Self::ExecutionNotAdmitted => {
                write!(f, "this workload's execution epoch is no longer admitted")
            }
            Self::CleartextNotAdmitted { host, port } => {
                let host = match host.parse::<std::net::Ipv6Addr>() {
                    Ok(v6) => format!("[{v6}]"),
                    Err(_) => host.clone(),
                };
                write!(
                    f,
                    "{host}:{port} is plain HTTP, which a production workload may not send; \
                     admit it with --allow-host http://{host}:{port}"
                )
            }
        }
    }
}

/// Policy result for a guest DNS question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsVerdict {
    /// The name was admitted and these answers survived family and rebinding
    /// filtering. An empty vector is a successful NODATA result.
    Resolved(Vec<IpAddr>),
    /// Policy refused the name, or its admitted upstream lookup failed.
    Refused,
}

/// A check the owning process runs before every egress decision, answering
/// whether the workload may still act at all. The gate stays pure: it never
/// reads state itself, it only asks this.
#[derive(Clone)]
pub struct AdmissionCheck(std::sync::Arc<dyn Fn() -> bool + Send + Sync>);

impl AdmissionCheck {
    /// `admitted` returns `false` to refuse every decision while it does.
    pub fn new(admitted: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(admitted))
    }
}

impl std::fmt::Debug for AdmissionCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdmissionCheck")
    }
}

/// The host-side egress decision for one VM, wrapping its resolved
/// [`CanonicalEgress`] grant plus the DNS pin registry used to resolve a
/// `hostname:port` request host-side (DNS-over-vsock).
#[derive(Debug, Clone)]
pub struct EgressGate {
    egress: CanonicalEgress,
    /// Host→pinned-IP map. A guest using a `socks5h` client sends a *hostname*; the
    /// trusted host resolves it here (against the same pins `canonicalize` used) and
    /// policy-checks the pinned IP before connecting. The guest never resolves.
    pins: DnsPinRegistry,
    /// Addresses of the names an unrestricted gate's rules are written for.
    /// Apart from `pins` because no allow, deny or DNS answer may read them:
    /// they only let [`Self::names_pinned_to`] recognise such an address.
    rule_pins: std::sync::Arc<std::sync::OnceLock<DnsPinRegistry>>,
    /// Peer routes this workload may dial, admitted in its signed plan. Empty is
    /// the default and admits nothing, so east-west inherits claim-10's posture
    /// rather than needing its own.
    peers: Vec<PeerBinding>,
    /// Endpoint routes from the signed plan: what a request to a destination
    /// may do, by method and path. Decided only where the endpoint reads the
    /// request; see [`Self::decide_route`].
    routes: RouteSet,
    /// Asked before every decision; `None` decides on policy alone.
    admission: Option<AdmissionCheck>,
    /// Refuse plain HTTP the policy did not opt into: set for a production
    /// workload, so every other gate decides exactly as it always has.
    refuse_cleartext: bool,
    /// Allow-list entries admitting plain HTTP, from the signed policy.
    cleartext: Vec<mvm_core::policy::network_policy::HostPort>,
}

impl EgressGate {
    /// A gate that denies everything — the posture for a VM with no admitted
    /// network policy (claim-10 default-deny).
    pub fn default_deny() -> Self {
        Self::new(CanonicalEgress::Rules(Vec::new()))
    }

    /// A gate over an explicit resolved grant (no host-name resolution).
    pub fn new(egress: CanonicalEgress) -> Self {
        Self {
            egress,
            pins: DnsPinRegistry::new(),
            rule_pins: std::sync::Arc::default(),
            peers: Vec::new(),
            routes: RouteSet::default(),
            admission: None,
            refuse_cleartext: false,
            cleartext: Vec::new(),
        }
    }

    /// Build a gate from a VM's resolved [`NetworkPolicy`] via the shared claim-10
    /// projection. **Fails closed:** any projection error (e.g. a host-allowlist
    /// rule whose DNS pin hasn't been threaded in yet) yields default-deny rather
    /// than a permissive gate. This is the supervisor's path to the admitted
    /// plan's policy.
    ///
    /// [`NetworkPolicy`]: mvm_core::policy::network_policy::NetworkPolicy
    pub fn from_network_policy(
        policy: &mvm_core::policy::network_policy::NetworkPolicy,
        pins: &mvm_core::policy::dns_pin::DnsPinRegistry,
        now: &str,
    ) -> Self {
        let routes = match RouteSet::new(policy.routes().to_vec()) {
            Ok(routes) => routes,
            // A route set that does not validate decides nothing safely.
            Err(_) => return Self::default_deny(),
        };
        match mvm_core::policy::projection::canonicalize_network_policy(policy, pins, now) {
            Ok(canon) => Self {
                pins: pins.clone(),
                routes,
                cleartext: policy.cleartext_destinations(),
                ..Self::new(canon)
            },
            Err(_) => Self::default_deny(),
        }
    }

    /// Refuse plain HTTP to every destination the policy did not opt into
    /// cleartext. The endpoint sets this for a production workload.
    #[must_use]
    pub fn refusing_cleartext(mut self) -> Self {
        self.refuse_cleartext = true;
        self
    }

    /// Whether plain HTTP to `host:port` is refused: this gate refuses
    /// cleartext and no allow-list entry opted the destination into it. A
    /// numeric `host` matches an opted entry naming that address, or an opted
    /// name pinned to it. Callers that know a request's scheme ask this for
    /// an `http://` URL on any port; the gate asks it itself for port 80.
    #[must_use]
    pub fn refuses_cleartext(&self, host: &str, port: u16) -> bool {
        use mvm_core::policy::network_policy::canonical_host;
        let host = canonical_host(host);
        let addr = host.as_deref().and_then(|host| host.parse::<IpAddr>().ok());
        self.refuse_cleartext
            && !self.cleartext.iter().any(|rule| {
                rule.port == port
                    && ((host.is_some() && canonical_host(&rule.host) == host)
                        || addr.is_some_and(|ip| {
                            rule.host.parse::<IpAddr>() == Ok(ip)
                                || self
                                    .pins
                                    .lookup(&rule.host)
                                    .is_some_and(|pin| pin.ips.contains(&ip))
                        }))
            })
    }

    /// Every host plain HTTP may be sent to, as canonical identities
    /// (`canonical_host`): each opted entry's host and, for a name, the
    /// addresses it pinned to.
    #[must_use]
    pub fn cleartext_hosts(&self) -> Vec<String> {
        use mvm_core::policy::network_policy::canonical_host;
        let mut hosts = Vec::new();
        for rule in &self.cleartext {
            hosts.extend(canonical_host(&rule.host));
            let pinned = self.pins.lookup(&rule.host).map(|pin| pin.ips.clone());
            hosts.extend(
                pinned
                    .into_iter()
                    .flatten()
                    .filter_map(|ip| canonical_host(&ip.to_string())),
            );
        }
        hosts.sort();
        hosts.dedup();
        hosts
    }

    /// Attach admitted peer routes. Separate from construction because every
    /// existing call site builds a gate with no peers, and a workload with no
    /// peer bindings must keep behaving exactly as it does today.
    #[must_use]
    pub fn with_peers(mut self, peers: Vec<PeerBinding>) -> Self {
        self.peers = peers;
        self
    }

    /// Ask `check` before every decision and refuse all of them while it says
    /// the workload is not admitted.
    #[must_use]
    pub fn with_admission(mut self, check: AdmissionCheck) -> Self {
        self.admission = Some(check);
        self
    }

    /// Whether the owning process refuses the workload outright. Every public
    /// decision reaches this exactly once: `decide_peer`,
    /// `decide_request_with_proto`, `decide_icmp_request` and `dns_verdict`
    /// call it, and every other entry point decides through one of them.
    fn not_admitted(&self) -> bool {
        self.admission.as_ref().is_some_and(|check| !(check.0)())
    }

    /// Attach endpoint routes. The set is already validated.
    #[must_use]
    pub fn with_routes(mut self, routes: RouteSet) -> Self {
        self.routes = routes;
        self
    }

    /// Decide one HTTP request to `host:port` against the plan's endpoint
    /// routes. `None` when no route names the destination: the allow-list
    /// alone has already decided it. Called only where the endpoint reads the
    /// request, which is every typed and every terminated flow.
    #[must_use]
    pub fn decide_route(
        &self,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
    ) -> Option<RouteDecision> {
        self.routes.decide(host, port, method, path)
    }

    /// The admitted route whose request rules make an opaque flow impossible
    /// to decide. No rule id exists until the request can be read.
    #[must_use]
    pub fn inspection_route_id(&self, host: &str, port: u16) -> Option<&str> {
        self.routes
            .route_for(host, port)
            .filter(|route| route.inspects())
            .map(|route| route.id.as_str())
    }

    /// Whether the plan grants terminating `host:port` to enforce its routes,
    /// independently of any secret bound there.
    #[must_use]
    pub fn grants_interception(&self, host: &str, port: u16) -> bool {
        self.routes.grants_interception(host, port)
    }

    /// Whether [`Self::pin_rule_names`] still has something to do. Only an
    /// unrestricted gate does: an allow-list pins what it admits.
    #[must_use]
    pub fn wants_rule_pins(&self) -> bool {
        matches!(self.egress, CanonicalEgress::Unrestricted) && self.rule_pins.get().is_none()
    }

    /// Resolve and pin `names`, once, on an unrestricted gate. Concurrent
    /// callers wait for the first. A name that does not resolve pins nothing.
    /// This blocks on DNS.
    pub fn pin_rule_names<F>(&self, names: &[String], resolve: F)
    where
        F: Fn(&str) -> std::io::Result<Vec<IpAddr>>,
    {
        if !matches!(self.egress, CanonicalEgress::Unrestricted) {
            return;
        }
        self.rule_pins.get_or_init(|| {
            let mut pins = DnsPinRegistry::new();
            for name in names {
                match resolve(name) {
                    Ok(ips) => pins.add(new_pin(name.as_str(), ips, RULE_PIN_TTL)),
                    Err(error) => tracing::warn!(
                        host = %name,
                        %error,
                        "a host with rules did not resolve, so its rules do not cover \
                         connections made to its addresses"
                    ),
                }
            }
            pins
        });
    }

    /// The hosts and wildcards the endpoint routes are written for.
    pub fn route_hosts(&self) -> impl Iterator<Item = &str> {
        self.routes.routes().iter().map(|route| route.host.as_str())
    }

    /// Every name pinned to `host` when it is an address literal, in any
    /// spelling; none for a name. Dialling such an address reaches each of
    /// them, so a caller applying per-name rules must apply theirs too.
    pub fn names_pinned_to(&self, host: &str) -> impl Iterator<Item = &str> {
        use mvm_core::policy::network_policy::{canonical_host, unmap_v4_mapped};
        let ip = canonical_host(host).and_then(|host| host.parse::<IpAddr>().ok());
        self.pins
            .iter()
            .chain(
                self.rule_pins
                    .get()
                    .into_iter()
                    .flat_map(|pins| pins.iter()),
            )
            .filter(move |(name, pin)| {
                name.parse::<IpAddr>().is_err()
                    && pin
                        .ips
                        .iter()
                        .any(|pinned| Some(unmap_v4_mapped(*pinned)) == ip)
            })
            .map(|(name, _)| name.as_str())
    }

    /// Decide a guest connect to `host:port`, whichever namespace it is in.
    ///
    /// **This is the one entry point every workload connect goes through.**
    /// The two namespaces are disjoint by construction — a target either ends
    /// in the peer suffix or it does not — so the branch is total and neither
    /// arm can shadow the other. Callers must not re-implement the branch:
    /// a second copy is how one of the two paths quietly stops being gated.
    /// `xtask check-single-network-path` pins the call sites for that reason.
    ///
    /// The [`Route`] comes back with the verdict rather than being derivable
    /// by the caller, so an auditor can record which namespace authorized a
    /// flow without any call site re-testing the suffix.
    pub fn decide_target(&self, host: &str, port: u16) -> TargetDecision {
        self.decide_target_with(host, port, resolve_hostname_ips)
    }

    /// Decide a routed target using a caller-owned resolver for admitted live lookups.
    pub fn decide_target_with(
        &self,
        host: &str,
        port: u16,
        resolve: impl Fn(&str) -> std::io::Result<Vec<IpAddr>>,
    ) -> TargetDecision {
        if PeerName::is_peer_target(host) {
            TargetDecision {
                verdict: self.decide_peer(host, port),
                route: Route::Peer,
            }
        } else {
            TargetDecision {
                verdict: self.decide_request_with(&format!("{host}:{port}"), resolve),
                route: Route::Egress,
            }
        }
    }

    /// Decide a dial to a peer name.
    ///
    /// Called only for targets [`PeerName::is_peer_target`] claims, so a
    /// malformed peer name lands here and is refused rather than falling
    /// through to host-name resolution. The returned address is the peer's
    /// admitted ingress mapping, so the caller connects to it exactly as it
    /// would to any other allowed destination.
    ///
    /// Deny is the default: a gate with no peer bindings admits no peer.
    pub fn decide_peer(&self, host: &str, port: u16) -> EgressVerdict {
        if self.not_admitted() {
            return EgressVerdict::Deny(DenyReason::ExecutionNotAdmitted);
        }
        let Ok(name) = PeerName::parse(host) else {
            return EgressVerdict::Malformed;
        };
        let Some(binding) = self.peers.iter().find(|b| b.admits(&name, port)) else {
            return EgressVerdict::Deny(DenyReason::PeerNotAdmitted {
                target: format!("{name}:{port}"),
                admitted_routes: self
                    .peers
                    .iter()
                    .map(|b| format!("{}:{}", b.name, b.port))
                    .collect(),
            });
        };
        // A binding is validated before admission, so this parse cannot fail
        // for an admitted plan. Refusing rather than unwrapping keeps a
        // hand-built gate in a test from panicking the supervisor.
        let Ok(ip) = binding.host_addr.parse::<IpAddr>() else {
            return EgressVerdict::Deny(DenyReason::PeerNotAdmitted {
                target: format!("{name}:{port}"),
                admitted_routes: Vec::new(),
            });
        };
        EgressVerdict::Allow {
            ips: vec![ip],
            port: binding.host_port,
        }
    }

    /// Decide a guest connect request — either a numeric `"<ip>:<port>"` or a
    /// `"<hostname>:<port>"` (DNS-over-vsock: the `socks5h` client sends a name and
    /// the host resolves it here against the pin registry, never the guest). A
    /// hostname with no matching pin is refused (`Deny`); an unparseable target is
    /// `Malformed`. Fail-closed throughout.
    pub fn decide_request(&self, target: &str) -> EgressVerdict {
        self.decide_request_with(target, resolve_hostname_ips)
    }

    /// Like [`decide_request`], but lets the caller supply the hostname resolver.
    /// This is the escape hatch for confined runtimes that must avoid libc/NSS
    /// hostname resolution and instead use a pure-Rust DNS path.
    pub fn decide_request_with<F>(&self, target: &str, resolve: F) -> EgressVerdict
    where
        F: Fn(&str) -> std::io::Result<Vec<IpAddr>>,
    {
        self.decide_request_with_proto(Proto::Tcp, target, resolve)
    }

    /// Decide a UDP datagram request, resolving hostnames on the host side.
    pub fn decide_udp_request_with<F>(&self, target: &str, resolve: F) -> EgressVerdict
    where
        F: Fn(&str) -> std::io::Result<Vec<IpAddr>>,
    {
        self.decide_request_with_proto(Proto::Udp, target, resolve)
    }

    /// Decide a UDP datagram request using the host resolver.
    pub fn decide_udp_request(&self, target: &str) -> EgressVerdict {
        self.decide_udp_request_with(target, resolve_hostname_ips)
    }

    /// Whether this gate could admit any UDP datagram at all: an unrestricted
    /// grant, or a rule set carrying at least one UDP rule. A gate that answers
    /// `false` refuses every datagram, so a caller may refuse the association
    /// outright rather than open one whose every send would be denied.
    pub fn admits_udp(&self) -> bool {
        match &self.egress {
            CanonicalEgress::Unrestricted => true,
            CanonicalEgress::Rules(rules) => rules.iter().any(|rule| rule.proto == Proto::Udp),
        }
    }

    /// Host names the policy admits, in registry order. The pin registry is the
    /// admission record — a name is pinned exactly when the allow-list named it —
    /// so this is what a caller can suggest instead of the refused destination.
    fn admitted_hosts(&self) -> Vec<String> {
        self.pins.pins.keys().cloned().collect()
    }

    /// Ports the policy admits for an already-pinned host, ascending. Derived by
    /// probing the canonical rules with the host's own pinned addresses, so it
    /// reports what the gate would actually admit rather than re-parsing the
    /// operator's input.
    fn admitted_ports_for(&self, proto: &Proto, ips: &[IpAddr]) -> Vec<u16> {
        let CanonicalEgress::Rules(rules) = &self.egress else {
            return Vec::new();
        };
        let mut ports: Vec<u16> = rules
            .iter()
            .filter(|rule| rule.proto == *proto)
            .filter(|rule| ips.iter().any(|ip| rule.net.contains(ip)))
            // A rule is a range; report its endpoints rather than expanding a
            // range that can span the whole port space.
            .flat_map(|rule| [rule.port_lo, rule.port_hi])
            .collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    /// Decide an ICMP echo to `host`, resolved host-side against the pins.
    ///
    /// ICMP has no port, so the `host:port` allow-list cannot express "may ping
    /// this". The rule is that a host admitted for *any* port may be pinged:
    /// `--allow-host example.com` (which means `example.com:443`) admits echo to
    /// example.com. A host absent from the allow-list is refused, so ping never
    /// widens the set of destinations a workload can reach — only what it may do
    /// with one it was already given.
    ///
    /// Returns the pinned addresses to echo, IPv4 first, matching the ordering
    /// every other verdict uses.
    pub fn decide_icmp_request(&self, host: &str) -> EgressVerdict {
        if self.not_admitted() {
            return EgressVerdict::Deny(DenyReason::ExecutionNotAdmitted);
        }
        let Some(pin) = self.pins.lookup(host) else {
            return EgressVerdict::Deny(if self.admitted_hosts().is_empty() {
                DenyReason::NoEgressAdmitted
            } else {
                DenyReason::HostNotAdmitted {
                    host: host.to_string(),
                    admitted_hosts: self.admitted_hosts(),
                }
            });
        };
        // Mandatory-deny still applies: a pinned loopback/link-local address is
        // refused for echo exactly as it is for a stream, so ping cannot become a
        // probe of the host's own private networks.
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for ip in pin.ips.iter().copied().filter(|ip| !is_icmp_denied(*ip)) {
            match ip {
                IpAddr::V4(_) => v4.push(ip),
                IpAddr::V6(_) => v6.push(ip),
            }
        }
        v4.extend(v6);
        if v4.is_empty() {
            return EgressVerdict::Deny(DenyReason::HostNotAdmitted {
                host: host.to_string(),
                admitted_hosts: self.admitted_hosts(),
            });
        }
        // Port 0 marks "no port applies" — ICMP carries none, and no rule can
        // admit port 0, so this can never be mistaken for a stream grant.
        EgressVerdict::Allow { ips: v4, port: 0 }
    }

    /// Why `ip` is refused for being a restricted address, if it is: an
    /// absolute class always, a private one when no rule names it on any
    /// port. `None` for an ordinary address, or a private one some rule
    /// names — a refusal of that one is about its port, not its range.
    fn restriction(&self, proto: &Proto, ip: IpAddr) -> Option<RestrictedClass> {
        let class = classify(ip)?;
        if !class.readmittable() {
            return Some(class);
        }
        let named = match &self.egress {
            CanonicalEgress::Unrestricted => false,
            CanonicalEgress::Rules(rules) => rules.iter().any(|rule| {
                rule.proto == *proto && rule.net.contains(&ip) && grant_readmits(&rule.net, ip)
            }),
        };
        (!named).then_some(class)
    }

    fn decide_addr_for_proto(&self, proto: Proto, ip: IpAddr, port: u16) -> EgressVerdict {
        if !self.egress.permits(&proto, ip, port) {
            if let Some(class) = self.restriction(&proto, ip) {
                return EgressVerdict::Deny(DenyReason::RestrictedAddress { ip, port, class });
            }
            // A pinned address on the wrong port is the port-mismatch case even
            // when the guest dialled it numerically, so name the host it belongs
            // to rather than reporting a bare address.
            return match self.pins.pin_containing(&ip) {
                Some(pin) => EgressVerdict::Deny(DenyReason::PortNotAdmitted {
                    host: pin.dest.clone(),
                    port,
                    admitted_ports: self.admitted_ports_for(&proto, &pin.ips),
                }),
                None => EgressVerdict::Deny(DenyReason::AddressNotAdmitted { ip, port }),
            };
        }
        let ips = match self.pins.pin_containing(&ip) {
            Some(pin) => admitted_ips(&self.egress, &proto, &pin.ips, port),
            None => Vec::new(),
        };
        // No pin (or a pin that admitted nothing for this port) ⇒ keep just the
        // requested address, which the guard above already confirmed admitted.
        let ips = if ips.is_empty() { vec![ip] } else { ips };
        EgressVerdict::Allow { ips, port }
    }

    fn decide_request_with_proto<F>(&self, proto: Proto, target: &str, resolve: F) -> EgressVerdict
    where
        F: Fn(&str) -> std::io::Result<Vec<IpAddr>>,
    {
        if self.not_admitted() {
            return EgressVerdict::Deny(DenyReason::ExecutionNotAdmitted);
        }
        // Numeric ip:port — decide directly.
        let (host, port, verdict) = if let Ok(addr) = target.parse::<SocketAddr>() {
            let verdict = self.decide_addr_for_proto(proto, addr.ip(), addr.port());
            (addr.ip().to_string(), addr.port(), verdict)
        } else {
            // hostname:port — resolve host-side against the pinned set, then
            // policy-check each pinned IP. Admit iff some pinned IP is permitted.
            let Some((host, port)) = target
                .rsplit_once(':')
                .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
            else {
                return EgressVerdict::Malformed;
            };
            let verdict = self.decide_hostname_request(proto, host, port, resolve);
            (host.to_string(), port, verdict)
        };
        // Port 80 is the one plain-HTTP signal a flow carries before any byte
        // is read; a spliced flow on another port is not identifiable.
        if matches!(verdict, EgressVerdict::Allow { .. })
            && proto == Proto::Tcp
            && port == HTTP_PORT
            && self.refuses_cleartext(&host, port)
        {
            return EgressVerdict::Deny(DenyReason::CleartextNotAdmitted { host, port });
        }
        verdict
    }

    fn decide_hostname_request<F>(
        &self,
        proto: Proto,
        host: &str,
        port: u16,
        resolve: F,
    ) -> EgressVerdict
    where
        F: Fn(&str) -> std::io::Result<Vec<IpAddr>>,
    {
        let pinned = self.pins.lookup(host).is_some();
        let candidates = if let Some(pin) = self.pins.lookup(host) {
            pin.ips.clone()
        } else if matches!(self.egress, CanonicalEgress::Unrestricted) {
            match resolve(host) {
                Ok(ips) => ips,
                Err(_) => {
                    return EgressVerdict::Deny(DenyReason::ResolutionFailed {
                        host: host.to_string(),
                    });
                }
            }
        } else {
            return EgressVerdict::Deny(if self.admitted_hosts().is_empty() {
                DenyReason::NoEgressAdmitted
            } else {
                DenyReason::HostNotAdmitted {
                    host: host.to_string(),
                    admitted_hosts: self.admitted_hosts(),
                }
            });
        };
        let ips = admitted_ips(&self.egress, &proto, &candidates, port);
        if !ips.is_empty() {
            return EgressVerdict::Allow { ips, port };
        }
        // Every address the name led to is restricted and unnamed: say so,
        // rather than blaming the allow-list or the port.
        let restricted: Vec<(IpAddr, RestrictedClass)> = candidates
            .iter()
            .filter_map(|ip| self.restriction(&proto, *ip).map(|class| (*ip, class)))
            .collect();
        if !restricted.is_empty() && restricted.len() == candidates.len() {
            let (ip, class) = restricted[0];
            return EgressVerdict::Deny(DenyReason::RestrictedAddress { ip, port, class });
        }
        // Pinned but nothing admitted for this port is the port mismatch; an
        // unpinned name only reaches here on an unrestricted gate, where the
        // refusal came from the address filter rather than the allow-list.
        EgressVerdict::Deny(if pinned {
            DenyReason::PortNotAdmitted {
                host: host.to_string(),
                port,
                admitted_ports: self.admitted_ports_for(&proto, &candidates),
            }
        } else {
            DenyReason::HostNotAdmitted {
                host: host.to_string(),
                admitted_hosts: self.admitted_hosts(),
            }
        })
    }

    /// Resolve an admitted DNS name through the same policy seam as TCP egress.
    ///
    /// Admission pins always win and preserve explicitly admitted private
    /// addresses. Only an unrestricted gate may perform a live lookup; those
    /// answers are filtered for private, loopback, link-local, and unique-local
    /// rebinding targets before the guest sees them. Every other name is refused
    /// without invoking `resolve`.
    pub fn dns_verdict<F>(&self, name: &str, qtype: DnsRecordType, resolve: F) -> DnsVerdict
    where
        F: Fn(&str) -> std::io::Result<Vec<IpAddr>>,
    {
        if self.not_admitted() {
            return DnsVerdict::Refused;
        }
        let (candidates, explicitly_pinned) = if let Some(pin) = self.pins.lookup(name) {
            (pin.ips.clone(), true)
        } else if matches!(self.egress, CanonicalEgress::Unrestricted) {
            match resolve(name) {
                Ok(ips) => (ips, false),
                Err(_) => return DnsVerdict::Refused,
            }
        } else {
            return DnsVerdict::Refused;
        };

        let want_ipv4 = matches!(qtype, DnsRecordType::A);
        DnsVerdict::Resolved(
            candidates
                .into_iter()
                .filter(|ip| ip.is_ipv4() == want_ipv4)
                // A pinned answer in a re-admittable private range survives:
                // the operator named that host. Metadata, loopback and the
                // other absolute classes never do, pinned or not.
                .filter(|ip| {
                    !dns_answer_forbidden(*ip)
                        || (explicitly_pinned
                            && !mvm_contract::policy::restricted_address::is_absolute(*ip))
                })
                .collect(),
        )
    }
}

/// Whether ICMP echo to `ip` is refused outright. ICMP has no port, so this asks
/// the shared claim-10 predicate the only way it can: an address that no TCP port
/// could ever reach is one mandatory-deny refuses, and it is refused for echo too.
fn is_icmp_denied(ip: IpAddr) -> bool {
    // `permits` applies mandatory-deny before consulting any rule, so an
    // unrestricted grant isolates exactly that check.
    !CanonicalEgress::Unrestricted.permits(&Proto::Tcp, ip, 443)
}

fn admitted_ips(
    egress: &CanonicalEgress,
    proto: &Proto,
    candidates: &[IpAddr],
    port: u16,
) -> Vec<IpAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ip in candidates.iter().copied() {
        if !egress.permits(proto, ip, port) {
            continue;
        }
        match ip {
            IpAddr::V4(_) => v4.push(ip),
            IpAddr::V6(_) => v6.push(ip),
        }
    }
    v4.extend(v6);
    v4
}

fn resolve_hostname_ips(host: &str) -> std::io::Result<Vec<IpAddr>> {
    Ok((host, 0u16)
        .to_socket_addrs()?
        .map(|addr| addr.ip())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mvm_core::policy::projection::CanonicalRule;

    fn allow_rule(cidr: &str, port: u16) -> CanonicalRule {
        CanonicalRule {
            proto: Proto::Tcp,
            net: cidr.parse().unwrap(),
            port_lo: port,
            port_hi: port,
        }
    }

    /// Rule-name pins identify an address and change no verdict.
    #[test]
    fn rule_name_pins_are_never_a_grant() {
        let gate = EgressGate::new(CanonicalEgress::Unrestricted);
        let private: IpAddr = "10.0.0.7".parse().unwrap();
        let public: IpAddr = "93.184.216.34".parse().unwrap();
        let live = |_: &str| Ok(vec![public]);
        gate.pin_rule_names(&["api.ruled.test".to_string()], |_| Ok(vec![private]));

        assert!(!gate.wants_rule_pins());
        assert_eq!(
            gate.names_pinned_to("10.0.0.7").collect::<Vec<_>>(),
            ["api.ruled.test"]
        );
        assert!(gate.decide_request("10.0.0.7:443").is_deny());
        assert!(gate.decide_icmp_request("api.ruled.test").is_deny());
        assert_eq!(
            gate.dns_verdict("api.ruled.test", DnsRecordType::A, live),
            DnsVerdict::Resolved(vec![public])
        );
        assert_eq!(
            gate.decide_request_with("api.ruled.test:443", live),
            EgressVerdict::Allow {
                ips: vec![public],
                port: 443
            }
        );
    }

    #[test]
    fn an_allow_list_gate_takes_no_rule_pins() {
        let gate = EgressGate::default_deny();
        assert!(!gate.wants_rule_pins());
        gate.pin_rule_names(&["api.ruled.test".to_string()], |name| {
            panic!("resolved {name}")
        });
        assert_eq!(gate.names_pinned_to("192.0.2.1").count(), 0);
    }

    /// An address names every pinned name that resolved to it, in any spelling
    /// of either side. A name, an unpinned address and an allow-listed literal
    /// name nothing.
    #[test]
    fn names_pinned_to_answers_only_for_an_address() {
        use mvm_core::policy::dns_pin::DnsPin;
        let mut pins = DnsPinRegistry::new();
        for (name, ip) in [
            ("a.test", "192.0.2.1"),
            ("b.test", "::ffff:192.0.2.1"),
            ("six.test", "2001:db8::1"),
            ("192.0.2.1", "192.0.2.1"),
        ] {
            pins.add(DnsPin::at(
                name,
                vec![ip.parse().unwrap()],
                "2026-01-01T00:00:00Z",
                "2027-01-01T00:00:00Z",
            ));
        }
        let gate = EgressGate {
            pins,
            ..EgressGate::default_deny()
        };
        let names = |host| gate.names_pinned_to(host).collect::<Vec<_>>();
        for spelling in ["192.0.2.1", "[::ffff:192.0.2.1]"] {
            assert_eq!(names(spelling), ["a.test", "b.test"], "{spelling}");
        }
        assert_eq!(names("[2001:db8::1]"), ["six.test"]);
        for other in ["a.test", "192.0.2.2", ""] {
            assert!(names(other).is_empty(), "{other}");
        }
    }

    /// Every host plain HTTP is admitted to, as identities: each opted entry's
    /// host and the addresses an opted name pinned to.
    /// An allow-listed host that was not opted in contributes nothing.
    #[test]
    fn cleartext_hosts_include_the_addresses_an_opted_name_pinned_to() {
        use mvm_core::policy::network_policy::HostPort;
        let gate = cleartext_gate(
            vec![
                HostPort::new("example.com", 80).with_cleartext(),
                HostPort::new("2606:4700:4700::1111", 80).with_cleartext(),
                HostPort::new("other.test", 80),
            ],
            true,
        );
        let hosts = gate.cleartext_hosts();
        for host in ["example.com", "93.184.216.34", "2606:4700:4700::1111"] {
            assert!(hosts.iter().any(|h| h == host), "{host}: {hosts:?}");
        }
        assert!(
            !hosts
                .iter()
                .any(|h| h == "other.test" || h == "93.184.216.35"),
            "{hosts:?}"
        );
    }

    /// An IPv6 destination is matched however the caller spells it — a URL
    /// host arrives bracketed — and the hint brackets it so the flag parses.
    #[test]
    fn an_opted_ipv6_destination_matches_bracketed_and_the_hint_brackets_it() {
        use mvm_core::policy::network_policy::HostPort;
        let gate = cleartext_gate(
            vec![HostPort::new("2606:4700:4700::1111", 80).with_cleartext()],
            true,
        );
        assert!(!gate.refuses_cleartext("[2606:4700:4700::1111]", 80));
        assert!(!gate.refuses_cleartext("2606:4700:4700::1111", 80));
        assert!(gate.refuses_cleartext("[2606:4700:4700::1111]", 8080));
        let hint = DenyReason::CleartextNotAdmitted {
            host: "2606:4700:4700::1111".to_string(),
            port: 80,
        }
        .to_string();
        assert!(
            hint.contains("--allow-host http://[2606:4700:4700::1111]:80"),
            "{hint}"
        );
    }

    /// The refusal a caller most often meets, and the one that reads as a
    /// broken network rather than a policy answer: a bare `--allow-host <host>`
    /// means `<host>:443`, so an `http://` URL asks for port 80 and is correctly
    /// denied. The verdict has to carry enough to say which port was asked for
    /// and which the policy admits, because that difference is the whole answer.
    #[test]
    fn wrong_port_on_an_admitted_host_explains_the_port_mismatch() {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};

        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            "example.com",
            vec!["93.184.216.34".parse().unwrap()],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        let policy = NetworkPolicy::allow_list(vec![HostPort::new("example.com", 443)]);
        let gate = EgressGate::from_network_policy(&policy, &pins, "2026-01-01T00:00:00Z");

        let verdict = gate.decide_request("example.com:80");
        let EgressVerdict::Deny(reason) = verdict else {
            panic!("port 80 must be denied, got {verdict:?}");
        };
        assert_eq!(
            reason,
            DenyReason::PortNotAdmitted {
                host: "example.com".to_string(),
                port: 80,
                admitted_ports: vec![443],
            }
        );
        let rendered = reason.to_string();
        assert!(rendered.contains("example.com:80"), "{rendered}");
        assert!(rendered.contains("example.com:443"), "{rendered}");
    }

    /// The gate matches a requested name by the identity the policy merge
    /// gave it: case and one trailing dot do not make a second host, so a
    /// deny that dropped `example.com` also dropped every spelling of it.
    #[test]
    fn a_requested_name_matches_its_pin_whatever_its_case_or_trailing_dot() {
        use mvm_core::policy::network_policy::HostPort;
        let gate = cleartext_gate(vec![HostPort::new("example.com", 443)], false);
        for target in ["example.com:443", "EXAMPLE.com:443", "Example.Com.:443"] {
            assert!(
                matches!(gate.decide_request(target), EgressVerdict::Allow { .. }),
                "{target}"
            );
        }
        assert!(gate.decide_request("example.com..:443").is_deny());
        assert!(matches!(
            gate.dns_verdict("EXAMPLE.COM.", DnsRecordType::A, |_| Ok(Vec::new())),
            DnsVerdict::Resolved(ips) if !ips.is_empty()
        ));
    }

    /// A gate over `rules`, with `example.com` and `other.test` pinned.
    fn cleartext_gate(
        rules: Vec<mvm_core::policy::network_policy::HostPort>,
        production: bool,
    ) -> EgressGate {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        let mut pins = DnsPinRegistry::new();
        for (host, ip) in [
            ("example.com", "93.184.216.34"),
            ("other.test", "93.184.216.35"),
            ("2606:4700:4700::1111", "2606:4700:4700::1111"),
        ] {
            pins.add(DnsPin::at(
                host,
                vec![ip.parse().unwrap()],
                "2025-01-01T00:00:00Z",
                "2030-01-01T00:00:00Z",
            ));
        }
        let policy = mvm_core::policy::network_policy::NetworkPolicy::allow_list(rules);
        let gate = EgressGate::from_network_policy(&policy, &pins, "2026-01-01T00:00:00Z");
        if production {
            gate.refusing_cleartext()
        } else {
            gate
        }
    }

    /// Production refuses a port-80 flow to an allow-listed destination the
    /// operator did not opt into cleartext, by name and by address, through
    /// the connect entry point every flow takes; the refusal says why and how
    /// to admit it, and records its own audit word.
    #[test]
    fn production_refuses_a_port_80_flow_that_was_not_opted_in() {
        use mvm_core::policy::network_policy::HostPort;
        let gate = cleartext_gate(vec![HostPort::new("example.com", 80)], true);
        let expected = DenyReason::CleartextNotAdmitted {
            host: "example.com".to_string(),
            port: 80,
        };
        assert_eq!(
            gate.decide_target("example.com", 80).verdict,
            EgressVerdict::Deny(expected.clone())
        );
        assert_eq!(
            gate.decide_request("93.184.216.34:80"),
            EgressVerdict::Deny(DenyReason::CleartextNotAdmitted {
                host: "93.184.216.34".to_string(),
                port: 80,
            })
        );
        assert_eq!(expected.audit_label(), "cleartext_denied");
        let rendered = expected.to_string();
        assert!(
            rendered.contains("--allow-host http://example.com:80"),
            "{rendered}"
        );
        assert!(gate.refuses_cleartext("example.com", 80));
    }

    /// The opt-in admits exactly the destination it names, by name and by
    /// the address it pinned to, and no other allow-listed host's port 80.
    #[test]
    fn production_admits_only_the_destination_opted_into_cleartext() {
        use mvm_core::policy::network_policy::HostPort;
        let gate = cleartext_gate(
            vec![
                HostPort::new("example.com", 80).with_cleartext(),
                HostPort::new("other.test", 80),
            ],
            true,
        );
        let admitted = EgressVerdict::Allow {
            ips: vec!["93.184.216.34".parse().unwrap()],
            port: 80,
        };
        assert_eq!(gate.decide_target("example.com", 80).verdict, admitted);
        assert_eq!(gate.decide_request("93.184.216.34:80"), admitted);
        assert!(!gate.refuses_cleartext("example.com", 80));
        assert!(gate.decide_target("other.test", 80).verdict.is_deny());
        assert!(gate.refuses_cleartext("other.test", 80));
    }

    /// Outside production nothing changes: an allow-listed port-80
    /// destination is admitted as before, marked or not, and no URL scheme is
    /// refused.
    #[test]
    fn a_non_production_gate_admits_cleartext_as_before() {
        use mvm_core::policy::network_policy::HostPort;
        let gate = cleartext_gate(vec![HostPort::new("example.com", 80)], false);
        assert_eq!(
            gate.decide_target("example.com", 80).verdict,
            EgressVerdict::Allow {
                ips: vec!["93.184.216.34".parse().unwrap()],
                port: 80,
            }
        );
        assert!(!gate.refuses_cleartext("example.com", 80));
        assert!(!gate.refuses_cleartext("example.com", 8080));
    }

    /// TLS is untouched: production admits 443 exactly as before, and the
    /// scheme predicate a request leg asks about an `http://` URL on another
    /// port is answered by the same opt-in.
    #[test]
    fn production_leaves_tls_alone_and_asks_the_opt_in_for_other_ports() {
        use mvm_core::policy::network_policy::HostPort;
        let gate = cleartext_gate(
            vec![
                HostPort::new("example.com", 443),
                HostPort::new("example.com", 8080).with_cleartext(),
            ],
            true,
        );
        assert!(!gate.decide_target("example.com", 443).verdict.is_deny());
        assert!(gate.refuses_cleartext("example.com", 443));
        assert!(!gate.refuses_cleartext("example.com", 8080));
    }

    /// A refusal for not being admitted at all keeps its own reason: the
    /// cleartext refusal applies only to a flow the allow-list admitted.
    #[test]
    fn an_unlisted_port_80_destination_keeps_its_policy_refusal() {
        use mvm_core::policy::network_policy::HostPort;
        let gate = cleartext_gate(vec![HostPort::new("example.com", 443)], true);
        let EgressVerdict::Deny(reason) = gate.decide_target("example.com", 80).verdict else {
            panic!("port 80 is not on the allow-list");
        };
        assert!(
            matches!(reason, DenyReason::PortNotAdmitted { .. }),
            "{reason:?}"
        );
    }

    /// A host absent from the allow-list is a different answer from a wrong
    /// port, and naming the admitted hosts is what turns it into one.
    #[test]
    fn unlisted_host_names_the_hosts_that_are_admitted() {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};

        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            "example.com",
            vec!["93.184.216.34".parse().unwrap()],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        let policy = NetworkPolicy::allow_list(vec![HostPort::new("example.com", 443)]);
        let gate = EgressGate::from_network_policy(&policy, &pins, "2026-01-01T00:00:00Z");

        let verdict = gate.decide_request("evil.test:443");
        let EgressVerdict::Deny(reason) = verdict else {
            panic!("an unlisted host must be denied, got {verdict:?}");
        };
        assert_eq!(
            reason,
            DenyReason::HostNotAdmitted {
                host: "evil.test".to_string(),
                admitted_hosts: vec!["example.com".to_string()],
            }
        );
        assert!(reason.to_string().contains("example.com"));
    }

    /// ICMP has no port, so a host admitted for any port may be pinged. This is
    /// the decision that makes `--allow-host example.com` (meaning
    /// `example.com:443`) enough for `ping example.com`, without letting ping
    /// reach a host the allow-list never named.
    #[test]
    fn icmp_is_admitted_for_a_host_on_the_allow_list_whatever_its_port() {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};

        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            "example.com",
            vec!["93.184.216.34".parse().unwrap()],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        let policy = NetworkPolicy::allow_list(vec![HostPort::new("example.com", 443)]);
        let gate = EgressGate::from_network_policy(&policy, &pins, "2026-01-01T00:00:00Z");

        assert_eq!(
            gate.decide_icmp_request("example.com"),
            EgressVerdict::Allow {
                ips: vec!["93.184.216.34".parse().unwrap()],
                port: 0,
            },
            "a host admitted on any port may be pinged"
        );

        // ...but ping never widens the destination set.
        let verdict = gate.decide_icmp_request("evil.test");
        let EgressVerdict::Deny(reason) = verdict else {
            panic!("an unlisted host must not be pingable, got {verdict:?}");
        };
        assert!(reason.to_string().contains("example.com"), "{reason}");
    }

    /// Mandatory-deny outranks the allow-list for echo exactly as it does for a
    /// stream, so an explicitly pinned loopback address cannot turn ping into a
    /// probe of the host's own networks.
    #[test]
    fn icmp_refuses_a_pinned_mandatory_deny_address() {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};

        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            "localhost.test",
            vec!["127.0.0.1".parse().unwrap()],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        let policy = NetworkPolicy::allow_list(vec![HostPort::new("localhost.test", 443)]);
        let gate = EgressGate::from_network_policy(&policy, &pins, "2026-01-01T00:00:00Z");

        assert!(
            gate.decide_icmp_request("localhost.test").is_deny(),
            "a pinned loopback address must not be pingable"
        );
    }

    /// A deny-all workload cannot ping anything, and says so as a policy answer
    /// rather than an unknown-host one.
    #[test]
    fn icmp_on_a_deny_all_gate_reports_no_egress() {
        let gate = EgressGate::default_deny();
        let verdict = gate.decide_icmp_request("example.com");
        let EgressVerdict::Deny(reason) = verdict else {
            panic!("deny-all must refuse echo, got {verdict:?}");
        };
        assert_eq!(reason, DenyReason::NoEgressAdmitted);
    }

    #[test]
    fn default_deny_refuses_everything() {
        let gate = EgressGate::default_deny();
        assert!(gate.decide_request("1.1.1.1:443").is_deny());
        assert!(gate.decide_request("93.184.216.34:80").is_deny());
    }

    #[test]
    fn allow_list_permits_only_the_listed_destination() {
        let gate = EgressGate::new(CanonicalEgress::Rules(vec![allow_rule("1.1.1.1/32", 443)]));
        assert_eq!(
            gate.decide_request("1.1.1.1:443"),
            EgressVerdict::Allow {
                ips: vec!["1.1.1.1".parse().unwrap()],
                port: 443
            }
        );
        // Wrong port / wrong host → still denied.
        assert!(gate.decide_request("1.1.1.1:80").is_deny());
        assert!(gate.decide_request("8.8.8.8:443").is_deny());
    }

    #[test]
    fn ssh_flow_is_refused_even_when_listed() {
        // A grant that names port 22 must still be refused (claim-10 banned-SSH).
        let gate = EgressGate::new(CanonicalEgress::Rules(vec![allow_rule("1.1.1.1/32", 22)]));
        assert!(gate.decide_request("1.1.1.1:22").is_deny());
    }

    #[test]
    fn malformed_request_fails_closed() {
        let gate = EgressGate::new(CanonicalEgress::Unrestricted);
        assert_eq!(gate.decide_request("not-an-addr"), EgressVerdict::Malformed);
        assert_eq!(gate.decide_request(""), EgressVerdict::Malformed);
    }

    #[test]
    fn unrestricted_permits_a_normal_flow() {
        let gate = EgressGate::new(CanonicalEgress::Unrestricted);
        assert_eq!(
            gate.decide_request("93.184.216.34:80"),
            EgressVerdict::Allow {
                ips: vec!["93.184.216.34".parse().unwrap()],
                port: 80
            }
        );
    }

    #[test]
    fn udp_decision_uses_udp_rules_without_widening_tcp() {
        let gate = EgressGate::new(CanonicalEgress::Rules(vec![CanonicalRule {
            proto: Proto::Udp,
            net: "192.0.2.1/32".parse().unwrap(),
            port_lo: 5353,
            port_hi: 5353,
        }]));
        assert_eq!(
            gate.decide_udp_request("192.0.2.1:5353"),
            EgressVerdict::Allow {
                ips: vec!["192.0.2.1".parse().unwrap()],
                port: 5353,
            }
        );
        assert!(gate.decide_request("192.0.2.1:5353").is_deny());
    }

    #[test]
    fn unrestricted_hostname_without_pin_resolves_host_side() {
        let gate = EgressGate::new(CanonicalEgress::Unrestricted);
        let verdict = gate.decide_hostname_request(Proto::Tcp, "cache.nixos.org", 443, |_host| {
            Ok(vec!["151.101.1.91".parse().unwrap()])
        });
        assert_eq!(
            verdict,
            EgressVerdict::Allow {
                ips: vec!["151.101.1.91".parse().unwrap()],
                port: 443
            }
        );
    }

    #[test]
    fn pinned_allow_list_without_matching_pin_still_denies_hostname() {
        let gate = EgressGate::new(CanonicalEgress::Rules(vec![allow_rule(
            "151.101.1.91/32",
            443,
        )]));
        let verdict = gate.decide_hostname_request(Proto::Tcp, "cache.nixos.org", 443, |_host| {
            Ok(vec!["151.101.1.91".parse().unwrap()])
        });
        assert!(verdict.is_deny());
    }

    /// The gate composes with the real `NetworkPolicy` projection — the path the
    /// HVF supervisor will thread in (deny-all ⇒ deny, unrestricted ⇒ admit).
    #[test]
    fn gate_honors_a_real_network_policy_projection() {
        use mvm_core::policy::dns_pin::DnsPinRegistry;
        use mvm_core::policy::network_policy::NetworkPolicy;
        use mvm_core::policy::projection::canonicalize_network_policy;

        let pins = DnsPinRegistry::new();
        let now = "2026-01-01T00:00:00Z";

        let deny = canonicalize_network_policy(&NetworkPolicy::deny_all(), &pins, now).unwrap();
        assert!(
            EgressGate::new(deny)
                .decide_request("1.1.1.1:443")
                .is_deny()
        );

        let open = canonicalize_network_policy(&NetworkPolicy::unrestricted(), &pins, now).unwrap();
        assert_eq!(
            EgressGate::new(open).decide_request("93.184.216.34:80"),
            EgressVerdict::Allow {
                ips: vec!["93.184.216.34".parse().unwrap()],
                port: 80
            }
        );
    }

    /// `from_network_policy` is the supervisor's path: deny-all ⇒ deny,
    /// unrestricted ⇒ admit, and any projection error ⇒ fail-closed deny.
    #[test]
    fn from_network_policy_threads_the_real_policy_and_fails_closed() {
        use mvm_contract::policy::routes::{EgressRoute, RouteOutcome};
        use mvm_core::policy::dns_pin::DnsPinRegistry;
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};

        let pins = DnsPinRegistry::new();
        let now = "2026-01-01T00:00:00Z";

        let deny = EgressGate::from_network_policy(&NetworkPolicy::deny_all(), &pins, now);
        assert!(deny.decide_request("1.1.1.1:443").is_deny());

        let open = EgressGate::from_network_policy(&NetworkPolicy::unrestricted(), &pins, now);
        assert_eq!(
            open.decide_request("93.184.216.34:80"),
            EgressVerdict::Allow {
                ips: vec!["93.184.216.34".parse().unwrap()],
                port: 80
            }
        );

        // A host-allowlist rule with no DNS pin can't project → fail closed (deny),
        // never a permissive gate.
        let unpinned = NetworkPolicy::allow_list(vec![HostPort::new("example.com", 443)]);
        let gate = EgressGate::from_network_policy(&unpinned, &pins, now);
        assert!(gate.decide_request("93.184.216.34:443").is_deny());

        // Route validation is part of the same constructor. An otherwise-open
        // policy with a malformed route must become deny-all, not silently
        // discard the L7 policy while leaving L4 open.
        let malformed = NetworkPolicy::unrestricted().with_routes(vec![EgressRoute {
            id: "not a valid route id".into(),
            host: "example.com".into(),
            port: 443,
            rules: Vec::new(),
            otherwise: RouteOutcome::Allow,
            intercept: false,
        }]);
        let gate = EgressGate::from_network_policy(&malformed, &pins, now);
        assert!(gate.decide_request("93.184.216.34:443").is_deny());
    }

    #[test]
    fn inspection_route_id_names_only_a_route_that_needs_request_inspection() {
        use mvm_contract::policy::routes::{EgressRoute, RouteOutcome};

        let routes = RouteSet::new(vec![
            EgressRoute {
                id: "restricted".into(),
                host: "api.example.com".into(),
                port: 443,
                rules: Vec::new(),
                otherwise: RouteOutcome::Deny,
                intercept: false,
            },
            EgressRoute {
                id: "plain".into(),
                host: "cdn.example.com".into(),
                port: 443,
                rules: Vec::new(),
                otherwise: RouteOutcome::Allow,
                intercept: false,
            },
        ])
        .expect("valid routes");
        let gate = EgressGate::default_deny().with_routes(routes);
        assert_eq!(
            gate.inspection_route_id("api.example.com", 443),
            Some("restricted")
        );
        assert_eq!(gate.inspection_route_id("cdn.example.com", 443), None);
        assert_eq!(gate.inspection_route_id("api.example.com", 80), None);
        assert_eq!(gate.inspection_route_id("unknown.example.com", 443), None);
    }

    /// A bare allow-list naming one TCP host admits no UDP, port 53 included,
    /// to a public or a private resolver. Names resolve through the DNS
    /// verdict; a raw datagram is not a second way to reach a resolver.
    #[test]
    fn an_allow_list_admits_no_udp_to_any_port_53() {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};

        let now = "2026-01-01T00:00:00Z";
        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            "api.example.test",
            vec!["198.51.100.7".parse().unwrap()],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        let policy = NetworkPolicy::allow_list(vec![HostPort::new("api.example.test", 443)]);
        let gate = EgressGate::from_network_policy(&policy, &pins, now);

        // The projection succeeded: the named host is admitted on its port.
        assert!(!gate.decide_request("198.51.100.7:443").is_deny());
        assert!(gate.decide_udp_request("203.0.113.53:53").is_deny());
        assert!(gate.decide_udp_request("192.168.1.1:53").is_deny());
        assert!(!gate.admits_udp());
    }

    /// `admits_udp` is true exactly when some datagram could be admitted: an
    /// unrestricted grant or an explicit UDP rule, never a TCP-only rule set.
    #[test]
    fn admits_udp_is_true_only_for_unrestricted_or_an_explicit_udp_rule() {
        use mvm_core::policy::projection::CanonicalRule;

        assert!(EgressGate::new(CanonicalEgress::Unrestricted).admits_udp());
        assert!(!EgressGate::default_deny().admits_udp());
        assert!(
            !EgressGate::new(CanonicalEgress::Rules(vec![allow_rule(
                "198.51.100.7/32",
                443
            )]))
            .admits_udp()
        );
        let udp = CanonicalRule {
            proto: Proto::Udp,
            net: "198.51.100.7/32".parse().unwrap(),
            port_lo: 5353,
            port_hi: 5353,
        };
        assert!(
            EgressGate::new(CanonicalEgress::Rules(vec![
                allow_rule("198.51.100.7/32", 443),
                udp
            ]))
            .admits_udp()
        );
    }

    /// An IP-host allow-list with the matching pin admits exactly that
    /// destination — the supervisor's resolved-pin path (a literal IP "resolves"
    /// to itself).
    #[test]
    fn ip_allow_list_with_pin_admits_only_that_destination() {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};

        let now = "2026-01-01T00:00:00Z";
        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            "192.168.4.23",
            vec!["192.168.4.23".parse().unwrap()],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        let policy = NetworkPolicy::allow_list(vec![HostPort::new("192.168.4.23", 19099)]);
        let gate = EgressGate::from_network_policy(&policy, &pins, now);
        assert_eq!(
            gate.decide_request("192.168.4.23:19099"),
            EgressVerdict::Allow {
                ips: vec!["192.168.4.23".parse().unwrap()],
                port: 19099
            }
        );
        assert!(gate.decide_request("192.168.4.23:80").is_deny());
        assert!(gate.decide_request("8.8.8.8:19099").is_deny());
    }

    /// DNS-over-vsock: a `socks5h` client sends a *hostname*; the gate resolves it
    /// host-side against the pin registry, admits the pinned IP only for the
    /// policy-allowed port, and refuses unknown names / wrong ports / non-IP-stack
    /// junk — all without the guest ever resolving anything.
    #[test]
    fn hostname_request_resolved_host_side_against_pins() {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};

        let now = "2026-01-01T00:00:00Z";
        let pinned: IpAddr = "93.184.216.34".parse().unwrap();
        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            "api.example.test",
            vec![pinned],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        let policy = NetworkPolicy::allow_list(vec![HostPort::new("api.example.test", 443)]);
        let gate = EgressGate::from_network_policy(&policy, &pins, now);

        // hostname:port → resolved + admitted to the pinned IP.
        assert_eq!(
            gate.decide_request("api.example.test:443"),
            EgressVerdict::Allow {
                ips: vec![pinned],
                port: 443
            }
        );
        // right host, disallowed port → deny.
        assert!(gate.decide_request("api.example.test:80").is_deny());
        // unknown host (no pin) → deny, not malformed.
        assert!(gate.decide_request("evil.example.test:443").is_deny());
        // unparseable → malformed.
        assert_eq!(
            gate.decide_request("not-a-target"),
            EgressVerdict::Malformed
        );
        // the pinned IP directly still works (numeric path).
        assert_eq!(
            gate.decide_request("93.184.216.34:443"),
            EgressVerdict::Allow {
                ips: vec![pinned],
                port: 443
            }
        );
    }

    #[test]
    fn admitted_ips_keeps_only_permitted_and_orders_ipv4_first() {
        let egress = CanonicalEgress::Rules(vec![
            allow_rule("93.184.216.34/32", 443),
            allow_rule("2606:2800:220:1:248:1893:25c8:1946/128", 443),
        ]);
        let v4: IpAddr = "93.184.216.34".parse().unwrap();
        let v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        let unlisted: IpAddr = "8.8.8.8".parse().unwrap();

        // Resolver order is v6-first (as a dual-stack host often returns); the
        // unlisted address is dropped and the admitted set is reordered v4-first.
        let got = admitted_ips(&egress, &Proto::Tcp, &[v6, unlisted, v4], 443);
        assert_eq!(got, vec![v4, v6]);

        // Wrong port admits nothing.
        assert!(admitted_ips(&egress, &Proto::Tcp, &[v4, v6], 80).is_empty());
    }

    #[test]
    fn hostname_request_returns_all_admitted_ips_ipv4_first() {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};

        let v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        let v4: IpAddr = "93.184.216.34".parse().unwrap();
        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            "example.com",
            vec![v6, v4],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        let policy = NetworkPolicy::allow_list(vec![HostPort::new("example.com", 443)]);
        let gate = EgressGate::from_network_policy(&policy, &pins, "2026-01-01T00:00:00Z");

        match gate.decide_request("example.com:443") {
            EgressVerdict::Allow { ips, port } => {
                assert_eq!(ips, vec![v4, v6]);
                assert_eq!(port, 443);
            }
            EgressVerdict::Deny(_) | EgressVerdict::Malformed => panic!("expected allow"),
        }
        assert!(gate.decide_request("example.com:80").is_deny());
    }

    /// A guest that resolved a dual-stack pinned host locally (macOS getaddrinfo
    /// returns IPv6 first, so the guest picks it) and connects to the *numeric*
    /// IPv6 target must still be handed the pinned IPv4 sibling — IPv4 first — so
    /// the host connect falls over to IPv4 when the IPv6 route is unreachable
    /// instead of stranding on the lone IPv6.
    #[test]
    fn numeric_pinned_ipv6_target_offers_ipv4_sibling_for_fallover() {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};

        let v6: IpAddr = "2606:4700:10::6814:179a".parse().unwrap();
        let v4: IpAddr = "104.20.23.154".parse().unwrap();
        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            "example.com",
            vec![v6, v4],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        let gate = EgressGate::from_network_policy(
            &NetworkPolicy::allow_list(vec![HostPort::new("example.com", 443)]),
            &pins,
            "2026-01-01T00:00:00Z",
        );

        // The guest connects to the numeric IPv6 address it resolved.
        match gate.decide_request("[2606:4700:10::6814:179a]:443") {
            EgressVerdict::Allow { ips, port } => {
                assert_eq!(port, 443);
                assert_eq!(
                    ips,
                    vec![v4, v6],
                    "numeric IPv6 connect must offer the pinned IPv4 sibling first"
                );
            }
            EgressVerdict::Deny(_) | EgressVerdict::Malformed => {
                panic!("expected Allow with fallover candidates")
            }
        }
    }

    #[test]
    fn literal_ipv4_target_offers_pinned_ipv6_sibling() {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};

        let v6: IpAddr = "2606:4700:10::6814:179a".parse().unwrap();
        let v4: IpAddr = "104.20.23.154".parse().unwrap();
        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            "example.com",
            vec![v6, v4],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        let policy = NetworkPolicy::allow_list(vec![HostPort::new("example.com", 443)]);
        let gate = EgressGate::from_network_policy(&policy, &pins, "2026-01-01T00:00:00Z");

        assert_eq!(
            gate.decide_request("104.20.23.154:443"),
            EgressVerdict::Allow {
                ips: vec![v4, v6],
                port: 443,
            }
        );
    }

    #[test]
    fn literal_shared_ip_uses_lowest_dest_pin_for_fallback() {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};

        let shared_v6: IpAddr = "2606:4700:10::6814:179a".parse().unwrap();
        let alpha_v4: IpAddr = "104.20.0.1".parse().unwrap();
        let zebra_v4: IpAddr = "104.20.0.2".parse().unwrap();
        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            "zebra.example",
            vec![shared_v6, zebra_v4],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        pins.add(DnsPin::at(
            "alpha.example",
            vec![shared_v6, alpha_v4],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        let policy = NetworkPolicy::allow_list(vec![
            HostPort::new("alpha.example", 443),
            HostPort::new("zebra.example", 443),
        ]);
        let gate = EgressGate::from_network_policy(&policy, &pins, "2026-01-01T00:00:00Z");

        assert_eq!(
            gate.decide_request("[2606:4700:10::6814:179a]:443"),
            EgressVerdict::Allow {
                ips: vec![alpha_v4, shared_v6],
                port: 443,
            }
        );
    }

    #[test]
    fn dns_verdict_uses_pin_without_upstream_lookup() {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};
        use mvm_core::protocol::dns::DnsRecordType;

        let v4: IpAddr = "93.184.216.34".parse().unwrap();
        let v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            "example.com",
            vec![v6, v4],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        let gate = EgressGate::from_network_policy(
            &NetworkPolicy::allow_list(vec![HostPort::new("example.com", 443)]),
            &pins,
            "2026-01-01T00:00:00Z",
        );

        assert_eq!(
            gate.dns_verdict("example.com", DnsRecordType::A, |_| {
                panic!("pinned names must not reach upstream DNS")
            }),
            DnsVerdict::Resolved(vec![v4])
        );
        assert_eq!(
            gate.dns_verdict("example.com", DnsRecordType::Aaaa, |_| {
                panic!("pinned names must not reach upstream DNS")
            }),
            DnsVerdict::Resolved(vec![v6])
        );
    }

    #[test]
    fn dns_verdict_refuses_unadmitted_name_without_lookup() {
        use mvm_core::protocol::dns::DnsRecordType;

        let gate = EgressGate::default_deny();
        assert_eq!(
            gate.dns_verdict("evil.test", DnsRecordType::A, |_| {
                panic!("unadmitted names must not reach upstream DNS")
            }),
            DnsVerdict::Refused
        );
    }

    #[test]
    fn denial_text_distinguishes_empty_grants_and_readmittable_ranges() {
        assert_eq!(
            DenyReason::HostNotAdmitted {
                host: "example.test".into(),
                admitted_hosts: vec![],
            }
            .to_string(),
            "example.test is not admitted; no hosts are admitted"
        );
        assert_eq!(
            DenyReason::PortNotAdmitted {
                host: "example.test".into(),
                port: 80,
                admitted_ports: vec![],
            }
            .to_string(),
            "example.test:80 is not admitted"
        );
        for (address, class, remedy) in [
            ("10.1.2.3", RestrictedClass::Private, true),
            ("169.254.169.254", RestrictedClass::CloudMetadata, false),
        ] {
            let text = DenyReason::RestrictedAddress {
                ip: address.parse().unwrap(),
                port: 443,
                class,
            }
            .to_string();
            assert_eq!(text.contains("--allow-host"), remedy);
            assert_eq!(text.contains("never reachable"), !remedy);
        }
    }

    #[test]
    fn empty_dns_answers_are_denied_without_indexing_a_restriction() {
        let gate = EgressGate::new(CanonicalEgress::Unrestricted);
        let verdict = gate.decide_hostname_request(Proto::Tcp, "empty.test", 443, |_| Ok(vec![]));
        assert!(matches!(
            verdict,
            EgressVerdict::Deny(DenyReason::HostNotAdmitted { .. })
        ));
    }

    #[test]
    fn dns_verdict_filters_unrestricted_rebinding_answers() {
        use mvm_core::protocol::dns::DnsRecordType;

        let gate = EgressGate::new(CanonicalEgress::Unrestricted);
        assert_eq!(
            gate.dns_verdict("host.test", DnsRecordType::A, |_| {
                Ok(vec![
                    "93.184.216.34".parse().unwrap(),
                    "10.1.2.3".parse().unwrap(),
                ])
            }),
            DnsVerdict::Resolved(vec!["93.184.216.34".parse().unwrap()])
        );
    }

    fn pinned_gate(host: &str, ip: &str, port: u16) -> EgressGate {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};
        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            host,
            vec![ip.parse().unwrap()],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        EgressGate::from_network_policy(
            &NetworkPolicy::allow_list(vec![HostPort::new(host, port)]),
            &pins,
            "2026-01-01T00:00:00Z",
        )
    }

    fn restricted(verdict: &EgressVerdict) -> Option<RestrictedClass> {
        match verdict {
            EgressVerdict::Deny(DenyReason::RestrictedAddress { class, .. }) => Some(*class),
            _ => None,
        }
    }

    /// Claim 10's private-range default deny: an unrestricted grant, or a
    /// rule for a supernet, reaches no private address; a grant naming the
    /// address — a literal, a CIDR inside the range, or an allow-listed host
    /// that resolved to it — re-admits it, and nothing else does.
    #[test]
    fn private_range_is_denied_by_default_and_readmitted_only_by_a_grant_naming_it() {
        let open = EgressGate::new(CanonicalEgress::Unrestricted);
        for target in [
            "10.0.0.5:443",
            "172.16.1.1:443",
            "192.168.1.10:80",
            "[fd12::1]:443",
            "224.0.0.251:5353",
            "255.255.255.255:443",
        ] {
            let verdict = open.decide_request(target);
            assert!(
                restricted(&verdict).is_some_and(RestrictedClass::readmittable),
                "{target}: {verdict:?}"
            );
        }
        assert!(matches!(
            open.decide_request("93.184.216.34:443"),
            EgressVerdict::Allow { .. }
        ));

        let supernet = EgressGate::new(CanonicalEgress::Rules(vec![allow_rule("0.0.0.0/0", 443)]));
        assert_eq!(
            restricted(&supernet.decide_request("10.0.0.5:443")),
            Some(RestrictedClass::Private),
            "0.0.0.0/0 names no private address"
        );

        let named = EgressGate::new(CanonicalEgress::Rules(vec![allow_rule("10.0.0.0/24", 443)]));
        assert!(matches!(
            named.decide_request("10.0.0.5:443"),
            EgressVerdict::Allow { .. }
        ));
        assert!(
            matches!(
                named.decide_request("10.0.0.5:80"),
                EgressVerdict::Deny(DenyReason::AddressNotAdmitted { .. })
            ),
            "a named address on the wrong port is a port refusal, not a range one"
        );
        assert!(restricted(&named.decide_request("10.0.1.5:443")).is_some());

        // An allow-listed host that resolved to a private address names it.
        let host = pinned_gate("db.internal.test", "10.20.30.40", 5432);
        assert!(matches!(
            host.decide_request("db.internal.test:5432"),
            EgressVerdict::Allow { .. }
        ));
    }

    /// Metadata, loopback, link-local, CGNAT, the unspecified block and
    /// embedded translation forms are refused whatever the grant, and the
    /// refusal records the class rather than a generic denial.
    #[test]
    fn metadata_and_the_absolute_ranges_are_never_readmitted() {
        let open = EgressGate::new(CanonicalEgress::Unrestricted);
        for (target, class) in [
            ("169.254.169.254:80", RestrictedClass::CloudMetadata),
            ("[fd00:ec2::254]:80", RestrictedClass::CloudMetadata),
            (
                "[::ffff:169.254.169.254]:80",
                RestrictedClass::CloudMetadata,
            ),
            ("100.100.100.200:80", RestrictedClass::CloudMetadata),
            ("127.0.0.1:8080", RestrictedClass::Loopback),
            ("0.0.0.0:8080", RestrictedClass::Unspecified),
            ("169.254.1.1:80", RestrictedClass::LinkLocal),
            ("100.64.0.1:80", RestrictedClass::SharedAddressSpace),
            ("[64:ff9b::a9fe:a9fe]:80", RestrictedClass::Embedded),
            ("[2002:a9fe:a9fe::1]:80", RestrictedClass::Embedded),
        ] {
            let verdict = open.decide_request(target);
            assert_eq!(restricted(&verdict), Some(class), "{target}");
            let EgressVerdict::Deny(reason) = verdict else {
                unreachable!()
            };
            assert_eq!(reason.audit_label(), class.label());
        }

        // Naming the metadata address exactly does not re-admit it.
        for cidr in ["169.254.169.254/32", "169.254.0.0/16", "fd00:ec2::254/128"] {
            let gate = EgressGate::new(CanonicalEgress::Rules(vec![allow_rule(cidr, 80)]));
            let target = if cidr.contains(':') {
                "[fd00:ec2::254]:80"
            } else {
                "169.254.169.254:80"
            };
            assert_eq!(
                restricted(&gate.decide_request(target)),
                Some(RestrictedClass::CloudMetadata),
                "{cidr}"
            );
        }

        // Nor does an allow-listed host that resolved to it.
        let rebound = pinned_gate("innocent.example.test", "93.184.216.34", 80);
        assert!(matches!(
            rebound.decide_request("169.254.169.254:80"),
            EgressVerdict::Deny(DenyReason::RestrictedAddress { .. })
        ));
    }

    /// A live lookup under an unrestricted gate that answers with a private
    /// or metadata address is refused as that address, so a public name that
    /// rebinds inward reaches nothing.
    #[test]
    fn a_name_that_resolves_inward_is_refused_as_the_address_it_reached() {
        let open = EgressGate::new(CanonicalEgress::Unrestricted);
        let verdict = open.decide_request_with("rebind.example.test:443", |_| {
            Ok(vec!["10.0.0.9".parse().unwrap()])
        });
        assert_eq!(restricted(&verdict), Some(RestrictedClass::Private));
        let verdict = open.decide_request_with("rebind.example.test:80", |_| {
            Ok(vec!["169.254.169.254".parse().unwrap()])
        });
        assert_eq!(restricted(&verdict), Some(RestrictedClass::CloudMetadata));
        // A mixed answer keeps only the public address.
        let verdict = open.decide_request_with("mixed.example.test:443", |_| {
            Ok(vec![
                "10.0.0.9".parse().unwrap(),
                "93.184.216.34".parse().unwrap(),
            ])
        });
        assert_eq!(
            verdict,
            EgressVerdict::Allow {
                ips: vec!["93.184.216.34".parse().unwrap()],
                port: 443
            }
        );
    }

    #[test]
    fn dns_verdict_keeps_explicit_private_pin() {
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        use mvm_core::policy::network_policy::{HostPort, NetworkPolicy};
        use mvm_core::protocol::dns::DnsRecordType;

        let private: IpAddr = "192.168.4.23".parse().unwrap();
        let mut pins = DnsPinRegistry::new();
        pins.add(DnsPin::at(
            "192.168.4.23",
            vec![private],
            "2025-01-01T00:00:00Z",
            "2030-01-01T00:00:00Z",
        ));
        let gate = EgressGate::from_network_policy(
            &NetworkPolicy::allow_list(vec![HostPort::new("192.168.4.23", 19099)]),
            &pins,
            "2026-01-01T00:00:00Z",
        );

        assert_eq!(
            gate.dns_verdict("192.168.4.23", DnsRecordType::A, |_| {
                panic!("explicit pins must not reach upstream DNS")
            }),
            DnsVerdict::Resolved(vec![private])
        );
    }

    #[test]
    fn dns_verdict_refuses_upstream_failure() {
        use mvm_core::protocol::dns::DnsRecordType;

        let gate = EgressGate::new(CanonicalEgress::Unrestricted);
        assert_eq!(
            gate.dns_verdict("missing.test", DnsRecordType::A, |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no records",
                ))
            }),
            DnsVerdict::Refused
        );
    }
}

#[cfg(test)]
mod peer_tests {
    use super::*;

    fn peer(name: &str, port: u16, host_addr: &str, host_port: u16) -> PeerBinding {
        PeerBinding {
            name: PeerName::parse(name).expect("valid peer name"),
            port,
            host_addr: host_addr.into(),
            host_port,
        }
    }

    fn gate_with(peers: Vec<PeerBinding>) -> EgressGate {
        EgressGate::default_deny().with_peers(peers)
    }

    #[test]
    fn a_bound_route_resolves_to_the_peers_admitted_ingress_address() {
        let gate = gate_with(vec![peer("db.mvm.peer", 5432, "127.0.0.1", 34567)]);
        assert_eq!(
            gate.decide_peer("db.mvm.peer", 5432),
            EgressVerdict::Allow {
                ips: vec!["127.0.0.1".parse::<IpAddr>().unwrap()],
                port: 34567,
            }
        );
    }

    /// The whole posture in one test: a gate that admits no peer admits no
    /// peer. East-west inherits claim-10's default rather than having its own.
    #[test]
    fn a_gate_with_no_peer_bindings_admits_nothing() {
        let gate = EgressGate::default_deny();
        let verdict = gate.decide_peer("db.mvm.peer", 5432);
        assert!(matches!(verdict, EgressVerdict::Deny(_)));
        if let EgressVerdict::Deny(reason) = verdict {
            assert!(reason.to_string().contains("no peers are admitted"));
        }
    }

    /// A binding authorizes one route. The same peer on another port is a
    /// destination nobody signed for.
    #[test]
    fn a_bound_peer_on_an_unbound_port_is_refused() {
        let gate = gate_with(vec![peer("db.mvm.peer", 5432, "127.0.0.1", 34567)]);
        let verdict = gate.decide_peer("db.mvm.peer", 5433);
        assert!(matches!(verdict, EgressVerdict::Deny(_)));
        if let EgressVerdict::Deny(reason) = verdict {
            let rendered = reason.to_string();
            assert!(rendered.contains("db.mvm.peer:5433"));
            assert!(
                rendered.contains("db.mvm.peer:5432"),
                "refusal names the route that is admitted"
            );
        }
    }

    #[test]
    fn an_unbound_peer_name_is_refused_and_the_refusal_lists_what_is_admitted() {
        let gate = gate_with(vec![peer("db.mvm.peer", 5432, "127.0.0.1", 34567)]);
        let verdict = gate.decide_peer("cache.mvm.peer", 5432);
        if let EgressVerdict::Deny(reason) = verdict {
            assert!(reason.to_string().contains("db.mvm.peer:5432"));
        } else {
            panic!("an unbound peer must be denied");
        }
    }

    /// A malformed peer target reaches this decision (the branch is claimed on
    /// suffix alone) and must not be admitted or handed onward.
    #[test]
    fn a_malformed_peer_name_is_malformed_not_allowed() {
        let gate = gate_with(vec![peer("db.mvm.peer", 5432, "127.0.0.1", 34567)]);
        assert_eq!(
            gate.decide_peer("-db.mvm.peer", 5432),
            EgressVerdict::Malformed
        );
    }

    /// Peer routes and ordinary egress are separate namespaces. Admitting a
    /// peer must not widen what the host-name path allows.
    #[test]
    fn a_peer_binding_does_not_widen_ordinary_egress() {
        let gate = gate_with(vec![peer("db.mvm.peer", 5432, "127.0.0.1", 34567)]);
        assert!(matches!(
            gate.decide_request("db.mvm.peer:5432"),
            EgressVerdict::Deny(_) | EgressVerdict::Malformed
        ));
        assert!(matches!(
            gate.decide_request("127.0.0.1:34567"),
            EgressVerdict::Deny(_) | EgressVerdict::Malformed
        ));
    }

    /// The first matching binding wins, deterministically, so a duplicated
    /// name cannot make resolution depend on iteration order.
    #[test]
    fn the_first_matching_binding_wins() {
        let gate = gate_with(vec![
            peer("db.mvm.peer", 5432, "127.0.0.1", 1111),
            peer("db.mvm.peer", 5432, "127.0.0.1", 2222),
        ]);
        assert_eq!(
            gate.decide_peer("db.mvm.peer", 5432),
            EgressVerdict::Allow {
                ips: vec!["127.0.0.1".parse::<IpAddr>().unwrap()],
                port: 1111,
            }
        );
    }

    // ---- A-7: the route a decision was made in ----

    #[test]
    fn a_peer_target_is_decided_in_the_peer_route() {
        let gate = gate_with(vec![peer("db.mvm.peer", 5432, "127.0.0.1", 34567)]);
        let decision = gate.decide_target("db.mvm.peer", 5432);
        assert_eq!(decision.route, Route::Peer);
        assert!(matches!(decision.verdict, EgressVerdict::Allow { .. }));
    }

    /// A refused peer is still a *peer* decision. If the route flipped on
    /// refusal, the audit chain would attribute a denied peer dial to egress
    /// policy, which is the wrong thing to go read when debugging it.
    #[test]
    fn a_refused_peer_target_is_still_the_peer_route() {
        let gate = EgressGate::default_deny();
        let decision = gate.decide_target("db.mvm.peer", 5432);
        assert_eq!(decision.route, Route::Peer);
        assert!(matches!(decision.verdict, EgressVerdict::Deny(_)));
    }

    /// The suffix decides the namespace, not the bindings. A malformed peer
    /// name is a peer decision that failed, never an egress lookup.
    #[test]
    fn a_malformed_peer_target_stays_in_the_peer_route() {
        let gate = gate_with(vec![peer("db.mvm.peer", 5432, "127.0.0.1", 34567)]);
        let decision = gate.decide_target("-db.mvm.peer", 5432);
        assert_eq!(decision.route, Route::Peer);
        assert_eq!(decision.verdict, EgressVerdict::Malformed);
    }

    #[test]
    fn an_ordinary_host_is_decided_in_the_egress_route() {
        let gate = gate_with(vec![peer("db.mvm.peer", 5432, "127.0.0.1", 34567)]);
        assert_eq!(
            gate.decide_target("api.example.com", 443).route,
            Route::Egress
        );
    }

    /// A numeric target keeps taking the egress path even when peers are
    /// bound: admitting a peer must not change how an IP is decided.
    #[test]
    fn a_numeric_target_still_takes_the_egress_route() {
        let gate = gate_with(vec![peer("db.mvm.peer", 5432, "127.0.0.1", 34567)]);
        let decision = gate.decide_target("127.0.0.1", 34567);
        assert_eq!(decision.route, Route::Egress);
        assert!(
            matches!(decision.verdict, EgressVerdict::Deny(_)),
            "the peer's ingress address is not reachable as ordinary egress"
        );
    }

    #[test]
    fn route_labels_are_stable() {
        assert_eq!(Route::Peer.as_str(), "peer");
        assert_eq!(Route::Egress.as_str(), "egress");
    }

    /// The gate decides admission, not liveness. A stopped peer is still an
    /// admitted route -- it is the connect that refuses. This test pins the
    /// division of labour so nobody later "fixes" the gate to probe liveness.
    #[test]
    fn a_stopped_peer_is_still_admitted_by_the_gate_and_refused_by_the_connect() {
        use std::net::{TcpListener, TcpStream};

        // Bind then drop: the address is real and nothing is listening on it,
        // which is exactly the shape of a peer whose VM has stopped.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);

        let gate = gate_with(vec![peer(
            "db.mvm.peer",
            5432,
            &addr.ip().to_string(),
            addr.port(),
        )]);
        let decision = gate.decide_target("db.mvm.peer", 5432);
        assert!(
            matches!(decision.verdict, EgressVerdict::Allow { .. }),
            "admission does not depend on the peer being up"
        );

        assert!(
            TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(500)).is_err(),
            "a dial to a stopped peer fails at the connect, with nothing listening"
        );
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn open_gate() -> EgressGate {
        EgressGate::new(CanonicalEgress::Unrestricted).with_peers(vec![PeerBinding {
            name: PeerName::parse("db.mvm.peer").unwrap(),
            port: 5432,
            host_addr: "127.0.0.1".into(),
            host_port: 15432,
        }])
    }

    fn resolve(_: &str) -> std::io::Result<Vec<IpAddr>> {
        Ok(vec!["93.184.216.34".parse().unwrap()])
    }

    /// Every public decision the gate offers, each with an input it would
    /// admit on policy alone. Returns whether each one refused.
    fn every_decision(gate: &EgressGate) -> Vec<(&'static str, bool)> {
        let refused = |verdict: EgressVerdict| verdict.is_deny();
        vec![
            (
                "decide_target",
                refused(gate.decide_target("93.184.216.34", 443).verdict),
            ),
            (
                "decide_target_with",
                refused(gate.decide_target_with("example.com", 443, resolve).verdict),
            ),
            (
                "decide_peer",
                refused(gate.decide_peer("db.mvm.peer", 5432)),
            ),
            (
                "decide_request",
                refused(gate.decide_request("93.184.216.34:443")),
            ),
            (
                "decide_request_with",
                refused(gate.decide_request_with("example.com:443", resolve)),
            ),
            (
                "decide_udp_request",
                refused(gate.decide_udp_request("93.184.216.34:53")),
            ),
            (
                "decide_udp_request_with",
                refused(gate.decide_udp_request_with("example.com:53", resolve)),
            ),
            // ICMP is decided against pins only, and this gate pins nothing,
            // so it refuses on policy too; its admission arm is pinned by
            // reason in the refusal test.
            (
                "decide_icmp_request",
                refused(gate.decide_icmp_request("example.com")),
            ),
            (
                "dns_verdict",
                gate.dns_verdict("example.com", DnsRecordType::A, resolve) == DnsVerdict::Refused,
            ),
        ]
    }

    #[test]
    fn an_admitted_workload_is_decided_on_policy_alone() {
        let gate = open_gate().with_admission(AdmissionCheck::new(|| true));
        for (name, refused) in every_decision(&gate) {
            if name != "decide_icmp_request" {
                assert!(!refused, "{name} refused an admitted workload");
            }
        }
    }

    #[test]
    fn a_workload_no_longer_admitted_is_refused_by_every_decision() {
        let gate = open_gate().with_admission(AdmissionCheck::new(|| false));
        for (name, refused) in every_decision(&gate) {
            assert!(
                refused,
                "{name} decided for a workload that is not admitted"
            );
        }
        assert_eq!(
            gate.decide_request("93.184.216.34:443"),
            EgressVerdict::Deny(DenyReason::ExecutionNotAdmitted)
        );
        assert_eq!(
            gate.decide_icmp_request("example.com"),
            EgressVerdict::Deny(DenyReason::ExecutionNotAdmitted)
        );
    }

    #[test]
    fn the_check_is_asked_on_every_decision_and_once_per_decision() {
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let admitted = std::sync::Arc::new(AtomicBool::new(true));
        let gate = open_gate().with_admission(AdmissionCheck::new({
            let calls = std::sync::Arc::clone(&calls);
            let admitted = std::sync::Arc::clone(&admitted);
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                admitted.load(Ordering::SeqCst)
            }
        }));
        assert!(!gate.decide_target("93.184.216.34", 443).verdict.is_deny());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        admitted.store(false, Ordering::SeqCst);
        assert!(gate.decide_target("93.184.216.34", 443).verdict.is_deny());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// The public decisions this module offers. A new one fails this test
    /// until it is listed here and in `every_decision`, which proves it
    /// refuses when the workload is not admitted.
    #[test]
    fn no_decision_entry_point_is_added_without_the_admission_check() {
        let source = include_str!("egress_gate.rs");
        let production = source.split("#[cfg(test)]").next().unwrap();
        let mut decisions: Vec<&str> = production
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("pub fn "))
            .filter_map(|rest| rest.split(['(', '<']).next())
            .filter(|name| name.starts_with("decide_") || name.starts_with("dns_"))
            // Route rules refine a destination already decided by one of the
            // entry points below; they never admit one by themselves.
            .filter(|name| *name != "decide_route")
            .collect();
        decisions.sort_unstable();
        let mut listed: Vec<&str> = every_decision(&EgressGate::default_deny())
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        listed.sort_unstable();
        assert_eq!(decisions, listed);
    }
}

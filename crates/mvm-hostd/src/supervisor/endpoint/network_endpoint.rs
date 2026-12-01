//! The per-VM substitution endpoint subprocess.
//!
//! The substitution endpoint is the one host process that ever holds a
//! workload's secrets in the clear. It is spawned per-VM as its own process
//! (a moat, sibling to `mvm-broker`): the backend hands it
//! the workload's secret bindings on stdin, it opens the host's encrypted
//! secret + binding stores, builds a `SubstitutionService`, and serves the
//! guest→host substitution channel. Raw secrets exist only in this process's
//! address space and reach the wire via the egress substitution — never the
//! guest (which only ever holds the opaque `mvm-secret-<hex>` placeholder).
//!
//! This module is the bin's library half: the stdin config contract
//! (`EndpointConfig`) and `assemble` (open stores + build the service).
//! The `mvm-network-endpoint` bin is the thin process wrapper that parses
//! the config, reports the minted placeholders, and runs the serve loop.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;

use serde::{Deserialize, Serialize};

use mvm_contract::stream::secret_fingerprint::{SecretCategory, SecretFingerprint};
use mvm_core::crypto::secret_store::{FileSecretStore, SecretStore, default_secrets_dir};
use mvm_core::plan::SecretBinding;

use crate::keyholder::{
    FileBindingStore, HandedPlaceholders, LocalResolver, RemoteResolver, SecretResolver,
};
use crate::supervisor::endpoint::network_endpoint_proxy::SubstitutionService;

/// The endpoint's ready-handshake line. Defined next to
/// [`spawn_network_endpoint`](mvm_runtime::spawn_network_endpoint)'s
/// reader and re-exported here so the bin, its tests and the spawner share one
/// wire definition without a dependency cycle.
pub use mvm_vmm::host::network_endpoint_spawn::EndpointHandshake;

/// Default forward-leg timeout (host → real destination) in seconds.
fn default_forward_timeout_secs() -> u64 {
    30
}

/// Build the claim-10 egress gate for a resolved network policy: resolve the
/// host-allowlist DNS pins once (fails closed on an unresolvable host), then
/// project through the shared claim-10 gate every backend agrees on. The
/// WireRequest `assemble` and the raw-egress bin both go through here so the two
/// serve paths gate on byte-identical decisions.
pub fn build_egress_gate(
    policy: &mvm_core::policy::network_policy::NetworkPolicy,
) -> mvm_runtime::vmm::egress_gate::EgressGate {
    let pins = mvm_core::policy::dns_pin::resolve_network_policy_pins(policy);
    let unpinned = mvm_core::policy::dns_pin::unpinned_hosts(policy, &pins);
    if !unpinned.is_empty() {
        // Admission refuses only hosts the gate could never pin by their shape;
        // whether a well-formed name resolves is known only here.
        tracing::warn!(
            hosts = ?unpinned,
            "egress allow-list hosts did not resolve at endpoint start, so the whole \
             allow-list falls back to deny-all and every destination is refused; \
             admission checks a host's shape, not that it resolves"
        );
    }
    let now = mvm_core::util::time::utc_now_rfc3339();
    // Peer routes ride the policy, so they arrive here already admitted and
    // need no separate thread. Attaching them at the same place the egress
    // rules are projected keeps one construction site for the whole gate.
    mvm_runtime::vmm::egress_gate::EgressGate::from_network_policy(policy, &pins, &now)
        .with_peers(policy.peers().to_vec())
}

/// Default remote-resolver round-trip timeout (connect + one request/response
/// over the UDS to the fleet-secrets daemon), in seconds.
fn default_resolve_timeout_secs() -> u64 {
    5
}

/// How `assemble` resolves a bound secret's raw value at request time: on this
/// host's local encrypted secret store (`Local`, the default — the unchanged
/// `mvmctl secret set` flow), or from a remote fleet-secrets daemon over a
/// Unix domain socket (`Remote` — mvmd's tenant vault; see
/// [`crate::keyholder::RemoteResolver`]).
///
/// The registry (which placeholders exist, their `allowed_hosts`/`auth_type`)
/// is always assembled from the local binding store regardless of backend —
/// only *value* resolution moves off-host in `Remote` mode.
///
/// `Local` is a unit variant — deliberately. `EndpointConfig::secret_store_dir`
/// is already the single source of truth for the local store dir (it also
/// drives [`resolve_store_dirs`]'s Landlock confinement grant); a second,
/// per-backend override here would let the two silently drift the moment
/// anyone set it, so there is exactly one place to look.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum ResolverBackend {
    /// Resolve locally via [`FileSecretStore`] over
    /// `EndpointConfig::secret_store_dir` (falling back to the host default,
    /// `~/.mvm/secrets`, when unset) — today's exact resolution rule.
    #[default]
    Local,
    /// Resolve remotely over a Unix domain socket to a fleet-secrets daemon.
    Remote {
        /// Path to the daemon's UDS.
        uds_path: PathBuf,
        /// Round-trip timeout, seconds.
        #[serde(default = "default_resolve_timeout_secs")]
        timeout_secs: u64,
    },
}

/// How the guest reaches this endpoint. Defined in `mvm-backend` (next to the
/// `spawn_network_endpoint` writer) and re-exported here so the bin, its
/// tests, and `EndpointConfig` share one wire definition without a dependency
/// cycle (mvm-hostd → mvm-backend, never the reverse).
pub use mvm_vmm::host::network_endpoint_spawn::EndpointTransport;

/// Which egress protocol the guest speaks on the relayed EGRESS_PORT stream.
/// A VM uses exactly one, fixed at admission (secrets ⇒ WireRequest, else raw),
/// so the endpoint is told the mode rather than sniffing untrusted guest bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    /// Framed `WireRequest` substitution over an already-open stream.
    ///
    /// **Not a guest→host transport.** Its one remaining consumer is the wasm
    /// tier, whose `mvm:egress` host import runs on the host and connects to
    /// this endpoint's Unix socket — host-internal IPC between two host
    /// processes. No guest selects it or can speak it.
    #[default]
    Wire,
    /// Authenticated FlowMux session on `GuestService::NetworkFlow`. This is
    /// the converged single networking path, and the only one a guest speaks.
    ///
    /// `Raw` is gone: an unauthenticated `host:port` line followed by a byte
    /// splice, selected by nothing and speakable by no guest.
    FlowMux,
}

/// The per-VM name-constrained intermediate the terminator
/// terminates bound-host TLS under. The guest trusts the matching cert (delivered
/// via its secrets drive); the key stays here, in the endpoint process, used only
/// to mint per-SNI leaves during termination. `cert_pem` is also the guest's
/// trust anchor, so it's not secret; `key_pem` is — hence the redacted `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsIntermediate {
    /// The intermediate cert PEM (== the cert the guest trusts).
    pub cert_pem: String,
    /// The intermediate private key PEM — never leaves this process.
    pub key_pem: String,
}

impl std::fmt::Debug for TlsIntermediate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsIntermediate")
            .field("cert_pem", &"<intermediate cert>")
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

/// Identity material for one authenticated FlowMux session.
///
/// The host signing key authenticates the endpoint to the guest; the guest
/// verifying key is the pinned anchor the endpoint accepts. Both are carried
/// as base64 on the stdin wire so no raw bytes escape the spawn boundary in
/// shell-unsafe form.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowMuxIdentity {
    /// Unique session identifier, distinct per VM boot.
    pub session_id: String,
    /// Base64-encoded 32-byte Ed25519 host signing key.
    pub host_signing_key_base64: String,
    /// Base64-encoded 32-byte Ed25519 guest verifying key.
    pub guest_verifying_key_base64: String,
}

impl std::fmt::Debug for FlowMuxIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowMuxIdentity")
            .field("session_id", &self.session_id)
            .field("host_signing_key_base64", &"[REDACTED]")
            .field(
                "guest_verifying_key_base64",
                &self.guest_verifying_key_base64,
            )
            .finish()
    }
}

/// Config the backend hands the `mvm-network-endpoint` subprocess on
/// stdin at spawn. Carries the workload's secret bindings (NOT values — the
/// endpoint resolves values itself from the host store) plus where to listen.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointConfig {
    /// Tenant the workload belongs to — the store lookup key.
    pub tenant_id: String,
    /// VM instance identifier. Used to attribute AI egress metrics and audit
    /// records to this workload.
    #[serde(default)]
    pub instance_id: String,
    /// Explicit admitted workload or builder audit identity. Missing is refused
    /// for FlowMux rather than lowered to a builder or an unbound recorder.
    #[serde(default)]
    pub audit: Option<mvm_core::audit_sink::AuditContext>,
    /// The admitted plan's `secrets` (name → source). Only
    /// [`mvm_core::plan::SecretSource::Keystore`] entries participate; the
    /// endpoint reconstructs each one's binding from the host binding store.
    pub secrets: Vec<SecretBinding>,
    /// The guest→host transport to listen on.
    pub transport: EndpointTransport,
    /// Per-destination egress redaction policy, carried from the signed
    /// `ExecutionPlan.redaction`. Default masks curated secrets and PII; a
    /// profile can downgrade a destination to audit-only.
    #[serde(default)]
    pub redaction: mvm_core::policy::RedactionPolicy,
    /// Embed the per-VM telemetry collector in this endpoint process: the
    /// collector's inputs when this boot is provisioned for collection,
    /// absent otherwise. See `mvm_hostd::telemetry_collector`.
    #[serde(default)]
    pub telemetry: Option<crate::telemetry_collector::TelemetryEmbedConfig>,
    /// Per-destination reversible replacement policy, carried from the signed
    /// `ExecutionPlan.reversible_replacement`. Default (disabled) preserves the
    /// current one-way-only behavior.
    #[serde(default)]
    pub reversible_replacement: mvm_core::policy::ReversibleReplacementPolicy,
    /// Forward-leg (host → destination) timeout, seconds.
    #[serde(default = "default_forward_timeout_secs")]
    pub forward_timeout_secs: u64,
    /// Upstream proxy for the forward leg, as the spawner resolved it from
    /// host configuration. Carried here rather than read from this process's
    /// environment because the endpoint self-confines before serving and is
    /// not the component that owns host configuration.
    ///
    /// Strings rather than a parsed type so the wire format stays inert; the
    /// endpoint parses and reports a bad value instead of silently dialling
    /// direct.
    #[serde(default)]
    pub proxy_https: Option<String>,
    #[serde(default)]
    pub proxy_http: Option<String>,
    #[serde(default)]
    pub no_proxy: Option<String>,
    /// Override the value-store base dir. Default: the host's
    /// `~/.mvm/secrets` (honors `MVM_HOME`).
    #[serde(default)]
    pub secret_store_dir: Option<PathBuf>,
    /// Override the binding-store base dir. Default: `~/.mvm/secret-bindings`.
    #[serde(default)]
    pub binding_store_dir: Option<PathBuf>,
    /// The per-VM egress intermediate (cert+key) a terminated flow to a bound
    /// host terminates TLS under. `None` ⇒ no TLS leg. Set when the plan has
    /// secrets and the backend delivered the matching cert to the guest's
    /// trust bundle.
    #[serde(default)]
    pub tls_intermediate: Option<TlsIntermediate>,
    /// The VM's resolved network policy for claim-10 egress. The endpoint
    /// gates every destination itself; absent projects a default-deny gate.
    /// An unadmitted destination is refused before any forward.
    #[serde(default)]
    pub network_policy: Option<mvm_core::policy::network_policy::NetworkPolicy>,
    /// Transport-neutral resource ceilings from the admitted execution plan.
    /// Every FlowMux session for this VM draws from one shared owner of these
    /// limits; the default preserves endpoint configs written before the field
    /// existed.
    #[serde(default)]
    pub network_limits: mvm_core::plan::NetworkLimits,
    /// Exact signed ingress mappings this endpoint owns.
    #[serde(default)]
    pub ingress: Vec<mvm_core::plan::IngressMapping>,
    /// Which egress protocol the relayed guest stream carries. `Wire` (default,
    /// secret-bearing) keeps the WireRequest substitution serve loop; `FlowMux`
    /// serves authenticated guest networking. Fixed at admission — never sniffed.
    #[serde(default)]
    pub egress_mode: EgressMode,
    /// Where to record that a guest completed an authenticated session.
    ///
    /// The endpoint binds and prints its handshake line before the guest has
    /// booted, so "ready" at that point means "the placeholders are minted",
    /// not "a guest reached me". This file is the second fact, written when
    /// the first session authenticates, so the launch can tell the difference
    /// between an endpoint that is serving and one that merely started.
    #[serde(default)]
    pub session_marker: Option<std::path::PathBuf>,
    /// Host-local event socket for the first authenticated session.
    ///
    /// The endpoint binds this before its process-ready handshake and wakes
    /// connected launchers after writing `session_marker`. It carries no
    /// identity or secret data; the marker remains the durable evidence.
    #[serde(default)]
    pub session_ready_socket: Option<std::path::PathBuf>,
    /// Host-only read-only gate probes, independent of the guest transport.
    #[serde(default)]
    pub gate_probe_socket: Option<std::path::PathBuf>,
    /// Host-local typed connector ingress. This listener is owned by the same
    /// endpoint process and uses the same signed policy projection, secret
    /// registry, redaction engine, audit sink, and hardened forwarder as guest
    /// `OpenHttp` flows. Absent on legacy endpoint configs.
    #[serde(default)]
    pub connector_uds_path: Option<std::path::PathBuf>,
    /// Where the operator's approval broker listens, if one does: the
    /// foreground `mvmctl` binds it for the life of the run. An `ask` is put
    /// to it and held until it answers, times out, or turns out not to be
    /// there — the last two are denials. Absent ⇒ every `ask` is denied.
    #[serde(default)]
    pub approval_socket: Option<std::path::PathBuf>,
    /// How to resolve a bound secret's raw value: this host's local encrypted
    /// store (default), or a remote fleet-secrets daemon over a UDS. See
    /// [`ResolverBackend`].
    #[serde(default)]
    pub resolver: ResolverBackend,
    /// Identity material for the authenticated FlowMux session. Required when
    /// `egress_mode` is `FlowMux`; ignored for `Wire`.
    #[serde(default)]
    pub flowmux_identity: Option<FlowMuxIdentity>,
}

impl std::fmt::Debug for EndpointConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let proxy = mvm_core::user_config::HostEgressProxyConfig {
            https: self.proxy_https.clone(),
            http: self.proxy_http.clone(),
            no_proxy: self.no_proxy.clone(),
        };
        f.debug_struct("EndpointConfig")
            .field("tenant_id", &self.tenant_id)
            .field("instance_id", &self.instance_id)
            .field("transport", &self.transport)
            .field("egress_mode", &self.egress_mode)
            .field("forward_timeout_secs", &self.forward_timeout_secs)
            .field("proxy", &proxy)
            .finish_non_exhaustive()
    }
}

/// Whether this endpoint serves a production workload: its admitted plan
/// carries the attenuated agent-verb grant, the signed fact the guest agent
/// refuses DevOnly verbs on. Host admission sets it for every sealed
/// production run. No plan, or a plan without the grant, is not production.
#[must_use]
pub fn production_posture(cfg: &EndpointConfig) -> bool {
    cfg.audit
        .as_ref()
        .and_then(mvm_core::audit_sink::AuditContext::plan)
        .is_some_and(|plan| plan.agent_verbs.is_some())
}

/// Parse an [`EndpointConfig`] from the JSON the backend writes on stdin.
pub fn parse(bytes: &[u8]) -> Result<EndpointConfig, serde_json::Error> {
    serde_json::from_slice(bytes)
}

/// Resolve the effective `(secret store dir, binding store dir)` for a config,
/// applying the same override-or-default rule [`assemble`] uses. The bin reuses
/// this to build the Landlock confinement spec, so the dirs it grants read on
/// are exactly the dirs the resolver opens per request — no drift between the
/// confinement policy and the runtime behaviour.
pub fn resolve_store_dirs(cfg: &EndpointConfig) -> anyhow::Result<(PathBuf, PathBuf)> {
    let secret_dir = match &cfg.secret_store_dir {
        Some(dir) => dir.clone(),
        None => default_secrets_dir()?,
    };
    let binding_dir = match &cfg.binding_store_dir {
        Some(dir) => dir.clone(),
        None => mvm_core::config::mvm_home_strict()?.join("secret-bindings"),
    };
    Ok((secret_dir, binding_dir))
}

/// Open the host's secret + binding stores and build the per-VM
/// [`SubstitutionService`] from the config's bindings. Returns the service
/// plus the `(guest var, placeholder)` pairs the backend hands the guest as
/// launch env (never the values).
///
/// The stores are the same ones `mvmctl secret put` (values) and `mvmctl
/// secret set` (bindings) populate; the endpoint runs as the same host user
/// and opens them by path.
/// Endpoint-wide objects projected once from the admitted network fields.
///
/// FlowMux sessions, typed connectors, typed HTTP, ingress transforms, DNS,
/// TCP, and UDP all clone these `Arc`s. Equal reconstructed values are not
/// sufficient here: one object identity is what prevents policy or audit
/// configuration from drifting between surfaces.
#[derive(Clone)]
pub struct EndpointNetworkProjection {
    gate: Arc<mvm_runtime::vmm::egress_gate::EgressGate>,
    recorder: Option<Arc<crate::supervisor::audit::audit_recorder::Recorder>>,
    audit_sink: Option<Arc<dyn mvm_core::audit_sink::AuditSink>>,
}

impl EndpointNetworkProjection {
    /// Project the endpoint's admitted policy and audit sink exactly once.
    ///
    /// A config with no `network_policy` projects a default-deny gate whatever
    /// its egress mode. Absence of a policy means nothing was admitted, so the
    /// endpoint denies every destination rather than forwarding undecided.
    #[must_use]
    pub fn from_config(cfg: &EndpointConfig) -> Self {
        let gate = match &cfg.network_policy {
            Some(policy) => build_egress_gate(policy),
            None => mvm_runtime::vmm::egress_gate::EgressGate::default_deny(),
        };
        let gate = if production_posture(cfg) {
            gate.refusing_cleartext()
        } else {
            gate
        };
        // Every decision asks the epoch gate first. A plan whose gate cannot
        // be built is refused at start; should one get here, nothing passes.
        let gate = match super::epoch_admission::EndpointEpochGate::for_config(cfg) {
            Ok(Some(epoch)) => gate.with_admission(epoch.into_check()),
            Ok(None) => gate,
            Err(_) => {
                gate.with_admission(mvm_runtime::vmm::egress_gate::AdmissionCheck::new(|| false))
            }
        };
        Self {
            gate: Arc::new(gate),
            // Attributed to this VM: the endpoint records unbound, and every
            // machine on the host shares the tenant's chain.
            recorder: build_audit_recorder(&cfg.tenant_id)
                .map(|recorder| Arc::new(recorder.with_vm_name(&cfg.instance_id))),
            audit_sink: None,
        }
    }

    /// Complete the projection with the sink that passed launch-time preflight.
    #[must_use]
    pub fn with_audit_sink(mut self, sink: Arc<dyn mvm_core::audit_sink::AuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    /// Return the required shared sink, refusing an unfinished projection.
    pub fn audit_sink(&self) -> anyhow::Result<Arc<dyn mvm_core::audit_sink::AuditSink>> {
        self.audit_sink
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| anyhow::anyhow!("FlowMux projection has no bound audit sink"))
    }

    /// The one claim-10 policy object every network surface decides against.
    #[must_use]
    pub fn gate(&self) -> Arc<mvm_runtime::vmm::egress_gate::EgressGate> {
        Arc::clone(&self.gate)
    }

    /// The endpoint's one optional chain-signed audit sink.
    #[must_use]
    pub fn recorder(&self) -> Option<Arc<crate::supervisor::audit::audit_recorder::Recorder>> {
        self.recorder.as_ref().map(Arc::clone)
    }
}

pub fn assemble(
    cfg: &EndpointConfig,
) -> anyhow::Result<(Arc<SubstitutionService>, HandedPlaceholders)> {
    let projection = EndpointNetworkProjection::from_config(cfg);
    let (service, handed, _) = assemble_projected(cfg, &projection)?;
    Ok((service, handed))
}

/// Assemble the substitution/connector service over the endpoint's already
/// projected policy and audit objects.
///
/// Alongside the service and its handed placeholders, returns the
/// [`OAuthRefreshDriver`] for the VM's OAuth-bound secrets when resolving
/// locally: the caller (the endpoint's tokio runtime) starts it so the
/// per-binding refresh loops live exactly as long as the VM. `None` under
/// `ResolverBackend::Remote` — the fleet resolver refuses store writes, so
/// there is nothing host-local to drive.
pub fn assemble_projected(
    cfg: &EndpointConfig,
    projection: &EndpointNetworkProjection,
) -> anyhow::Result<(
    Arc<SubstitutionService>,
    HandedPlaceholders,
    Option<crate::keyholder::OAuthRefreshDriver>,
)> {
    if cfg
        .network_policy
        .as_ref()
        .is_some_and(|policy| !policy.routes().is_empty())
        && projection.recorder.is_none()
    {
        anyhow::bail!("route rules require the endpoint audit recorder");
    }
    let bindings: Arc<dyn crate::keyholder::BindingStore> =
        Arc::new(match &cfg.binding_store_dir {
            Some(dir) => FileBindingStore::with_dir(dir),
            None => FileBindingStore::default_location()?,
        });
    // Build the value resolver up front so `from_plan` builds the service
    // over it instead of its hardcoded `LocalResolver`. The registry (which
    // placeholders exist, their allowed_hosts/auth_type) is still assembled
    // inside `from_plan` from the same local binding store — only value
    // resolution moves off-host under `ResolverBackend::Remote`.
    let resolver: Arc<dyn SecretResolver> = match &cfg.resolver {
        ResolverBackend::Local => {
            // The single source of truth for the local store dir is
            // `cfg.secret_store_dir` — the same field `resolve_store_dirs`
            // uses to compute the Landlock confinement grant, so the two
            // can never drift.
            let secret_store: Arc<dyn SecretStore> = Arc::new(match &cfg.secret_store_dir {
                Some(dir) => FileSecretStore::with_dir(dir),
                None => FileSecretStore::with_dir(default_secrets_dir()?),
            });
            Arc::new(LocalResolver::with_bindings(
                &cfg.tenant_id,
                secret_store,
                Arc::clone(&bindings),
            ))
        }
        ResolverBackend::Remote {
            uds_path,
            timeout_secs,
        } => Arc::new(RemoteResolver::new(
            uds_path.clone(),
            Duration::from_secs(*timeout_secs),
        )),
    };

    // Resolve the operator's proxy before building anything that dials out, so
    // a bad value is reported here rather than as an unexplained egress
    // failure later. The forward leg and the OAuth refresher share it.
    let proxy = cfg.resolve_proxy()?;
    if let Some(p) = proxy.as_ref() {
        tracing::info!(proxy = %p.summary(), "forward leg routed through an upstream proxy");
    }

    // Discover the OAuth-bound secrets while the local resolver is still in
    // hand, and build the proactive-refresh driver over the very same
    // resolver the service will use. Discovery mirrors `bound_hosts`:
    // `Keystore` sources only, a missing binding is an assembly error, and so
    // is a token endpoint that is not `https`.
    let oauth_refresh = match &cfg.resolver {
        ResolverBackend::Local => {
            let items = crate::keyholder::oauth::discover_oauth_bindings(
                &cfg.secrets,
                &cfg.tenant_id,
                bindings.as_ref(),
            )
            .context("discovering oauth-bound secrets for proactive refresh")?;
            if items.is_empty() {
                None
            } else {
                Some(oauth_refresh_driver(
                    crate::keyholder::OAuthRefreshDriver::new(Arc::clone(&resolver), items),
                    projection,
                    proxy.as_ref(),
                )?)
            }
        }
        ResolverBackend::Remote { .. } => None,
    };

    // Reconstruct the per-VM intermediate minter from the delivered PEMs (the
    // key never left the host) so the terminator can terminate bound-host
    // `https`. Absent ⇒ `http`-only.
    let tls_intermediate = match &cfg.tls_intermediate {
        Some(ti) => Some(
            mvm_core::crypto::egress_ca::VmEgressCa::from_pem(&ti.cert_pem, &ti.key_pem)
                .context("reconstruct per-VM egress intermediate from EndpointConfig")?,
        ),
        None => None,
    };

    // Build the service over the resolver assembled above. `from_plan` builds
    // the registry (from the local binding store), the forwarder, and threads
    // the redaction / reversible-replacement / TLS / recorder wiring; passing
    // `resolver` in means it no longer hardcodes a `LocalResolver`, so a
    // `Remote` backend actually reaches its `RemoteResolver`.
    let ai_policy = cfg
        .network_policy
        .as_ref()
        .and_then(|policy| policy.ai())
        .cloned();

    let (service, handed) = SubstitutionService::from_plan(
        crate::supervisor::endpoint::network_endpoint_proxy::FromPlanInputs {
            plan_secrets: &cfg.secrets,
            tenant: &cfg.tenant_id,
            instance_id: &cfg.instance_id,
            bindings: bindings.as_ref(),
            resolver,
            forward_timeout_secs: cfg.forward_timeout_secs,
            proxy,
            redaction: cfg.redaction.clone(),
            reversible_replacement: cfg.reversible_replacement.clone(),
            tls_intermediate,
            recorder: None,
            ai_policy,
            egress_gate: projection.gate(),
        },
    )?;

    refuse_credentials_over_cleartext(cfg, &service, &projection.gate())?;
    refuse_credentials_to_audit_only_destinations(cfg, &service)?;

    // `from_plan` just minted this Arc with no other holders. Attach the
    // endpoint-wide audit sink before exposing the service to connector, typed
    // HTTP, terminator, or ingress tasks.
    let mut service = Arc::try_unwrap(service)
        .map_err(|_| anyhow::anyhow!("substitution service Arc unexpectedly shared"))?;
    if let Some(recorder) = projection.recorder.as_ref() {
        service = service.with_shared_recorder(Arc::clone(recorder));
    }
    let approver = approval_supervisor(cfg, projection.recorder.clone())?;
    service = service.with_approver(approver);

    Ok((Arc::new(service), handed, oauth_refresh))
}

/// Refuse a production endpoint whose bound credential could cross plain
/// HTTP: a plan secret whose stored allowed hosts cover any spelling the gate
/// admits plain HTTP to — an opted name, the addresses it pinned to, or an
/// opted address literal. Any overlap refuses, before the endpoint serves.
fn refuse_credentials_over_cleartext(
    cfg: &EndpointConfig,
    service: &SubstitutionService,
    gate: &mvm_runtime::vmm::egress_gate::EgressGate,
) -> anyhow::Result<()> {
    if !production_posture(cfg) {
        return Ok(());
    }
    let hosts = gate.cleartext_hosts();
    for host in &hosts {
        if let Some(secret) = cfg.secrets.iter().find(|secret| match &secret.source {
            mvm_core::plan::SecretSource::Keystore { address } => {
                service.secret_reaches(address, host)
            }
            _ => false,
        }) {
            anyhow::bail!(
                "secret {} may be sent to {host}, which this production workload opted into \
                 plain HTTP; a credential is never sent in cleartext — drop the http:// \
                 opt-in or the binding",
                secret.name,
            );
        }
    }
    Ok(())
}

/// Refuse an endpoint whose bound credential could reach a destination the plan
/// downgraded to audit-only redaction. There, undeclared secret-shaped data
/// leaves unmasked, so a credential is kept away from it entirely.
fn refuse_credentials_to_audit_only_destinations(
    cfg: &EndpointConfig,
    service: &SubstitutionService,
) -> anyhow::Result<()> {
    if !cfg.redaction.default.masks()
        && let Some(secret) = cfg.secrets.first()
    {
        anyhow::bail!(
            "secret {} is bound, but this plan's default redaction is audit-only, so \
             every destination would receive undeclared secret-shaped data unmasked",
            secret.name,
        );
    }
    let audit_only = cfg
        .redaction
        .profiles
        .iter()
        .filter(|profile| !profile.action.masks());
    for profile in audit_only {
        if let Some(secret) = service.secret_reaching_pattern(&profile.host) {
            anyhow::bail!(
                "secret {secret} may be sent to {host}, which this workload set to audit-only \
                 redaction (--redact {host}=audit); a destination that receives a bound \
                 credential keeps masking — drop the --redact flag or the binding",
                host = profile.host,
            );
        }
    }
    Ok(())
}

/// The runtime approver for this endpoint: every `ask` recorded in the
/// approval ledger and audited, and put to the approval socket when the
/// config names one. Without one every `ask` is denied, still audited.
fn approval_supervisor(
    cfg: &EndpointConfig,
    recorder: Option<Arc<crate::supervisor::audit::audit_recorder::Recorder>>,
) -> anyhow::Result<Arc<dyn crate::supervisor::endpoint::runtime_approval::RuntimeApprover>> {
    use crate::supervisor::endpoint::runtime_approval::{ApprovalSupervisor, SocketBroker};
    let instance = if cfg.instance_id.is_empty() {
        cfg.tenant_id.as_str()
    } else {
        cfg.instance_id.as_str()
    };
    let mut builder = ApprovalSupervisor::builder(instance).recorder(recorder);
    if let Some(socket) = &cfg.approval_socket {
        builder = builder.broker(Arc::new(SocketBroker::new(socket.clone())));
    }
    Ok(Arc::new(builder.build()?))
}

/// Fingerprint every secret this endpoint can resolve, for the host→guest
/// input gate.
///
/// This is the one process that legitimately holds these values, which is why
/// the fingerprints are computed here and not where they are used. Only the
/// fingerprints leave — a length, a rolling hash and a category each — so the
/// process that scans a workload's stdin never has to hold a credential in
/// order to recognise one. What a fingerprint discloses is stated on
/// [`SecretFingerprint`].
///
/// Best effort per secret rather than fail-closed: a `SecretRef` with no value
/// in the store is a secret the workload has no way to receive either, so
/// there is nothing for the gate to recognise and nothing is weakened by
/// skipping it. A resolver failure is logged, not fatal — refusing to boot a
/// VM because one of its credentials is not set yet would be a new failure
/// mode introduced by a backstop.
pub fn fingerprint_bound_secrets(cfg: &EndpointConfig) -> anyhow::Result<Vec<SecretFingerprint>> {
    use crate::keyholder::{LocalResolver, SecretResolver, assemble_registry};
    use secrecy::ExposeSecret;

    let secret_store: Arc<dyn SecretStore> = Arc::new(match &cfg.secret_store_dir {
        Some(dir) => FileSecretStore::with_dir(dir),
        None => FileSecretStore::with_dir(default_secrets_dir()?),
    });
    let bindings = match &cfg.binding_store_dir {
        Some(dir) => FileBindingStore::with_dir(dir),
        None => FileBindingStore::default_location()?,
    };
    let (registry, handed) = assemble_registry(&cfg.secrets, &cfg.tenant_id, &bindings)
        .context("assembling the substitution registry to fingerprint its secrets")?;
    let resolver = LocalResolver::new(cfg.tenant_id.clone(), secret_store);

    let mut out = Vec::with_capacity(handed.len());
    for (_guest_var, placeholder) in &handed {
        let Some(secret_ref) = registry.resolve(placeholder.as_str()) else {
            continue;
        };
        match resolver.resolve(secret_ref) {
            // The exposed bytes are read once, hashed, and dropped with the
            // zeroizing box at the end of this iteration.
            Ok(value) => out.extend(SecretFingerprint::of(
                value.expose_secret().as_slice(),
                SecretCategory::HostSecret,
            )),
            Err(err) => tracing::warn!(
                secret = %secret_ref.name,
                error = %err,
                "secret not resolvable; the input gate will not recognise it"
            ),
        }
    }
    Ok(out)
}

/// Hold the OAuth refresher to the same policy as every other connection the
/// endpoint originates. The client secret goes only where the VM's egress gate
/// admits: the client dials through the gate's resolver, and because an
/// upstream proxy resolves the destination itself, the same resolver also
/// decides each token endpoint before anything is sent. Every refresh outcome
/// is recorded through the endpoint's audit recorder, when it has one.
fn oauth_refresh_driver(
    driver: crate::keyholder::OAuthRefreshDriver,
    projection: &EndpointNetworkProjection,
    proxy: Option<&mvm_http::ProxyConfig>,
) -> anyhow::Result<crate::keyholder::OAuthRefreshDriver> {
    use crate::supervisor::endpoint::network_endpoint_proxy::pinned_dns::{
        AdmittedAddresses, GateResolver,
    };

    let gate_resolver: Arc<dyn mvm_http::resolve::Resolve> = Arc::new(GateResolver::new(
        Arc::new(AdmittedAddresses::default()),
        projection.gate(),
    ));
    let http = crate::supervisor::inspection::http_hardening::hardened_client_builder_via(
        crate::keyholder::oauth::EXCHANGE_TIMEOUT.as_secs(),
        proxy,
    )
    .resolver(Arc::clone(&gate_resolver))
    .build()
    .context("building the oauth refresher's http client")?;
    let driver = driver
        .with_http_client(http)
        .with_destination_check(gate_resolver);
    Ok(match projection.recorder() {
        Some(recorder) => driver.with_observer(recorder),
        None => driver,
    })
}

/// Build a chain-signed audit [`Recorder`] from the standard host paths
/// (`<keys>/host-signer.ed25519` + `<audit>/`), or `None` if the signer key
/// isn't present. A route or tool policy refuses assembly without it; other
/// configurations retain the optional-recorder posture. The audit dir + key are inside the
/// endpoint's Landlock grants (see `ConfinementSpec::network_endpoint`).
pub fn build_audit_recorder(
    tenant: &str,
) -> Option<crate::supervisor::audit::audit_recorder::Recorder> {
    use crate::supervisor::audit::audit_file::FileAuditSigner;
    use crate::supervisor::audit::audit_recorder::Recorder;
    use ed25519_dalek::SigningKey;
    use mvm_core::plan::TenantId;

    let key_path = mvm_core::config::mvm_keys_dir().join("host-signer.ed25519");
    let bytes = std::fs::read(&key_path).ok()?;
    let key_array: [u8; 32] = bytes.as_slice().try_into().ok()?;
    let signing_key = SigningKey::from_bytes(&key_array);
    let signer = FileAuditSigner::open(signing_key, mvm_core::config::mvm_audit_dir()).ok()?;
    Some(Recorder::new(
        std::sync::Arc::new(signer),
        TenantId(tenant.to_string()),
    ))
}

/// Refuse to boot a workload that will be handed placeholders nothing can
/// resolve.
///
/// A placeholder is minted per secret and injected into the guest's
/// environment. Substituting it back is the whole point: the guest holds
/// `mvm-secret-<hex>` and the host swaps in the real credential when it
/// originates the request. If the endpoint carries secrets but assembled no
/// substitution service, the guest gets the placeholder and sends *that* to a
/// real upstream.
///
/// Fails the launch rather than warning, because the failure is otherwise
/// silent and lands at a third party.
pub fn refuse_secrets_without_substitution(
    cfg: &EndpointConfig,
    assembled: bool,
) -> anyhow::Result<()> {
    if cfg.secrets.is_empty() || assembled {
        return Ok(());
    }
    anyhow::bail!(
        "endpoint carries {} secret(s) but assembled no substitution service: \
         the guest would be handed placeholders with nothing to resolve them",
        cfg.secrets.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyholder::{BindingStore, SecretBindingMeta};
    use mvm_contract::ir::AuthType;
    use mvm_contract::stream::secret_fingerprint::SecretCategory;
    use mvm_core::plan::SecretSource;
    use mvm_core::util::test_env::TestEnv;
    use secrecy::SecretBox;
    use tempfile::tempdir;

    #[test]
    fn flowmux_identity_debug_redacts_root_secret() {
        use base64::Engine;

        let raw = "synthetic-root-secret-sentinel!!";
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
        let identity = FlowMuxIdentity {
            session_id: "debug-session".into(),
            host_signing_key_base64: encoded.clone(),
            guest_verifying_key_base64: "public-guest-anchor".into(),
        };
        let error = Err::<(), _>(identity.clone());
        for output in [
            format!("{identity:?}"),
            format!("{identity:#?}"),
            format!("{error:?}"),
            format!("{error:#?}"),
        ] {
            assert!(!output.contains(raw), "raw root secret leaked");
            assert!(!output.contains(&encoded), "encoded root secret leaked");
            assert!(output.contains("[REDACTED]"));
            assert!(output.contains("debug-session"));
            assert!(output.contains("public-guest-anchor"));
        }
        let mut config = vsock_cfg(vec![], std::path::Path::new("/unused"));
        config.flowmux_identity = Some(identity.clone());
        let error = Err::<(), _>(&config);
        for output in [
            format!("{config:?}"),
            format!("{config:#?}"),
            format!("{error:?}"),
            format!("{error:#?}"),
        ] {
            assert!(!output.contains(raw), "raw root secret leaked");
            assert!(!output.contains(&encoded), "encoded root secret leaked");
        }
        let wire = serde_json::to_value(&identity).unwrap();
        assert!(wire["host_signing_key_base64"] == encoded);
        let restored: FlowMuxIdentity = serde_json::from_value(wire).unwrap();
        assert!(restored == identity);
    }

    #[test]
    fn build_audit_recorder_attaches_when_signer_key_present() {
        // No host signer key under a fresh data dir → no recorder (best-effort).
        let dir = tempdir().unwrap();
        let mut env = TestEnv::new();
        env.set("MVM_HOME", dir.path());
        assert!(
            build_audit_recorder("local").is_none(),
            "no signer key ⇒ no recorder"
        );
        // Drop a 32-byte signer key at the standard location → recorder attaches.
        let keys = mvm_core::config::mvm_keys_dir();
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::write(keys.join("host-signer.ed25519"), [7u8; 32]).unwrap();
        assert!(
            build_audit_recorder("local").is_some(),
            "signer key present ⇒ recorder attaches"
        );
    }

    /// The endpoint's refusals land in the tenant chain every machine on the
    /// host shares, so each one must name the machine it refused for — or no
    /// reader, live or after the fact, can say whose egress was blocked.
    #[test]
    fn the_endpoint_recorder_names_its_machine_on_every_entry() {
        let dir = tempdir().unwrap();
        let mut env = TestEnv::new();
        env.set("MVM_HOME", dir.path());
        let keys = mvm_core::config::mvm_keys_dir();
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::write(keys.join("host-signer.ed25519"), [7u8; 32]).unwrap();
        let mut cfg = vsock_cfg(vec![], dir.path());
        cfg.instance_id = "denied-vm".into();

        let projection = EndpointNetworkProjection::from_config(&cfg);
        let recorder = projection.recorder().expect("signer key present");
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(recorder.record_unbound(
                crate::supervisor::audit::audit_recorder::EventCategory::Host,
                "host.flow.denied",
                [("reason".to_string(), "policy_denied".to_string())],
            ))
            .unwrap();

        let chain = std::fs::read_to_string(
            mvm_core::config::mvm_audit_dir().join(format!("{}.jsonl", cfg.tenant_id)),
        )
        .unwrap();
        assert!(chain.contains(r#""vm_name":"denied-vm""#), "{chain}");
    }

    #[test]
    fn connector_service_uses_the_exact_endpoint_policy_and_audit_objects() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("secrets")).unwrap();
        std::fs::create_dir_all(dir.path().join("bindings")).unwrap();
        let mut cfg = vsock_cfg(vec![], dir.path());
        cfg.egress_mode = EgressMode::FlowMux;
        cfg.network_policy = Some(mvm_core::policy::network_policy::NetworkPolicy::deny_all());

        let gate = Arc::new(mvm_runtime::vmm::egress_gate::EgressGate::default_deny());
        let recorder = Arc::new(crate::supervisor::audit::audit_recorder::Recorder::new(
            Arc::new(crate::supervisor::audit::signer::NoopAuditSigner),
            mvm_core::plan::TenantId("local".into()),
        ));
        let projection = EndpointNetworkProjection {
            gate: Arc::clone(&gate),
            recorder: Some(Arc::clone(&recorder)),
            audit_sink: None,
        };

        let (service, _, oauth_refresh) = assemble_projected(&cfg, &projection).unwrap();
        assert!(oauth_refresh.is_none());
        assert_eq!(
            service.shared_projection_ids(),
            (
                Arc::as_ptr(&gate).cast::<()>() as usize,
                Some(Arc::as_ptr(&recorder).cast::<()>() as usize),
            )
        );
    }

    #[test]
    fn legacy_tool_rules_are_refused_before_endpoint_assembly() {
        let cfg = vsock_cfg(vec![], std::path::Path::new("/tmp/x"));
        let mut value = serde_json::to_value(&cfg).expect("encode endpoint config");
        value["tools"] = serde_json::json!({"allow": ["shell"]});
        assert!(serde_json::from_value::<EndpointConfig>(value.clone()).is_err());
        assert!(parse(&serde_json::to_vec(&value).unwrap()).is_err());
    }

    /// A loopback listener that counts the connections it accepts, so a test
    /// can prove nothing was ever dialled.
    fn counting_listener() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(stream);
            }
        });
        (port, accepted)
    }

    /// Assemble an endpoint carrying one OAuth-bound secret whose token
    /// endpoint is `token_url`, run its refresher to completion, and return
    /// the `secret.oauth_refresh` outcomes it recorded.
    async fn run_assembled_refresher(
        dir: &std::path::Path,
        token_url: &str,
        proxy_https: Option<String>,
    ) -> Vec<String> {
        use crate::keyholder::resolver::{OAuthSecretString, OAuthTokenSet};

        let mut oauth_meta = SecretBindingMeta {
            auth_type: AuthType::Bearer,
            allowed_hosts: vec!["api.example.com".into()],
            sigv4: None,
            inject: Default::default(),
            provider: None,
            approve: Default::default(),
            oauth: None,
        };
        oauth_meta.oauth = Some(mvm_core::crypto::secret_binding::OAuthBindingMeta {
            authorization_url: "https://auth.example.com/authorize".into(),
            token_url: token_url.into(),
            client_id: "public-client-id".into(),
            scopes: Vec::new(),
            response_access_token_pointer: None,
        });
        FileBindingStore::with_dir(dir.join("bindings"))
            .put("local", "oauth-secret", &oauth_meta)
            .unwrap();
        let token_set = OAuthTokenSet {
            access_token: OAuthSecretString::from("stale-access-token".to_string()),
            refresh_token: None,
            client_secret: Some(OAuthSecretString::from("the-client-secret".to_string())),
            // Inside the proactive window, so the loop exchanges at once.
            expires_at: crate::keyholder::resolver::expiry_in(30),
            grant: Default::default(),
        };
        FileSecretStore::with_dir(dir.join("secrets"))
            .put(
                "local",
                "oauth-secret",
                &SecretBox::new(Box::new(serde_json::to_string(&token_set).unwrap())),
            )
            .unwrap();
        let mut cfg = vsock_cfg(
            vec![SecretBinding {
                name: "API_KEY".into(),
                source: SecretSource::Keystore {
                    address: "oauth-secret".into(),
                },
                destinations: Vec::new(),
                approval_required: false,
            }],
            dir,
        );
        cfg.proxy_https = proxy_https;

        let signer = Arc::new(crate::supervisor::audit::signer::CapturingAuditSigner::new());
        let projection = EndpointNetworkProjection {
            audit_sink: None,
            gate: Arc::new(mvm_runtime::vmm::egress_gate::EgressGate::default_deny()),
            recorder: Some(Arc::new(
                crate::supervisor::audit::audit_recorder::Recorder::new(
                    signer.clone(),
                    mvm_core::plan::TenantId("local".into()),
                ),
            )),
        };
        let (_, _, oauth_refresh) = assemble_projected(&cfg, &projection).unwrap();
        oauth_refresh
            .expect("an oauth-bound secret yields a refresher")
            .with_retry_policy(Duration::from_millis(10), 3)
            .run_to_completion()
            .await;
        signer
            .entries()
            .iter()
            .filter(|entry| entry.event == "secret.oauth_refresh")
            .map(|entry| entry.labels["outcome"].clone())
            .collect()
    }

    /// The refresher sends the client secret only where the VM's egress gate
    /// admits. A default-deny gate admits nothing, so the token endpoint is
    /// never dialled and the refusal is recorded in the chain.
    #[tokio::test]
    async fn the_assembled_refresher_never_reaches_a_token_endpoint_the_gate_refuses() {
        let dir = tempdir().unwrap();
        let (port, accepted) = counting_listener();
        let outcomes =
            run_assembled_refresher(dir.path(), &format!("https://127.0.0.1:{port}/token"), None)
                .await;
        assert_eq!(outcomes, ["policy_denied", "stopped"]);
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// Through an upstream proxy the proxy resolves the destination, so the
    /// client's own resolver never sees it. The refresher still decides the
    /// token endpoint against the gate first: neither the proxy nor the
    /// endpoint is ever dialled.
    #[tokio::test]
    async fn the_assembled_refresher_does_not_reach_a_refused_endpoint_through_a_proxy() {
        let dir = tempdir().unwrap();
        let (token_port, token_accepted) = counting_listener();
        let (proxy_port, proxy_accepted) = counting_listener();
        let outcomes = run_assembled_refresher(
            dir.path(),
            &format!("https://127.0.0.1:{token_port}/token"),
            Some(format!("http://127.0.0.1:{proxy_port}")),
        )
        .await;
        assert_eq!(outcomes, ["policy_denied", "stopped"]);
        assert_eq!(token_accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(proxy_accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A binding that would send the client secret in cleartext fails the
    /// endpoint's assembly, naming the secret.
    #[test]
    fn assembly_refuses_a_cleartext_oauth_token_endpoint() {
        let dir = tempdir().unwrap();
        FileBindingStore::with_dir(dir.path().join("bindings"))
            .put(
                "local",
                "oauth-secret",
                &SecretBindingMeta {
                    auth_type: AuthType::Bearer,
                    allowed_hosts: vec!["api.example.com".into()],
                    sigv4: None,
                    inject: Default::default(),
                    provider: None,
                    approve: Default::default(),
                    oauth: Some(mvm_core::crypto::secret_binding::OAuthBindingMeta {
                        authorization_url: "https://auth.example.com/authorize".into(),
                        token_url: "http://auth.example.com/token".into(),
                        client_id: "public-client-id".into(),
                        scopes: Vec::new(),
                        response_access_token_pointer: None,
                    }),
                },
            )
            .unwrap();
        let cfg = vsock_cfg(
            vec![SecretBinding {
                name: "API_KEY".into(),
                source: SecretSource::Keystore {
                    address: "oauth-secret".into(),
                },
                destinations: Vec::new(),
                approval_required: false,
            }],
            dir.path(),
        );
        let projection = EndpointNetworkProjection {
            gate: Arc::new(mvm_runtime::vmm::egress_gate::EgressGate::default_deny()),
            recorder: None,
            audit_sink: None,
        };
        let err = match assemble_projected(&cfg, &projection) {
            Ok(_) => panic!("a cleartext token endpoint must refuse assembly"),
            Err(err) => format!("{err:#}"),
        };
        assert!(err.contains("oauth-secret"), "{err}");
        assert!(err.contains("https"), "{err}");
    }

    /// A production endpoint whose policy opts `opted` into cleartext, the
    /// opted names pinned as `pins`, with one secret bound to `bound`.
    fn cleartext_secret_cfg(
        dir: &std::path::Path,
        opted: &[&str],
        pins: &[(&str, &str)],
        bound: &str,
    ) -> (EndpointConfig, EndpointNetworkProjection) {
        use mvm_core::network_policy::{HostPort, NetworkPolicy};
        use mvm_core::policy::dns_pin::{DnsPin, DnsPinRegistry};
        std::fs::create_dir_all(dir.join("secrets")).unwrap();
        FileBindingStore::with_dir(dir.join("bindings"))
            .put(
                "local",
                "mirror-token",
                &SecretBindingMeta {
                    auth_type: AuthType::Bearer,
                    allowed_hosts: vec![bound.into()],
                    sigv4: None,
                    inject: Default::default(),
                    provider: None,
                    approve: Default::default(),
                    oauth: None,
                },
            )
            .unwrap();
        let mut cfg = vsock_cfg(
            vec![SecretBinding {
                name: "MIRROR_TOKEN".into(),
                source: SecretSource::Keystore {
                    address: "mirror-token".into(),
                },
                destinations: Vec::new(),
                approval_required: false,
            }],
            dir,
        );
        let policy = NetworkPolicy::allow_list(
            opted
                .iter()
                .map(|host| HostPort::new(*host, 80).with_cleartext())
                .collect(),
        );
        let mut registry = DnsPinRegistry::new();
        for (host, ip) in pins {
            registry.add(DnsPin::at(
                *host,
                vec![ip.parse().unwrap()],
                "2025-01-01T00:00:00Z",
                "2030-01-01T00:00:00Z",
            ));
        }
        let gate = mvm_runtime::vmm::egress_gate::EgressGate::from_network_policy(
            &policy,
            &registry,
            "2026-01-01T00:00:00Z",
        )
        .refusing_cleartext();
        cfg.network_policy = Some(policy);
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        plan.agent_verbs = Some(Vec::new());
        cfg.audit = Some(mvm_core::audit_sink::AuditContext::Workload {
            plan: Box::new(plan),
        });
        let projection = EndpointNetworkProjection {
            gate: Arc::new(gate),
            recorder: None,
            audit_sink: None,
        };
        (cfg, projection)
    }

    /// Production never sends a bound credential over plain HTTP: a secret
    /// that may reach any spelling the gate admits plain HTTP to — the opted
    /// name, the address it pinned to, an opted address literal, IPv4 or
    /// IPv6 — refuses the endpoint's assembly, naming the secret. Outside
    /// production the same pairing assembles as it always has.
    #[test]
    fn production_refuses_a_secret_bound_to_a_cleartext_destination() {
        let pinned = [("mirror.example.com", "93.184.216.34")];
        for (opted, bound) in [
            (&["mirror.example.com"][..], "mirror.example.com"),
            (&["mirror.example.com"][..], "93.184.216.34"),
            (&["93.184.216.34"][..], "93.184.216.34"),
            (&["2606:4700:4700::1111"][..], "2606:4700:4700::1111"),
        ] {
            let dir = tempdir().unwrap();
            let pins: Vec<(&str, &str)> = pinned
                .iter()
                .copied()
                .chain(
                    opted
                        .iter()
                        .filter(|h| h.parse::<std::net::IpAddr>().is_ok())
                        .map(|h| (*h, *h)),
                )
                .collect();
            let (mut cfg, projection) = cleartext_secret_cfg(dir.path(), opted, &pins, bound);
            let err = match assemble_projected(&cfg, &projection) {
                Ok(_) => panic!("{bound}: production must refuse a credential over cleartext"),
                Err(err) => format!("{err:#}"),
            };
            assert!(err.contains("MIRROR_TOKEN"), "{bound}: {err}");
            if let Some(mvm_core::audit_sink::AuditContext::Workload { plan }) = cfg.audit.as_mut()
            {
                plan.agent_verbs = None;
            }
            assert!(assemble_projected(&cfg, &projection).is_ok(), "{bound}");
        }
    }

    /// The refusal compares identities, not spellings: an address bound in
    /// another textual form — bracketed, uncompressed IPv6, IPv4-mapped — or a
    /// name in another case or with a trailing dot is the same destination.
    #[test]
    fn production_refuses_a_secret_bound_to_another_spelling_of_the_destination() {
        let pins = [("mirror.example.com", "93.184.216.34")];
        for (opted, bound) in [
            ("2606:4700:4700::1111", "[2606:4700:4700::1111]"),
            ("2606:4700:4700::1111", "2606:4700:4700:0:0:0:0:1111"),
            ("93.184.216.34", "::ffff:93.184.216.34"),
            ("mirror.example.com", "::ffff:93.184.216.34"),
            ("mirror.example.com", "MIRROR.Example.com."),
            // The opted side is canonicalised too, not only the binding.
            ("mirror.example.com.", "mirror.example.com"),
            // Spellings that need the identity to settle in one pass.
            ("2606:4700:4700::1111", "[2606:4700:4700::1111]."),
            ("93.184.216.34", "::ffff:93.184.216.34."),
        ] {
            let dir = tempdir().unwrap();
            let mut all: Vec<(&str, &str)> = pins.to_vec();
            if opted.parse::<std::net::IpAddr>().is_ok() {
                all.push((opted, opted));
            } else if opted.ends_with('.') {
                all.push((opted, "93.184.216.34"));
            }
            let (cfg, projection) = cleartext_secret_cfg(dir.path(), &[opted], &all, bound);
            assert!(
                assemble_projected(&cfg, &projection).is_err(),
                "{opted} bound as {bound} must refuse"
            );
        }
        let dir = tempdir().unwrap();
        let (cfg, projection) =
            cleartext_secret_cfg(dir.path(), &["mirror.example.com"], &pins, "93.184.216.35");
        assert!(assemble_projected(&cfg, &projection).is_ok());
        // A binding spelled so it names no destination (two trailing dots,
        // brackets around a name) can never send the secret to the opted
        // destination, under any spelling of it.
        for bound in [
            "mirror.example.com..",
            "[mirror.example.com].",
            "[mirror.example.com]",
        ] {
            let dir = tempdir().unwrap();
            let (cfg, projection) =
                cleartext_secret_cfg(dir.path(), &["mirror.example.com"], &pins, bound);
            let (service, _, _) = assemble_projected(&cfg, &projection).expect("assembles");
            for destination in ["mirror.example.com", "mirror.example.com.", ""] {
                assert!(
                    !service.secret_reaches("mirror-token", destination),
                    "{bound} reaches {destination:?}"
                );
            }
        }
    }

    /// A secret bound only to a destination that was not opted in starts.
    #[test]
    fn production_admits_a_secret_bound_elsewhere_than_the_cleartext_destination() {
        let dir = tempdir().unwrap();
        let (cfg, projection) = cleartext_secret_cfg(
            dir.path(),
            &["mirror.example.com"],
            &[("mirror.example.com", "93.184.216.34")],
            "api.example.com",
        );
        assert!(assemble_projected(&cfg, &projection).is_ok());
    }

    #[test]
    fn endpoint_routes_refuse_to_assemble_without_chain_audit() {
        use mvm_contract::policy::routes::{EgressRoute, EndpointRule, RouteOutcome};

        let dir = tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("secrets")).expect("secrets dir");
        std::fs::create_dir_all(dir.path().join("bindings")).expect("bindings dir");
        let mut cfg = vsock_cfg(vec![], dir.path());
        cfg.network_policy = Some(
            mvm_core::policy::network_policy::NetworkPolicy::deny_all().with_routes(vec![
                EgressRoute {
                    id: "api".into(),
                    host: "api.example.com".into(),
                    port: 443,
                    rules: vec![EndpointRule {
                        id: Some("read".into()),
                        method: Some("GET".into()),
                        path: "/v1/**".into(),
                        outcome: RouteOutcome::Allow,
                    }],
                    otherwise: RouteOutcome::Deny,
                    intercept: true,
                },
            ]),
        );
        let projection = EndpointNetworkProjection {
            gate: Arc::new(mvm_runtime::vmm::egress_gate::EgressGate::default_deny()),
            recorder: None,
            audit_sink: None,
        };
        let error = assemble_projected(&cfg, &projection)
            .err()
            .expect("route policy without audit is refused");
        assert!(error.to_string().contains("route rules require"));
    }

    /// No admitted policy means nothing is admitted, in either egress mode.
    /// Wire mode is the serde default, and a Wire config without a policy used
    /// to project no gate at all, leaving its substitution service to forward
    /// a placeholder-free request anywhere.
    #[test]
    fn an_endpoint_config_without_a_policy_denies_every_destination_in_every_mode() {
        use mvm_runtime::vmm::egress_gate::EgressVerdict;

        let dir = tempdir().unwrap();
        for mode in [EgressMode::Wire, EgressMode::FlowMux] {
            let mut cfg = vsock_cfg(vec![], dir.path());
            cfg.egress_mode = mode;
            assert!(cfg.network_policy.is_none());

            let gate = EndpointNetworkProjection::from_config(&cfg).gate();
            for target in ["93.184.216.34:443", "93.184.216.34:80", "1.1.1.1:53"] {
                assert!(
                    matches!(gate.decide_request(target), EgressVerdict::Deny(_)),
                    "{mode:?} endpoint without a policy admitted {target}"
                );
            }
        }
    }

    fn vsock_cfg(secrets: Vec<SecretBinding>, dir: &std::path::Path) -> EndpointConfig {
        EndpointConfig {
            audit: None,
            telemetry: None,
            tenant_id: "local".into(),
            instance_id: "test".into(),
            secrets,
            transport: EndpointTransport::Vsock { port: 5253 },
            redaction: mvm_core::policy::RedactionPolicy::default(),
            reversible_replacement: mvm_core::policy::ReversibleReplacementPolicy::default(),
            forward_timeout_secs: 30,
            proxy_https: None,
            proxy_http: None,
            no_proxy: None,
            secret_store_dir: Some(dir.join("secrets")),
            binding_store_dir: Some(dir.join("bindings")),
            tls_intermediate: None,
            network_policy: None,
            network_limits: mvm_core::plan::NetworkLimits::default(),
            ingress: Vec::new(),
            egress_mode: EgressMode::Wire,
            resolver: ResolverBackend::default(),
            flowmux_identity: None,
            session_marker: None,
            session_ready_socket: None,
            gate_probe_socket: None,
            connector_uds_path: None,
            approval_socket: None,
        }
    }

    #[test]
    fn resolve_store_dirs_uses_overrides_when_set() {
        let cfg = vsock_cfg(vec![], std::path::Path::new("/tmp/x"));
        let (secret, binding) = resolve_store_dirs(&cfg).unwrap();
        assert_eq!(secret, std::path::Path::new("/tmp/x/secrets"));
        assert_eq!(binding, std::path::Path::new("/tmp/x/bindings"));
    }

    #[test]
    fn resolve_store_dirs_falls_back_to_default_store_layout() {
        // With overrides cleared, the resolver must land on the default
        // `~/.mvm` store layout (the dirs the confinement spec grants read on).
        // Assert the trailing components rather than the absolute base so the
        // test stays independent of the host's MVM_HOME / HOME (no env
        // mutation → no race with parallel readers).
        let mut cfg = vsock_cfg(vec![], std::path::Path::new("/tmp/x"));
        cfg.secret_store_dir = None;
        cfg.binding_store_dir = None;
        let (secret, binding) = resolve_store_dirs(&cfg).unwrap();
        assert_eq!(secret.file_name().unwrap(), "secrets");
        assert_eq!(binding.file_name().unwrap(), "secret-bindings");
        // Both resolve under the same data-dir base.
        assert_eq!(secret.parent(), binding.parent());
    }

    #[test]
    fn the_endpoint_config_has_no_mailbox_section() {
        let cfg = vsock_cfg(Vec::new(), std::path::Path::new("/tmp/x"));
        let mut value = serde_json::to_value(&cfg).unwrap();
        assert!(value.get("mailbox").is_none());
        value["mailbox"] = serde_json::json!({"state_dir": "/tmp/x"});
        let err = parse(&serde_json::to_vec(&value).unwrap()).unwrap_err();
        assert!(err.to_string().contains("unknown field"), "got {err}");
    }

    #[test]
    fn config_roundtrips_and_rejects_unknown_fields() {
        let cfg = vsock_cfg(
            vec![SecretBinding {
                name: "OPENAI_API_KEY".into(),
                source: SecretSource::Keystore {
                    address: "openai".into(),
                },
                destinations: Vec::new(),
                approval_required: false,
            }],
            std::path::Path::new("/tmp/x"),
        );
        let bytes = serde_json::to_vec(&cfg).unwrap();
        assert_eq!(parse(&bytes).unwrap(), cfg);

        let mut bad: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        bad.as_object_mut()
            .unwrap()
            .insert("smuggled".into(), serde_json::json!("x"));
        let err = parse(&serde_json::to_vec(&bad).unwrap()).unwrap_err();
        assert!(err.to_string().contains("unknown field"), "got {err}");
    }

    #[test]
    fn legacy_config_defaults_network_limits() {
        let parsed = parse(
            br#"{"tenant_id":"t","secrets":[],"transport":{"kind":"uds","path":"/tmp/x.sock"}}"#,
        )
        .unwrap();
        assert_eq!(
            parsed.network_limits,
            mvm_core::plan::NetworkLimits::default()
        );
    }

    #[test]
    fn config_defaults_when_optionals_omitted() {
        let json = serde_json::json!({
            "tenant_id": "local",
            "secrets": [],
            "transport": {"kind": "uds", "path": "/tmp/sub.sock"},
        });
        let cfg = parse(&serde_json::to_vec(&json).unwrap()).unwrap();
        assert_eq!(cfg.forward_timeout_secs, 30);
        assert!(cfg.secret_store_dir.is_none() && cfg.binding_store_dir.is_none());
        assert_eq!(
            cfg.transport,
            EndpointTransport::Uds {
                path: "/tmp/sub.sock".into()
            }
        );
    }

    #[test]
    fn config_defaults_tls_intermediate_to_none() {
        // Configs without `tls_intermediate` must still parse — the field
        // is `#[serde(default)]`, so http-only termination keeps working.
        let json = serde_json::json!({
            "tenant_id": "local",
            "secrets": [],
            "transport": {"kind": "uds", "path": "/tmp/sub.sock"},
        });
        let cfg = parse(&serde_json::to_vec(&json).unwrap()).unwrap();
        assert!(cfg.tls_intermediate.is_none());
    }

    #[test]
    fn config_defaults_redaction_to_all_off_when_omitted() {
        // A config without a `redaction` block parses (field is
        // `#[serde(default)]`) and defaults to the curated-only baseline.
        let json = serde_json::json!({
            "tenant_id": "local",
            "secrets": [],
            "transport": {"kind": "uds", "path": "/tmp/sub.sock"},
        });
        let cfg = parse(&serde_json::to_vec(&json).unwrap()).unwrap();
        assert_eq!(cfg.redaction, mvm_core::policy::RedactionPolicy::default());
    }

    /// An endpoint config binding the `openai` keystore secret, allowed to
    /// reach `api.openai.com`.
    fn openai_bound_cfg(dir: &std::path::Path) -> EndpointConfig {
        FileBindingStore::with_dir(dir.join("bindings"))
            .put(
                "local",
                "openai",
                &SecretBindingMeta {
                    auth_type: AuthType::Bearer,
                    allowed_hosts: vec!["api.openai.com".into()],
                    sigv4: None,
                    inject: Default::default(),
                    provider: None,
                    approve: Default::default(),
                    oauth: None,
                },
            )
            .unwrap();
        FileSecretStore::with_dir(dir.join("secrets"))
            .put(
                "local",
                "openai",
                &SecretBox::new(Box::new("sk-live".to_string())),
            )
            .unwrap();
        vsock_cfg(
            vec![SecretBinding {
                name: "OPENAI_API_KEY".into(),
                source: SecretSource::Keystore {
                    address: "openai".into(),
                },
                destinations: Vec::new(),
                approval_required: false,
            }],
            dir,
        )
    }

    /// An audit-only destination lets undeclared secret-shaped data leave
    /// unmasked, so the endpoint refuses to start when a bound credential
    /// could reach it — named exactly or covered by a wildcard.
    #[test]
    fn a_credential_bound_to_an_audit_only_destination_is_refused() {
        use mvm_core::policy::{RedactionAction, RedactionProfile};
        for host in ["api.openai.com", "*.openai.com"] {
            let dir = tempdir().unwrap();
            let mut cfg = openai_bound_cfg(dir.path());
            cfg.redaction.profiles.push(RedactionProfile {
                host: host.into(),
                action: RedactionAction::audit_only(),
            });
            let Err(err) = assemble(&cfg) else {
                panic!("{host}: a bound credential reached an audit-only destination");
            };
            assert!(err.to_string().contains("audit-only"), "{host}: {err:#}");
        }
    }

    /// The cold-launch path: the runner decodes the endpoint's inputs from the
    /// admitted plan in the VM's state dir and hands them to this assembly. A
    /// plan with no secret and an audit-only profile must reach the endpoint
    /// with that profile, so the opaque tunnel is refused and a key is left
    /// unmasked, exactly as on a warm claim.
    #[test]
    fn a_cold_launch_without_secrets_applies_the_plans_audit_only_profile() {
        use mvm_core::policy::{RedactionAction, RedactionProfile};
        let dir = tempdir().unwrap();
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        plan.redaction.profiles.push(RedactionProfile {
            host: "logs.example.com".into(),
            action: RedactionAction::audit_only(),
        });
        std::fs::write(
            dir.path().join("plan.json"),
            serde_json::to_string(&plan).unwrap(),
        )
        .unwrap();
        let (secrets, redaction, _tenant) =
            mvm_vmm::host::egress_shared::decode_plan_secrets_from_state(dir.path())
                .unwrap()
                .expect("the plan's endpoint inputs");

        let mut cfg = vsock_cfg(secrets, dir.path());
        cfg.redaction = redaction;
        let (service, _handed) = assemble(&cfg).unwrap();
        assert!(
            service
                .opaque_refusal_reason("logs.example.com")
                .is_some_and(|reason| reason.contains("audit-only")),
            "an opaque tunnel to an audit-only host must be refused"
        );
        let action = crate::supervisor::inspection::redactor::resolve_redaction(
            service.redaction_policy(),
            "logs.example.com",
        );
        let body = b"k=AKIAIOSFODNN7EXAMPLE";
        assert_eq!(service_redact(&service, body, action), body);
    }

    /// An audit-only default makes every destination audit-only, credential
    /// hosts included, so a bound secret refuses the endpoint too.
    #[test]
    fn a_credential_under_an_audit_only_default_is_refused() {
        let dir = tempdir().unwrap();
        let mut cfg = openai_bound_cfg(dir.path());
        cfg.redaction.default = mvm_core::policy::RedactionAction::audit_only();
        let Err(err) = assemble(&cfg) else {
            panic!("a bound credential was admitted under an audit-only default");
        };
        assert!(err.to_string().contains("audit-only"), "{err:#}");
    }

    /// One rule decides "audit-only": any action that does not mask what
    /// fires. Secrets masked with detect-only PII still lets PII leave, so a
    /// credential is kept away from it too.
    #[test]
    fn a_credential_bound_to_a_detect_only_pii_destination_is_refused() {
        use mvm_core::policy::{PiiPolicy, RedactionAction, RedactionProfile};
        let dir = tempdir().unwrap();
        let mut cfg = openai_bound_cfg(dir.path());
        cfg.redaction.profiles.push(RedactionProfile {
            host: "api.openai.com".into(),
            action: RedactionAction {
                pii: PiiPolicy {
                    mode: Some("detect".into()),
                    categories: Vec::new(),
                },
                ..Default::default()
            },
        });
        let Err(err) = assemble(&cfg) else {
            panic!("a bound credential reached a destination that does not mask PII");
        };
        assert!(err.to_string().contains("audit-only"), "{err:#}");
    }

    #[test]
    fn config_redaction_block_roundtrips_and_reaches_the_service() {
        use mvm_core::policy::{RedactionAction, RedactionProfile};

        let dir = tempdir().unwrap();
        let mut cfg = openai_bound_cfg(dir.path());
        cfg.redaction.profiles.push(RedactionProfile {
            host: "audit.example".into(),
            action: RedactionAction::audit_only(),
        });

        // The block survives serde (the wire form the backend writes on stdin).
        let bytes = serde_json::to_vec(&cfg).unwrap();
        assert_eq!(parse(&bytes).unwrap(), cfg);

        // And the assembled service carries it: a curated secret sent to the
        // audit-only destination is left in place, while the default masks it.
        let (service, _handed) = assemble(&cfg).unwrap();
        let token = "AKIAIOSFODNN7EXAMPLE";
        let body = format!("k={token} e").into_bytes();
        let redacted_for = |destination| {
            let action = crate::supervisor::inspection::redactor::resolve_redaction(
                service.redaction_policy(),
                destination,
            );
            String::from_utf8_lossy(&service_redact(&service, &body, action)).into_owned()
        };
        assert!(redacted_for("audit.example").contains(token));
        assert!(!redacted_for("other.example").contains(token));
    }

    /// Drive the service's redactor for a destination action — small helper so the
    /// roundtrip test asserts the policy *fires*, not just that it round-trips.
    fn service_redact(
        service: &SubstitutionService,
        body: &[u8],
        action: &mvm_core::policy::RedactionAction,
    ) -> Vec<u8> {
        service
            .redactor_redact_bytes_for(body, action)
            .map(|(out, _)| out)
            .unwrap_or_else(|| body.to_vec())
    }

    #[test]
    fn config_roundtrips_network_policy_when_set() {
        // The claim-10 policy the backend threads must survive the stdin wire
        // form untouched, so the endpoint gates on exactly what was admitted.
        let mut cfg = vsock_cfg(vec![], std::path::Path::new("/tmp/x"));
        cfg.network_policy = Some(mvm_core::policy::network_policy::NetworkPolicy::deny_all());
        let bytes = serde_json::to_vec(&cfg).unwrap();
        assert_eq!(parse(&bytes).unwrap(), cfg);
        assert!(parse(&bytes).unwrap().network_policy.is_some());
    }

    #[test]
    fn config_defaults_network_policy_to_none() {
        // A config without a `network_policy` block parses (field is
        // `#[serde(default)]`) — the endpoint then does not gate.
        let json = serde_json::json!({
            "tenant_id": "local",
            "secrets": [],
            "transport": {"kind": "uds", "path": "/tmp/sub.sock"},
        });
        let cfg = parse(&serde_json::to_vec(&json).unwrap()).unwrap();
        assert!(cfg.network_policy.is_none());
    }

    #[test]
    fn config_defaults_egress_mode_to_wire() {
        // A config without `egress_mode` parses (field is `#[serde(default)]`) and
        // defaults to the secret-bearing WireRequest path — byte-identical to before.
        let json = serde_json::json!({
            "tenant_id": "local",
            "secrets": [],
            "transport": {"kind": "uds", "path": "/tmp/sub.sock"},
        });
        let cfg = parse(&serde_json::to_vec(&json).unwrap()).unwrap();
        assert_eq!(cfg.egress_mode, EgressMode::Wire);
    }

    #[test]
    fn config_roundtrips_tls_intermediate_when_set() {
        let mut cfg = vsock_cfg(vec![], std::path::Path::new("/tmp/x"));
        cfg.tls_intermediate = Some(TlsIntermediate {
            cert_pem: "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n".into(),
            key_pem: "-----BEGIN PRIVATE KEY-----\nxyz\n-----END PRIVATE KEY-----\n".into(),
        });
        let bytes = serde_json::to_vec(&cfg).unwrap();
        assert_eq!(parse(&bytes).unwrap(), cfg);
    }

    #[test]
    fn tls_intermediate_debug_redacts_key() {
        // The endpoint config's Debug must never print the intermediate key.
        let cfg = EndpointConfig {
            tls_intermediate: Some(TlsIntermediate {
                cert_pem: "CERT".into(),
                key_pem: "-----BEGIN PRIVATE KEY-----SUPERSECRET".into(),
            }),
            ..vsock_cfg(vec![], std::path::Path::new("/tmp/x"))
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("SUPERSECRET"), "key leaked via Debug: {dbg}");
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn admitted_tool_rules_cannot_round_trip_through_endpoint_config() {
        let cfg = vsock_cfg(vec![], std::path::Path::new("/tmp/x"));
        let mut value = serde_json::to_value(&cfg).expect("encode endpoint config");
        value["tools"] = serde_json::json!({});
        let bytes = serde_json::to_vec(&value).unwrap();
        let err = parse(&bytes).expect_err("legacy tools must not be admitted");
        assert!(err.to_string().contains("unknown field `tools`"), "{err}");
    }

    #[test]
    fn the_endpoint_fingerprints_what_it_resolved_and_reports_no_value() {
        // Where the plaintext is, is where the fingerprint is computed. This
        // process opens the store; the process that scans a workload's stdin
        // gets a length, a hash and a category, and could not reconstruct the
        // credential from them.
        const SECRET: &str = "sk-live-abcdef0123456789";
        let dir = tempdir().unwrap();
        FileBindingStore::with_dir(dir.path().join("bindings"))
            .put(
                "local",
                "openai",
                &SecretBindingMeta {
                    auth_type: AuthType::Bearer,
                    allowed_hosts: vec!["api.openai.com".into()],
                    sigv4: None,
                    inject: Default::default(),
                    provider: None,
                    approve: Default::default(),
                    oauth: None,
                },
            )
            .unwrap();
        FileSecretStore::with_dir(dir.path().join("secrets"))
            .put(
                "local",
                "openai",
                &SecretBox::new(Box::new(SECRET.to_string())),
            )
            .unwrap();

        let cfg = vsock_cfg(
            vec![SecretBinding {
                name: "OPENAI_API_KEY".into(),
                source: SecretSource::Keystore {
                    address: "openai".into(),
                },
                destinations: Vec::new(),
                approval_required: false,
            }],
            dir.path(),
        );
        let fingerprints = fingerprint_bound_secrets(&cfg).unwrap();
        assert_eq!(fingerprints.len(), 1);
        assert_eq!(fingerprints[0].len(), SECRET.len());
        assert_eq!(fingerprints[0].category(), SecretCategory::HostSecret);
        assert!(
            fingerprints[0].matches_window(SECRET.as_bytes()),
            "the fingerprint has to recognise the value it came from, or the \
             gate is scanning for the wrong thing"
        );

        // The handshake this rides on carries no part of the credential.
        let wire = serde_json::to_string(&EndpointHandshake {
            env: Vec::new(),
            input_fingerprints: fingerprints,
        })
        .unwrap();
        assert!(!wire.contains(SECRET), "got {wire}");
        assert!(!wire.contains("sk-live"), "nor any part of it: {wire}");
    }

    #[test]
    fn a_secret_with_no_stored_value_is_skipped_rather_than_fatal() {
        // A credential the operator has bound but not set is one the workload
        // cannot receive either, so there is nothing for the gate to
        // recognise. Refusing to boot over it would be a new failure mode
        // introduced by a backstop.
        let dir = tempdir().unwrap();
        FileBindingStore::with_dir(dir.path().join("bindings"))
            .put(
                "local",
                "openai",
                &SecretBindingMeta {
                    auth_type: AuthType::Bearer,
                    allowed_hosts: vec!["api.openai.com".into()],
                    sigv4: None,
                    inject: Default::default(),
                    provider: None,
                    approve: Default::default(),
                    oauth: None,
                },
            )
            .unwrap();

        let cfg = vsock_cfg(
            vec![SecretBinding {
                name: "OPENAI_API_KEY".into(),
                source: SecretSource::Keystore {
                    address: "openai".into(),
                },
                destinations: Vec::new(),
                approval_required: false,
            }],
            dir.path(),
        );
        assert!(fingerprint_bound_secrets(&cfg).unwrap().is_empty());
    }

    #[test]
    fn assemble_builds_service_and_hands_placeholder() {
        let dir = tempdir().unwrap();
        FileBindingStore::with_dir(dir.path().join("bindings"))
            .put(
                "local",
                "openai",
                &SecretBindingMeta {
                    auth_type: AuthType::Bearer,
                    allowed_hosts: vec!["api.openai.com".into()],
                    sigv4: None,
                    inject: Default::default(),
                    provider: None,
                    approve: Default::default(),
                    oauth: None,
                },
            )
            .unwrap();
        FileSecretStore::with_dir(dir.path().join("secrets"))
            .put(
                "local",
                "openai",
                &SecretBox::new(Box::new("sk-live".to_string())),
            )
            .unwrap();

        let cfg = vsock_cfg(
            vec![SecretBinding {
                name: "OPENAI_API_KEY".into(),
                source: SecretSource::Keystore {
                    address: "openai".into(),
                },
                destinations: Vec::new(),
                approval_required: false,
            }],
            dir.path(),
        );
        let (_service, handed) = assemble(&cfg).unwrap();
        assert_eq!(handed.len(), 1);
        assert_eq!(handed[0].0, "OPENAI_API_KEY");
        assert!(handed[0].1.as_str().starts_with("mvm-secret-"));
    }

    #[test]
    fn resolver_backend_defaults_to_local_when_field_omitted() {
        // A config that omits `resolver` parses and lands on the local-store
        // behaviour `mvmctl secret set` relies on — the `#[serde(default)]`
        // rule for a new optional field, not a shim for an older format.
        let json = serde_json::json!({
            "tenant_id": "local",
            "secrets": [],
            "transport": {"kind": "uds", "path": "/tmp/sub.sock"},
        });
        let cfg = parse(&serde_json::to_vec(&json).unwrap()).unwrap();
        assert_eq!(cfg.resolver, ResolverBackend::Local);
    }

    #[test]
    fn resolver_backend_local_round_trips_as_unit_variant() {
        // `Local` carries no fields — `cfg.secret_store_dir` remains the sole
        // source of truth for the local store dir. Verify the wire shape is
        // just the tag, and that it round-trips through `ResolverBackend`
        // directly as well as inside a full `EndpointConfig`.
        let json = serde_json::json!({ "backend": "local" });
        assert_eq!(
            serde_json::from_value::<ResolverBackend>(json).unwrap(),
            ResolverBackend::Local
        );

        let mut cfg = vsock_cfg(vec![], std::path::Path::new("/tmp/x"));
        cfg.resolver = ResolverBackend::Local;
        let bytes = serde_json::to_vec(&cfg).unwrap();
        assert_eq!(parse(&bytes).unwrap(), cfg);
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["resolver"], serde_json::json!({"backend": "local"}));
    }

    #[test]
    fn resolver_backend_remote_round_trips_through_endpoint_config() {
        let mut cfg = vsock_cfg(vec![], std::path::Path::new("/tmp/x"));
        cfg.resolver = ResolverBackend::Remote {
            uds_path: "/run/mvmd/tenant-a.sock".into(),
            timeout_secs: 9,
        };
        let bytes = serde_json::to_vec(&cfg).unwrap();
        assert_eq!(parse(&bytes).unwrap(), cfg);

        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["resolver"]["backend"], serde_json::json!("remote"));
        assert_eq!(
            v["resolver"]["uds_path"],
            serde_json::json!("/run/mvmd/tenant-a.sock")
        );
        assert_eq!(v["resolver"]["timeout_secs"], serde_json::json!(9));
    }

    #[test]
    fn resolver_backend_remote_timeout_defaults_when_omitted() {
        let json = serde_json::json!({
            "backend": "remote",
            "uds_path": "/run/mvmd/tenant-a.sock",
        });
        let backend: ResolverBackend = serde_json::from_value(json).unwrap();
        assert_eq!(
            backend,
            ResolverBackend::Remote {
                uds_path: "/run/mvmd/tenant-a.sock".into(),
                timeout_secs: 5,
            }
        );
    }

    #[test]
    fn resolver_backend_rejects_unknown_fields() {
        let json = serde_json::json!({
            "backend": "remote",
            "uds_path": "/run/mvmd/tenant-a.sock",
            "smuggled": "x",
        });
        let err = serde_json::from_value::<ResolverBackend>(json).unwrap_err();
        assert!(err.to_string().contains("unknown field"), "got {err}");
    }

    /// Spawn a throwaway UDS server standing in for mvmd's tenant vault:
    /// accepts one connection, reads one length-prefixed `ResolveWireRequest`,
    /// replies with `response` framed the same way. Mirrors
    /// `RemoteResolver`'s own test helper (M1) — kept local here rather than
    /// exported since it's a one-shot single-exchange stand-in, not a general
    /// test double.
    fn spawn_resolve_server(response: mvm_core::substitution_wire::ResolveWireResponse) -> PathBuf {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let dir = tempdir().unwrap();
        let path = dir.path().join("resolver.sock");
        let listener = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let _dir = dir;
            if let Ok((mut stream, _)) = listener.accept() {
                let mut len_buf = [0u8; 4];
                if stream.read_exact(&mut len_buf).is_ok() {
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut buf = vec![0u8; len];
                    if stream.read_exact(&mut buf).is_ok() {
                        let _req: Result<mvm_core::substitution_wire::ResolveWireRequest, _> =
                            serde_json::from_slice(&buf);
                        let body = serde_json::to_vec(&response).unwrap();
                        let out_len = (body.len() as u32).to_be_bytes();
                        let _ = stream.write_all(&out_len);
                        let _ = stream.write_all(&body);
                    }
                }
            }
        });
        path
    }

    #[test]
    fn assemble_wires_remote_resolver_backend_to_the_live_uds_server() {
        use base64::Engine;
        use mvm_contract::ir::{AuthType, SecretMount, SecretRef};
        use mvm_core::substitution_wire::ResolveWireResponse;
        use secrecy::ExposeSecret;

        let value_b64 = base64::engine::general_purpose::STANDARD.encode(b"sk-live-from-vault");
        let uds_path = spawn_resolve_server(ResolveWireResponse::Ok { value_b64 });

        let dir = tempdir().unwrap();
        let mut cfg = vsock_cfg(vec![], dir.path());
        cfg.resolver = ResolverBackend::Remote {
            uds_path: uds_path.clone(),
            timeout_secs: 5,
        };

        // `assemble` must not touch the local secret store at all when the
        // backend is `Remote` — no secret is ever written to `dir/secrets`.
        let (service, handed) = assemble(&cfg).unwrap();
        assert!(handed.is_empty(), "no plan secrets ⇒ nothing handed");

        // Observable-behaviour probe (per the task brief): resolve a
        // `SecretRef` directly through the assembled service's resolver and
        // assert the value came from the live UDS server, not a local store.
        let secret_ref = SecretRef {
            name: "openai".into(),
            mount: SecretMount::Env {
                var: "OPENAI_API_KEY".into(),
            },
            auth_type: AuthType::Bearer,
            allowed_hosts: vec!["api.openai.com".into()],
            sigv4: None,
            inject: Default::default(),
        };
        let resolved = service.resolver().resolve(&secret_ref).unwrap();
        assert_eq!(resolved.expose_secret().as_slice(), b"sk-live-from-vault");
    }
}

impl EndpointConfig {
    /// Parse the carried proxy strings into a client configuration.
    ///
    /// `Ok(None)` means "dial direct"; an `Err` means the operator configured
    /// something unusable and is reported rather than downgraded to a direct
    /// dial. A host that force-tunnels its egress cannot reach anything
    /// directly, so silently ignoring a typo would turn a fixable
    /// misconfiguration into an unexplained total egress failure.
    pub fn resolve_proxy(&self) -> Result<Option<mvm_http::ProxyConfig>, mvm_http::ProxyError> {
        mvm_http::ProxyConfig::from_lookup(|key| match key {
            "https_proxy" => self.proxy_https.clone(),
            "http_proxy" => self.proxy_http.clone(),
            "no_proxy" => self.no_proxy.clone(),
            _ => None,
        })
    }
}

#[cfg(test)]
mod proxy_config_tests {
    use super::*;

    fn cfg_with(https: Option<&str>, http: Option<&str>, no_proxy: Option<&str>) -> EndpointConfig {
        let mut cfg: EndpointConfig = serde_json::from_str(
            r#"{"tenant_id":"t","secrets":[],"transport":{"kind":"uds","path":"/tmp/x.sock"}}"#,
        )
        .expect("minimal endpoint config parses");
        cfg.proxy_https = https.map(str::to_string);
        cfg.proxy_http = http.map(str::to_string);
        cfg.no_proxy = no_proxy.map(str::to_string);
        cfg
    }

    #[test]
    fn no_proxy_fields_means_direct() {
        assert!(
            cfg_with(None, None, None)
                .resolve_proxy()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn each_scheme_resolves_independently() {
        let cfg = cfg_with(
            Some("http://secure.corp:3128"),
            Some("socks5://plain.corp:1080"),
            Some("internal.example"),
        );
        let resolved = cfg.resolve_proxy().unwrap().expect("configured");
        assert_eq!(resolved.select("api.example", true).unwrap().port, 3128);
        assert_eq!(
            resolved.select("api.example", false).unwrap().kind,
            mvm_http::ProxyKind::Socks5
        );
        assert!(
            resolved.select("internal.example", true).is_none(),
            "no_proxy still bypasses"
        );
    }

    #[test]
    fn a_malformed_proxy_is_an_error_not_a_silent_direct_dial() {
        let cfg = cfg_with(Some("ftp://nope"), None, None);
        assert!(cfg.resolve_proxy().is_err());
    }

    #[test]
    fn proxy_debug_is_safe_but_wire_keeps_credentials() {
        let raw = "http://username-token:password-token@proxy.corp:3128";
        let cfg = cfg_with(Some(raw), Some(raw), None);
        let debug = format!("{cfg:?} {:?}", cfg.resolve_proxy().unwrap());
        for token in ["username-token", "password-token"] {
            assert!(!debug.contains(token));
            assert!(serde_json::to_string(&cfg).unwrap().contains(token));
        }
        assert!(debug.contains("EndpointConfig"));
        assert!(debug.contains("proxy.corp"));
        assert!(format!("{cfg:?}").contains("forward_timeout_secs"));
    }
}

#[cfg(test)]
mod peer_thread_tests {
    use mvm_contract::peer::{PeerBinding, PeerName};
    use mvm_core::policy::network_policy::NetworkPolicy;
    use mvm_runtime::vmm::egress_gate::EgressVerdict;

    fn binding() -> PeerBinding {
        PeerBinding {
            name: PeerName::parse("db.mvm.peer").expect("valid"),
            port: 5432,
            host_addr: "127.0.0.1".to_string(),
            host_port: 34567,
        }
    }

    /// **The assertion whose absence let a documented `--peer` flag be written
    /// against a path that could not carry one.** A binding on the admitted
    /// policy has to arrive at the gate that decides the dial. Everything
    /// between is plumbing; this is the property.
    #[test]
    fn a_peer_binding_on_the_admitted_policy_reaches_the_gate() {
        let policy = NetworkPolicy::deny_all().with_peers(vec![binding()]);
        let gate = super::build_egress_gate(&policy);
        assert_eq!(
            gate.decide_peer("db.mvm.peer", 5432),
            EgressVerdict::Allow {
                ips: vec!["127.0.0.1".parse().expect("ip")],
                port: 34567,
            }
        );
    }

    /// Peers are orthogonal to egress: a workload that admits no outbound
    /// destination at all may still reach its own database. If these were
    /// coupled, the common shape would be impossible to express.
    #[test]
    fn a_deny_all_policy_still_carries_its_peers() {
        let policy = NetworkPolicy::deny_all().with_peers(vec![binding()]);
        let gate = super::build_egress_gate(&policy);
        assert!(matches!(
            gate.decide_peer("db.mvm.peer", 5432),
            EgressVerdict::Allow { .. }
        ));
        assert!(matches!(
            gate.decide_target("api.example.com", 443).verdict,
            EgressVerdict::Deny(_)
        ));
    }

    /// A policy with no peers builds a gate that admits none, so every
    /// existing launch keeps its exact posture.
    #[test]
    fn a_policy_without_peers_admits_none() {
        let gate = super::build_egress_gate(&NetworkPolicy::deny_all());
        assert!(matches!(
            gate.decide_peer("db.mvm.peer", 5432),
            EgressVerdict::Deny(_)
        ));
    }

    /// The policy crosses a process boundary as JSON on the endpoint's stdin.
    /// A binding that did not survive that round trip would be admitted by the
    /// CLI and absent at the gate -- the plan promising a route the runtime
    /// denies.
    #[test]
    fn peers_survive_the_policy_serialization_the_endpoint_reads() {
        let policy = NetworkPolicy::deny_all().with_peers(vec![binding()]);
        let json = serde_json::to_string(&policy).expect("serialize");
        let back: NetworkPolicy = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back.peers(), policy.peers());

        let gate = super::build_egress_gate(&back);
        assert!(matches!(
            gate.decide_peer("db.mvm.peer", 5432),
            EgressVerdict::Allow { .. }
        ));
    }
}

//! Host substitution endpoint: request preparation.
//!
//! The guest's SDK client routes a secret-bearing request to this host-local
//! endpoint carrying an opaque placeholder. `prepare_request` is the
//! security-critical core: it locates the placeholder in each header, resolves
//! it against the session registry, binding-checks the request's destination
//! (claim 12), and substitutes the real credential — yielding a request ready
//! for the host to make the real TLS to the destination (the forward leg,
//! a separate transport step).
//!
//! Substitution happens HERE, on the host, never in the guest: the guest only
//! ever held the opaque placeholder. The prepared request carries the real
//! credential because it must reach the wire — the confinement is that this
//! host component is the only place it exists in the clear.

use std::sync::Arc;

use crate::keyholder::{SecretResolver, SubstitutionRegistry};
use crate::supervisor::audit::audit_recorder::Recorder;
use crate::supervisor::endpoint::reversible_replacement::ReplacementEngine;
use crate::supervisor::inspection::redactor::RedactingSubstitution;
use crate::supervisor::telemetry::ai_meter;
pub use mvm_contract::substitution::{
    PrepareError, PreparedRequest, ProxyRequest, SubstitutionDriver,
    prepare_request as prepare_request_core,
};

mod ai_budget;
mod assembly;
mod audit;
mod classify;
mod forward;
mod ingress;
mod listen;
pub(crate) mod pinned_dns;
mod pipeline;
mod prepare;
mod redaction;
mod reflection;
mod routing;
mod sign;

/// Host-side AF_VSOCK listener for the QEMU (`vhost-vsock`) guest→host
/// substitution path. Firecracker/libkrun bridge guest→host through a per-port
/// UDS — those use the `UnixListener` `serve`. Raw libc (no async-vsock dep);
/// blocking `accept` is driven from the async loop via `spawn_blocking`.
#[cfg(target_os = "linux")]
pub mod vsock;

pub use assembly::{FromPlanError, FromPlanInputs};
#[cfg(test)]
pub(crate) use classify::NameResolver;
pub(crate) use classify::{
    PINNED_NAME_REQUIRED_REFUSAL, REASON_PINNED_NAME_REQUIRED, TerminationMode,
};
#[cfg(test)]
pub(crate) use forward::TestTransport;
pub use forward::{
    ForwardError, ForwardResponse, ForwardStreamResponse, Forwarder, HardenedForwarder,
};
pub use ingress::HostMaterialError;
pub(crate) use prepare::{PLACEHOLDER_IN_BODY_MESSAGE, REASON_PLACEHOLDER_IN_BODY};
pub use prepare::{ProxyError, prepare_request};
pub(crate) use routing::method_label;

/// 16 MiB cap on a single routed request/response frame.
const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// The running host substitution endpoint: the admission-minted placeholder
/// registry, the secret resolver, and the forward leg. Placeholders are minted
/// at admission, so the registry is read-only while serving.
pub struct SubstitutionService {
    tenant: String,
    registry: Arc<SubstitutionRegistry>,
    resolver: Arc<dyn SecretResolver>,
    forwarder: Arc<dyn Forwarder>,
    /// Egress redactor. Masks *undeclared* secret-shaped / PII content out
    /// of an outbound request before forwarding, using the same
    /// `RedactingSubstitution` definition as the declared-ingress transform so
    /// every backend that routes egress through this endpoint scrubs
    /// identically. Built once (rule compilation).
    redactor: RedactingSubstitution,
    /// Optional chain-signed audit recorder. When set, each substitution emits
    /// a `secret.substituted` entry (metadata only — claim 13).
    recorder: Option<Arc<Recorder>>,
    /// The per-VM name-constrained intermediate the `https` terminator mints
    /// per-SNI leaves under. `None` ⇒ no TLS leg (`http`-only). Set from
    /// `EndpointConfig.tls_intermediate` at assemble.
    tls_intermediate: Option<Arc<mvm_core::crypto::egress_ca::VmEgressCa>>,
    /// Per-destination redaction policy. Default masks curated secrets and PII;
    /// a profile can downgrade a destination to audit-only.
    redaction_policy: mvm_core::policy::RedactionPolicy,
    /// Per-destination reversible replacement policy. Default = disabled.
    reversible_replacement_policy: mvm_core::policy::ReversibleReplacementPolicy,
    /// Request-scoped replacement / reinjection engine.
    replacement_engine: ReplacementEngine,
    /// Claim-10 egress gate. Every outbound destination is checked against the
    /// VM's resolved network policy before any forward, and an unadmitted
    /// `host:port` is refused here. Not optional: a VM with no admitted policy
    /// carries a default-deny gate, so no service forwards undecided.
    egress_gate: Arc<mvm_runtime::vmm::egress_gate::EgressGate>,
    /// Resolves the ruled names an unrestricted gate pins before an address
    /// dial. A field so tests answer without a network.
    rule_name_resolver: classify::NameResolver,
    /// Per-VM AI egress metering/budget policy. `None` means AI egress is not
    /// metered and no budget is enforced.
    ai_policy: Option<mvm_contract::policy::network_policy::AiPolicy>,
    /// Per-VM AI token budget tracker, present only when metering is enabled.
    ai_tracker: Option<Arc<ai_meter::AiBudgetTracker>>,
    /// VM instance identifier used to attribute AI egress metrics.
    instance_id: Option<String>,
    /// Optional per-VM metrics registry for AI counters. When `None`, the
    /// process-global registry is used.
    instance_metrics:
        Option<Arc<mvm_core::observability::instance_metrics::InstanceMetricsRegistry>>,
    /// The addresses the egress gate admitted for each destination, shared
    /// with the forward leg's resolver so it connects to nothing else.
    admitted: Arc<pinned_dns::AdmittedAddresses>,
    /// Answers `ask` decisions. [`crate::supervisor::endpoint::runtime_approval::NoApprovalBackend`]
    /// until an approval backend is configured, which refuses every one.
    approver: Arc<dyn crate::supervisor::endpoint::runtime_approval::RuntimeApprover>,
    /// Secrets whose binding says `approve = "ask"`, by registry name. A
    /// request carrying one of their placeholders is held for an approval
    /// before anything is substituted.
    approval_required: std::collections::BTreeSet<String>,
    /// Every credential value substituted so far in this VM, so a response
    /// that echoes one back is scrubbed before it reaches the guest.
    reflection: reflection::ReflectionGuard,
    /// OAuth response-token capture rules by secret name.
    oauth_capture_by_secret: std::collections::BTreeMap<String, OAuthCaptureRule>,
    /// The upstream proxy the forward leg was built with, kept only so the
    /// audit entry can say whether a destination went through it.
    proxy: Option<Arc<mvm_http::ProxyConfig>>,
}

impl SubstitutionService {
    /// Decide one gate-probe sample against the running egress gate — the
    /// witness-only probe path. No substitution, no forward leg, no audit
    /// recorder write: the probe observes the gate; it is not workload
    /// egress. The caller refuses peer-shaped samples by name before calling
    /// this, so the peer namespace is never entered here.
    pub(crate) fn decide_probe_sample(
        &self,
        sample: &mvm_core::substitution_wire::GateProbeSample,
    ) -> mvm_core::substitution_wire::GateProbeOutcome {
        if sample.host.is_empty() || sample.port == 0 {
            return mvm_core::substitution_wire::GateProbeOutcome {
                host: sample.host.clone(),
                port: sample.port,
                verdict: mvm_core::substitution_wire::GateProbeVerdict::Malformed,
                reason: Some("probe sample needs a non-empty host and a non-zero port".into()),
            };
        }
        let verdict = self
            .egress_gate
            .decide_request(&format!("{}:{}", sample.host, sample.port));
        let (verdict, reason) = match verdict {
            mvm_runtime::vmm::egress_gate::EgressVerdict::Allow { .. } => {
                (mvm_core::substitution_wire::GateProbeVerdict::Admit, None)
            }
            mvm_runtime::vmm::egress_gate::EgressVerdict::Deny(deny) => (
                mvm_core::substitution_wire::GateProbeVerdict::Deny,
                Some(deny.to_string()),
            ),
            mvm_runtime::vmm::egress_gate::EgressVerdict::Malformed => (
                mvm_core::substitution_wire::GateProbeVerdict::Malformed,
                None,
            ),
        };
        mvm_core::substitution_wire::GateProbeOutcome {
            host: sample.host.clone(),
            port: sample.port,
            verdict,
            reason,
        }
    }
}

#[derive(Debug, Clone)]
struct OAuthCaptureRule {
    response_access_token_pointer: String,
}

impl OAuthCaptureRule {
    fn response_access_token_pointer(&self) -> &str {
        if self.response_access_token_pointer.is_empty() {
            "/access_token"
        } else {
            &self.response_access_token_pointer
        }
    }
}

#[cfg(test)]
pub(crate) mod test_support;

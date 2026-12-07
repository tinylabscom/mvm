//! Handler registry — the in-subprocess lookup that dispatches a
//! `ServiceCall` to the right [`ServiceHandler`].
//!
//! The registry starts with zero handlers registered (every call
//! returns `Err(NotBound)`); `host.time.v1` and the `host.cost.v1`
//! workload verb wire in their handlers via [`Registry::register`].
//!
//! [`Registry::admitted_catalog`] is the only projection of this state a
//! guest may be shown.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use mvm_contract::protocol::agent_capability::{
    CapabilityAuditEvent, CapabilityBinding, CapabilityDescriptor, CapabilityFailureCode,
    CapabilityId, CapabilityInvocation, evaluate_argument_policy, payload_digest,
};
use mvm_contract::protocol::agent_session::AgentRequestId;
use mvm_core::protocol::broker::{ServiceErrorCode, ServiceId};
use mvm_core::protocol::handler::{
    ServiceCallCtx, ServiceDispatchResult, ServiceError, ServiceHandler,
};
use mvm_core::protocol::host_beacon::HOST_BEACON_SERVICE;

/// How many times one unbound name may be refused with a teaching message
/// before further attempts are answered tersely.
///
/// A planner that has been told its surface and keeps calling the same absent
/// name is in a loop, and each attempt costs a dispatch and an audit line.
const MAX_UNBOUND_ATTEMPTS_PER_NAME: u32 = 8;

/// How many distinct refused names are tracked at once.
///
/// The counter is keyed by a guest-supplied string, so the counter is itself
/// an exhaustion surface: a guest enumerating names would otherwise grow this
/// map without bound. Past the cap, untracked names are answered as
/// rate-bounded rather than admitted to the map — enumeration on a workload
/// whose real catalog is a handful of entries is already pathological.
const MAX_TRACKED_REFUSAL_NAMES: usize = 64;

/// Minimal cancellation primitive for one host-side capability invocation.
#[derive(Clone, Default)]
pub struct CancellationToken {
    canceled: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
}

impl CancellationToken {
    /// Create a token that has not been canceled.
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancel all current and future waiters.
    pub fn cancel(&self) {
        self.canceled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Whether cancellation has already been requested.
    pub fn is_cancelled(&self) -> bool {
        self.canceled.load(Ordering::Acquire)
    }

    async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        self.notify.notified().await;
    }
}

use super::capability_audit::CapabilityAudit;
pub use super::capability_audit::{
    CapabilityAuditEntry, CapabilityAuditSink, ChainCapabilityAudit,
};

/// What a guest hears when its call could not be recorded and its handler
/// never ran: nothing happened, so a retry is safe.
fn audit_unavailable() -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::Unavailable,
        "typed capability request refused: audit unavailable",
    )
}

/// What a guest hears when its handler ran but the outcome could not be
/// recorded: the effect may have happened, so a retry is not safe. The chain
/// shows the call's `capability.invoked` with no terminal entry.
fn outcome_unrecorded() -> ServiceError {
    ServiceError::new(
        ServiceErrorCode::InternalError,
        "typed capability ran; its outcome was not recorded; not safe to retry",
    )
}

struct CapabilityRegistration {
    descriptor: CapabilityDescriptor,
    handler: Arc<dyn ServiceHandler>,
}

/// Per-subprocess handler registry. Handlers registered at startup live
/// for the subprocess lifetime; runtime registration is not supported
/// (the static catalog is the contract).
pub struct Registry {
    pub(super) actor_endpoint: Option<std::path::PathBuf>,
    pub(super) actor_connections: tokio::sync::Semaphore,
    pub(super) epoch_gate: Option<super::epoch::BrokerEpochGate>,
    handlers: HashMap<ServiceId, Arc<dyn ServiceHandler>>,
    capability_only_services: HashSet<ServiceId>,
    capabilities: HashMap<CapabilityId, CapabilityRegistration>,
    admitted: HashMap<CapabilityId, [u8; 32]>,
    consumed_invocations: std::sync::Mutex<HashSet<(CapabilityId, AgentRequestId)>>,
    refusal_counts: std::sync::Mutex<HashMap<String, u32>>,
    audit: CapabilityAudit,
}

impl Registry {
    /// Install an opaque actor route only after host registration validation.
    pub fn bind_actor_endpoint(&mut self, endpoint: std::path::PathBuf) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.actor_endpoint.is_none() && endpoint.is_absolute(),
            "invalid actor route"
        );
        self.actor_endpoint = Some(endpoint);
        Ok(())
    }

    /// Admit every call through the epoch gate for the registration's unit.
    pub fn bind_epoch_gate(&mut self, gate: Option<super::epoch::BrokerEpochGate>) {
        self.epoch_gate = gate;
    }

    /// A production registry, whose capability events go to the workload
    /// chain. It takes the chain sink itself, not any sink, so a production
    /// registry cannot be built around one that records nothing.
    pub fn new(audit: ChainCapabilityAudit) -> Self {
        Self::build(Arc::new(audit), Arc::new(mvm_core::util::time::SystemClock))
    }

    /// A registry recording through `sink`, its throttle reading `clock`.
    #[cfg(test)]
    pub fn with_sink(
        sink: Arc<dyn CapabilityAuditSink>,
        clock: Arc<dyn mvm_core::util::time::Clock>,
    ) -> Self {
        Self::build(sink, clock)
    }

    /// A registry that records nothing, for tests that do not assert on audit.
    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self::with_sink(
            Arc::new(super::capability_audit::NoopCapabilityAuditSink),
            Arc::new(mvm_core::util::time::SystemClock),
        )
    }

    fn build(
        sink: Arc<dyn CapabilityAuditSink>,
        clock: Arc<dyn mvm_core::util::time::Clock>,
    ) -> Self {
        Self {
            actor_endpoint: None,
            actor_connections: tokio::sync::Semaphore::new(4),
            epoch_gate: None,
            handlers: HashMap::new(),
            capability_only_services: HashSet::new(),
            capabilities: HashMap::new(),
            admitted: HashMap::new(),
            consumed_invocations: std::sync::Mutex::new(HashSet::new()),
            refusal_counts: std::sync::Mutex::new(HashMap::new()),
            audit: CapabilityAudit::new(sink, clock),
        }
    }

    /// Write this registry's admissions and registrations to the chain as
    /// one entry. Until it succeeds, every typed call is refused.
    ///
    /// # Errors
    ///
    /// The entry was not durably recorded.
    pub fn seal_audit(&mut self) -> Result<(), RegistryError> {
        self.audit.seal().map_err(RegistryError::AuditUnavailable)
    }

    /// Install the host-signed exact bindings for this workload.
    pub fn admit_capabilities<I>(&mut self, bindings: I) -> Result<(), RegistryError>
    where
        I: IntoIterator<Item = CapabilityBinding>,
    {
        for binding in bindings {
            if self
                .admitted
                .insert(binding.capability.clone(), binding.descriptor_digest)
                .is_some()
            {
                return Err(RegistryError::DuplicateAdmission(binding.capability));
            }
            self.audit.stage(CapabilityAuditEvent::Admitted {
                capability: binding.capability,
                descriptor_digest: binding.descriptor_digest,
            });
        }
        Ok(())
    }

    /// Register a handler. Replaces any previous handler for the same
    /// `ServiceId` (test convenience; admission rejects duplicate
    /// bindings at the plan-verification layer, not here).
    pub fn register(&mut self, handler: Arc<dyn ServiceHandler>) {
        self.handlers.insert(handler.id(), handler);
    }

    /// Require every call to `service` to carry admitted typed-capability
    /// metadata. Controller proxies use this so a direct legacy service call
    /// cannot bypass descriptor, replay, and payload gates.
    pub fn require_capability(&mut self, service: ServiceId) {
        self.capability_only_services.insert(service);
    }

    /// Register one explicitly described per-verb capability.
    pub fn register_capability(
        &mut self,
        handler: Arc<dyn ServiceHandler>,
        descriptor: CapabilityDescriptor,
    ) -> Result<(), RegistryError> {
        if handler.id() != descriptor.id.service {
            return Err(RegistryError::HandlerIdentityMismatch {
                handler: handler.id(),
                descriptor: descriptor.id.service,
            });
        }
        let id = descriptor.id.clone();
        if self
            .capabilities
            .insert(
                id.clone(),
                CapabilityRegistration {
                    descriptor: descriptor.clone(),
                    handler,
                },
            )
            .is_some()
        {
            return Err(RegistryError::DuplicateRegistration(id));
        }
        self.audit.stage(CapabilityAuditEvent::Registered {
            capability: descriptor.id.clone(),
            descriptor_digest: descriptor.digest(),
        });
        Ok(())
    }

    /// The capability set a guest may be shown: those registered here whose
    /// descriptor still digests to what the host-signed admission bound.
    ///
    /// The intersection carries the weight. A registration is local to this
    /// subprocess and can drift; an admission is signed and derives from the
    /// workload's plan. Projecting the registered set instead would let a
    /// local registration advertise authority the plan never granted, which
    /// inverts the direction the binding model depends on.
    #[must_use]
    pub fn admitted_catalog(&self) -> Vec<CapabilityDescriptor> {
        let mut catalog: Vec<CapabilityDescriptor> = self
            .capabilities
            .iter()
            .filter(|(id, registration)| {
                self.admitted
                    .get(*id)
                    .is_some_and(|admitted| *admitted == registration.descriptor.digest())
            })
            .map(|(_, registration)| registration.descriptor.clone())
            .collect();
        catalog.sort_by_key(|descriptor| descriptor.id.to_string());
        catalog
    }

    /// Render the admitted catalog as a refusal suffix.
    ///
    /// A refusal that only says "no" leaves a planner guessing, and a guessing
    /// planner retries. Naming the surface it *does* have turns the wall into
    /// a fact it can plan around. This discloses nothing: the catalog is the
    /// projection of the workload's own admission.
    fn surface_hint(&self) -> String {
        let names: Vec<String> = self
            .admitted_catalog()
            .into_iter()
            .map(|descriptor| descriptor.id.to_string())
            .collect();
        if names.is_empty() {
            "this workload has no capabilities bound".to_string()
        } else {
            format!("bound capabilities: {}", names.join(", "))
        }
    }

    /// Count one refusal of `name` and say whether to keep teaching.
    ///
    /// Returns `true` while the caller should still receive the surface hint.
    fn should_still_teach(&self, name: &str) -> bool {
        let mut counts = self.refusal_counts.lock().expect("refusal mutex");
        if let Some(count) = counts.get_mut(name) {
            *count = count.saturating_add(1);
            return *count <= MAX_UNBOUND_ATTEMPTS_PER_NAME;
        }
        if counts.len() < MAX_TRACKED_REFUSAL_NAMES {
            counts.insert(name.to_string(), 1);
            return true;
        }
        // The map is full. Refuse tersely rather than admit another
        // guest-chosen key; see MAX_TRACKED_REFUSAL_NAMES.
        false
    }

    /// Build a refusal that teaches while that is still useful, and stays
    /// terse once the caller has demonstrably stopped listening.
    fn teaching_refusal(
        &self,
        code: ServiceErrorCode,
        subject: &str,
        detail: String,
    ) -> ServiceError {
        if self.should_still_teach(subject) {
            ServiceError::new(code, format!("{detail}; {}", self.surface_hint()))
        } else {
            ServiceError::new(
                code,
                format!("{detail}; further attempts on `{subject}` are rate-bounded"),
            )
        }
    }

    /// Dispatch a call. Returns `Err(NotBound)` for any service not in
    /// the registry. Per-handler `parse_payload` (gate 5) happens
    /// inside the handler's `dispatch`; the registry just routes.
    pub async fn dispatch(
        &self,
        ctx: &ServiceCallCtx,
        service: &ServiceId,
        verb: &str,
        payload: serde_json::Value,
    ) -> ServiceDispatchResult {
        if self.capability_only_services.contains(service) {
            self.audit
                .record_unserved(service, verb, CapabilityFailureCode::AdmissionDenied)
                .await;
            return Err(ServiceError::new(
                ServiceErrorCode::CapabilityDenied,
                "this service requires an admitted typed capability invocation",
            ));
        }
        let Some(handler) = self.handlers.get(service) else {
            // The platform's own guest agent sends this once per boot, and the
            // resident daemon does not serve it: recording it would put a
            // refusal on every healthy workload's chain.
            if !(service.as_str() == HOST_BEACON_SERVICE && verb == "report") {
                self.audit
                    .record_unserved(service, verb, CapabilityFailureCode::NotRegistered)
                    .await;
            }
            return Err(self.teaching_refusal(
                ServiceErrorCode::NotBound,
                &service.to_string(),
                format!(
                    "service `{}` not bound to workload `{}`",
                    service, ctx.workload_id
                ),
            ));
        };
        handler.dispatch(ctx, verb, payload).await
    }

    /// Dispatch a typed capability call after every admission and resource
    /// gate has passed. The cancellation token is owned by the host protocol
    /// layer; canceling it drops the handler future before returning.
    pub async fn dispatch_capability(
        &self,
        ctx: &ServiceCallCtx,
        service: &ServiceId,
        verb: &str,
        invocation: &CapabilityInvocation,
        payload: serde_json::Value,
        cancellation: &CancellationToken,
    ) -> ServiceDispatchResult {
        let capability = match CapabilityId::new(service.clone(), verb.to_string()) {
            Ok(capability) => capability,
            Err(_) => {
                let code = CapabilityFailureCode::ProtocolMismatch;
                self.audit.record_unserved(service, verb, code).await;
                return Err(capability_error(code));
            }
        };
        // Both misses below are surface-discovery failures rather than
        // malformed requests, so they teach: see `teaching_refusal`.
        let Some(registration) = self.capabilities.get(&capability) else {
            self.audit
                .record_unserved(service, verb, CapabilityFailureCode::NotRegistered)
                .await;
            return Err(self.teaching_refusal(
                ServiceErrorCode::NotBound,
                &capability.to_string(),
                format!(
                    "typed capability request refused: {:?}",
                    CapabilityFailureCode::NotRegistered
                ),
            ));
        };
        if !self.audit.is_sealed() {
            return Err(audit_unavailable());
        }
        // Every call that can write to the chain spends budget first, so a
        // looping guest cannot turn refusals or calls into an fsync loop.
        if !self.audit.take_call() {
            self.record_refusal(&capability, invocation, CapabilityFailureCode::RateLimited)
                .await;
            return Err(capability_error(CapabilityFailureCode::RateLimited));
        }
        let Some(admitted_digest) = self.admitted.get(&capability) else {
            self.record_refusal(
                &capability,
                invocation,
                CapabilityFailureCode::AdmissionDenied,
            )
            .await;
            return Err(self.teaching_refusal(
                ServiceErrorCode::CapabilityDenied,
                &capability.to_string(),
                format!(
                    "typed capability request refused: {:?}",
                    CapabilityFailureCode::AdmissionDenied
                ),
            ));
        };
        if *admitted_digest != invocation.binding.descriptor_digest
            || !invocation.binding.matches(&registration.descriptor)
        {
            self.record_refusal(
                &capability,
                invocation,
                CapabilityFailureCode::BindingMismatch,
            )
            .await;
            return Err(capability_error(CapabilityFailureCode::BindingMismatch));
        }
        if let Err(code) = invocation.validate_payload(&registration.descriptor, &payload) {
            self.record_refusal(&capability, invocation, code).await;
            return Err(capability_error(code));
        }
        let input_bytes = match serde_json::to_vec(&payload) {
            Ok(bytes) => bytes,
            Err(_) => {
                self.record_refusal(&capability, invocation, CapabilityFailureCode::InvalidInput)
                    .await;
                return Err(capability_error(CapabilityFailureCode::InvalidInput));
            }
        };
        if input_bytes.len() > registration.descriptor.limits.max_input_bytes as usize {
            self.record_refusal(
                &capability,
                invocation,
                CapabilityFailureCode::InputTooLarge,
            )
            .await;
            return Err(capability_error(CapabilityFailureCode::InputTooLarge));
        }
        if let Err(refusal) =
            evaluate_argument_policy(&registration.descriptor.argument_policy, &payload)
        {
            self.record_refusal(
                &capability,
                invocation,
                CapabilityFailureCode::ArgumentRefused,
            )
            .await;
            return Err(ServiceError::new(
                ServiceErrorCode::BadRequest,
                format!(
                    "argument at `{}` refused by the {} policy for {}",
                    refusal.pointer, refusal.kind, capability
                ),
            ));
        }
        let replay_key = (capability.clone(), invocation.invocation_id.clone());
        let inserted = self
            .consumed_invocations
            .lock()
            .expect("capability replay mutex is not poisoned")
            .insert(replay_key);
        if !inserted {
            self.record_refusal(&capability, invocation, CapabilityFailureCode::Replay)
                .await;
            return Err(capability_error(CapabilityFailureCode::Replay));
        }
        if cancellation.is_cancelled() {
            self.record_canceled(&capability, invocation).await;
            return Err(capability_error(CapabilityFailureCode::Canceled));
        }

        // Audited before effect: a call whose invocation cannot be recorded
        // never reaches its handler.
        if self
            .audit
            .record_call(CapabilityAuditEvent::Invoked {
                capability: capability.clone(),
                descriptor_digest: registration.descriptor.digest(),
                invocation_id: invocation.invocation_id.clone(),
                input_digest: invocation.input_digest,
            })
            .await
            .is_err()
        {
            return Err(audit_unavailable());
        }
        let timeout = Duration::from_millis(u64::from(registration.descriptor.limits.timeout_ms));
        let dispatch = registration.handler.dispatch(ctx, verb, payload);
        tokio::pin!(dispatch);
        let result = tokio::select! {
            _ = cancellation.cancelled() => {
                self.record_canceled(&capability, invocation).await;
                return Err(capability_error(CapabilityFailureCode::Canceled));
            }
            result = tokio::time::timeout(timeout, &mut dispatch) => result,
        };
        let invocation_id = invocation.invocation_id.clone();
        let output = match result {
            Ok(Ok(output)) => output,
            Ok(Err(error)) => {
                let code = if error.code == ServiceErrorCode::BadRequest {
                    CapabilityFailureCode::InvalidInput
                } else {
                    CapabilityFailureCode::HandlerFailed
                };
                self.audit
                    .record_outcome(CapabilityAuditEvent::Failed {
                        capability,
                        invocation_id,
                        code,
                    })
                    .await;
                return Err(capability_error(code));
            }
            Err(_) => {
                self.audit
                    .record_outcome(CapabilityAuditEvent::TimedOut {
                        capability,
                        invocation_id,
                    })
                    .await;
                return Err(capability_error(CapabilityFailureCode::Timeout));
            }
        };
        let output_bytes = match serde_json::to_vec(&output) {
            Ok(bytes) => bytes,
            Err(_) => {
                self.audit
                    .record_outcome(CapabilityAuditEvent::Failed {
                        capability,
                        invocation_id,
                        code: CapabilityFailureCode::HandlerFailed,
                    })
                    .await;
                return Err(capability_error(CapabilityFailureCode::HandlerFailed));
            }
        };
        if output_bytes.len() > registration.descriptor.limits.max_output_bytes as usize {
            self.audit
                .record_outcome(CapabilityAuditEvent::Failed {
                    capability,
                    invocation_id,
                    code: CapabilityFailureCode::OutputTooLarge,
                })
                .await;
            return Err(capability_error(CapabilityFailureCode::OutputTooLarge));
        }
        // An outcome that cannot be recorded is withheld: the guest never
        // holds a result the chain does not show.
        self.audit
            .record_call(CapabilityAuditEvent::Completed {
                capability,
                invocation_id,
                output_digest: payload_digest(&output),
            })
            .await
            .map_err(|_| outcome_unrecorded())?;
        Ok(output)
    }

    async fn record_refusal(
        &self,
        capability: &CapabilityId,
        invocation: &CapabilityInvocation,
        code: CapabilityFailureCode,
    ) {
        self.audit
            .record_outcome(CapabilityAuditEvent::Refused {
                capability: capability.clone(),
                invocation_id: Some(invocation.invocation_id.clone()),
                code,
            })
            .await;
    }

    async fn record_canceled(&self, capability: &CapabilityId, invocation: &CapabilityInvocation) {
        self.audit
            .record_outcome(CapabilityAuditEvent::Canceled {
                capability: capability.clone(),
                invocation_id: invocation.invocation_id.clone(),
            })
            .await;
    }

    /// True if any handler is registered. Useful for the broker's
    /// startup readiness gate.
    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty()
    }
}

/// Registration failures are host configuration errors, never guest data.
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("capability {0} was admitted more than once")]
    DuplicateAdmission(CapabilityId),
    #[error("capability {0} was registered more than once")]
    DuplicateRegistration(CapabilityId),
    #[error("capability audit unavailable: {0:#}")]
    AuditUnavailable(anyhow::Error),
    #[error("handler service {handler} does not own descriptor service {descriptor}")]
    HandlerIdentityMismatch {
        handler: ServiceId,
        descriptor: ServiceId,
    },
}

fn capability_error(code: CapabilityFailureCode) -> ServiceError {
    let service_code = match code {
        CapabilityFailureCode::ProtocolMismatch => ServiceErrorCode::CapabilityProtocolMismatch,
        CapabilityFailureCode::NotRegistered => ServiceErrorCode::NotBound,
        CapabilityFailureCode::AdmissionDenied => ServiceErrorCode::CapabilityDenied,
        CapabilityFailureCode::BindingMismatch | CapabilityFailureCode::InputDigestMismatch => {
            ServiceErrorCode::CapabilityBindingMismatch
        }
        CapabilityFailureCode::InputTooLarge => ServiceErrorCode::CapabilityInputTooLarge,
        CapabilityFailureCode::InvalidInput | CapabilityFailureCode::ArgumentRefused => {
            ServiceErrorCode::BadRequest
        }
        CapabilityFailureCode::OutputTooLarge => ServiceErrorCode::CapabilityOutputTooLarge,
        CapabilityFailureCode::Timeout => ServiceErrorCode::Timeout,
        CapabilityFailureCode::Canceled => ServiceErrorCode::CapabilityCanceled,
        CapabilityFailureCode::Replay => ServiceErrorCode::CapabilityReplay,
        CapabilityFailureCode::HandlerFailed => ServiceErrorCode::CapabilityHandlerFailed,
        CapabilityFailureCode::RateLimited => ServiceErrorCode::RateLimitExceeded,
    };
    ServiceError::new(
        service_code,
        format!("typed capability request refused: {code:?}"),
    )
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use mvm_contract::protocol::agent_capability::{
        ArgumentConstraint, ArgumentRule, CapabilityAuditEvent, CapabilityDescriptor, CapabilityId,
        CapabilityInvocation, CapabilityLimits, SchemaRef,
    };
    use mvm_contract::protocol::agent_session::AgentRequestId;
    use mvm_core::policy::security::AgentProfile;
    use mvm_core::protocol::broker::{
        AuditDurability, CorrelationId, Idempotency, ServiceErrorCode, ServiceId,
    };
    use mvm_core::protocol::handler::ServiceCallCtx;

    use super::*;

    struct EchoHandler;

    impl ServiceHandler for EchoHandler {
        fn id(&self) -> ServiceId {
            ServiceId::parse("host.dev.echo.v1").unwrap()
        }
        fn profiles(&self) -> &[AgentProfile] {
            &[AgentProfile::Dev]
        }
        fn audit_durability(&self) -> AuditDurability {
            AuditDurability::default_batched()
        }
        fn idempotency(&self) -> Idempotency {
            Idempotency::MintFresh
        }
        fn call_timeout(&self) -> Duration {
            Duration::from_millis(5)
        }
        fn dispatch<'a>(
            &'a self,
            _ctx: &'a ServiceCallCtx,
            _verb: &'a str,
            payload: serde_json::Value,
        ) -> Pin<Box<dyn std::future::Future<Output = ServiceDispatchResult> + Send + 'a>> {
            Box::pin(async move { Ok(payload) })
        }
    }

    struct InvalidInputHandler;

    impl ServiceHandler for InvalidInputHandler {
        fn id(&self) -> ServiceId {
            ServiceId::parse("host.dev.echo.v1").unwrap()
        }
        fn profiles(&self) -> &[AgentProfile] {
            &[AgentProfile::Dev]
        }
        fn audit_durability(&self) -> AuditDurability {
            AuditDurability::default_batched()
        }
        fn idempotency(&self) -> Idempotency {
            Idempotency::MintFresh
        }
        fn call_timeout(&self) -> Duration {
            Duration::from_millis(5)
        }
        fn dispatch<'a>(
            &'a self,
            _ctx: &'a ServiceCallCtx,
            _verb: &'a str,
            _payload: serde_json::Value,
        ) -> Pin<Box<dyn std::future::Future<Output = ServiceDispatchResult> + Send + 'a>> {
            Box::pin(async {
                Err(ServiceError::new(
                    ServiceErrorCode::BadRequest,
                    "input does not match the capability schema",
                ))
            })
        }
    }

    enum Behavior {
        Delay,
        Expand,
        Fail,
    }

    struct BehaviorHandler {
        behavior: Behavior,
    }

    impl ServiceHandler for BehaviorHandler {
        fn id(&self) -> ServiceId {
            ServiceId::parse("host.dev.echo.v1").unwrap()
        }
        fn profiles(&self) -> &[AgentProfile] {
            &[AgentProfile::Dev]
        }
        fn audit_durability(&self) -> AuditDurability {
            AuditDurability::default_batched()
        }
        fn idempotency(&self) -> Idempotency {
            Idempotency::MintFresh
        }
        fn call_timeout(&self) -> Duration {
            Duration::from_millis(100)
        }
        fn dispatch<'a>(
            &'a self,
            _ctx: &'a ServiceCallCtx,
            _verb: &'a str,
            payload: serde_json::Value,
        ) -> Pin<Box<dyn std::future::Future<Output = ServiceDispatchResult> + Send + 'a>> {
            Box::pin(async move {
                match self.behavior {
                    Behavior::Delay => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        Ok(payload)
                    }
                    Behavior::Expand => Ok(serde_json::json!({
                        "expanded": "x".repeat(200),
                    })),
                    Behavior::Fail => Err(ServiceError::new(
                        ServiceErrorCode::Unavailable,
                        "private handler failure detail",
                    )),
                }
            })
        }
    }

    fn ctx() -> ServiceCallCtx {
        ServiceCallCtx {
            workload_id: "wl-test".into(),
            tenant_id: "t-test".into(),
            correlation_id: CorrelationId::new("01HBROKER0000000000000000"),
            session_id: "sess-test".into(),
            profile: AgentProfile::Dev,
            composition_depth: 0,
            composition_width: 0,
            epoch: None,
        }
    }

    fn descriptor() -> CapabilityDescriptor {
        CapabilityDescriptor::builder()
            .id(CapabilityId::new(
                ServiceId::parse("host.dev.echo.v1").expect("service id"),
                "echo",
            )
            .expect("capability id"))
            .description("echo a bounded test value")
            .input_schema(SchemaRef::new("host.dev.echo.input.v1", [1; 32]).expect("schema"))
            .output_schema(SchemaRef::new("host.dev.echo.output.v1", [2; 32]).expect("schema"))
            .limits(CapabilityLimits::new(128, 128, 50).expect("limits"))
            .build()
            .expect("descriptor")
    }

    #[derive(Clone, Default)]
    struct TestAudit(Arc<Mutex<Vec<CapabilityAuditEvent>>>);

    impl CapabilityAuditSink for TestAudit {
        fn record<'a>(
            &'a self,
            entry: &'a CapabilityAuditEntry,
        ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
            let mut events = self.0.lock().expect("test audit mutex");
            match entry {
                CapabilityAuditEntry::Event { event, .. } => events.push(event.clone()),
                CapabilityAuditEntry::Registration(staged) => events.extend(staged.iter().cloned()),
                CapabilityAuditEntry::Unserved { .. } => {}
            }
            Box::pin(async { Ok(()) })
        }
    }

    fn registry_with(audit: &TestAudit) -> Registry {
        Registry::with_sink(
            Arc::new(audit.clone()),
            Arc::new(mvm_core::util::time::SystemClock),
        )
    }

    #[tokio::test]
    async fn unbound_service_returns_not_bound() {
        let registry = Registry::for_tests();
        let svc = ServiceId::parse("host.time.v1").unwrap();
        let err = registry
            .dispatch(&ctx(), &svc, "now", serde_json::json!({}))
            .await
            .unwrap_err();
        assert_eq!(err.code, ServiceErrorCode::NotBound);
        assert!(err.message.contains("host.time.v1"));
        assert!(err.message.contains("wl-test"));
    }

    #[tokio::test]
    async fn registered_handler_dispatches() {
        let mut registry = Registry::for_tests();
        registry.register(Arc::new(EchoHandler));
        let svc = ServiceId::parse("host.dev.echo.v1").unwrap();
        let payload = serde_json::json!({"hello": "world"});
        let result = registry
            .dispatch(&ctx(), &svc, "echo", payload.clone())
            .await
            .unwrap();
        assert_eq!(result, payload);
    }

    #[tokio::test]
    async fn typed_dispatch_requires_exact_admission_and_rejects_replay() {
        let descriptor = descriptor();
        let binding = descriptor.binding();
        let audit = TestAudit::default();
        let mut registry = registry_with(&audit);
        registry
            .register_capability(Arc::new(EchoHandler), descriptor)
            .expect("register");
        registry
            .admit_capabilities([binding.clone()])
            .expect("admit");
        registry.seal_audit().expect("seal");
        let payload = serde_json::json!({"hello": "world"});
        let invocation = CapabilityInvocation::from_payload(
            binding.clone(),
            AgentRequestId::parse("typed-request-1").expect("request id"),
            &payload,
        )
        .expect("invocation");
        let cancel = CancellationToken::new();
        let response = registry
            .dispatch_capability(
                &ctx(),
                &ServiceId::parse("host.dev.echo.v1").expect("service"),
                "echo",
                &invocation,
                payload.clone(),
                &cancel,
            )
            .await
            .expect("typed call succeeds");
        assert_eq!(response, payload);

        let replay = registry
            .dispatch_capability(
                &ctx(),
                &ServiceId::parse("host.dev.echo.v1").expect("service"),
                "echo",
                &invocation,
                serde_json::json!({"hello": "world"}),
                &cancel,
            )
            .await
            .expect_err("replay must fail");
        assert_eq!(replay.code, ServiceErrorCode::CapabilityReplay);
        assert!(
            audit
                .0
                .lock()
                .expect("test audit mutex")
                .iter()
                .any(|event| matches!(event, CapabilityAuditEvent::Completed { .. }))
        );
    }

    #[tokio::test]
    async fn typed_dispatch_rejects_downgrade_oversize_and_cancellation() {
        let descriptor = descriptor();
        let binding = descriptor.binding();
        let mut registry = Registry::for_tests();
        registry
            .register_capability(Arc::new(EchoHandler), descriptor)
            .expect("register");
        registry
            .admit_capabilities([binding.clone()])
            .expect("admit");
        registry.seal_audit().expect("seal");

        let payload = serde_json::json!({"hello": "world"});
        let mut wrong = CapabilityInvocation::from_payload(
            binding.clone(),
            AgentRequestId::parse("typed-request-2").expect("request id"),
            &payload,
        )
        .expect("invocation");
        wrong.binding.descriptor_digest = [7; 32];
        let error = registry
            .dispatch_capability(
                &ctx(),
                &ServiceId::parse("host.dev.echo.v1").expect("service"),
                "echo",
                &wrong,
                payload.clone(),
                &CancellationToken::new(),
            )
            .await
            .expect_err("downgrade must fail");
        assert_eq!(error.code, ServiceErrorCode::CapabilityBindingMismatch);

        let oversized = serde_json::json!({"hello": "x".repeat(200)});
        let invocation = CapabilityInvocation::from_payload(
            binding.clone(),
            AgentRequestId::parse("typed-request-3").expect("request id"),
            &oversized,
        )
        .expect("invocation");
        let error = registry
            .dispatch_capability(
                &ctx(),
                &ServiceId::parse("host.dev.echo.v1").expect("service"),
                "echo",
                &invocation,
                oversized,
                &CancellationToken::new(),
            )
            .await
            .expect_err("oversize must fail");
        assert_eq!(error.code, ServiceErrorCode::CapabilityInputTooLarge);

        let invocation = CapabilityInvocation::from_payload(
            binding,
            AgentRequestId::parse("typed-request-4").expect("request id"),
            &payload,
        )
        .expect("invocation");
        let canceled = CancellationToken::new();
        canceled.cancel();
        let error = registry
            .dispatch_capability(
                &ctx(),
                &ServiceId::parse("host.dev.echo.v1").expect("service"),
                "echo",
                &invocation,
                payload,
                &canceled,
            )
            .await
            .expect_err("canceled call must fail");
        assert_eq!(error.code, ServiceErrorCode::CapabilityCanceled);
    }

    #[tokio::test]
    async fn typed_dispatch_accepts_input_at_the_exact_byte_limit() {
        let descriptor = descriptor();
        let binding = descriptor.binding();
        let mut registry = Registry::for_tests();
        registry
            .register_capability(Arc::new(EchoHandler), descriptor)
            .expect("register");
        registry
            .admit_capabilities([binding.clone()])
            .expect("admit");
        registry.seal_audit().expect("seal");

        let payload = serde_json::Value::String("x".repeat(126));
        assert_eq!(
            serde_json::to_vec(&payload)
                .expect("payload serializes")
                .len(),
            128,
            "the fixture must sit exactly on the descriptor's input limit"
        );
        let invocation = CapabilityInvocation::from_payload(
            binding,
            AgentRequestId::parse("typed-request-boundary").expect("request id"),
            &payload,
        )
        .expect("invocation");

        let response = registry
            .dispatch_capability(
                &ctx(),
                &ServiceId::parse("host.dev.echo.v1").expect("service"),
                "echo",
                &invocation,
                payload.clone(),
                &CancellationToken::new(),
            )
            .await
            .expect("an input exactly at the limit is admitted");
        assert_eq!(response, payload);
    }

    #[tokio::test]
    async fn typed_dispatch_rejects_an_admitted_digest_that_differs_from_the_invocation() {
        let descriptor = descriptor();
        let binding = descriptor.binding();
        let mut admitted_binding = binding.clone();
        admitted_binding.descriptor_digest = [9; 32];
        let mut registry = Registry::for_tests();
        registry
            .register_capability(Arc::new(EchoHandler), descriptor)
            .expect("register");
        registry
            .admit_capabilities([admitted_binding])
            .expect("admit");
        registry.seal_audit().expect("seal");
        let payload = serde_json::json!({"hello": "world"});
        let invocation = CapabilityInvocation::from_payload(
            binding,
            AgentRequestId::parse("typed-request-admission-digest").expect("request id"),
            &payload,
        )
        .expect("invocation");

        let error = registry
            .dispatch_capability(
                &ctx(),
                &ServiceId::parse("host.dev.echo.v1").expect("service"),
                "echo",
                &invocation,
                payload,
                &CancellationToken::new(),
            )
            .await
            .expect_err("the admitted digest must match the invocation binding");
        assert_eq!(error.code, ServiceErrorCode::CapabilityBindingMismatch);
    }

    #[tokio::test]
    async fn typed_dispatch_classifies_schema_rejection_without_leaking_handler_text() {
        let descriptor = descriptor();
        let binding = descriptor.binding();
        let mut registry = Registry::for_tests();
        registry
            .register_capability(Arc::new(InvalidInputHandler), descriptor)
            .expect("register");
        registry
            .admit_capabilities([binding.clone()])
            .expect("admit");
        registry.seal_audit().expect("seal");
        let payload = serde_json::json!({"hello": "world"});
        let invocation = CapabilityInvocation::from_payload(
            binding,
            AgentRequestId::parse("typed-request-5").expect("request id"),
            &payload,
        )
        .expect("invocation");

        let error = registry
            .dispatch_capability(
                &ctx(),
                &ServiceId::parse("host.dev.echo.v1").expect("service"),
                "echo",
                &invocation,
                payload,
                &CancellationToken::new(),
            )
            .await
            .expect_err("invalid schema must fail");
        assert_eq!(error.code, ServiceErrorCode::BadRequest);
        assert!(
            !error
                .message
                .contains("does not match the capability schema")
        );
    }

    #[tokio::test]
    async fn typed_dispatch_enforces_timeout_output_and_handler_failure() {
        let payload = serde_json::json!({"hello": "world"});

        let mut timeout_descriptor = descriptor();
        timeout_descriptor.limits = CapabilityLimits::new(128, 128, 5).unwrap();
        let timeout_binding = timeout_descriptor.binding();
        let mut timeout_registry = Registry::for_tests();
        timeout_registry
            .register_capability(
                Arc::new(BehaviorHandler {
                    behavior: Behavior::Delay,
                }),
                timeout_descriptor,
            )
            .unwrap();
        timeout_registry
            .admit_capabilities([timeout_binding.clone()])
            .unwrap();
        timeout_registry.seal_audit().expect("seal");
        let timeout_invocation = CapabilityInvocation::from_payload(
            timeout_binding,
            AgentRequestId::parse("typed-request-6").unwrap(),
            &payload,
        )
        .unwrap();
        let timeout_error = timeout_registry
            .dispatch_capability(
                &ctx(),
                &ServiceId::parse("host.dev.echo.v1").unwrap(),
                "echo",
                &timeout_invocation,
                payload.clone(),
                &CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(timeout_error.code, ServiceErrorCode::Timeout);

        let mut output_descriptor = descriptor();
        output_descriptor.limits = CapabilityLimits::new(128, 8, 50).unwrap();
        let output_binding = output_descriptor.binding();
        let mut output_registry = Registry::for_tests();
        output_registry
            .register_capability(
                Arc::new(BehaviorHandler {
                    behavior: Behavior::Expand,
                }),
                output_descriptor,
            )
            .unwrap();
        output_registry
            .admit_capabilities([output_binding.clone()])
            .unwrap();
        output_registry.seal_audit().expect("seal");
        let output_invocation = CapabilityInvocation::from_payload(
            output_binding,
            AgentRequestId::parse("typed-request-7").unwrap(),
            &payload,
        )
        .unwrap();
        let output_error = output_registry
            .dispatch_capability(
                &ctx(),
                &ServiceId::parse("host.dev.echo.v1").unwrap(),
                "echo",
                &output_invocation,
                payload.clone(),
                &CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            output_error.code,
            ServiceErrorCode::CapabilityOutputTooLarge
        );

        let failure_descriptor = descriptor();
        let failure_binding = failure_descriptor.binding();
        let mut failure_registry = Registry::for_tests();
        failure_registry
            .register_capability(
                Arc::new(BehaviorHandler {
                    behavior: Behavior::Fail,
                }),
                failure_descriptor,
            )
            .unwrap();
        failure_registry
            .admit_capabilities([failure_binding.clone()])
            .unwrap();
        failure_registry.seal_audit().expect("seal");
        let failure_invocation = CapabilityInvocation::from_payload(
            failure_binding,
            AgentRequestId::parse("typed-request-8").unwrap(),
            &payload,
        )
        .unwrap();
        let failure_error = failure_registry
            .dispatch_capability(
                &ctx(),
                &ServiceId::parse("host.dev.echo.v1").unwrap(),
                "echo",
                &failure_invocation,
                payload,
                &CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            failure_error.code,
            ServiceErrorCode::CapabilityHandlerFailed
        );
        assert!(
            !failure_error
                .message
                .contains("private handler failure detail")
        );
    }

    /// Both directions. Asserting only that a fresh registry is empty
    /// leaves a constant-`true` predicate passing, and the broker's
    /// startup readiness gate reads this — so a fully-populated registry
    /// would report itself as having nothing bound.
    #[test]
    fn registry_reports_empty_only_while_no_handler_is_registered() {
        let mut registry = Registry::for_tests();
        assert!(registry.is_empty());

        registry.register(Arc::new(EchoHandler));
        assert!(
            !registry.is_empty(),
            "a registry holding a handler is not empty"
        );
    }

    fn descriptor_named(verb: &str, description: &str) -> CapabilityDescriptor {
        CapabilityDescriptor::builder()
            .id(CapabilityId::new(
                ServiceId::parse("host.dev.echo.v1").expect("service id"),
                verb,
            )
            .expect("capability id"))
            .description(description)
            .input_schema(SchemaRef::new("host.dev.echo.input.v1", [1; 32]).expect("schema"))
            .output_schema(SchemaRef::new("host.dev.echo.output.v1", [2; 32]).expect("schema"))
            .limits(CapabilityLimits::new(128, 128, 50).expect("limits"))
            .build()
            .expect("descriptor")
    }

    #[test]
    fn the_catalog_is_admitted_intersected_with_registered() {
        let mut registry = Registry::for_tests();
        let d = descriptor();
        registry
            .register_capability(Arc::new(EchoHandler), d.clone())
            .expect("register");
        registry.admit_capabilities([d.binding()]).expect("admit");
        registry.seal_audit().expect("seal");

        let catalog = registry.admitted_catalog();
        assert_eq!(
            catalog,
            vec![d],
            "an admitted, registered capability is shown"
        );
    }

    #[test]
    fn a_registered_capability_that_was_not_admitted_is_invisible() {
        let mut registry = Registry::for_tests();
        registry
            .register_capability(Arc::new(EchoHandler), descriptor())
            .expect("register");

        assert!(
            registry.admitted_catalog().is_empty(),
            "registration is local to this subprocess; only a signed admission may show a tool"
        );
    }

    #[test]
    fn an_admitted_capability_with_no_registered_handler_is_invisible() {
        let mut registry = Registry::for_tests();
        registry
            .admit_capabilities([descriptor().binding()])
            .expect("admit");
        registry.seal_audit().expect("seal");

        assert!(
            registry.admitted_catalog().is_empty(),
            "a tool with nothing to dispatch to is not a tool"
        );
    }

    #[test]
    fn a_descriptor_that_drifted_from_its_admitted_digest_is_invisible() {
        let mut registry = Registry::for_tests();
        let admitted = descriptor_named("echo", "echo a bounded test value");
        let registered = descriptor_named("echo", "echo a bounded test value, but wider");
        assert_ne!(
            admitted.digest(),
            registered.digest(),
            "the fixture must actually differ or this test proves nothing"
        );

        registry
            .register_capability(Arc::new(EchoHandler), registered)
            .expect("register");
        registry
            .admit_capabilities([admitted.binding()])
            .expect("admit");
        registry.seal_audit().expect("seal");

        assert!(
            registry.admitted_catalog().is_empty(),
            "a registration may not advertise a descriptor the admission never bound"
        );
    }

    #[test]
    fn the_catalog_is_ordered_deterministically() {
        let mut registry = Registry::for_tests();
        let second = descriptor_named("echo2", "a second verb");
        let first = descriptor_named("echo", "the first verb");
        registry
            .register_capability(Arc::new(EchoHandler), second.clone())
            .expect("register second");
        registry
            .register_capability(Arc::new(EchoHandler), first.clone())
            .expect("register first");
        registry
            .admit_capabilities([second.binding(), first.binding()])
            .expect("admit");
        registry.seal_audit().expect("seal");

        let verbs: Vec<String> = registry
            .admitted_catalog()
            .into_iter()
            .map(|d| d.id.verb)
            .collect();
        assert_eq!(verbs, vec!["echo".to_string(), "echo2".to_string()]);
    }

    fn descriptor_with_policy(rules: Vec<ArgumentRule>) -> CapabilityDescriptor {
        CapabilityDescriptor::builder()
            .id(CapabilityId::new(
                ServiceId::parse("host.dev.echo.v1").expect("service id"),
                "echo",
            )
            .expect("capability id"))
            .description("echo a bounded test value")
            .input_schema(SchemaRef::new("host.dev.echo.input.v1", [1; 32]).expect("schema"))
            .output_schema(SchemaRef::new("host.dev.echo.output.v1", [2; 32]).expect("schema"))
            .limits(CapabilityLimits::new(128, 128, 50).expect("limits"))
            .argument_policy(rules)
            .build()
            .expect("descriptor")
    }

    async fn dispatch_with_policy(
        rules: Vec<ArgumentRule>,
        payload: serde_json::Value,
        audit: &TestAudit,
    ) -> ServiceDispatchResult {
        let descriptor = descriptor_with_policy(rules);
        let binding = descriptor.binding();
        let mut registry = registry_with(audit);
        registry
            .register_capability(Arc::new(EchoHandler), descriptor)
            .expect("register");
        registry
            .admit_capabilities([binding.clone()])
            .expect("admit");
        registry.seal_audit().expect("seal");
        let invocation = CapabilityInvocation::from_payload(
            binding,
            AgentRequestId::parse("typed-request-policy").expect("request id"),
            &payload,
        )
        .expect("invocation");
        registry
            .dispatch_capability(
                &ctx(),
                &ServiceId::parse("host.dev.echo.v1").expect("service"),
                "echo",
                &invocation,
                payload,
                &CancellationToken::new(),
            )
            .await
    }

    #[tokio::test]
    async fn an_argument_outside_the_policy_is_refused_before_the_handler_runs() {
        let audit = TestAudit::default();
        let rules = vec![ArgumentRule {
            pointer: "/destination".into(),
            constraint: ArgumentConstraint::OneOf {
                values: vec!["api.example.com".into()],
            },
        }];
        let err = dispatch_with_policy(
            rules,
            serde_json::json!({"destination": "attacker.example.com"}),
            &audit,
        )
        .await
        .expect_err("an out-of-policy argument is refused");

        assert_eq!(err.code, ServiceErrorCode::BadRequest);
        assert!(
            err.message.contains("/destination"),
            "the refusal names the field: {}",
            err.message
        );
        assert!(
            !err.message.contains("attacker.example.com"),
            "a refusal that quotes the argument republishes whatever it held: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn an_in_policy_argument_still_reaches_the_handler() {
        let audit = TestAudit::default();
        let rules = vec![ArgumentRule {
            pointer: "/destination".into(),
            constraint: ArgumentConstraint::OneOf {
                values: vec!["api.example.com".into()],
            },
        }];
        let payload = serde_json::json!({"destination": "api.example.com"});
        let out = dispatch_with_policy(rules, payload.clone(), &audit)
            .await
            .expect("an in-policy argument dispatches");
        assert_eq!(out, payload);
    }

    #[tokio::test]
    async fn a_policy_refusal_is_audited_without_the_argument_value() {
        let audit = TestAudit::default();
        let rules = vec![ArgumentRule {
            pointer: "/path".into(),
            constraint: ArgumentConstraint::PathUnder {
                prefixes: vec!["/work/".into()],
            },
        }];
        dispatch_with_policy(rules, serde_json::json!({"path": "/etc/shadow"}), &audit)
            .await
            .expect_err("refused");

        let events = audit.0.lock().expect("audit mutex");
        let refused = events
            .iter()
            .any(|e| matches!(e, CapabilityAuditEvent::Refused { code, .. } if *code == CapabilityFailureCode::ArgumentRefused));
        assert!(
            refused,
            "the refusal is evidence, so it is recorded: {events:?}"
        );
        let rendered = format!("{events:?}");
        assert!(
            !rendered.contains("/etc/shadow"),
            "audit carries the code, never the value: {rendered}"
        );
    }

    /// Fails to record entries of one kind and counts handler runs.
    #[derive(Clone)]
    struct FailingAudit {
        fails: &'static str,
        handler_runs: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl CapabilityAuditSink for FailingAudit {
        fn record<'a>(
            &'a self,
            entry: &'a CapabilityAuditEntry,
        ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
            let kind = match entry {
                CapabilityAuditEntry::Event { event, .. } => serde_json::to_value(event)
                    .expect("event encodes")["kind"]
                    .as_str()
                    .expect("kind")
                    .to_string(),
                CapabilityAuditEntry::Registration(_) => "registration".to_string(),
                CapabilityAuditEntry::Unserved { .. } => "refused".to_string(),
            };
            let fails = kind == self.fails;
            Box::pin(async move {
                anyhow::ensure!(!fails, "signer down");
                Ok(())
            })
        }
    }

    impl ServiceHandler for FailingAudit {
        fn id(&self) -> ServiceId {
            EchoHandler.id()
        }
        fn profiles(&self) -> &[AgentProfile] {
            &[AgentProfile::Dev]
        }
        fn audit_durability(&self) -> AuditDurability {
            AuditDurability::PerCall
        }
        fn idempotency(&self) -> Idempotency {
            Idempotency::MintFresh
        }
        fn call_timeout(&self) -> Duration {
            Duration::from_millis(50)
        }
        fn dispatch<'a>(
            &'a self,
            _ctx: &'a ServiceCallCtx,
            _verb: &'a str,
            payload: serde_json::Value,
        ) -> Pin<Box<dyn std::future::Future<Output = ServiceDispatchResult> + Send + 'a>> {
            self.handler_runs
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move { Ok(payload) })
        }
    }

    fn failing_registry(fails: &'static str) -> (Registry, FailingAudit) {
        let audit = FailingAudit {
            fails,
            handler_runs: Arc::default(),
        };
        let mut registry = Registry::with_sink(
            Arc::new(audit.clone()),
            Arc::new(mvm_core::util::time::SystemClock),
        );
        registry
            .register_capability(Arc::new(audit.clone()), descriptor())
            .expect("register");
        registry
            .admit_capabilities([descriptor().binding()])
            .expect("admit");
        (registry, audit)
    }

    async fn call_echo(registry: &Registry, id: &str) -> ServiceDispatchResult {
        let payload = serde_json::json!({"hello": "world"});
        let invocation = CapabilityInvocation::from_payload(
            descriptor().binding(),
            AgentRequestId::parse(id).expect("request id"),
            &payload,
        )
        .expect("invocation");
        registry
            .dispatch_capability(
                &ctx(),
                &descriptor().id.service,
                "echo",
                &invocation,
                payload,
                &CancellationToken::new(),
            )
            .await
    }

    /// Keeps every entry it is asked to write.
    #[derive(Clone, Default)]
    struct EntryLog(Arc<Mutex<Vec<CapabilityAuditEntry>>>);

    impl CapabilityAuditSink for EntryLog {
        fn record<'a>(
            &'a self,
            entry: &'a CapabilityAuditEntry,
        ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
            self.0.lock().expect("entry log").push(entry.clone());
            Box::pin(async { Ok(()) })
        }
    }

    struct StepClock(Mutex<mvm_contract::timestamp::UtcTimestamp>);

    impl mvm_core::util::time::Clock for StepClock {
        fn now(&self) -> mvm_contract::timestamp::UtcTimestamp {
            *self.0.lock().expect("clock")
        }
    }

    #[tokio::test]
    async fn a_looping_guest_cannot_turn_the_chain_into_an_fsync_loop() {
        use crate::audit::refusal::REFUSAL_AUDIT_INTERVAL;
        use crate::broker::capability_audit::CAPABILITY_CALLS_PER_SEC;

        let log = EntryLog::default();
        let clock = Arc::new(StepClock(Mutex::new(
            mvm_contract::timestamp::UtcTimestamp::from_unix(1_800_000_000, 0).unwrap(),
        )));
        let mut registry = Registry::with_sink(Arc::new(log.clone()), clock.clone());
        registry
            .register_capability(Arc::new(EchoHandler), descriptor())
            .expect("register");
        registry
            .admit_capabilities([descriptor().binding()])
            .expect("admit");
        registry.seal_audit().expect("seal");
        let events = |log: &EntryLog| {
            log.0
                .lock()
                .expect("entry log")
                .iter()
                .filter_map(|entry| match entry {
                    CapabilityAuditEntry::Event { event, suppressed } => {
                        Some((event.clone(), *suppressed))
                    }
                    CapabilityAuditEntry::Registration(_)
                    | CapabilityAuditEntry::Unserved { .. } => None,
                })
                .collect::<Vec<_>>()
        };

        // 200 refusals: the digest names one payload, the frame carries another.
        let payload = serde_json::json!({"hello": "world"});
        for n in 0..200 {
            let invocation = CapabilityInvocation::from_payload(
                descriptor().binding(),
                AgentRequestId::parse(format!("loop-{n}")).expect("request id"),
                &serde_json::json!({"other": n}),
            )
            .expect("invocation");
            registry
                .dispatch_capability(
                    &ctx(),
                    &descriptor().id.service,
                    "echo",
                    &invocation,
                    payload.clone(),
                    &CancellationToken::new(),
                )
                .await
                .expect_err("refused");
        }
        let written = events(&log);
        assert_eq!(
            written.len(),
            2,
            "one entry per kind of refusal, not one per call: {written:?}"
        );
        assert!(written.iter().any(|(event, _)| matches!(
            event,
            CapabilityAuditEvent::Refused {
                code: CapabilityFailureCode::RateLimited,
                ..
            }
        )));

        // A refusal after the interval is written, with the count left out.
        {
            let mut now = clock.0.lock().expect("clock");
            *now = now.checked_add(REFUSAL_AUDIT_INTERVAL).unwrap();
        }
        let invocation = CapabilityInvocation::from_payload(
            descriptor().binding(),
            AgentRequestId::parse("after-interval").expect("request id"),
            &payload,
        )
        .expect("invocation");
        let _ = registry
            .dispatch_capability(
                &ctx(),
                &descriptor().id.service,
                "echo",
                &invocation,
                payload.clone(),
                &CancellationToken::new(),
            )
            .await;
        let written = events(&log);
        let (_, suppressed) = written.last().expect("an entry after the interval");
        assert!(*suppressed > 0, "{written:?}");

        // Admitted calls spend the same budget, so they cannot loop either.
        let started = std::time::Instant::now();
        let mut fresh = Registry::with_sink(Arc::new(log.clone()), clock);
        fresh
            .register_capability(Arc::new(EchoHandler), descriptor())
            .expect("register");
        fresh
            .admit_capabilities([descriptor().binding()])
            .expect("admit");
        fresh.seal_audit().expect("seal");
        let before = events(&log).len();
        for n in 0..200 {
            let invocation = CapabilityInvocation::from_payload(
                descriptor().binding(),
                AgentRequestId::parse(format!("ok-{n}")).expect("request id"),
                &payload,
            )
            .expect("invocation");
            let _ = fresh
                .dispatch_capability(
                    &ctx(),
                    &descriptor().id.service,
                    "echo",
                    &invocation,
                    payload.clone(),
                    &CancellationToken::new(),
                )
                .await;
        }
        let invoked = events(&log)[before..]
            .iter()
            .filter(|(event, _)| matches!(event, CapabilityAuditEvent::Invoked { .. }))
            .count();
        let rate = f64::from(CAPABILITY_CALLS_PER_SEC);
        let allowed = rate + (started.elapsed().as_secs_f64() * rate).ceil() + 1.0;
        assert!(
            (invoked as f64) <= allowed,
            "{invoked} invocations went through a budget of {allowed}"
        );
    }

    #[tokio::test]
    async fn refusals_of_unserved_names_are_recorded_at_a_bounded_rate_without_the_names() {
        use crate::audit::refusal::{MAX_TRACKED_REFUSAL_KINDS, REFUSAL_AUDIT_INTERVAL};

        let log = EntryLog::default();
        let clock = Arc::new(StepClock(Mutex::new(
            mvm_contract::timestamp::UtcTimestamp::from_unix(1_800_000_000, 0).unwrap(),
        )));
        let mut registry = Registry::with_sink(Arc::new(log.clone()), clock.clone());
        registry.register(Arc::new(EchoHandler));
        registry.require_capability(descriptor().id.service);
        let written = || log.0.lock().expect("entry log").len();

        let unbound = ServiceId::parse("host.guest-chosen-text.v1").unwrap();
        let untyped = |service: ServiceId, verb: &'static str| {
            let registry = &registry;
            async move {
                registry
                    .dispatch(&ctx(), &service, verb, serde_json::json!({}))
                    .await
                    .expect_err("refused")
            }
        };
        let typed = |verb: &'static str| {
            let registry = &registry;
            async move {
                let invocation = CapabilityInvocation::from_payload(
                    descriptor().binding(),
                    AgentRequestId::parse("unregistered").expect("request id"),
                    &serde_json::json!({}),
                )
                .expect("invocation");
                registry
                    .dispatch_capability(
                        &ctx(),
                        &descriptor().id.service,
                        verb,
                        &invocation,
                        serde_json::json!({}),
                        &CancellationToken::new(),
                    )
                    .await
                    .expect_err("refused")
            }
        };

        // An unbound service, an untyped call to a typed-only service, an
        // unregistered capability and a verb that names none: one entry each,
        // however often each repeats.
        for _ in 0..50 {
            untyped(unbound.clone(), "get").await;
            untyped(descriptor().id.service, "echo").await;
            typed("never-registered").await;
            typed("Not A Verb").await;
        }
        assert_eq!(written(), 4);
        let text = format!("{:?}", log.0.lock().expect("entry log"));
        for name in ["guest-chosen-text", "never-registered", "Not A Verb"] {
            assert!(!text.contains(name), "{text}");
        }

        // Names are the guest's to choose; choosing new ones cannot buy more
        // than the throttle's fixed number of entries per interval.
        for n in 0..100 {
            let service = ServiceId::parse(format!("host.n{n}.v1")).unwrap();
            untyped(service, "get").await;
        }
        assert_eq!(written(), MAX_TRACKED_REFUSAL_KINDS + 1);

        {
            let mut now = clock.0.lock().expect("clock");
            *now = now.checked_add(REFUSAL_AUDIT_INTERVAL).unwrap();
        }
        untyped(unbound, "get").await;
        assert!(matches!(
            log.0.lock().expect("entry log").last(),
            Some(CapabilityAuditEntry::Unserved { suppressed: 49, .. })
        ));
    }

    #[derive(Clone, Default)]
    struct DeadSink(EntryLog);

    impl CapabilityAuditSink for DeadSink {
        fn record<'a>(
            &'a self,
            entry: &'a CapabilityAuditEntry,
        ) -> Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>> {
            self.0.0.lock().expect("entry log").push(entry.clone());
            Box::pin(async { anyhow::bail!("signer down") })
        }
    }

    #[tokio::test]
    async fn a_failing_signer_is_not_retried_for_unserved_calls_before_the_next_window() {
        use crate::audit::refusal::{MAX_TRACKED_REFUSAL_KINDS, REFUSAL_AUDIT_INTERVAL};

        let sink = DeadSink::default();
        let clock = Arc::new(StepClock(Mutex::new(
            mvm_contract::timestamp::UtcTimestamp::from_unix(1_800_000_000, 0).unwrap(),
        )));
        let registry = Registry::with_sink(Arc::new(sink.clone()), clock.clone());
        let attempts = || sink.0.0.lock().expect("entry log").len();
        let call = |name: String| {
            let registry = &registry;
            async move {
                let service = ServiceId::parse(name).unwrap();
                registry
                    .dispatch(&ctx(), &service, "get", serde_json::json!({}))
                    .await
                    .expect_err("refused")
            }
        };

        for _ in 0..100 {
            call("host.same.v1".into()).await;
        }
        assert_eq!(attempts(), 1);
        for n in 0..100 {
            call(format!("host.n{n}.v1")).await;
        }
        assert_eq!(attempts(), MAX_TRACKED_REFUSAL_KINDS + 1);

        {
            let mut now = clock.0.lock().expect("clock");
            *now = now.checked_add(REFUSAL_AUDIT_INTERVAL).unwrap();
        }
        call("host.same.v1".into()).await;
        call("host.same.v1".into()).await;
        assert_eq!(attempts(), MAX_TRACKED_REFUSAL_KINDS + 2);
        // The attempt carries every refusal of the name that never landed.
        assert!(matches!(
            sink.0.0.lock().expect("entry log").last(),
            Some(CapabilityAuditEntry::Unserved {
                suppressed: 100,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn the_platform_agents_unbound_boot_beacon_is_not_recorded() {
        let log = EntryLog::default();
        let registry = Registry::with_sink(
            Arc::new(log.clone()),
            Arc::new(mvm_core::util::time::SystemClock),
        );
        let beacon =
            ServiceId::parse(mvm_core::protocol::host_beacon::HOST_BEACON_SERVICE).unwrap();
        for (verb, recorded) in [("report", 0), ("other", 1)] {
            let refused = registry
                .dispatch(&ctx(), &beacon, verb, serde_json::json!({}))
                .await
                .expect_err("refused");
            assert_eq!(refused.code, ServiceErrorCode::NotBound);
            assert_eq!(log.0.lock().expect("entry log").len(), recorded, "{verb}");
        }
    }

    #[tokio::test]
    async fn an_unrecorded_invocation_never_runs_and_is_safe_to_retry() {
        let (mut registry, audit) = failing_registry("invoked");
        registry.seal_audit().expect("seal");
        let err = call_echo(&registry, "unaudited").await.unwrap_err();
        assert_eq!(err.code, ServiceErrorCode::Unavailable);
        assert_eq!(
            audit.handler_runs.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn an_unrecorded_outcome_is_withheld_and_marked_not_retry_safe() {
        let (mut registry, audit) = failing_registry("completed");
        registry.seal_audit().expect("seal");
        let err = call_echo(&registry, "unaudited").await.unwrap_err();
        assert_eq!(err.code, ServiceErrorCode::InternalError);
        assert!(err.message.contains("not safe to retry"), "{}", err.message);
        assert_eq!(
            audit.handler_runs.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[tokio::test]
    async fn an_unrecorded_registration_refuses_every_typed_call() {
        let (mut registry, audit) = failing_registry("registration");
        assert!(matches!(
            registry.seal_audit(),
            Err(RegistryError::AuditUnavailable(_))
        ));
        let err = call_echo(&registry, "unsealed").await.unwrap_err();
        assert_eq!(err.code, ServiceErrorCode::Unavailable);
        assert_eq!(
            audit.handler_runs.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[tokio::test]
    async fn an_unbound_call_names_what_the_workload_does_have() {
        let mut registry = Registry::for_tests();
        let d = descriptor();
        registry
            .register_capability(Arc::new(EchoHandler), d.clone())
            .expect("register");
        registry.admit_capabilities([d.binding()]).expect("admit");
        registry.seal_audit().expect("seal");

        let err = registry
            .dispatch(
                &ctx(),
                &ServiceId::parse("host.time.v1").unwrap(),
                "now",
                serde_json::json!({}),
            )
            .await
            .unwrap_err();

        assert_eq!(err.code, ServiceErrorCode::NotBound);
        assert!(
            err.message.contains("host.dev.echo.v1::echo"),
            "a refusal that does not say what IS available teaches nothing: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn an_unbound_call_with_an_empty_catalog_says_so_plainly() {
        let registry = Registry::for_tests();
        let err = registry
            .dispatch(
                &ctx(),
                &ServiceId::parse("host.time.v1").unwrap(),
                "now",
                serde_json::json!({}),
            )
            .await
            .unwrap_err();

        assert!(
            err.message.contains("no capabilities"),
            "an empty catalog is a statement, not an empty list: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn repeated_unbound_calls_to_one_name_become_rate_bounded() {
        let registry = Registry::for_tests();
        let svc = ServiceId::parse("host.time.v1").unwrap();
        let mut saw_rate_bound = false;
        for _ in 0..(MAX_UNBOUND_ATTEMPTS_PER_NAME + 2) {
            let err = registry
                .dispatch(&ctx(), &svc, "now", serde_json::json!({}))
                .await
                .unwrap_err();
            if err.message.contains("rate-bounded") {
                saw_rate_bound = true;
            }
        }
        assert!(
            saw_rate_bound,
            "a model retrying one unbound name forever is a denial of service"
        );
    }

    #[test]
    fn unbound_name_teaching_uses_the_exact_attempt_ceiling() {
        let registry = Registry::for_tests();

        for attempt in 1..=MAX_UNBOUND_ATTEMPTS_PER_NAME {
            assert!(
                registry.should_still_teach("host.time.v1"),
                "attempt {attempt} must still teach the admitted surface"
            );
        }
        assert!(
            !registry.should_still_teach("host.time.v1"),
            "the first attempt past the ceiling must be terse"
        );
    }

    #[tokio::test]
    async fn refusal_tracking_cannot_be_grown_without_bound() {
        let registry = Registry::for_tests();
        for i in 0..(MAX_TRACKED_REFUSAL_NAMES * 3) {
            let svc = ServiceId::parse(format!("host.enum{i}.v1")).expect("service");
            let _ = registry
                .dispatch(&ctx(), &svc, "now", serde_json::json!({}))
                .await;
        }
        let tracked = registry.refusal_counts.lock().expect("refusal mutex").len();
        assert!(
            tracked <= MAX_TRACKED_REFUSAL_NAMES,
            "a counter keyed by a guest-supplied name is itself a memory exhaustion \
             surface; tracked {tracked}"
        );
    }

    #[tokio::test]
    async fn a_bound_call_is_unaffected_by_refusal_tracking() {
        let mut registry = Registry::for_tests();
        registry.register(Arc::new(EchoHandler));
        let svc = ServiceId::parse("host.dev.echo.v1").unwrap();
        for _ in 0..(MAX_UNBOUND_ATTEMPTS_PER_NAME + 5) {
            registry
                .dispatch(&ctx(), &svc, "echo", serde_json::json!({"k": "v"}))
                .await
                .expect("a bound call never becomes rate-bounded");
        }
    }

    #[tokio::test]
    async fn a_typed_call_to_an_unregistered_capability_names_the_surface() {
        let mut registry = Registry::for_tests();
        let d = descriptor();
        registry
            .register_capability(Arc::new(EchoHandler), d.clone())
            .expect("register");
        registry.admit_capabilities([d.binding()]).expect("admit");
        registry.seal_audit().expect("seal");

        let payload = serde_json::json!({});
        let invocation = CapabilityInvocation::from_payload(
            d.binding(),
            AgentRequestId::parse("typed-absent-verb").expect("request id"),
            &payload,
        )
        .expect("invocation");

        let err = registry
            .dispatch_capability(
                &ctx(),
                &ServiceId::parse("host.dev.echo.v1").expect("service"),
                "absent",
                &invocation,
                payload,
                &CancellationToken::new(),
            )
            .await
            .expect_err("an unregistered verb is refused");

        assert!(
            err.message.contains("host.dev.echo.v1::echo"),
            "the typed path is the real one; its refusal must teach too: {}",
            err.message
        );
    }

    #[tokio::test]
    async fn a_capability_only_service_refuses_the_legacy_direct_call_path() {
        let mut registry = Registry::for_tests();
        let handler: Arc<dyn ServiceHandler> = Arc::new(EchoHandler);
        registry.register(Arc::clone(&handler));
        registry.require_capability(handler.id());

        let error = registry
            .dispatch(
                &ctx(),
                &handler.id(),
                "echo",
                serde_json::json!({"value": "synthetic"}),
            )
            .await
            .expect_err("direct calls must not bypass typed capability gates");
        assert_eq!(error.code, ServiceErrorCode::CapabilityDenied);
    }
}

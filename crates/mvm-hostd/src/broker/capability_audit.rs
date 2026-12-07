//! Where a registry's typed capability events are recorded, and how often a
//! guest can make it record them.
//!
//! Every event lands as a digest-only `host` entry on the workload chain,
//! written through the signer the broker already uses. A registry's
//! admissions and registrations are written together as one
//! `capability.registration` entry, so a launch pays one fsync for them.
//! Each admitted call writes `capability.invoked` before its handler runs and
//! `capability.completed` before its output is returned. Refusals, failures,
//! timeouts and cancellations go through a [`RecordThrottle`]. So do refusals
//! of a name nothing serves, typed or not, which carry only its digest. Every
//! typed call to a registered capability first takes a token from a per-registration budget, so a guest
//! cannot turn the chain into an fsync loop.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use mvm_contract::protocol::agent_capability::{
    CapabilityAuditEvent, CapabilityFailureCode, CapabilityId, payload_digest,
};
use mvm_core::protocol::broker::ServiceId;
use mvm_core::util::time::Clock;

use crate::audit::audit_client::{AuditClient, BLOCKING_APPEND_DEADLINE, block_on_bounded};
use crate::audit::refusal::RecordThrottle;
use crate::rate_limit::TokenBucket;

/// Typed calls one registration may make per second, with a one-second burst.
///
/// Each admitted call writes at least two fsynced chain entries, so this is
/// the same budget `host.audit.v1` gives a workload's own chain writes.
pub const CAPABILITY_CALLS_PER_SEC: u32 =
    mvm_contract::protocol::host_audit::BROKER_AUDIT_TOKENS_PER_SEC;

/// One entry a sink writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityAuditEntry {
    /// One call's event. `suppressed` counts events of the same kind that the
    /// throttle left out since the last one written.
    Event {
        event: CapabilityAuditEvent,
        suppressed: u64,
    },
    /// A call refused because nothing serves it. The service and verb are the
    /// guest's own text, so only their digest is recorded.
    Unserved {
        name_digest: [u8; 32],
        code: CapabilityFailureCode,
        suppressed: u64,
    },
    /// Every admission and registration of one registry, written once.
    Registration(Vec<CapabilityAuditEvent>),
}

/// Host-owned sink for digest-only capability evidence.
pub trait CapabilityAuditSink: Send + Sync + 'static {
    /// Durably record `entry`. It carries no payload or handler error text.
    ///
    /// # Errors
    ///
    /// The entry was not durably recorded.
    fn record<'a>(
        &'a self,
        entry: &'a CapabilityAuditEntry,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>>;
}

/// Records capability entries on the workload chain, through the signer the
/// broker already writes that chain with.
///
/// The signer fsyncs every append before it answers, which meets every
/// handler's declared `AuditDurability`. Each append is bounded by
/// [`BLOCKING_APPEND_DEADLINE`].
pub struct ChainCapabilityAudit {
    client: Option<AuditClient>,
    workload_id: String,
    tenant_id: String,
}

impl ChainCapabilityAudit {
    /// `client` is `None` when the registration names no signer: every entry
    /// then fails, so nothing is admitted or invoked that could not be audited.
    pub fn new(
        client: Option<AuditClient>,
        workload_id: impl Into<String>,
        tenant_id: impl Into<String>,
    ) -> Self {
        Self {
            client,
            workload_id: workload_id.into(),
            tenant_id: tenant_id.into(),
        }
    }

    async fn append(&self, entry: &CapabilityAuditEntry) -> anyhow::Result<()> {
        use anyhow::Context;
        use mvm_core::protocol::audit_signer::{AppendEntryRequest, AppendEntryResponse};

        let client = self
            .client
            .as_ref()
            .context("no audit signer is configured for this workload")?;
        let (fields, name, correlation_id) = entry_fields(entry)?;
        let ts = mvm_core::util::time::utc_now_rfc3339();
        let request = AppendEntryRequest::AppendEntry {
            request_id: format!("{name}-{ts}"),
            category: super::daemon::HOST_AUDIT_CATEGORY.into(),
            ts,
            workload_id: self.workload_id.clone(),
            tenant_id: self.tenant_id.clone(),
            // The broker's per-call context uses the workload id as session.
            session_id: self.workload_id.clone(),
            correlation_id,
            fields,
        };
        let response = tokio::time::timeout(BLOCKING_APPEND_DEADLINE, client.append(&request))
            .await
            .context("the audit signer did not answer in time")?
            .context("appending through the audit signer")?;
        match response {
            AppendEntryResponse::Ok { .. } => Ok(()),
            other => anyhow::bail!("the audit signer did not append {name}: {other:?}"),
        }
    }
}

impl CapabilityAuditSink for ChainCapabilityAudit {
    fn record<'a>(
        &'a self,
        entry: &'a CapabilityAuditEntry,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(self.append(entry))
    }
}

/// The chain fields of `entry`, its event name, and its correlation id: the
/// invocation id when it has one, so one call's entries share it.
fn entry_fields(
    entry: &CapabilityAuditEntry,
) -> anyhow::Result<(serde_json::Value, String, String)> {
    use anyhow::Context;
    match entry {
        CapabilityAuditEntry::Event { event, suppressed } => {
            let mut fields =
                serde_json::to_value(event).context("encoding the capability event")?;
            let name = format!(
                "capability.{}",
                fields["kind"].as_str().context("capability event kind")?
            );
            fields["event"] = name.clone().into();
            if *suppressed > 0 {
                fields["suppressed"] = (*suppressed).into();
            }
            let correlation = fields["invocation_id"]
                .as_str()
                .map_or_else(|| name.clone(), str::to_string);
            Ok((fields, name, correlation))
        }
        CapabilityAuditEntry::Unserved {
            name_digest,
            code,
            suppressed,
        } => {
            let name = "capability.refused".to_string();
            let mut fields = serde_json::json!({
                "event": name,
                "kind": "refused",
                "name_digest": name_digest,
                "code": code,
            });
            if *suppressed > 0 {
                fields["suppressed"] = (*suppressed).into();
            }
            Ok((fields, name.clone(), name))
        }
        CapabilityAuditEntry::Registration(events) => {
            let name = "capability.registration".to_string();
            let fields = serde_json::json!({ "event": name, "events": events });
            Ok((fields, name.clone(), name))
        }
    }
}

#[cfg(test)]
pub(super) struct NoopCapabilityAuditSink;

#[cfg(test)]
impl CapabilityAuditSink for NoopCapabilityAuditSink {
    fn record<'a>(
        &'a self,
        _entry: &'a CapabilityAuditEntry,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

/// What the throttle tells apart: the capability, the event kind, the code.
type ThrottleKey = (CapabilityId, &'static str, Option<CapabilityFailureCode>);

/// One registry's sink, with the staged registration entry, the throttles for
/// refusal-like events and the per-registration call budget.
pub(super) struct CapabilityAudit {
    sink: Arc<dyn CapabilityAuditSink>,
    staged: Vec<CapabilityAuditEvent>,
    throttle: RecordThrottle<ThrottleKey>,
    /// Apart from `throttle`, so guest-chosen names cannot crowd out the
    /// admitted capabilities' own entries.
    unserved: RecordThrottle<(CapabilityFailureCode, [u8; 32])>,
    budget: std::sync::Mutex<TokenBucket>,
}

impl CapabilityAudit {
    pub(super) fn new(sink: Arc<dyn CapabilityAuditSink>, clock: Arc<dyn Clock>) -> Self {
        Self {
            sink,
            staged: Vec::new(),
            throttle: RecordThrottle::new(Arc::clone(&clock)),
            unserved: RecordThrottle::new(clock),
            budget: std::sync::Mutex::new(TokenBucket::new(CAPABILITY_CALLS_PER_SEC)),
        }
    }

    /// Hold an admission or registration for the registration entry.
    pub(super) fn stage(&mut self, event: CapabilityAuditEvent) {
        self.staged.push(event);
    }

    /// Whether every admission and registration is on the chain.
    pub(super) fn is_sealed(&self) -> bool {
        self.staged.is_empty()
    }

    /// Write the staged admissions and registrations as one entry. A
    /// registry with none writes nothing.
    pub(super) fn seal(&mut self) -> anyhow::Result<()> {
        if self.staged.is_empty() {
            return Ok(());
        }
        let entry = CapabilityAuditEntry::Registration(self.staged.clone());
        let sink = &self.sink;
        block_on_bounded(|| sink.record(&entry))?;
        self.staged.clear();
        Ok(())
    }

    /// Take one call from the registration's budget.
    pub(super) fn take_call(&self) -> bool {
        self.budget
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .try_take()
    }

    /// Record an event the call cannot proceed without.
    pub(super) async fn record_call(&self, event: CapabilityAuditEvent) -> anyhow::Result<()> {
        let result = self
            .sink
            .record(&CapabilityAuditEntry::Event {
                event,
                suppressed: 0,
            })
            .await;
        if let Err(error) = &result {
            tracing::warn!(error = %format!("{error:#}"), "capability audit event not recorded");
        }
        result
    }

    /// Record a refusal of a call nothing serves, at the throttle's rate. A
    /// failed write is not retried before its window ends: these calls spend
    /// no budget, so a retry per call would let a guest hammer the signer.
    pub(super) async fn record_unserved(
        &self,
        service: &ServiceId,
        verb: &str,
        code: CapabilityFailureCode,
    ) {
        let name_digest = payload_digest(&serde_json::json!([service.as_str(), verb]));
        let Some(admitted) = self.unserved.admit((code, name_digest)) else {
            return;
        };
        let entry = CapabilityAuditEntry::Unserved {
            name_digest,
            code,
            suppressed: admitted.suppressed,
        };
        if let Err(error) = self.sink.record(&entry).await {
            self.unserved.missed(admitted);
            tracing::warn!(error = %format!("{error:#}"), "refused call not recorded");
        }
    }

    /// Record the event of a call that is already refused or failed, at the
    /// throttle's rate. The guest is refused whether or not it is written.
    pub(super) async fn record_outcome(&self, event: CapabilityAuditEvent) {
        let Some(admitted) = self.throttle.admit(throttle_key(&event)) else {
            return;
        };
        let entry = CapabilityAuditEntry::Event {
            event,
            suppressed: admitted.suppressed,
        };
        if let Err(error) = self.sink.record(&entry).await {
            self.throttle.failed(admitted);
            tracing::warn!(error = %format!("{error:#}"), "capability audit event not recorded");
        }
    }
}

fn throttle_key(event: &CapabilityAuditEvent) -> ThrottleKey {
    match event {
        CapabilityAuditEvent::Refused {
            capability, code, ..
        } => (capability.clone(), "refused", Some(*code)),
        CapabilityAuditEvent::Failed {
            capability, code, ..
        } => (capability.clone(), "failed", Some(*code)),
        CapabilityAuditEvent::TimedOut { capability, .. } => {
            (capability.clone(), "timed_out", None)
        }
        CapabilityAuditEvent::Canceled { capability, .. } => (capability.clone(), "canceled", None),
        CapabilityAuditEvent::Registered { capability, .. }
        | CapabilityAuditEvent::Admitted { capability, .. }
        | CapabilityAuditEvent::Invoked { capability, .. }
        | CapabilityAuditEvent::Completed { capability, .. } => (capability.clone(), "call", None),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use mvm_contract::protocol::agent_session::AgentRequestId;
    use mvm_contract::timestamp::UtcTimestamp;
    use mvm_core::protocol::broker::ServiceId;

    use super::*;
    use crate::audit::refusal::REFUSAL_AUDIT_INTERVAL;

    /// Holds the first append open until released, and keeps every entry.
    struct GatedSink {
        entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: tokio::sync::Notify,
        entries: Mutex<Vec<CapabilityAuditEntry>>,
    }

    impl CapabilityAuditSink for GatedSink {
        fn record<'a>(
            &'a self,
            entry: &'a CapabilityAuditEntry,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
            Box::pin(async move {
                self.entries.lock().unwrap().push(entry.clone());
                let first = self.entered.lock().unwrap().take();
                if let Some(entered) = first {
                    let released = self.release.notified();
                    let _ = entered.send(());
                    released.await;
                }
                Ok(())
            })
        }
    }

    struct StepClock(Mutex<UtcTimestamp>);

    impl Clock for StepClock {
        fn now(&self) -> UtcTimestamp {
            *self.0.lock().unwrap()
        }
    }

    fn refused(n: usize) -> CapabilityAuditEvent {
        CapabilityAuditEvent::Refused {
            capability: CapabilityId::new(ServiceId::parse("host.dev.echo.v1").unwrap(), "echo")
                .unwrap(),
            invocation_id: Some(AgentRequestId::parse(format!("call-{n}")).unwrap()),
            code: CapabilityFailureCode::RateLimited,
        }
    }

    #[tokio::test]
    async fn concurrent_refusals_write_one_entry_per_window() {
        const CALLERS: usize = 64;
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let sink = Arc::new(GatedSink {
            entered: Mutex::new(Some(entered_tx)),
            release: tokio::sync::Notify::new(),
            entries: Mutex::new(Vec::new()),
        });
        let clock = Arc::new(StepClock(Mutex::new(
            UtcTimestamp::from_unix(1_800_000_000, 0).unwrap(),
        )));
        let audit = Arc::new(CapabilityAudit::new(sink.clone(), clock.clone()));

        // The first refusal's append is held open while every other caller
        // asks the throttle.
        let first = tokio::spawn({
            let audit = audit.clone();
            async move { audit.record_outcome(refused(0)).await }
        });
        entered_rx.await.unwrap();
        let others: Vec<_> = (1..CALLERS)
            .map(|n| {
                let audit = audit.clone();
                tokio::spawn(async move { audit.record_outcome(refused(n)).await })
            })
            .collect();
        for other in others {
            other.await.unwrap();
        }
        sink.release.notify_one();
        first.await.unwrap();
        assert_eq!(sink.entries.lock().unwrap().len(), 1);

        // The next window's entry carries every refusal left out of this one.
        {
            let mut now = clock.0.lock().unwrap();
            *now = now.checked_add(REFUSAL_AUDIT_INTERVAL).unwrap();
        }
        audit.record_outcome(refused(CALLERS)).await;
        let entries = sink.entries.lock().unwrap();
        assert_eq!(entries.len(), 2);
        assert!(matches!(
            entries[1],
            CapabilityAuditEntry::Event { suppressed, .. } if suppressed == (CALLERS - 1) as u64
        ));
    }
}

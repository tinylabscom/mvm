//! Payload-free audit emission for the substitution endpoint: which secret
//! was substituted where, and what was redacted or refused, never the bytes.

use super::SubstitutionService;
use super::prepare::{PreparedFlow, SubstitutedSecret, destination_host};
use crate::supervisor::audit::secret_audit::{
    ForwardOutcome, ForwardPath, emit_rewrite_proof, emit_secret_flow_refused,
    emit_secret_forward_outcome, emit_secret_placeholder_dropped, emit_secret_redacted,
    emit_secret_reflection_scrubbed, emit_secret_substituted,
};
use crate::supervisor::inspection::redactor::RedactionHits;

/// The sorted, de-duplicated category list a `secret.redacted` entry carries.
///
/// Split out of `audit_redactions` so the counted channels can be asserted
/// without a recorder or a service: each is a `> 0` guard, and `> 0` against
/// `>= 0` is the difference between naming a channel that fired and naming
/// every channel on every entry — which would make the audit line useless
/// precisely when it matters.
pub(crate) fn redaction_categories(hits: &RedactionHits) -> Vec<String> {
    let mut categories: Vec<String> = hits
        .secrets
        .iter()
        .chain(hits.pii.iter())
        .map(|s| s.to_string())
        .collect();
    if hits.detector_failures > 0 {
        categories.push("detector_failure".into());
    }
    categories.sort_unstable();
    categories.dedup();
    categories
}

impl SubstitutionService {
    /// Record a chain-signed refusal of a flow to a credentialed destination,
    /// before anything was forwarded.
    ///
    /// `destination` is the authority the flow was admitted against and
    /// `reason` one of a fixed set of host-chosen labels, so neither field can
    /// carry a byte the workload sent.
    pub(crate) async fn audit_flow_refused(&self, destination: &str, reason: &str) {
        let Some(recorder) = &self.recorder else {
            return;
        };
        if let Err(e) = emit_secret_flow_refused(recorder, destination, reason).await {
            tracing::warn!(error = %e, "flow refusal audit emit failed");
        }
    }

    /// Record cancellation/failure metadata for a typed HTTP stream without
    /// ever placing request bytes, headers, credentials, or the full URL in
    /// the audit record.
    pub(crate) async fn audit_http_stream_failure(&self, url: &str, reason: &str) {
        let destination = destination_host(url).ok();
        // Canceled mid-flight: bytes may already have left, so an audit-only
        // destination records `masked=false`.
        let masked = destination.as_deref().is_none_or(|destination| {
            crate::supervisor::inspection::redactor::resolve_redaction(
                &self.redaction_policy,
                destination,
            )
            .masks()
        });
        self.audit_stream_fail_closed(destination.as_deref(), reason, masked)
            .await;
    }

    /// Record that the flow's credentials are being handed to the forward leg.
    ///
    /// Called immediately before the forward, not after the response: from
    /// here on the destination may receive the credential whether or not a
    /// response ever arrives, so this is the point the chain must say so. It
    /// over-reports a connect or DNS failure as a substitution and never
    /// under-reports a send. How the forward ended is
    /// [`Self::audit_forward_outcome`].
    pub(super) async fn audit_handoff(
        &self,
        flow: &PreparedFlow,
    ) -> Result<(), mvm_core::substitution_wire::WireResponse> {
        let result = if flow.substituted.is_empty() {
            if let Some(recorder) = &self.recorder {
                recorder
                    .record_unbound(
                        crate::supervisor::audit::audit_recorder::EventCategory::Host,
                        "host.flow.allowed",
                        [
                            ("class".into(), "http".into()),
                            (
                                "destination".into(),
                                flow.destination.clone().unwrap_or_default(),
                            ),
                            ("phase".into(), "forward".into()),
                        ],
                    )
                    .await
            } else {
                Ok(())
            }
        } else {
            self.audit_substitutions(&flow.substituted, flow.destination.as_deref())
                .await
        };
        result.map_err(|error| {
            tracing::warn!(%error, "HTTP forwarding refused because its audit write failed");
            mvm_core::substitution_wire::WireResponse::Refused {
                message: "forward audit unavailable".into(),
            }
        })
    }

    /// Record what fired on the request as it leaves, before the forward is
    /// awaited, and clear it from the flow: a request future dropped while it
    /// waits on the upstream (a guest reset, a client disconnect) still leaves
    /// its rule names on the chain. Response hits are recorded when the flow
    /// ends.
    pub(super) async fn record_request_hits(&self, flow: &mut PreparedFlow) {
        let hits = std::mem::take(&mut flow.redaction_hits);
        self.audit_redactions(
            &hits,
            flow.destination.as_deref(),
            flow.redaction_action.masks(),
        )
        .await;
    }

    /// Record how a forward ended: the hits the flow still holds when it did
    /// not complete, and, for a flow that carried a substituted credential,
    /// the outcome. A flow that substituted nothing records no outcome:
    /// without a credential there is no hand-off for it to complete.
    pub(super) async fn audit_forward_outcome(&self, flow: &PreparedFlow, outcome: ForwardOutcome) {
        // An exit that holds a flow and ends other than `Completed` reports
        // here once, so this is where it records what fired on the response
        // so far; a completed flow recorded it in `audit_completed_flow`. The
        // request's hits were recorded as it left (`record_request_hits` and
        // the body producer), so a guest reset that drops the future while it
        // waits on the upstream loses none of them.
        if outcome != ForwardOutcome::Completed {
            self.audit_redactions(
                &flow.redaction_hits,
                flow.destination.as_deref(),
                flow.redaction_action.masks(),
            )
            .await;
        }
        if flow.substituted.is_empty() {
            return;
        }
        let (Some(recorder), Some(dest)) = (&self.recorder, flow.destination.as_deref()) else {
            return;
        };
        let path = self.forward_path(dest);
        if let Err(e) = emit_secret_forward_outcome(recorder, dest, outcome, path).await {
            tracing::warn!(error = %e, "secret.forward_outcome audit emit failed");
        }
    }

    /// `Proxy` when the configured upstream proxy would carry `destination`
    /// for either scheme. The scheme is not known here, so a host proxied for
    /// only one of them is reported as proxied: the label may over-report, and
    /// never lets a proxied leg read as direct. A destination the proxy's
    /// `NO_PROXY` list excepts is a bypass either way, so that label is exact.
    fn forward_path(&self, destination: &str) -> ForwardPath {
        self.forward_path_for(destination, None)
            .unwrap_or(ForwardPath::Direct)
    }

    /// How the forward leg would reach `host`, or `None` when the endpoint
    /// holds no upstream-proxy configuration at all — in which case a caller
    /// writing a flow entry records no label, so a chain written on an
    /// unproxied host keeps the bytes it had before the label existed.
    ///
    /// `tls` names the scheme the leg will speak; `None` (the scheme is not
    /// known where the entry is written) reports `Proxy` when either scheme
    /// would be proxied — it may over-report, never under-report.
    pub(crate) fn forward_path_for(&self, host: &str, tls: Option<bool>) -> Option<ForwardPath> {
        let proxy = self.proxy.as_ref()?;
        if proxy.no_proxy.bypasses(host) {
            return Some(ForwardPath::NoProxyBypass);
        }
        let proxied = match tls {
            Some(tls) => proxy.select(host, tls).is_some(),
            None => proxy.select(host, true).is_some() || proxy.select(host, false).is_some(),
        };
        Some(if proxied {
            ForwardPath::Proxy
        } else {
            ForwardPath::Direct
        })
    }

    pub(super) async fn audit_completed_flow(
        &self,
        flow: &PreparedFlow,
        reinject_proofs: &[mvm_core::policy::RewriteProofRecord],
    ) {
        self.audit_rewrite_proofs(
            "replace",
            &flow.replacement_proofs,
            flow.destination.as_deref(),
        )
        .await;
        self.audit_rewrite_proofs("reinject", reinject_proofs, flow.destination.as_deref())
            .await;
        self.audit_redactions(
            &flow.redaction_hits,
            flow.destination.as_deref(),
            flow.redaction_action.masks(),
        )
        .await;
    }

    /// Emit one `secret.redacted { destination, categories }` entry when the
    /// egress redactor masked anything (claim 13 — category names + destination,
    /// never the bytes). Best-effort; no-op without a recorder or a destination.
    pub(super) async fn audit_redactions(
        &self,
        hits: &RedactionHits,
        destination: Option<&str>,
        masked: bool,
    ) {
        if hits.is_empty() {
            return;
        }
        let (Some(recorder), Some(dest)) = (&self.recorder, destination) else {
            return;
        };
        let categories = redaction_categories(hits);
        if let Err(e) = emit_secret_redacted(recorder, dest, &categories.join(","), masked).await {
            tracing::warn!(error = %e, "secret.redacted audit emit failed");
        }
    }

    /// Record each credential handoff before forwarding; a failed write refuses it.
    async fn audit_substitutions(
        &self,
        substituted: &[SubstitutedSecret],
        destination: Option<&str>,
    ) -> Result<(), crate::supervisor::audit::audit_recorder::RecorderError> {
        let (Some(recorder), Some(dest)) = (&self.recorder, destination) else {
            return Ok(());
        };
        for substituted_secret in substituted {
            emit_secret_substituted(
                recorder,
                &substituted_secret.name,
                dest,
                substituted_secret.auth_type,
            )
            .await?;
        }
        Ok(())
    }

    async fn audit_rewrite_proofs(
        &self,
        phase: &str,
        proofs: &[mvm_core::policy::RewriteProofRecord],
        destination: Option<&str>,
    ) {
        let (Some(recorder), Some(dest)) = (&self.recorder, destination) else {
            return;
        };
        for proof in proofs {
            if let Err(e) = emit_rewrite_proof(recorder, dest, phase, proof).await {
                tracing::warn!(error = %e, "secret.rewrite_proof audit emit failed");
            }
        }
    }

    /// Record one route decision: `host.route.decided` with the route, the
    /// rule that decided (or `otherwise` / `ambiguous_path`), the outcome, the
    /// destination, a fixed-set method label, and — for a refusal — its fixed
    /// reason. No path, header or body byte is recorded.
    pub(super) async fn audit_route_decision(
        &self,
        decision: &mvm_contract::policy::routes::RouteDecision,
        destination: &str,
        method: &'static str,
        refused: Option<&'static str>,
    ) -> Result<(), crate::supervisor::audit::audit_recorder::RecorderError> {
        let recorder = self.recorder.as_ref().ok_or(
            crate::supervisor::audit::audit_recorder::RecorderError::Signer(
                crate::supervisor::audit::signer::AuditError::NotWired,
            ),
        )?;
        let mut labels = vec![
            ("route".to_string(), decision.route_id.clone()),
            ("rule".to_string(), decision.decided_by.label()),
            ("outcome".to_string(), decision.outcome.label().to_string()),
            ("destination".to_string(), destination.to_string()),
            ("method".to_string(), method.to_string()),
            (
                "verdict".to_string(),
                if refused.is_some() {
                    "refused"
                } else {
                    "forwarded"
                }
                .to_string(),
            ),
        ];
        if let Some(reason) = refused {
            labels.push(("reason".to_string(), reason.to_string()));
        }
        recorder
            .record_unbound(
                crate::supervisor::audit::audit_recorder::EventCategory::Host,
                "host.route.decided",
                labels,
            )
            .await
    }

    /// Emit one `secret.reflection_scrubbed` per binding whose value a
    /// response carried back. Metadata only: the name and how many times,
    /// never the value. Best-effort, like every entry on this path.
    pub(super) async fn audit_reflection_scrubbed(
        &self,
        counts: &super::reflection::ScrubCounts,
        destination: Option<&str>,
    ) {
        let (Some(recorder), Some(dest)) = (&self.recorder, destination) else {
            return;
        };
        for (name, count) in counts {
            if let Err(e) = emit_secret_reflection_scrubbed(recorder, name, dest, *count).await {
                tracing::warn!(error = %e, "secret.reflection_scrubbed audit emit failed");
            }
        }
    }

    /// Emit one `secret.placeholder_dropped { destination }` when the endpoint
    /// refuses a placeholder-bearing request bound for a destination the secret
    /// isn't allowed to reach (claim 12 — metadata only, never the value or the
    /// secret name). Best-effort; no-op without a recorder or a destination.
    pub(super) async fn audit_placeholder_dropped(&self, destination: Option<&str>) {
        let (Some(recorder), Some(dest)) = (&self.recorder, destination) else {
            return;
        };
        if let Err(e) = emit_secret_placeholder_dropped(recorder, dest).await {
            tracing::warn!(error = %e, "secret.placeholder_dropped audit emit failed");
        }
    }

    /// Emit one audit entry when a request to a redaction-opted-in destination
    /// is refused fail-closed (compressed or over-cap body we can't scan in
    /// cleartext). Metadata only — the reason + destination, never the body.
    pub(super) async fn audit_fail_closed(&self, destination: Option<&str>, reason: &str) {
        // A refused request sent nothing, so nothing left unmasked.
        self.audit_stream_fail_closed(destination, reason, true)
            .await;
    }

    /// The fail-closed entry for a stream that may already have sent bytes:
    /// `masked` is false when an audit-only destination received some.
    pub(super) async fn audit_stream_fail_closed(
        &self,
        destination: Option<&str>,
        reason: &str,
        masked: bool,
    ) {
        let (Some(recorder), Some(dest)) = (&self.recorder, destination) else {
            return;
        };
        if let Err(e) = emit_secret_redacted(recorder, dest, reason, masked).await {
            tracing::warn!(error = %e, "fail-closed audit emit failed");
        }
    }
}

#[cfg(test)]
mod redaction_category_tests {
    use super::redaction_categories;
    use crate::supervisor::inspection::redactor::RedactionHits;

    #[test]
    fn only_a_masking_action_records_masked() {
        use mvm_core::policy::{PiiPolicy, RedactionAction};
        assert!(RedactionAction::default().masks());
        assert!(!RedactionAction::audit_only().masks());
        let detect_only_pii = RedactionAction {
            pii: PiiPolicy {
                mode: Some("detect".into()),
                categories: Vec::new(),
            },
            ..Default::default()
        };
        assert!(!detect_only_pii.masks());
    }

    /// A counted channel that did not fire must not be named.
    ///
    /// `detector_failures` is a `> 0` guard.
    /// Against `>= 0` every entry would name every channel, and a
    /// `secret.redacted` line that always says the same thing carries no
    /// information about the request that produced it.
    #[test]
    fn a_zero_count_names_no_category() {
        let hits = RedactionHits {
            secrets: vec!["aws_key"],
            ..Default::default()
        };
        assert_eq!(redaction_categories(&hits), vec!["aws_key".to_string()]);
    }

    #[test]
    fn a_detector_failure_is_named_only_when_it_fired() {
        let mut hits = RedactionHits::default();
        assert!(!redaction_categories(&hits).contains(&"detector_failure".to_string()));
        hits.detector_failures = 1;
        assert!(redaction_categories(&hits).contains(&"detector_failure".to_string()));
    }

    /// Sorted and de-duplicated, so the joined label is stable for a reader
    /// diffing two entries rather than dependent on detector order.
    #[test]
    fn categories_are_sorted_and_deduplicated() {
        let hits = RedactionHits {
            secrets: vec!["zeta", "alpha", "alpha"],
            pii: vec!["email"],
            detector_failures: 0,
        };
        assert_eq!(
            redaction_categories(&hits),
            vec!["alpha".to_string(), "email".to_string(), "zeta".to_string()]
        );
    }
}

#[cfg(test)]
mod forward_path_tests {
    use crate::supervisor::audit::secret_audit::ForwardPath;
    use crate::supervisor::endpoint::network_endpoint_proxy::SubstitutionService;
    use crate::supervisor::endpoint::network_endpoint_proxy::test_support::service_with;
    use std::sync::Arc;

    fn service_with_proxy(proxy: Option<mvm_http::ProxyConfig>) -> SubstitutionService {
        let (service, _placeholder, _forwarder, _dir) =
            service_with("secret-value", &["api.example.com"]);
        Arc::try_unwrap(service)
            .ok()
            .expect("single service owner")
            .with_proxy_config(proxy)
    }

    /// With no proxy configured the decision is `None`, and a caller writing a
    /// flow entry records no label — the entry keeps the bytes it had before
    /// the label existed.
    #[test]
    fn no_proxy_configured_decides_nothing() {
        let service = service_with_proxy(None);
        assert_eq!(
            service.forward_path_for("api.example.com", Some(true)),
            None
        );
        assert_eq!(
            service.forward_path_for("api.example.com", Some(false)),
            None
        );
        assert_eq!(service.forward_path_for("api.example.com", None), None);
    }

    #[test]
    fn a_proxied_destination_reports_proxy_for_either_scheme() {
        let service = service_with_proxy(Some(mvm_http::ProxyConfig::all(
            mvm_http::Proxy::parse("http://proxy.corp:3128").unwrap(),
        )));
        for tls in [Some(true), Some(false), None] {
            assert_eq!(
                service.forward_path_for("api.example.com", tls),
                Some(ForwardPath::Proxy),
                "{tls:?}"
            );
        }
    }

    #[test]
    fn a_no_proxy_bypass_reports_the_bypass_for_either_scheme() {
        let service = service_with_proxy(Some(
            mvm_http::ProxyConfig::all(mvm_http::Proxy::parse("http://proxy.corp:3128").unwrap())
                .with_no_proxy(mvm_http::NoProxy::parse("internal.example")),
        ));
        for tls in [Some(true), Some(false), None] {
            assert_eq!(
                service.forward_path_for("internal.example", tls),
                Some(ForwardPath::NoProxyBypass),
                "{tls:?}"
            );
        }
        // The bypass names its own host only; everything else still proxies.
        assert_eq!(
            service.forward_path_for("api.example.com", Some(true)),
            Some(ForwardPath::Proxy)
        );
    }

    /// With the scheme known, a destination the proxy does not cover reports
    /// `Direct`. With the scheme unknown, the same host reports `Proxy`: the
    /// read may over-report, and never lets a proxied leg read as direct.
    #[test]
    fn a_scheme_the_proxy_does_not_cover_is_direct_only_when_the_scheme_is_known() {
        let service = service_with_proxy(Some(mvm_http::ProxyConfig {
            https: None,
            http: Some(mvm_http::Proxy::parse("http://plain.corp:8080").unwrap()),
            no_proxy: mvm_http::NoProxy::default(),
        }));
        assert_eq!(
            service.forward_path_for("api.example.com", Some(true)),
            Some(ForwardPath::Direct)
        );
        assert_eq!(
            service.forward_path_for("api.example.com", Some(false)),
            Some(ForwardPath::Proxy)
        );
        assert_eq!(
            service.forward_path_for("api.example.com", None),
            Some(ForwardPath::Proxy)
        );
    }
}

#[cfg(test)]
mod server_tests {
    struct FailedCredentialAudit(Mutex<mvm_core::audit_sink::AuditHealth>);

    impl mvm_core::audit_sink::AuditSink for FailedCredentialAudit {
        fn record(
            &self,
            event: &str,
            _: std::collections::BTreeMap<String, String>,
        ) -> std::io::Result<()> {
            let mut health = self.0.lock().unwrap();
            if event == "secret.substituted" {
                health.record_failure();
                return Err(std::io::Error::other("injected credential audit failure"));
            }
            health.record_success();
            Ok(())
        }

        fn suppress_denial(&self) {
            self.0.lock().unwrap().suppress_denial();
        }

        fn flush_health(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_failed_credential_handoff_preserves_the_shared_failure_streak() {
        use crate::supervisor::audit::audit_recorder::Recorder;
        use crate::supervisor::audit::signer::NoopAuditSigner;
        use crate::supervisor::endpoint::network_endpoint_proxy::test_support::service_with;
        use mvm_core::audit_sink::{AuditHealth, AuditSink};
        use mvm_core::plan::TenantId;

        let (service, placeholder, forwarder, _directory) =
            service_with("test-value", &["api.example.com"]);
        let recorder = Recorder::new(Arc::new(NoopAuditSigner), TenantId("local".into()));
        let service = Arc::try_unwrap(service)
            .ok()
            .unwrap()
            .with_recorder(recorder.clone());
        let health = Arc::new(FailedCredentialAudit(Mutex::new(AuditHealth::default())));
        let sink: Arc<dyn AuditSink> = health.clone();
        // Bind after assembly, as startup does, so the service's clone must share it.
        recorder.bind_audit_sink(&sink).unwrap();
        for _ in 0..3 {
            let response = service
                .process(WireRequest {
                    method: "GET".into(),
                    url: "https://api.example.com/".into(),
                    headers: vec![("authorization".into(), format!("Bearer {placeholder}"))],
                    body_b64: String::new(),
                })
                .await;
            assert!(matches!(response, WireResponse::Refused { .. }));
        }
        assert!(forwarder.seen.lock().unwrap().is_none());
        let health = health.0.lock().unwrap();
        assert_eq!(health.consecutive_write_failures, 3);
        assert!(health.host_record_incomplete());
    }

    #[tokio::test]
    async fn a_failed_handoff_never_reaches_any_forward_variant() {
        use crate::supervisor::audit::audit_recorder::Recorder;
        use crate::supervisor::audit::signer::NoopAuditSigner;
        use crate::supervisor::endpoint::network_endpoint_proxy::test_support::service_with;
        use mvm_core::plan::TenantId;
        use mvm_core::substitution_wire::HttpFlowHead;

        for credentialed in [false, true] {
            for variant in 0..3 {
                let (service, placeholder, forwarder, _directory) =
                    service_with("test-value", &["api.example.com"]);
                let service = Arc::new(Arc::try_unwrap(service).ok().unwrap().with_recorder(
                    Recorder::new(Arc::new(NoopAuditSigner), TenantId("local".into())),
                ));
                let headers = if credentialed {
                    vec![("authorization".into(), format!("Bearer {placeholder}"))]
                } else {
                    Vec::new()
                };
                let request = WireRequest {
                    method: "GET".into(),
                    url: "https://api.example.com/".into(),
                    headers,
                    body_b64: String::new(),
                };
                let refusal = match variant {
                    0 => service.process(request).await,
                    1 => service
                        .process_stream(request)
                        .await
                        .err()
                        .expect("stream refused"),
                    _ => {
                        let (sender, body) = tokio::sync::mpsc::channel(1);
                        let refusal = service
                            .process_body_stream(
                                HttpFlowHead {
                                    method: request.method,
                                    url: request.url,
                                    headers: request.headers,
                                    body_len: 1,
                                },
                                body,
                            )
                            .await
                            .err()
                            .expect("body stream refused");
                        assert!(
                            sender.send(zeroize::Zeroizing::new(vec![1])).await.is_err(),
                            "no body producer may remain after failed admission"
                        );
                        refusal
                    }
                };
                assert!(
                    matches!(refusal, WireResponse::Refused { message } if message.contains("audit"))
                );
                assert!(
                    forwarder.seen.lock().unwrap().is_none(),
                    "variant {variant} forwarded despite a failed handoff record"
                );
            }
        }
    }

    use crate::framing::{read_json_frame, write_json_frame};
    use crate::keyholder::{LocalResolver, SecretResolver, SubstitutionRegistry};
    use crate::supervisor::endpoint::network_endpoint_proxy::test_support::{
        MockForwarder, bearer_ref, gate_admitting,
    };
    use crate::supervisor::endpoint::network_endpoint_proxy::{
        MAX_FRAME_BYTES, SubstitutionService,
    };
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;
    use mvm_core::crypto::secret_store::{FileSecretStore, SecretStore};
    use mvm_core::substitution_wire::{WireRequest, WireResponse};
    use secrecy::SecretBox;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;
    use tokio::net::{UnixListener, UnixStream};

    fn with_isolated_runtime(run: impl AsyncFnOnce(&tempfile::TempDir)) {
        let _env = mvm_core::util::test_env::TestEnv::new();
        let dir = tempdir().unwrap();
        // Runtime shutdown destroys remaining tasks before their directory and home.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(run(&dir));
    }

    #[test]
    fn unwinding_stops_tasks_before_restoring_the_fixture_home() {
        struct TaskDrop {
            home: std::path::PathBuf,
            dir: std::path::PathBuf,
            observed: Arc<Mutex<Option<bool>>>,
        }
        impl Drop for TaskDrop {
            fn drop(&mut self) {
                *self.observed.lock().unwrap() = Some(
                    self.home.is_dir()
                        && self.dir.is_dir()
                        && std::env::var_os("MVM_HOME").as_deref() == Some(self.home.as_os_str()),
                );
            }
        }

        mvm_core::util::test_env::isolated_env_probe(|| {
            let previous_home = std::env::var_os("MVM_HOME");
            let observed = Arc::new(Mutex::new(None));
            let result = std::panic::catch_unwind(|| {
                with_isolated_runtime(async |dir| {
                    let probe = TaskDrop {
                        home: mvm_core::config::mvm_home().into(),
                        dir: dir.path().to_path_buf(),
                        observed: Arc::clone(&observed),
                    };
                    let (started, ready) = tokio::sync::oneshot::channel();
                    tokio::spawn(async move {
                        let _probe = probe;
                        started.send(()).unwrap();
                        std::future::pending::<()>().await;
                    });
                    ready.await.unwrap();
                    panic!("exercise fixture teardown");
                });
            });
            assert!(result.is_err());
            assert_eq!(*observed.lock().unwrap(), Some(true));
            assert_eq!(Arc::strong_count(&observed), 1, "task was destroyed");
            assert_eq!(std::env::var_os("MVM_HOME"), previous_home);
        });
    }

    struct RecordedService {
        service: Arc<SubstitutionService>,
        ph: String,
        chain: std::path::PathBuf,
        _dir: tempfile::TempDir,
        // Drop the service's recorder before releasing the fixture home.
        _env: mvm_core::util::test_env::TestEnv,
    }

    /// A service with a chain-signed recorder, under `gate`, and the path of
    /// the chain it writes. Its one secret is bound to `api.openai.com`.
    fn recorded_service(gate: Arc<mvm_runtime::vmm::egress_gate::EgressGate>) -> RecordedService {
        let forwarder = Arc::new(MockForwarder {
            seen: Mutex::new(None),
        });
        recorded_service_with(gate, forwarder)
    }

    /// [`recorded_service`] over a caller-chosen forward leg.
    fn recorded_service_with(
        gate: Arc<mvm_runtime::vmm::egress_gate::EgressGate>,
        forwarder: Arc<dyn crate::supervisor::endpoint::network_endpoint_proxy::Forwarder>,
    ) -> RecordedService {
        use crate::supervisor::audit::audit_file::FileAuditSigner;
        use crate::supervisor::audit::audit_recorder::Recorder;
        use ed25519_dalek::SigningKey;
        use mvm_core::plan::TenantId;

        let env = mvm_core::util::test_env::TestEnv::new();
        let dir = tempdir().unwrap();
        let store = FileSecretStore::with_dir(dir.path().join("secrets"));
        store
            .put(
                "local",
                "openai",
                &SecretBox::new(Box::new("sk-live-zzz".to_string())),
            )
            .unwrap();
        let resolver: Arc<dyn SecretResolver> =
            Arc::new(LocalResolver::new("local", Arc::new(store)));
        let mut reg = SubstitutionRegistry::new();
        let ph = reg
            .mint(bearer_ref("openai", &["api.openai.com"]))
            .as_str()
            .to_string();
        let chain = dir.path().join("audit.jsonl");
        let signer =
            FileAuditSigner::open_file(SigningKey::from_bytes(&[9u8; 32]), &chain).unwrap();
        let recorder = Recorder::new(Arc::new(signer), TenantId("local".into()));
        let service = Arc::new(
            SubstitutionService::new(Arc::new(reg), resolver, forwarder, gate)
                .with_recorder(recorder),
        );
        RecordedService {
            service,
            ph,
            chain,
            _dir: dir,
            _env: env,
        }
    }

    /// Answers with a response head and then fails partway through the body,
    /// which is an upstream that reset after it had started replying.
    struct MidBodyFailure;

    #[async_trait::async_trait]
    impl crate::supervisor::endpoint::network_endpoint_proxy::Forwarder for MidBodyFailure {
        async fn forward(
            &self,
            _req: crate::supervisor::endpoint::network_endpoint_proxy::PreparedRequest,
        ) -> Result<
            crate::supervisor::endpoint::network_endpoint_proxy::ForwardResponse,
            crate::supervisor::endpoint::network_endpoint_proxy::ForwardError,
        > {
            Err(
                crate::supervisor::endpoint::network_endpoint_proxy::ForwardError::Failed(
                    "only the streaming leg is exercised".into(),
                ),
            )
        }

        async fn forward_stream(
            &self,
            _req: crate::supervisor::endpoint::network_endpoint_proxy::PreparedRequest,
        ) -> Result<
            crate::supervisor::endpoint::network_endpoint_proxy::ForwardStreamResponse,
            crate::supervisor::endpoint::network_endpoint_proxy::ForwardError,
        > {
            let (sender, receiver) = tokio::sync::mpsc::channel(2);
            sender.send(Ok(b"partial".to_vec())).await.unwrap();
            sender
                .send(Err(
                    crate::supervisor::endpoint::network_endpoint_proxy::ForwardError::Failed(
                        "connection reset".into(),
                    ),
                ))
                .await
                .unwrap();
            Ok(
                crate::supervisor::endpoint::network_endpoint_proxy::ForwardStreamResponse {
                    status: 200,
                    headers: Vec::new(),
                    body_len: None,
                    body: receiver,
                },
            )
        }
    }

    /// A response that fails partway leaves both facts on the chain: the
    /// credential was sent, and the response did not arrive whole.
    #[tokio::test]
    async fn a_response_that_fails_partway_is_recorded_after_the_substitution() {
        let fixture = recorded_service_with(
            gate_admitting(&[("api.openai.com", 443)]),
            Arc::new(MidBodyFailure),
        );
        let ph = &fixture.ph;

        let mut response = fixture
            .service
            .process_stream(WireRequest {
                method: "POST".into(),
                url: "https://api.openai.com/v1".into(),
                headers: vec![("authorization".into(), format!("Bearer {ph}"))],
                body_b64: String::new(),
            })
            .await
            .expect("the response head arrived");
        // The relay task records the outcome before it drops its sender, so
        // the channel closing means the entry is on disk.
        let mut failed = false;
        while let Some(chunk) = response.body.recv().await {
            failed |= chunk.is_err();
        }
        assert_eq!(Arc::strong_count(&fixture.service), 1, "relay has finished");
        assert!(failed, "the guest sees the failure");

        let logged = std::fs::read_to_string(&fixture.chain).unwrap();
        let substituted = logged.find("secret.substituted").expect("hand-off entry");
        let outcome = logged
            .find("secret.forward_outcome")
            .unwrap_or_else(|| panic!("no outcome entry: {logged}"));
        assert!(substituted < outcome, "{logged}");
        assert!(logged[outcome..].contains("response_failed"), "{logged}");
        assert!(!logged.contains("connection reset"), "{logged}");
        assert!(!logged.contains("sk-live-zzz"), "{logged}");
    }

    /// Drive one substituted request that fails mid-body and return the chain
    /// text from the `secret.forward_outcome` entry on.
    async fn forward_outcome_entry(proxy: Option<mvm_http::ProxyConfig>) -> String {
        let mut fixture = recorded_service_with(
            gate_admitting(&[("api.openai.com", 443)]),
            Arc::new(MidBodyFailure),
        );
        Arc::get_mut(&mut fixture.service)
            .expect("sole owner")
            .proxy = proxy.map(Arc::new);
        let ph = &fixture.ph;
        let mut response = fixture
            .service
            .process_stream(WireRequest {
                method: "POST".into(),
                url: "https://api.openai.com/v1".into(),
                headers: vec![("authorization".into(), format!("Bearer {ph}"))],
                body_b64: String::new(),
            })
            .await
            .expect("the response head arrived");
        while response.body.recv().await.is_some() {}
        assert_eq!(Arc::strong_count(&fixture.service), 1, "relay has finished");
        let logged = std::fs::read_to_string(&fixture.chain).unwrap();
        let at = logged
            .find("secret.forward_outcome")
            .expect("outcome entry");
        logged[at..].to_string()
    }

    #[tokio::test]
    async fn a_direct_forward_is_recorded_as_direct() {
        let entry = forward_outcome_entry(None).await;
        assert!(entry.contains("direct"), "{entry}");
        assert!(!entry.contains("proxy"), "{entry}");
    }

    #[tokio::test]
    async fn a_forward_through_the_upstream_proxy_is_recorded_as_proxied() {
        let proxy = mvm_http::ProxyConfig::from_lookup(|key| {
            (key == "HTTPS_PROXY").then(|| "http://proxy.corp:3128".to_string())
        })
        .expect("proxy environment parses")
        .expect("a proxy is configured");
        let entry = forward_outcome_entry(Some(proxy)).await;
        assert!(entry.contains("proxy"), "{entry}");
        assert!(!entry.contains("direct"), "{entry}");
    }

    #[tokio::test]
    async fn a_destination_in_no_proxy_is_recorded_as_a_bypass() {
        let proxy = mvm_http::ProxyConfig::from_lookup(|key| match key {
            "HTTPS_PROXY" => Some("http://proxy.corp:3128".to_string()),
            "NO_PROXY" => Some("openai.com".to_string()),
            _ => None,
        })
        .expect("proxy environment parses")
        .expect("a proxy is configured");
        let entry = forward_outcome_entry(Some(proxy)).await;
        assert!(entry.contains("no_proxy"), "{entry}");
        assert!(
            !entry.contains(r#""via":"direct""#),
            "a bypass must not read as an unproxied leg: {entry}"
        );
    }

    /// The outcome entry is written where the scheme is no longer known, so a
    /// host proxied for only one scheme is named proxied: the label may
    /// over-report, and never lets a proxied leg read as direct.
    #[tokio::test]
    async fn a_host_proxied_for_one_scheme_is_recorded_as_proxied() {
        let proxy = mvm_http::ProxyConfig {
            https: None,
            http: Some(mvm_http::Proxy::parse("http://plain.corp:8080").unwrap()),
            no_proxy: mvm_http::NoProxy::default(),
        };
        let entry = forward_outcome_entry(Some(proxy)).await;
        assert!(entry.contains(r#""via":"proxy""#), "{entry}");
    }

    /// A placeholder in the body is refused before anything is forwarded,
    /// and the refusal is recorded without the token.
    #[tokio::test]
    async fn a_placeholder_in_a_request_body_is_refused_and_recorded() {
        let forwarder = Arc::new(MockForwarder {
            seen: Mutex::new(None),
        });
        let fixture = recorded_service_with(
            gate_admitting(&[("api.openai.com", 443)]),
            Arc::clone(&forwarder) as _,
        );
        let ph = &fixture.ph;

        let resp = fixture
            .service
            .process(WireRequest {
                method: "POST".into(),
                url: "https://api.openai.com/v1".into(),
                headers: vec![("content-type".into(), "application/json".into())],
                body_b64: B64.encode(format!("{{\"api_key\":\"{ph}\"}}")),
            })
            .await;
        assert!(
            matches!(&resp, WireResponse::Refused { message } if message.contains("request body")),
            "{resp:?}"
        );
        assert!(
            forwarder.seen.lock().unwrap().is_none(),
            "nothing forwarded"
        );

        let logged = std::fs::read_to_string(&fixture.chain).unwrap();
        assert!(logged.contains("secret.flow_refused"), "{logged}");
        assert!(logged.contains("placeholder_in_body"), "{logged}");
        assert!(!logged.contains(ph), "the token is not recorded: {logged}");
        assert!(!logged.contains("secret.substituted"), "{logged}");
    }

    /// The same for a placeholder in the URL, a query parameter being the
    /// usual place a client puts an API key when it is not in a header.
    #[tokio::test]
    async fn a_placeholder_in_a_url_is_refused_and_recorded() {
        let forwarder = Arc::new(MockForwarder {
            seen: Mutex::new(None),
        });
        let fixture = recorded_service_with(
            gate_admitting(&[("api.openai.com", 443)]),
            Arc::clone(&forwarder) as _,
        );
        let ph = &fixture.ph;

        let resp = fixture
            .service
            .process(WireRequest {
                method: "GET".into(),
                url: format!("https://api.openai.com/v1/models?key={ph}"),
                headers: Vec::new(),
                body_b64: String::new(),
            })
            .await;
        assert!(matches!(resp, WireResponse::Refused { .. }), "{resp:?}");
        assert!(
            forwarder.seen.lock().unwrap().is_none(),
            "nothing forwarded"
        );

        let logged = std::fs::read_to_string(&fixture.chain).unwrap();
        assert!(logged.contains("placeholder_in_url"), "{logged}");
        assert!(!logged.contains(ph), "{logged}");
    }

    /// Records every body chunk the forward leg receives, which is what a
    /// production forwarder writes to the upstream socket.
    struct ChunkRecorder {
        received: Mutex<Vec<u8>>,
    }

    #[async_trait::async_trait]
    impl crate::supervisor::endpoint::network_endpoint_proxy::Forwarder for ChunkRecorder {
        async fn forward(
            &self,
            _req: crate::supervisor::endpoint::network_endpoint_proxy::PreparedRequest,
        ) -> Result<
            crate::supervisor::endpoint::network_endpoint_proxy::ForwardResponse,
            crate::supervisor::endpoint::network_endpoint_proxy::ForwardError,
        > {
            Ok(
                crate::supervisor::endpoint::network_endpoint_proxy::ForwardResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: Vec::new(),
                },
            )
        }

        async fn forward_body_stream(
            &self,
            _req: crate::supervisor::endpoint::network_endpoint_proxy::PreparedRequest,
            mut body: tokio::sync::mpsc::Receiver<Result<Vec<u8>, String>>,
        ) -> Result<
            crate::supervisor::endpoint::network_endpoint_proxy::ForwardStreamResponse,
            crate::supervisor::endpoint::network_endpoint_proxy::ForwardError,
        > {
            while let Some(next) = body.recv().await {
                match next {
                    Ok(chunk) => self.received.lock().unwrap().extend_from_slice(&chunk),
                    Err(message) => {
                        return Err(
                            crate::supervisor::endpoint::network_endpoint_proxy::ForwardError::Failed(
                                message,
                            ),
                        );
                    }
                }
            }
            Err(
                crate::supervisor::endpoint::network_endpoint_proxy::ForwardError::Failed(
                    "a refused body must not complete".into(),
                ),
            )
        }
    }

    /// On the streamed path the body goes out as it arrives, so the check runs
    /// per chunk. A placeholder split across two chunks is refused, and no
    /// byte of it reaches the forward leg.
    #[tokio::test]
    async fn a_placeholder_split_across_streamed_chunks_is_never_sent() {
        let forwarder = Arc::new(ChunkRecorder {
            received: Mutex::new(Vec::new()),
        });
        let fixture = recorded_service_with(
            gate_admitting(&[("api.openai.com", 443)]),
            Arc::clone(&forwarder) as _,
        );
        let ph = &fixture.ph;

        let body = format!("{{\"text\":\"{ph}\"}}").into_bytes();
        let cut = body.len() / 2;
        let (sender, receiver) = tokio::sync::mpsc::channel(4);
        sender
            .send(zeroize::Zeroizing::new(body[..cut].to_vec()))
            .await
            .unwrap();
        sender
            .send(zeroize::Zeroizing::new(body[cut..].to_vec()))
            .await
            .unwrap();
        drop(sender);

        let result = fixture
            .service
            .process_body_stream(
                mvm_core::substitution_wire::HttpFlowHead {
                    method: "POST".into(),
                    url: "https://api.openai.com/v1".into(),
                    headers: vec![("authorization".into(), format!("Bearer {ph}"))],
                    body_len: body.len() as u64,
                },
                receiver,
            )
            .await;
        assert!(result.is_err(), "the request is refused");

        let received = forwarder.received.lock().unwrap().clone();
        assert!(
            !String::from_utf8_lossy(&received).contains("mvm-secret-"),
            "no byte of the placeholder reached the forward leg"
        );
        let logged = std::fs::read_to_string(&fixture.chain).unwrap();
        assert!(logged.contains("placeholder_in_body"), "{logged}");
    }

    /// A request that carried no placeholder hands no credential over, so it
    /// records neither a substitution nor an outcome.
    #[tokio::test]
    async fn a_forward_without_a_substitution_records_no_outcome() {
        let fixture = recorded_service(gate_admitting(&[("api.openai.com", 443)]));

        let resp = fixture
            .service
            .process(WireRequest {
                method: "GET".into(),
                url: "https://api.openai.com/v1/models".into(),
                headers: Vec::new(),
                body_b64: String::new(),
            })
            .await;
        assert!(matches!(resp, WireResponse::Ok { .. }), "{resp:?}");

        let logged = std::fs::read_to_string(&fixture.chain).unwrap_or_default();
        assert!(!logged.contains("secret.substituted"), "{logged}");
        assert!(!logged.contains("secret.forward_outcome"), "{logged}");
    }

    /// A request to the metadata service or a private range is refused on the
    /// typed path too, and the chain records the class, not a generic denial.
    #[tokio::test]
    async fn a_restricted_address_refusal_records_its_class() {
        let fixture = recorded_service(std::sync::Arc::new(
            mvm_runtime::vmm::egress_gate::EgressGate::new(
                mvm_contract::policy::projection::CanonicalEgress::Unrestricted,
            ),
        ));
        let ph = &fixture.ph;
        for url in [
            "http://169.254.169.254/latest/meta-data/",
            "http://10.20.30.40/internal",
        ] {
            let resp = fixture
                .service
                .process(WireRequest {
                    method: "GET".into(),
                    url: url.into(),
                    headers: vec![("authorization".into(), format!("Bearer {ph}"))],
                    body_b64: String::new(),
                })
                .await;
            assert!(
                matches!(resp, WireResponse::Refused { .. }),
                "{url}: {resp:?}"
            );
        }
        let logged = std::fs::read_to_string(&fixture.chain).unwrap();
        assert!(logged.contains("cloud_metadata"), "{logged}");
        assert!(logged.contains("private_range"), "{logged}");
        assert!(
            !logged.contains("meta-data"),
            "no path in the chain: {logged}"
        );
    }

    /// A claim-10 refusal lands one chain-signed entry naming the refused
    /// `host:port` and a fixed reason. Nothing else the request carried does:
    /// not its path, not a header value, not its body. Without the entry a
    /// workload probing destinations it was never admitted to leaves a clean
    /// chain.
    #[tokio::test]
    async fn a_claim10_refusal_is_recorded_in_the_chain_signed_log() {
        let fixture = recorded_service(gate_admitting(&[("api.openai.com", 443)]));
        let ph = &fixture.ph;

        let resp = fixture
            .service
            .process(WireRequest {
                method: "POST".into(),
                url: "http://93.184.216.34/probe-path-marker?q=query-marker".into(),
                headers: vec![
                    ("authorization".into(), format!("Bearer {ph}")),
                    ("x-note".into(), "header-marker".into()),
                ],
                body_b64: B64.encode(b"body-marker"),
            })
            .await;
        assert!(
            matches!(&resp, WireResponse::Refused { message } if message.contains("claim-10")),
            "{resp:?}"
        );

        let logged = std::fs::read_to_string(&fixture.chain).unwrap();
        assert!(logged.contains("secret.flow_refused"), "{logged}");
        assert!(logged.contains("policy_denied"), "{logged}");
        assert!(logged.contains("93.184.216.34:80"), "{logged}");
        for marker in [
            "probe-path-marker",
            "query-marker",
            "header-marker",
            "body-marker",
            ph.as_str(),
            "sk-live-zzz",
        ] {
            assert!(
                !logged.contains(marker),
                "request content `{marker}` reached the chain: {logged}"
            );
        }
    }

    #[tokio::test]
    async fn a_denied_destination_stays_denied_with_proxy_and_no_proxy_configured() {
        for no_proxy in ["", "*", "api.openai.com"] {
            let forwarder = Arc::new(MockForwarder {
                seen: Mutex::new(None),
            });
            let mut fixture =
                recorded_service_with(gate_admitting(&[("other.example", 443)]), forwarder.clone());
            let proxy = mvm_http::ProxyConfig::from_lookup(|key| match key {
                "https_proxy" => Some("http://proxy.corp:3128".into()),
                "no_proxy" => Some(no_proxy.into()),
                _ => None,
            })
            .unwrap()
            .unwrap();
            Arc::get_mut(&mut fixture.service)
                .expect("sole owner")
                .proxy = Some(Arc::new(proxy));
            let ph = &fixture.ph;
            let response = fixture
                .service
                .process(WireRequest {
                    method: "GET".into(),
                    url: "https://api.openai.com/v1/models".into(),
                    headers: vec![("authorization".into(), format!("Bearer {ph}"))],
                    body_b64: String::new(),
                })
                .await;
            assert!(
                matches!(&response, WireResponse::Refused { message } if message.contains("claim-10")),
                "{response:?}"
            );
            assert!(forwarder.seen.lock().unwrap().is_none());
            let logged = std::fs::read_to_string(&fixture.chain).unwrap();
            assert!(logged.contains("policy_denied"));
            assert!(!logged.contains("secret.forward_outcome"));
            let key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]).verifying_key();
            crate::supervisor::audit::audit_file::verify_audit_chain(&fixture.chain, &key).unwrap();
        }
    }

    /// A URL naming no `host:port` is refused as malformed, and recorded as
    /// such rather than silently.
    #[tokio::test]
    async fn a_malformed_destination_refusal_is_recorded_in_the_chain_signed_log() {
        let fixture = recorded_service(gate_admitting(&[("api.openai.com", 443)]));

        let resp = fixture
            .service
            .process(WireRequest {
                method: "GET".into(),
                url: "not a url".into(),
                headers: Vec::new(),
                body_b64: String::new(),
            })
            .await;
        assert!(matches!(resp, WireResponse::Refused { .. }), "{resp:?}");

        let logged = std::fs::read_to_string(&fixture.chain).unwrap();
        assert!(logged.contains("secret.flow_refused"), "{logged}");
        assert!(logged.contains("malformed"), "{logged}");
        assert!(logged.contains("unparseable"), "{logged}");
    }

    /// The peer refusal is recorded too, under its own reason, so it cannot be
    /// read as a policy denial.
    #[tokio::test]
    async fn a_peer_refusal_is_recorded_in_the_chain_signed_log() {
        let fixture = recorded_service(gate_admitting(&[("api.openai.com", 443)]));

        let resp = fixture
            .service
            .process(WireRequest {
                method: "GET".into(),
                url: "http://db.mvm.peer:5432/".into(),
                headers: Vec::new(),
                body_b64: String::new(),
            })
            .await;
        assert!(matches!(resp, WireResponse::Refused { .. }), "{resp:?}");

        let logged = std::fs::read_to_string(&fixture.chain).unwrap();
        assert!(logged.contains("secret.flow_refused"), "{logged}");
        assert!(logged.contains("peer_destination"), "{logged}");
        assert!(logged.contains("db.mvm.peer"), "{logged}");
        assert!(!logged.contains("policy_denied"), "{logged}");
    }

    /// An admitted request writes no refusal.
    #[tokio::test]
    async fn an_admitted_request_records_no_refusal() {
        let fixture = recorded_service(gate_admitting(&[("api.openai.com", 443)]));
        let ph = &fixture.ph;

        let resp = fixture
            .service
            .process(WireRequest {
                method: "POST".into(),
                url: "https://api.openai.com/v1".into(),
                headers: vec![("authorization".into(), format!("Bearer {ph}"))],
                body_b64: String::new(),
            })
            .await;
        assert!(matches!(resp, WireResponse::Ok { .. }), "{resp:?}");

        let logged = std::fs::read_to_string(&fixture.chain).unwrap_or_default();
        assert!(!logged.contains("secret.flow_refused"), "{logged}");
    }

    /// A fail-closed refusal (compressed/over-cap body to a redaction-opted-in
    /// destination) is observable: it lands one metadata-only audit entry naming
    /// the destination, and never the body bytes.
    #[test]
    fn fail_closed_refusal_is_audited() {
        with_isolated_runtime(fail_closed_refusal_case);
    }

    async fn fail_closed_refusal_case(dir: &tempfile::TempDir) {
        use crate::supervisor::audit::audit_file::FileAuditSigner;
        use crate::supervisor::audit::audit_recorder::Recorder;
        use ed25519_dalek::SigningKey;
        use mvm_core::plan::TenantId;
        use mvm_core::policy::{RedactionAction, RedactionPolicy, RedactionProfile};

        let store = FileSecretStore::with_dir(dir.path().join("secrets"));
        store
            .put(
                "local",
                "openai",
                &SecretBox::new(Box::new("sk-live-zzz".to_string())),
            )
            .unwrap();
        let resolver: Arc<dyn SecretResolver> =
            Arc::new(LocalResolver::new("local", Arc::new(store)));
        let mut reg = SubstitutionRegistry::new();
        let ph = reg
            .mint(bearer_ref("openai", &["api.openai.com"]))
            .as_str()
            .to_string();
        let forwarder = Arc::new(MockForwarder {
            seen: Mutex::new(None),
        });

        let policy = RedactionPolicy {
            default: RedactionAction::default(),
            profiles: vec![RedactionProfile {
                host: "api.openai.com".into(),
                action: RedactionAction::default(),
            }],
        };

        let chain = dir.path().join("audit.jsonl");
        let signer =
            FileAuditSigner::open_file(SigningKey::from_bytes(&[9u8; 32]), &chain).unwrap();
        let recorder = Recorder::new(Arc::new(signer), TenantId("local".into()));

        let service = Arc::new(
            SubstitutionService::new(
                Arc::new(reg),
                resolver,
                Arc::clone(&forwarder) as _,
                gate_admitting(&[("api.openai.com", 443)]),
            )
            .with_redaction_policy(policy)
            .with_recorder(recorder),
        );
        let sock = dir.path().join("subst.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(Arc::clone(&service).serve(listener));

        let mut client = UnixStream::connect(&sock).await.unwrap();
        // A magic body string we can grep for: it must never reach the chain.
        let secret_body = b"SUPERSECRETBODY compressed bytes";
        let wire = WireRequest {
            method: "POST".into(),
            url: "https://api.openai.com/v1".into(),
            headers: vec![
                ("content-encoding".into(), "gzip".into()),
                ("authorization".into(), format!("Bearer {ph}")),
            ],
            body_b64: B64.encode(secret_body),
        };
        write_json_frame(&mut client, &wire).await.unwrap();
        let resp: WireResponse = read_json_frame(&mut client, MAX_FRAME_BYTES).await.unwrap();
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        assert_eq!(
            Arc::strong_count(&service),
            1,
            "connection task has finished"
        );
        assert!(
            matches!(&resp, WireResponse::Refused { message } if message.contains("fail-closed")),
            "compressed body must fail closed: {resp:?}"
        );
        // The unscannable request never reached the forward leg.
        assert!(forwarder.seen.lock().unwrap().is_none());

        let logged = std::fs::read_to_string(&chain).unwrap();
        assert!(
            logged.contains("api.openai.com"),
            "fail-closed refusal must be audited with the destination: {logged}"
        );
        assert!(
            logged.contains("fail_closed"),
            "fail-closed refusal must record a fail-closed marker: {logged}"
        );
        // The body bytes never reach the audit chain.
        assert!(
            !logged.contains("SUPERSECRETBODY"),
            "audit chain must not carry the body bytes: {logged}"
        );
    }

    #[test]
    fn emits_secret_substituted_audit_on_success() {
        with_isolated_runtime(secret_substituted_case);
    }

    async fn secret_substituted_case(dir: &tempfile::TempDir) {
        use crate::supervisor::audit::audit_file::FileAuditSigner;
        use crate::supervisor::audit::audit_recorder::Recorder;
        use ed25519_dalek::SigningKey;
        use mvm_core::plan::TenantId;

        let store = FileSecretStore::with_dir(dir.path().join("secrets"));
        store
            .put(
                "local",
                "openai",
                &SecretBox::new(Box::new("sk-live-zzz".to_string())),
            )
            .unwrap();
        let resolver: Arc<dyn SecretResolver> =
            Arc::new(LocalResolver::new("local", Arc::new(store)));
        let mut reg = SubstitutionRegistry::new();
        let ph = reg
            .mint(bearer_ref("openai", &["api.openai.com"]))
            .as_str()
            .to_string();
        let forwarder = Arc::new(MockForwarder {
            seen: Mutex::new(None),
        });

        let chain = dir.path().join("audit.jsonl");
        let signer =
            FileAuditSigner::open_file(SigningKey::from_bytes(&[9u8; 32]), &chain).unwrap();
        let recorder = Recorder::new(Arc::new(signer), TenantId("local".into()));

        let service = Arc::new(
            SubstitutionService::new(
                Arc::new(reg),
                resolver,
                forwarder,
                gate_admitting(&[("api.openai.com", 443)]),
            )
            .with_recorder(recorder),
        );
        let sock = dir.path().join("subst.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(Arc::clone(&service).serve(listener));

        let mut client = UnixStream::connect(&sock).await.unwrap();
        let wire = WireRequest {
            method: "POST".into(),
            url: "https://api.openai.com/v1".into(),
            headers: vec![("authorization".into(), format!("Bearer {ph}"))],
            body_b64: String::new(),
        };
        write_json_frame(&mut client, &wire).await.unwrap();
        // The audit emit completes before the Ok response is written, so the
        // chain entry is on disk by the time we read the reply.
        let _resp: WireResponse = read_json_frame(&mut client, MAX_FRAME_BYTES).await.unwrap();
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        assert_eq!(
            Arc::strong_count(&service),
            1,
            "connection task has finished"
        );

        let logged = std::fs::read_to_string(&chain).unwrap();
        assert!(logged.contains("secret.substituted"), "got: {logged}");
        assert!(logged.contains("openai"));
        assert!(logged.contains("api.openai.com"));
        // claim 13: the value never reaches the audit chain.
        assert!(
            !logged.contains("sk-live-zzz"),
            "audit chain must not carry the secret value: {logged}"
        );
    }

    #[test]
    fn emits_placeholder_dropped_audit_on_unbound_refusal() {
        with_isolated_runtime(placeholder_dropped_case);
    }

    async fn placeholder_dropped_case(dir: &tempfile::TempDir) {
        use crate::supervisor::audit::audit_file::FileAuditSigner;
        use crate::supervisor::audit::audit_recorder::Recorder;
        use ed25519_dalek::SigningKey;
        use mvm_core::plan::TenantId;

        let store = FileSecretStore::with_dir(dir.path().join("secrets"));
        store
            .put(
                "local",
                "openai",
                &SecretBox::new(Box::new("sk-live-zzz".to_string())),
            )
            .unwrap();
        let resolver: Arc<dyn SecretResolver> =
            Arc::new(LocalResolver::new("local", Arc::new(store)));
        let mut reg = SubstitutionRegistry::new();
        // Placeholder bound to api.openai.com only.
        let ph = reg
            .mint(bearer_ref("openai", &["api.openai.com"]))
            .as_str()
            .to_string();
        let forwarder = Arc::new(MockForwarder {
            seen: Mutex::new(None),
        });

        let chain = dir.path().join("audit.jsonl");
        let signer =
            FileAuditSigner::open_file(SigningKey::from_bytes(&[9u8; 32]), &chain).unwrap();
        let recorder = Recorder::new(Arc::new(signer), TenantId("local".into()));

        // The gate admits the unbound host, so only the binding can refuse it.
        let service = Arc::new(
            SubstitutionService::new(
                Arc::new(reg),
                resolver,
                Arc::clone(&forwarder) as _,
                gate_admitting(&[("api.openai.com", 443), ("evil.example.com", 443)]),
            )
            .with_recorder(recorder),
        );
        let sock = dir.path().join("subst.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(Arc::clone(&service).serve(listener));

        let mut client = UnixStream::connect(&sock).await.unwrap();
        // Bound placeholder, but pointed at an unbound destination (claim 12).
        let wire = WireRequest {
            method: "POST".into(),
            url: "https://evil.example.com/x".into(),
            headers: vec![("authorization".into(), format!("Bearer {ph}"))],
            body_b64: String::new(),
        };
        write_json_frame(&mut client, &wire).await.unwrap();
        let resp: WireResponse = read_json_frame(&mut client, MAX_FRAME_BYTES).await.unwrap();
        server.abort();
        assert!(server.await.unwrap_err().is_cancelled());
        assert_eq!(
            Arc::strong_count(&service),
            1,
            "connection task has finished"
        );
        assert!(
            matches!(&resp, WireResponse::Refused { message }
                if message.contains("not in the secret's allowed_hosts")),
            "expected the binding refusal, got {resp:?}"
        );
        // claim 12: the unbound destination never reached the forward leg.
        assert!(forwarder.seen.lock().unwrap().is_none());

        let logged = std::fs::read_to_string(&chain).unwrap();
        assert!(
            logged.contains("secret.placeholder_dropped"),
            "got: {logged}"
        );
        assert!(logged.contains("evil.example.com"), "got: {logged}");
        // claim 13: neither the value nor the secret name leaks into the chain.
        assert!(
            !logged.contains("sk-live-zzz"),
            "audit chain must not carry the secret value: {logged}"
        );
    }
}

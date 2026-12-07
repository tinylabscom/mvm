//! Resident per-tenant host-agent daemon.
//!
//! One daemon per tenant, not one process per VM. VMs register with it over
//! the host-signed control plane ([`mvm_core::protocol::broker_control`]); on each `RegisterVm` it
//! binds that VM's `BROKER_PORT` socket and serves host-services on it, and on
//! `DeregisterVm` it unbinds and drops the VM. A tenant's many microVMs are
//! *registrations* in the `vm_id` map, not processes — `O(active tenants)`
//! daemons, not `O(VMs)`.
//!
//! Identity is **server-derived**: each VM's socket has its own serve task with
//! its own `Registry` (its `host.audit.v1` handler points at *its own*
//! audit-signer / chain). The `vm_id` a dispatched call is attributed to comes
//! from *which socket accepted it* — established at `RegisterVm` time — never
//! from a field in the guest frame. So one guest cannot reach another VM's
//! bindings or write another VM's chain, even though they share this daemon.
//!
//! The daemon holds **no keys** (the moat): it parses untrusted guest frames
//! but only forwards audit entries to the per-VM audit-signer that holds the
//! signing key. This slice is the daemon + its register/deregister core; the
//! `mvm-backend` `ensure_daemon`/`register_vm` seam that replaces the per-VM
//! `spawn_broker` fork is the next slice.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use ed25519_dalek::VerifyingKey;
use mvm_core::protocol::audit_signer::{
    RegisteredUnit, SignerHelperAppendEntry, SignerHelperDeregisterVm, SignerHelperRegisterVm,
    SignerHelperRequest, SignerHelperResponse,
};
use mvm_core::protocol::broker_control;
use mvm_core::protocol::broker_control::{
    ControlRequest, ControlResponse, RegisterVm, SignedControl,
};
use tokio::net::UnixListener;
use tokio::sync::Mutex;
use tracing::warn;

use crate::audit_signer::helper_client::SignerHelperClient;

use super::audit_client::AuditClient;
use super::epoch::BrokerEpochGate;
use super::handlers::host_audit_v1::HostAuditV1Handler;
use super::handlers::register_bound_handlers;
use super::registry::{ChainCapabilityAudit, Registry};
use super::server::{read_frame, serve_on_listener, write_frame};
use super::service_proxy::ControllerServiceProxy;

/// Audit category for host-asserted entries on a workload chain: health
/// transitions and typed capability events. Distinct from a workload's own
/// `workload_audit` emissions; the event name is carried in the entry's
/// fields. Must stay in the audit-signer allow-list.
pub(crate) const HOST_AUDIT_CATEGORY: &str = "host";

/// Retired service name remains reserved so old signed registrations fail closed.
const RETIRED_HOST_TOOL_SERVICE: &str = "host.tool.v1";

/// Default control-frame cap — Register/Deregister are tiny; this bounds a
/// hostile/garbled control message.
const CONTROL_MAX_FRAME_BYTES: usize = 64 * 1024;

/// Default per-VM guest dispatch frame cap.
fn default_max_frame_bytes() -> usize {
    64 * 1024
}

/// Startup config the `mvm-host-agent` daemon reads on stdin: which tenant it
/// serves, where to bind its control socket, and the host signer public key it
/// verifies control messages against. The supervisor writes this once at spawn.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostAgentConfig {
    /// The single tenant this daemon serves (it is per-tenant).
    pub tenant_id: String,
    /// The per-tenant control UDS to bind (mode 0700, host-only).
    pub control_socket: PathBuf,
    /// Persistent registration snapshot, independent of the socket namespace.
    /// Omitted by legacy configs whose sockets live beside their durable state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_journal_path: Option<PathBuf>,
    /// Path to the host signer's 32-byte Ed25519 public key, used to verify
    /// every control message.
    pub host_signer_public_key_path: PathBuf,
    /// UDS bound by this daemon's supervised signer helper child.
    pub signer_helper_uds_path: PathBuf,
    /// Tenant signing key path handed to the signer helper child. The
    /// host-agent never reads this key; it only passes the path across the
    /// process moat.
    pub software_chain_key_path: PathBuf,
    /// Per-VM guest dispatch frame cap.
    #[serde(default = "default_max_frame_bytes")]
    pub max_frame_bytes: usize,
}

impl HostAgentConfig {
    /// Resolve durable recovery state. Only legacy configs derive it from the
    /// control socket; new launchers supply the persistent tenant-state path.
    pub fn registration_journal_path(&self) -> Result<PathBuf> {
        if let Some(path) = &self.registration_journal_path {
            return Ok(path.clone());
        }
        let dir = self
            .control_socket
            .parent()
            .context("host-agent control socket path must have a parent directory")?;
        Ok(dir.join("registrations.json"))
    }

    /// Load the verifying key from `host_signer_public_key_path`.
    pub fn load_verifying_key(&self) -> Result<VerifyingKey> {
        let bytes = std::fs::read(&self.host_signer_public_key_path).with_context(|| {
            format!(
                "read host signer pubkey {}",
                self.host_signer_public_key_path.display()
            )
        })?;
        let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            anyhow::anyhow!("host signer pubkey must be 32 bytes, got {}", bytes.len())
        })?;
        VerifyingKey::from_bytes(&arr).context("host signer pubkey is not a valid Ed25519 key")
    }
}

/// Per-VM live state: the bound listen socket and the serve task. Dropping it
/// aborts the task and removes the socket — so `deregister` (and daemon
/// teardown) unbind cleanly.
struct VmHandle {
    listen_socket: PathBuf,
    serve_task: tokio::task::JoinHandle<()>,
}

impl Drop for VmHandle {
    fn drop(&mut self) {
        self.serve_task.abort();
        let _ = std::fs::remove_file(&self.listen_socket);
    }
}

/// The resident per-tenant host-agent daemon.
pub struct HostAgentDaemon {
    tenant_id: String,
    verifying_key: VerifyingKey,
    signer_helper_uds_path: Option<PathBuf>,
    registration_journal: Option<RegistrationJournal>,
    max_frame_bytes: usize,
    vms: HashMap<String, VmHandle>,
    registrations: HashMap<String, RegisterVm>,
    /// Journaled registrations that have not been replayed successfully. They
    /// stay in the journal so the next restart tries them again.
    unrestored: HashMap<String, RegisterVm>,
}

#[derive(Debug, Clone)]
struct RegistrationJournal {
    path: PathBuf,
}

impl RegistrationJournal {
    fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn load(&self) -> Result<Vec<RegisterVm>> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("read registration journal {}", self.path.display()));
            }
        };
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Vec::new());
        }
        serde_json::from_slice(&bytes)
            .with_context(|| format!("decode registration journal {}", self.path.display()))
    }

    fn store<'a>(&self, registrations: impl IntoIterator<Item = &'a RegisterVm>) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create registration journal dir {}", parent.display()))?;
        }

        let mut registrations: Vec<RegisterVm> = registrations.into_iter().cloned().collect();
        registrations.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));

        let mut bytes = serde_json::to_vec_pretty(&registrations)
            .context("encode registration journal snapshot")?;
        bytes.push(b'\n');

        let tmp_path = self.tmp_path()?;
        std::fs::write(&tmp_path, bytes)
            .with_context(|| format!("write registration journal temp {}", tmp_path.display()))?;
        if let Err(e) = std::fs::rename(&tmp_path, &self.path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e).with_context(|| {
                format!(
                    "replace registration journal {} with {}",
                    self.path.display(),
                    tmp_path.display()
                )
            });
        }
        Ok(())
    }

    fn tmp_path(&self) -> Result<PathBuf> {
        let file_name = self
            .path
            .file_name()
            .context("registration journal path must have a file name")?
            .to_string_lossy();
        let mut tmp_path = self.path.clone();
        tmp_path.set_file_name(format!("{file_name}.{}.tmp", std::process::id()));
        Ok(tmp_path)
    }
}

/// Open the assurance session the supervisor admitted for this VM.
///
/// This daemon is the process a probe reaches, so it is the only place a
/// session can usefully exist. The registration is host-signed, so what
/// arrives here has already been decided: the binding names a plan the
/// supervisor verified, the authority is post-intersection, and the declared
/// destinations are resolved. Nothing is judged again.
///
/// Both refusals below open nothing rather than opening something partial. A
/// session whose service is not bound and a session with no audit route are
/// each a registration that does not describe a run this daemon should serve,
/// and the probe verb answers `NotBound` or `AuditUnavailable` either way.
fn open_admitted_assurance_session(bound: &super::handlers::BoundHandlers, r: &RegisterVm) {
    let Some(session) = &r.assurance else { return };
    let Some(session_ref) = &session.session else {
        tracing::warn!(vm_id = %r.vm_id, "legacy assurance registration has no provider session identity; refusing to open");
        return;
    };
    let Some(source_digest) = &session.source_digest else {
        tracing::warn!(vm_id = %r.vm_id, "assurance registration has no source digest; refusing to open");
        return;
    };
    let Some(handler) = &bound.assurance else {
        tracing::warn!(
            vm_id = %r.vm_id,
            "an assurance session was registered but host.assurance.v1 is not bound; \
             opening nothing"
        );
        return;
    };
    let Some(path) = &r.audit_signer_uds_path else {
        tracing::warn!(
            vm_id = %r.vm_id,
            "an assurance session was registered with no audit route; its probes could \
             not be recorded, so the session is not opened"
        );
        return;
    };

    let sink = crate::audit::assurance::SignerSink::new(
        super::audit_client::AuditClient::new(path.clone()),
        r.workload_id.clone().unwrap_or_else(|| r.vm_id.clone()),
        r.tenant_id.clone(),
        session.workload_session_id.clone(),
    );
    handler.open_session(super::handlers::host_assurance_v1::AssuranceSessionSpec {
        workload_session_id: session.workload_session_id.clone(),
        binding: session.binding.clone(),
        session: session_ref.clone(),
        source_digest: source_digest.clone(),
        authority: session.authority.clone(),
        trial_id: session.trial_id.clone(),
        policy: session.policy.clone(),
        destinations: session
            .destinations
            .iter()
            .map(
                |edge| super::handlers::host_assurance_v1::DeclaredDestination {
                    label: edge.label.clone(),
                    host: edge.host.clone(),
                    port: edge.port,
                },
            )
            .collect(),
        identity: session.identity.clone(),
        sink: Some(std::sync::Arc::new(sink)),
    });
    tracing::info!(
        vm_id = %r.vm_id,
        workload_session_id = %session.workload_session_id,
        "assurance session opened for the admitted campaign"
    );
}

impl HostAgentDaemon {
    /// New daemon for `tenant_id`, verifying control messages against
    /// `verifying_key` (the host signer's public key). `max_frame_bytes` caps
    /// the per-VM guest dispatch frames.
    pub fn new(
        tenant_id: impl Into<String>,
        verifying_key: VerifyingKey,
        max_frame_bytes: usize,
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            verifying_key,
            signer_helper_uds_path: None,
            registration_journal: None,
            max_frame_bytes,
            vms: HashMap::new(),
            registrations: HashMap::new(),
            unrestored: HashMap::new(),
        }
    }

    /// Wire the daemon to a supervised resident signer helper. Registered VMs
    /// route `host.audit.v1` appends through this helper instead of a per-VM
    /// audit-signer process.
    pub fn with_signer_helper(mut self, signer_helper_uds_path: impl Into<PathBuf>) -> Self {
        self.signer_helper_uds_path = Some(signer_helper_uds_path.into());
        self
    }

    /// Persist the live registration set to `path` after every successful
    /// register/deregister and use it for daemon restart recovery.
    pub fn with_registration_journal(mut self, path: impl Into<PathBuf>) -> Self {
        self.registration_journal = Some(RegistrationJournal::new(path));
        self
    }

    /// Whether `vm_id` is currently registered (bound + serving).
    pub fn is_registered(&self, vm_id: &str) -> bool {
        self.vms.contains_key(vm_id)
    }

    /// Number of live VM registrations.
    pub fn registration_count(&self) -> usize {
        self.vms.len()
    }

    /// Drop registrations whose VM state no longer has a live supervisor.
    ///
    /// A crashed CLI can miss the signed deregistration request. Without this
    /// backstop, the persisted registration keeps the resident daemon and its
    /// signer helper alive forever. Registrations from older clients without
    /// an ownership marker fail open while their state directory still exists.
    pub fn reap_dead_registrations(&mut self) -> Result<usize> {
        let dead: Vec<String> = self
            .registrations
            .iter()
            .chain(&self.unrestored)
            .filter(|(_, registration)| registration_owner_is_dead(registration))
            .map(|(vm_id, _)| vm_id.clone())
            .collect();

        for vm_id in &dead {
            self.vms.remove(vm_id);
            self.registrations.remove(vm_id);
            self.unrestored.remove(vm_id);
            if let Err(e) = self.deregister_helper_vm(vm_id) {
                warn!(vm_id = %vm_id, error = %e, "dead VM signer-helper deregister failed");
            }
        }
        if !dead.is_empty() {
            self.persist_registrations()?;
        }
        Ok(dead.len())
    }

    /// Snapshot of the currently-registered VM ids (bound + serving). The
    /// health watcher reads this each pass to decide which guests to probe.
    pub fn registered_vm_ids(&self) -> Vec<String> {
        self.vms.keys().cloned().collect()
    }

    /// Snapshot the state a [`HealthAuditSink`] needs to append chain-signed
    /// health entries for the currently-registered VMs, without holding the
    /// daemon lock across the (blocking) helper round-trip. The health watcher
    /// takes this alongside [`registered_vm_ids`](Self::registered_vm_ids) while
    /// briefly locked, then moves it into its blocking probe pass — so a health
    /// append never serialises against broker request handling.
    pub fn health_audit_sink(&self) -> HealthAuditSink {
        let workload_ids = self
            .registrations
            .iter()
            .map(|(vm, reg)| {
                let wl = reg.workload_id.clone().unwrap_or_else(|| reg.vm_id.clone());
                (vm.clone(), wl)
            })
            .collect();
        HealthAuditSink {
            helper_uds: self.signer_helper_uds_path.clone(),
            tenant_id: self.tenant_id.clone(),
            max_frame_bytes: self.max_frame_bytes,
            workload_ids,
        }
    }

    /// Apply a verified control request. Must run inside a tokio runtime (it
    /// spawns the per-VM serve task). The control loop calls this after the
    /// signature verifies.
    pub fn apply(&mut self, req: &ControlRequest) -> Result<()> {
        match req {
            ControlRequest::HvfInstanceV1(_) => {
                bail!("HVF instance control requires the instance supervisor")
            }
            ControlRequest::Register(r) => self.register(r),
            ControlRequest::Deregister(d) => {
                // Drop = abort + unbind; idempotent on an unknown id.
                self.vms.remove(&d.vm_id);
                self.registrations.remove(&d.vm_id);
                self.unrestored.remove(&d.vm_id);
                if let Err(e) = self.deregister_helper_vm(&d.vm_id) {
                    warn!(vm_id = %d.vm_id, error = %e, "signer-helper deregister failed");
                }
                self.persist_registrations()?;
                Ok(())
            }
        }
    }

    fn register(&mut self, r: &RegisterVm) -> Result<()> {
        // The daemon is per-tenant: refuse a registration for another tenant.
        if r.tenant_id != self.tenant_id {
            bail!(
                "register for tenant {:?} on a daemon for tenant {:?}",
                r.tenant_id,
                self.tenant_id
            );
        }
        // `vm_id` names the per-VM chain file; even though the register message
        // is host-signed, validate it as a defense-in-depth path-injection
        // guard before it reaches any filesystem path.
        validate_vm_id(&r.vm_id)?;
        let host_tool = mvm_core::protocol::broker::ServiceId::parse(RETIRED_HOST_TOOL_SERVICE)
            .expect("host.tool.v1 is a valid ServiceId");
        anyhow::ensure!(
            !r.services_bindings.contains(&host_tool)
                && !r
                    .service_proxies
                    .iter()
                    .any(|proxy| proxy.service == host_tool),
            "host.tool.v1 is no longer supported"
        );
        if r.service_proxies.len() > mvm_contract::protocol::broker_control::MAX_SERVICE_PROXIES {
            bail!("registration has too many controller-backed services");
        }
        let mut proxy_services = HashSet::new();
        for proxy in &r.service_proxies {
            proxy
                .validate()
                .map_err(|message| anyhow::anyhow!(message))?;
            if !r.services_bindings.contains(&proxy.service) {
                bail!("controller-backed service is absent from signed service admission");
            }
            if !proxy_services.insert(proxy.service.clone()) {
                bail!("registration repeats a controller-backed service");
            }
            for descriptor in &proxy.capabilities {
                if !r.capability_bindings.contains(&descriptor.binding()) {
                    bail!("controller-backed capability is absent from signed admission");
                }
            }
        }

        let epoch_gate = BrokerEpochGate::from_registration(
            r.workload.as_deref(),
            r.execution_epoch,
            mvm_core::config::mvm_home_strict,
        )?;

        // Re-register replaces: drop the prior handle first so its socket is
        // unbound before we rebind (idempotent rebind, fail-closed).
        self.vms.remove(&r.vm_id);
        self.registrations.remove(&r.vm_id);
        if let Err(e) = self.deregister_helper_vm(&r.vm_id) {
            warn!(vm_id = %r.vm_id, error = %e, "stale signer-helper deregister failed before re-register");
        }

        let broker_listen_socket = Path::new(&r.broker_listen_socket);
        if let Some(parent) = broker_listen_socket.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create broker socket dir {}", parent.display()))?;
        }
        // Clear a stale socket so bind doesn't fail with EADDRINUSE.
        let _ = std::fs::remove_file(broker_listen_socket);
        let listener = UnixListener::bind(broker_listen_socket).with_context(|| {
            format!(
                "bind broker listen socket {}",
                broker_listen_socket.display()
            )
        })?;

        self.register_helper_vm(r)?;
        let served = self.serve_registered_vm(r, listener, epoch_gate, &proxy_services);
        if served.is_err() {
            self.vms.remove(&r.vm_id);
            self.registrations.remove(&r.vm_id);
            if let Err(e) = self.deregister_helper_vm(&r.vm_id) {
                warn!(vm_id = %r.vm_id, error = %e, "failed VM signer-helper deregister failed");
            }
        }
        served
    }

    /// Build the VM's registry and start serving it. The caller undoes the
    /// signer-helper registration if any step here fails.
    fn serve_registered_vm(
        &mut self,
        r: &RegisterVm,
        listener: UnixListener,
        epoch_gate: Option<BrokerEpochGate>,
        proxy_services: &HashSet<mvm_core::protocol::broker::ServiceId>,
    ) -> Result<()> {
        // Per-VM registry. Its capability events and its `host.audit.v1`
        // handler write through the resident helper with this server-derived
        // `vm_id`; legacy per-VM broker mode uses a per-VM audit-signer UDS.
        let audit_client = match (&self.signer_helper_uds_path, &r.audit_signer_uds_path) {
            (Some(helper), _) => Some(AuditClient::new_signer_helper(
                helper.clone(),
                r.vm_id.clone(),
            )),
            (None, Some(signer)) => Some(AuditClient::new(signer.clone())),
            (None, None) => None,
        };
        let tenant = self.tenant_id.clone();
        let workload_id = r.workload_id.clone().unwrap_or_else(|| r.vm_id.clone());
        let mut registry = Registry::new(ChainCapabilityAudit::new(
            audit_client.clone(),
            workload_id.clone(),
            tenant.clone(),
        ));
        registry.bind_epoch_gate(epoch_gate);
        registry
            .admit_capabilities(r.capability_bindings.clone())
            .context("load host-signed capability bindings")?;
        let local_services: Vec<_> = r
            .services_bindings
            .iter()
            .filter(|service| !proxy_services.contains(*service))
            .cloned()
            .collect();
        let refusals = audit_client
            .clone()
            .map(|client| Arc::new(client) as Arc<dyn crate::audit::refusal::RefusalAudit>);
        let bound = register_bound_handlers(&mut registry, &local_services, refusals)
            .context("register bound host services")?;
        open_admitted_assurance_session(&bound, r);
        for binding in &r.service_proxies {
            if binding.service.as_str() == "host.actor.v1" {
                registry.actor_endpoint = Some(PathBuf::from(&binding.endpoint));
                continue;
            }
            let proxy = Arc::new(ControllerServiceProxy::new(binding.clone())?);
            let handler: Arc<dyn mvm_core::protocol::handler::ServiceHandler> = proxy.clone();
            registry.register(Arc::clone(&handler));
            registry.require_capability(binding.service.clone());
            for descriptor in proxy.descriptors() {
                registry
                    .register_capability(Arc::clone(&handler), descriptor.clone())
                    .context("register controller-backed typed capability")?;
            }
        }
        let host_audit = mvm_core::protocol::broker::ServiceId::parse("host.audit.v1")
            .expect("host.audit.v1 is a valid ServiceId");
        if r.services_bindings.contains(&host_audit)
            && !proxy_services.contains(&host_audit)
            && let Some(client) = audit_client
        {
            let handler = Arc::new(HostAuditV1Handler::new(client));
            registry.register(handler.clone());
            for descriptor in HostAuditV1Handler::capability_descriptors() {
                registry
                    .register_capability(handler.clone(), descriptor)
                    .context("register host.audit typed capability")?;
            }
        }
        registry
            .seal_audit()
            .context("record the capability registration")?;
        let registry = Arc::new(registry);

        let mfb = self.max_frame_bytes;
        // `workload_id` is server-derived from registration context; the guest
        // frame carries none, and this socket only ever serves this VM.
        let serve_task = tokio::spawn(async move {
            if let Err(e) = serve_on_listener(listener, registry, workload_id, tenant, mfb).await {
                warn!(error = %e, "host-agent per-VM serve loop exited");
            }
        });

        self.vms.insert(
            r.vm_id.clone(),
            VmHandle {
                listen_socket: PathBuf::from(&r.broker_listen_socket),
                serve_task,
            },
        );
        self.registrations.insert(r.vm_id.clone(), r.clone());
        self.unrestored.remove(&r.vm_id);
        self.persist_registrations()?;
        Ok(())
    }

    /// Replay the persisted live registration set after the daemon itself
    /// restarts. Each replay goes through the normal `register` path, so tenant
    /// checks, vm-id validation, socket bind, and signer-helper rebind all
    /// remain fail-closed. A VM that fails to replay is skipped, so it cannot
    /// keep the others from being served, and its chain is told.
    ///
    /// # Errors
    ///
    /// The journal could not be read, or no journaled VM could be replayed:
    /// then nothing is being served, and the caller's restart retries a fault
    /// that may have passed.
    pub fn restore_journaled_registrations(&mut self) -> Result<usize> {
        let Some(journal) = &self.registration_journal else {
            return Ok(0);
        };
        let registrations = journal.load()?;
        // Held before the first replay, whose journal write must not drop the
        // ones still waiting.
        self.unrestored = registrations
            .iter()
            .map(|r| (r.vm_id.clone(), r.clone()))
            .collect();
        let mut restored = 0usize;
        let mut failure = None;
        for registration in registrations {
            match self.register(&registration) {
                Ok(()) => restored += 1,
                Err(e) => {
                    warn!(vm_id = %registration.vm_id, error = %format!("{e:#}"), "restore VM registration failed");
                    failure.get_or_insert_with(|| {
                        e.context(format!("restore VM registration {}", registration.vm_id))
                    });
                    self.unrestored
                        .insert(registration.vm_id.clone(), registration);
                }
            }
        }
        if restored == 0
            && let Some(error) = failure
        {
            return Err(error);
        }
        for registration in self.unrestored.values() {
            self.record_restore_failure(registration);
        }
        Ok(restored)
    }

    /// The worker's stderr goes nowhere, so a skipped VM's own chain is where
    /// the skip shows. Best effort: a fault that stops the chain stops this.
    fn record_restore_failure(&self, r: &RegisterVm) {
        if r.tenant_id != self.tenant_id || validate_vm_id(&r.vm_id).is_err() {
            return;
        }
        let sink = HealthAuditSink {
            helper_uds: self.signer_helper_uds_path.clone(),
            tenant_id: self.tenant_id.clone(),
            max_frame_bytes: self.max_frame_bytes,
            workload_ids: HashMap::from([(
                r.vm_id.clone(),
                r.workload_id.clone().unwrap_or_else(|| r.vm_id.clone()),
            )]),
        };
        let written = self.register_helper_vm(r).and_then(|()| {
            sink.append(
                &r.vm_id,
                serde_json::json!({ "event": "registration.restore_failed" }),
            )
        });
        if let Err(e) = written.and(self.deregister_helper_vm(&r.vm_id)) {
            warn!(vm_id = %r.vm_id, error = %e, "restore failure not recorded");
        }
    }

    fn persist_registrations(&self) -> Result<()> {
        if let Some(journal) = &self.registration_journal {
            journal.store(self.registrations.values().chain(self.unrestored.values()))?;
        }
        Ok(())
    }

    /// Re-register every live VM with a freshly restarted signer helper.
    ///
    /// The host-agent keeps the live registration set in memory while it owns
    /// the broker sockets. If the key-holding helper restarts under the same
    /// UDS path, replaying these registrations reopens each per-VM chain from
    /// disk and restores helper routing without rebinding guest-facing sockets.
    pub fn rebind_signer_helper_registrations(&self) -> Result<usize> {
        if self.signer_helper_uds_path.is_none() {
            return Ok(0);
        }
        let mut rebound = 0usize;
        for registration in self.registrations.values() {
            self.register_helper_vm(registration)
                .with_context(|| format!("re-register signer-helper VM {}", registration.vm_id))?;
            rebound += 1;
        }
        Ok(rebound)
    }

    fn register_helper_vm(&self, r: &RegisterVm) -> Result<()> {
        let Some(path) = &self.signer_helper_uds_path else {
            return Ok(());
        };
        let req = SignerHelperRequest::RegisterVm(SignerHelperRegisterVm {
            request_id: format!("register-{}", r.vm_id),
            vm_id: r.vm_id.clone(),
            tenant_id: r.tenant_id.clone(),
            workload_id: r.workload_id.clone().unwrap_or_else(|| r.vm_id.clone()),
            workload_chain_path: r.workload_chain_path.clone(),
            chain_head_secondary_path: r.workload_chain_head_path.clone().unwrap_or_else(|| {
                Path::new(&r.workload_chain_path)
                    .with_extension("head")
                    .to_string_lossy()
                    .into_owned()
            }),
            unit: r
                .workload
                .clone()
                .filter(|unit| !unit.is_empty())
                .zip(r.execution_epoch)
                .map(|(unit, epoch)| RegisteredUnit { unit, epoch }),
        });
        match SignerHelperClient::new(path.clone()).send(&req)? {
            SignerHelperResponse::Registered { .. } => Ok(()),
            SignerHelperResponse::Err { message, .. } => {
                bail!("signer-helper register refused: {message}")
            }
            other => bail!("signer-helper returned unexpected register response: {other:?}"),
        }
    }

    fn deregister_helper_vm(&self, vm_id: &str) -> Result<()> {
        let Some(path) = &self.signer_helper_uds_path else {
            return Ok(());
        };
        let req = SignerHelperRequest::DeregisterVm(SignerHelperDeregisterVm {
            request_id: format!("deregister-{vm_id}"),
            vm_id: vm_id.to_string(),
        });
        match SignerHelperClient::new(path.clone()).send(&req)? {
            SignerHelperResponse::Deregistered { .. } => Ok(()),
            SignerHelperResponse::Err { message, .. } => {
                bail!("signer-helper deregister refused: {message}")
            }
            other => bail!("signer-helper returned unexpected deregister response: {other:?}"),
        }
    }

    /// Bind the per-tenant control UDS (mode 0700, host-only) and process
    /// host-signed Register/Deregister messages until the listener errors.
    pub async fn run(self, control_socket: &Path) -> Result<()> {
        Self::run_shared(Arc::new(Mutex::new(self)), control_socket).await
    }

    /// Shared-state control loop used when another supervisor task needs to
    /// replay helper registrations after a helper restart.
    pub async fn run_shared(daemon: Arc<Mutex<Self>>, control_socket: &Path) -> Result<()> {
        let listener = bind_host_agent_listener(control_socket, 0o700)?;

        loop {
            let (mut stream, _addr) = listener
                .accept()
                .await
                .context("host-agent control accept failed")?;
            let verifying_key = {
                let daemon = daemon.lock().await;
                daemon.verifying_key
            };
            let resp = match read_frame::<SignedControl>(&mut stream, CONTROL_MAX_FRAME_BYTES).await
            {
                Ok(signed) => match broker_control::verify(&signed, &verifying_key) {
                    Ok(req) => {
                        let req = req.clone();
                        let mut daemon = daemon.lock().await;
                        match daemon.apply(&req) {
                            Ok(()) => ControlResponse::Ok,
                            Err(e) => ControlResponse::Err {
                                message: e.to_string(),
                            },
                        }
                    }
                    Err(e) => ControlResponse::Err {
                        message: format!("control signature rejected: {e}"),
                    },
                },
                Err(e) => {
                    warn!(error = %e, "host-agent control frame read failed");
                    continue;
                }
            };
            if let Err(e) = write_frame(&mut stream, &resp).await {
                warn!(error = %e, "host-agent control reply failed");
            }
        }
    }
}

/// Prepare and bind a host-agent control or signer listener, including restarts.
/// Revalidate the short namespace before any stale unlink: it may have been
/// removed or replaced since the launcher created it. Legacy socket parents
/// retain their creation behavior and are not chmodded.
pub fn bind_host_agent_listener(socket: &Path, mode: u32) -> Result<UnixListener> {
    if let Some(parent) = socket.parent() {
        let short_namespace = parent.parent() == Some(Path::new("/tmp"))
            && parent
                .file_name()
                .is_some_and(|name| name.as_encoded_bytes().starts_with(b"mvm-sock-"));
        if short_namespace {
            mvm_core::private_fs::create_owned_private_dir(parent)
                .with_context(|| format!("prepare private socket dir {}", parent.display()))?;
        } else {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create socket dir {}", parent.display()))?;
        }
    }
    // Bound under a staging name and renamed over the old socket: a client
    // takes a missing path to mean no daemon, and does not retry. The staging
    // name is no longer than `*.sock`, so it fits wherever the socket does.
    let staged = socket.with_extension("new");
    let _ = std::fs::remove_file(&staged);
    let listener =
        UnixListener::bind(&staged).with_context(|| format!("bind socket {}", staged.display()))?;
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("chmod socket {}", staged.display()))?;
    std::fs::rename(&staged, socket)
        .with_context(|| format!("publish socket {}", socket.display()))?;
    Ok(listener)
}

fn registration_owner_is_dead(registration: &RegisterVm) -> bool {
    let Some(head_path) = registration.workload_chain_head_path.as_deref() else {
        return false;
    };
    let Some(state_dir) = Path::new(head_path).parent() else {
        return false;
    };
    if !state_dir.exists() {
        return true;
    }
    let reference = state_dir.join(mvm_core::config::HOST_AGENT_OWNER_PID_REF_FILE);
    let Ok(bytes) = std::fs::read(reference) else {
        return false;
    };
    let Ok(pid_path) = serde_json::from_slice::<PathBuf>(&bytes) else {
        return false;
    };
    pid_path.parent() == Some(state_dir)
        && !mvm_vmm::host::process_liveness::pid_file_has_live_process(&pid_path)
}

/// Validate a `vm_id` is safe to embed in a filesystem path: a non-empty DNS-
/// label-shaped token (alphanumeric plus `-`/`_`), no separators, no traversal.
fn validate_vm_id(vm_id: &str) -> Result<()> {
    if vm_id.is_empty() || vm_id.len() > 63 {
        bail!("vm_id must be 1..=63 chars, got {}", vm_id.len());
    }
    if !vm_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("vm_id {:?} has characters outside [A-Za-z0-9_-]", vm_id);
    }
    Ok(())
}

/// A self-contained snapshot that appends chain-signed health entries to
/// registered VMs' per-VM workload chains via the resident signer helper.
///
/// Built by [`HostAgentDaemon::health_audit_sink`] while the daemon is briefly
/// locked, then moved into the health watcher's blocking probe pass — so the
/// blocking helper round-trip never runs under the daemon lock. Health entries
/// land on the same tamper-evident chain that `mvmctl trust audit` verifies and
/// that the guest-facing `host.audit.v1` path appends to; the helper serialises
/// per-chain, so host-asserted health entries interleave safely with a
/// workload's own emissions.
#[derive(Clone)]
pub struct HealthAuditSink {
    helper_uds: Option<PathBuf>,
    tenant_id: String,
    max_frame_bytes: usize,
    /// Server-derived workload id per VM, snapshotted from the registration set.
    /// The helper rejects an append whose `workload_id` doesn't match the VM's
    /// registration, so this must mirror what `register_helper_vm` sent.
    workload_ids: HashMap<String, String>,
}

impl HealthAuditSink {
    /// Append one chain-signed health entry for `vm_id`.
    ///
    /// The entry carries the host-asserted `host` category (distinct from a
    /// workload's own `workload_audit` emissions); the event name and state ride
    /// in `fields`. Best-effort: a VM absent from the snapshot — or a sink with
    /// no helper — is a silent no-op, and a helper refusal is returned for the
    /// caller to log rather than propagated into the probe loop.
    pub fn append(&self, vm_id: &str, fields: serde_json::Value) -> Result<()> {
        let Some(path) = &self.helper_uds else {
            return Ok(());
        };
        let Some(workload_id) = self.workload_ids.get(vm_id) else {
            return Ok(());
        };
        // The timestamp doubles as the per-event disambiguator: successive
        // health events for one VM would otherwise share a request/correlation
        // id, so stamp it into both to keep diagnostics addressable.
        let ts = mvm_core::util::time::utc_now_rfc3339();
        let req = SignerHelperRequest::AppendEntry(SignerHelperAppendEntry {
            request_id: format!("health-{vm_id}-{ts}"),
            vm_id: vm_id.to_string(),
            category: HOST_AUDIT_CATEGORY.to_string(),
            ts: ts.clone(),
            workload_id: workload_id.clone(),
            tenant_id: self.tenant_id.clone(),
            // The health chain has no per-session identity of its own; a stable
            // per-VM marker keeps entries attributable without inventing one.
            session_id: format!("health-{vm_id}"),
            correlation_id: format!("health-{vm_id}-{ts}"),
            fields,
        });
        match SignerHelperClient::new(path.clone())
            .with_max_frame_bytes(self.max_frame_bytes)
            .send(&req)?
        {
            SignerHelperResponse::Ok { .. } => Ok(()),
            SignerHelperResponse::Err { message, .. } => {
                bail!("signer-helper health append refused: {message}")
            }
            other => bail!("signer-helper returned unexpected append response: {other:?}"),
        }
    }
}

impl crate::health_probe::HealthAudit for HealthAuditSink {
    fn record(&self, vm_id: &str, fields: serde_json::Value) {
        if let Err(e) = self.append(vm_id, fields) {
            warn!(vm_id = %vm_id, error = %e, "health-audit append failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_signer::helper::{
        SignerHelper, serve_on_listener as serve_helper_on_listener,
    };
    use crate::audit_signer::verify::verify_workload_chain;
    use ed25519_dalek::SigningKey;
    use mvm_core::protocol::broker::{ServiceCall, ServiceId, ServiceResponse};
    use mvm_core::protocol::broker_control::DeregisterVm;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::UnixStream;
    use tokio::sync::{Mutex, oneshot};

    fn daemon(tenant: &str) -> HostAgentDaemon {
        let vk = SigningKey::from_bytes(&[5u8; 32]).verifying_key();
        HostAgentDaemon::new(tenant, vk, 64 * 1024)
    }

    #[test]
    fn hvf_instance_control_is_refused_without_registration_side_effects() {
        use mvm_core::protocol::hvf_control::{HvfInstance, HvfInstanceControl};
        let mut daemon = daemon("local");
        let request = ControlRequest::HvfInstanceV1(HvfInstanceControl::StopHvfInstance {
            instance: HvfInstance {
                vm_id: "vm-1".into(),
                boot_nonce: [3; 32],
            },
            connection_nonce: [4; 32],
            issued_at_secs: 100,
        });
        assert!(daemon.apply(&request).is_err());
        assert!(daemon.vms.is_empty());
        assert!(daemon.registrations.is_empty());
    }

    #[tokio::test]
    async fn host_agent_listener_restart_recreates_private_short_namespace() {
        for (name, mode) in [("control.sock", 0o700), ("signer-helper.sock", 0o600)] {
            let dir = tempfile::Builder::new()
                .prefix("mvm-sock-")
                .tempdir_in("/tmp")
                .unwrap();
            let socket = dir.path().join(name);
            let listener = bind_host_agent_listener(&socket, mode).unwrap();
            drop(listener);
            std::fs::remove_file(&socket).unwrap();
            std::fs::remove_dir(dir.path()).unwrap();

            let _restarted = bind_host_agent_listener(&socket, mode).unwrap();
            assert_eq!(
                std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
                mode
            );
        }
    }

    #[tokio::test]
    async fn host_agent_listener_restart_refuses_replaced_short_namespace_before_unlink() {
        use std::os::unix::fs::symlink;

        for (name, mode) in [("control.sock", 0o700), ("signer-helper.sock", 0o600)] {
            let dir = tempfile::Builder::new()
                .prefix("mvm-sock-")
                .tempdir_in("/tmp")
                .unwrap();
            let target = tempfile::tempdir().unwrap();
            let sentinel = target.path().join(name);
            std::fs::write(&sentinel, b"must not unlink").unwrap();
            std::fs::remove_dir(dir.path()).unwrap();
            symlink(target.path(), dir.path()).unwrap();
            assert!(bind_host_agent_listener(&dir.path().join(name), mode).is_err());
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"must not unlink");
            std::fs::remove_file(dir.path()).unwrap();

            std::fs::write(dir.path(), b"not a directory").unwrap();
            assert!(bind_host_agent_listener(&dir.path().join(name), mode).is_err());
            assert_eq!(std::fs::read(dir.path()).unwrap(), b"not a directory");
            std::fs::remove_file(dir.path()).unwrap();
        }
    }

    #[tokio::test]
    async fn host_agent_listener_preserves_legacy_parent_permissions() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let _listener = bind_host_agent_listener(&dir.path().join("control.sock"), 0o700).unwrap();
        assert_eq!(
            std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    #[tokio::test]
    async fn rebinding_a_listener_never_leaves_its_path_absent() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("control.sock");
        drop(bind_host_agent_listener(&socket, 0o700).unwrap());
        let done = Arc::new(AtomicBool::new(false));
        let watcher = std::thread::spawn({
            let (socket, done) = (socket.clone(), done.clone());
            move || {
                let mut absent = 0usize;
                while !done.load(Ordering::Relaxed) {
                    absent += usize::from(std::fs::symlink_metadata(&socket).is_err());
                }
                absent
            }
        });
        for _ in 0..2000 {
            drop(bind_host_agent_listener(&socket, 0o700).unwrap());
        }
        done.store(true, Ordering::Relaxed);
        assert_eq!(watcher.join().unwrap(), 0, "the path was seen missing");
    }

    fn register(dir: &Path, vm: &str, tenant: &str, signer: Option<PathBuf>) -> RegisterVm {
        RegisterVm {
            vm_id: vm.into(),
            workload_id: Some(format!("wl-{vm}")),
            tenant_id: tenant.into(),
            broker_listen_socket: dir
                .join(format!("{vm}.sock"))
                .to_string_lossy()
                .into_owned(),
            workload_chain_path: dir
                .join(format!("{tenant}.{vm}.workload.jsonl"))
                .to_string_lossy()
                .into_owned(),
            workload_chain_head_path: Some(
                dir.join(format!("{tenant}.{vm}.head"))
                    .to_string_lossy()
                    .into_owned(),
            ),
            audit_signer_uds_path: signer.map(|p| p.to_string_lossy().into_owned()),
            services_bindings: vec![],
            capability_bindings: vec![],
            assurance: None,
            service_proxies: vec![],
            workload: None,
            execution_epoch: None,
        }
    }

    fn register_control(registration: RegisterVm) -> ControlRequest {
        ControlRequest::Register(Box::new(registration))
    }

    async fn start_helper(
        helper_sock: PathBuf,
        tenant_id: &str,
        key_path: PathBuf,
    ) -> tokio::task::JoinHandle<()> {
        let helper_listener = UnixListener::bind(&helper_sock).unwrap();
        let helper = Arc::new(Mutex::new(SignerHelper::new(tenant_id, Some(key_path))));
        let (ready_tx, ready_rx) = oneshot::channel();
        let task = tokio::spawn({
            let helper = helper.clone();
            async move {
                let _ = ready_tx.send(());
                let _ = serve_helper_on_listener(helper_listener, helper, 65_536).await;
            }
        });
        ready_rx.await.unwrap();
        task
    }

    /// Rebind the daemon's signer-helper registrations, waiting out a
    /// previous helper that still holds the chain file's exclusive writer
    /// lock.
    ///
    /// Retries only that one refusal: any other error fails immediately, so a
    /// genuine regression still surfaces as a failure rather than as a
    /// timeout. Bounded, so a lock that is never released fails the test
    /// instead of hanging it.
    async fn rebind_when_chain_released(d: &HostAgentDaemon) -> usize {
        const ATTEMPTS: usize = 100;
        for attempt in 0..ATTEMPTS {
            match d.rebind_signer_helper_registrations() {
                Ok(n) => return n,
                Err(e) if format!("{e:#}").contains("already held by another writer") => {
                    assert!(
                        attempt + 1 < ATTEMPTS,
                        "the previous helper never released the chain lock: {e:#}"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(e) => panic!("rebind failed for an unexpected reason: {e:#}"),
            }
        }
        unreachable!("the loop either returns or asserts on its last attempt")
    }

    async fn emit_audit(sock: &Path, vm: &str) -> ServiceResponse {
        let mut client = UnixStream::connect(sock).await.unwrap();
        let call = ServiceCall {
            service: ServiceId::parse("host.audit.v1").unwrap(),
            verb: "emit".into(),
            correlation_id: mvm_core::protocol::broker::CorrelationId::new("guest-picked-id"),
            payload: serde_json::json!({
                "ts": "2026-06-17T00:00:00Z",
                "fields": {"vm": vm}
            }),
            capability: None,
        };
        write_frame(&mut client, &call).await.unwrap();
        read_frame(&mut client, 64 * 1024).await.unwrap()
    }

    #[test]
    fn validate_vm_id_rejects_traversal_and_separators() {
        assert!(validate_vm_id("vm-1").is_ok());
        assert!(validate_vm_id("e53b4probe").is_ok());
        assert!(validate_vm_id("").is_err());
        assert!(validate_vm_id("../escape").is_err());
        assert!(validate_vm_id("a/b").is_err());
        assert!(validate_vm_id("a.b").is_err());
        assert!(validate_vm_id(&"x".repeat(64)).is_err());
    }

    #[tokio::test]
    async fn register_binds_socket_then_deregister_unbinds() {
        let dir = tempfile::tempdir().unwrap();
        let mut d = daemon("local");
        let reg = register(dir.path(), "vm-1", "local", None);
        let sock = PathBuf::from(&reg.broker_listen_socket);

        d.apply(&register_control(reg)).unwrap();
        assert!(d.is_registered("vm-1"));
        assert!(sock.exists(), "broker socket bound");

        d.apply(&ControlRequest::Deregister(DeregisterVm {
            vm_id: "vm-1".into(),
        }))
        .unwrap();
        assert!(!d.is_registered("vm-1"));
        // Drop runs synchronously on remove → socket file gone.
        assert!(!sock.exists(), "broker socket unbound");
    }

    #[tokio::test]
    async fn dead_registration_is_reaped_and_removed_from_journal() {
        let dir = tempfile::tempdir().unwrap();
        let journal_path = dir.path().join("registrations.json");
        let mut d = daemon("local").with_registration_journal(&journal_path);
        let reg = register(dir.path(), "dead-vm", "local", None);
        let owner_pid_path = dir.path().join("hvf.pid");
        std::fs::write(
            dir.path()
                .join(mvm_core::config::HOST_AGENT_OWNER_PID_REF_FILE),
            serde_json::to_vec(&owner_pid_path).unwrap(),
        )
        .unwrap();
        let sock = PathBuf::from(&reg.broker_listen_socket);

        d.apply(&register_control(reg)).unwrap();

        assert_eq!(d.reap_dead_registrations().unwrap(), 1);
        assert_eq!(d.registration_count(), 0);
        assert!(!sock.exists(), "dead registration must unbind its socket");
        assert!(
            RegistrationJournal::new(journal_path)
                .load()
                .unwrap()
                .is_empty(),
            "dead registration must be removed from the restart journal"
        );
    }

    #[tokio::test]
    async fn live_supervisor_pid_spares_registration() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hvf.pid"), std::process::id().to_string()).unwrap();
        let mut d = daemon("local");
        let reg = register(dir.path(), "live-vm", "local", None);
        let owner_pid_path = dir.path().join("hvf.pid");
        std::fs::write(
            dir.path()
                .join(mvm_core::config::HOST_AGENT_OWNER_PID_REF_FILE),
            serde_json::to_vec(&owner_pid_path).unwrap(),
        )
        .unwrap();

        d.apply(&register_control(reg)).unwrap();

        assert_eq!(d.reap_dead_registrations().unwrap(), 0);
        assert!(d.is_registered("live-vm"));
    }

    #[tokio::test]
    async fn legacy_registration_without_owner_path_fails_open() {
        let dir = tempfile::tempdir().unwrap();
        let mut d = daemon("local");
        let reg = register(dir.path(), "legacy-vm", "local", None);

        d.apply(&register_control(reg)).unwrap();

        assert_eq!(d.reap_dead_registrations().unwrap(), 0);
        assert!(d.is_registered("legacy-vm"));
    }

    #[test]
    fn registration_with_missing_state_directory_is_dead() {
        let dir = tempfile::tempdir().unwrap();
        let mut reg = register(dir.path(), "missing-vm", "local", None);
        reg.workload_chain_head_path = Some(
            dir.path()
                .join("removed-state")
                .join("audit-signer.head")
                .to_string_lossy()
                .into_owned(),
        );

        assert!(registration_owner_is_dead(&reg));
    }

    #[test]
    fn registration_journal_stores_sorted_snapshot_and_loads_it() {
        let dir = tempfile::tempdir().unwrap();
        let journal = RegistrationJournal::new(dir.path().join("registrations.json"));
        let reg_b = register(dir.path(), "vm-b", "local", None);
        let reg_a = register(dir.path(), "vm-a", "local", None);

        journal.store([&reg_b, &reg_a]).unwrap();

        let raw = std::fs::read_to_string(dir.path().join("registrations.json")).unwrap();
        assert!(
            raw.find("\"vm-a\"").unwrap() < raw.find("\"vm-b\"").unwrap(),
            "journal snapshot should be stable by vm_id"
        );
        assert_eq!(journal.load().unwrap(), vec![reg_a, reg_b]);
    }

    #[tokio::test]
    async fn deregister_updates_registration_journal_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let journal_path = dir.path().join("registrations.json");
        let mut d = daemon("local").with_registration_journal(&journal_path);

        d.apply(&register_control(register(
            dir.path(),
            "vm-1",
            "local",
            None,
        )))
        .unwrap();
        assert_eq!(
            RegistrationJournal::new(journal_path.clone())
                .load()
                .unwrap()
                .len(),
            1
        );

        d.apply(&ControlRequest::Deregister(DeregisterVm {
            vm_id: "vm-1".into(),
        }))
        .unwrap();
        assert!(
            RegistrationJournal::new(journal_path.clone())
                .load()
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn daemon_restart_restores_journaled_registration() {
        let dir = tempfile::tempdir().unwrap();
        let journal_path = dir.path().join("registrations.json");
        let reg = register(dir.path(), "vm-1", "local", None);
        let sock = PathBuf::from(&reg.broker_listen_socket);

        {
            let mut first = daemon("local").with_registration_journal(&journal_path);
            first.apply(&register_control(reg)).unwrap();
            assert!(first.is_registered("vm-1"));
            assert!(sock.exists(), "first daemon bound broker socket");
        }
        assert!(!sock.exists(), "dropping daemon unbinds broker socket");

        let mut restarted = daemon("local").with_registration_journal(&journal_path);
        assert_eq!(restarted.restore_journaled_registrations().unwrap(), 1);
        assert!(restarted.is_registered("vm-1"));
        assert!(sock.exists(), "restarted daemon rebound broker socket");
    }

    fn legacy_host_agent_config(control_socket: &Path) -> HostAgentConfig {
        serde_json::from_value(serde_json::json!({
            "tenant_id": "local",
            "control_socket": control_socket,
            "host_signer_public_key_path": "/unused/host.pub",
            "signer_helper_uds_path": "/unused/signer.sock",
            "software_chain_key_path": "/unused/host.key",
        }))
        .unwrap()
    }

    #[test]
    fn registration_journal_config_preserves_legacy_path_and_roundtrips() {
        let mut cfg = legacy_host_agent_config(Path::new("/private/state/control.sock"));
        assert_eq!(cfg.registration_journal_path, None);
        assert_eq!(
            cfg.registration_journal_path().unwrap(),
            PathBuf::from("/private/state/registrations.json")
        );
        cfg.registration_journal_path = Some("/persistent/registrations.json".into());
        cfg.control_socket = "/tmp/short/control.sock".into();
        let decoded: HostAgentConfig =
            serde_json::from_slice(&serde_json::to_vec(&cfg).unwrap()).unwrap();
        assert_eq!(decoded, cfg);
        assert_eq!(
            decoded.registration_journal_path().unwrap(),
            PathBuf::from("/persistent/registrations.json")
        );
    }

    #[tokio::test]
    async fn relocated_control_socket_recovers_original_persistent_journal() {
        let persistent = tempfile::tempdir().unwrap();
        let sockets = tempfile::tempdir().unwrap();
        let state = persistent
            .path()
            .join("deep".repeat(40))
            .join("host-agent/local");
        let legacy = legacy_host_agent_config(&state.join("control.sock"));
        let journal = legacy.registration_journal_path().unwrap();
        let reg = register(sockets.path(), "vm-1", "local", None);
        let broker_socket = PathBuf::from(&reg.broker_listen_socket);
        {
            let mut original = daemon("local").with_registration_journal(&journal);
            original.apply(&register_control(reg)).unwrap();
        }
        assert!(journal.exists());
        assert!(!broker_socket.exists());

        let mut relocated = legacy;
        relocated.control_socket = sockets.path().join("control.sock");
        relocated.registration_journal_path = Some(journal.clone());
        let socket_journal = sockets.path().join("registrations.json");
        std::fs::write(&socket_journal, b"not the authoritative journal").unwrap();
        let mut restarted = daemon("local")
            .with_registration_journal(relocated.registration_journal_path().unwrap());
        assert_eq!(restarted.restore_journaled_registrations().unwrap(), 1);
        assert!(restarted.is_registered("vm-1"));
        assert!(broker_socket.exists());
        assert_eq!(
            std::fs::read(&socket_journal).unwrap(),
            b"not the authoritative journal"
        );
        assert_eq!(RegistrationJournal::new(journal).load().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn one_tenant_daemon_tracks_many_vm_registrations() {
        let dir = tempfile::tempdir().unwrap();
        let mut d = daemon("local");

        for vm in ["vm-1", "vm-2", "vm-3"] {
            d.apply(&register_control(register(dir.path(), vm, "local", None)))
                .unwrap();
            assert!(d.is_registered(vm), "{vm} registered");
        }

        assert_eq!(d.registration_count(), 3);
        assert_eq!(d.registrations.len(), 3);

        d.apply(&ControlRequest::Deregister(DeregisterVm {
            vm_id: "vm-2".into(),
        }))
        .unwrap();

        assert_eq!(d.registration_count(), 2);
        assert_eq!(d.registrations.len(), 2);
        assert!(d.is_registered("vm-1"));
        assert!(!d.is_registered("vm-2"));
        assert!(d.is_registered("vm-3"));
    }

    #[tokio::test]
    async fn register_refuses_other_tenant_and_unsafe_vm_id() {
        let dir = tempfile::tempdir().unwrap();
        let mut d = daemon("local");
        assert!(
            d.apply(&register_control(register(
                dir.path(),
                "vm-1",
                "acme",
                None
            )))
            .is_err(),
            "cross-tenant register refused"
        );
        let mut bad = register(dir.path(), "ok", "local", None);
        bad.vm_id = "../escape".into();
        assert!(
            d.apply(&register_control(bad)).is_err(),
            "unsafe vm_id refused"
        );
        assert_eq!(d.registration_count(), 0);
    }

    #[test]
    fn register_refuses_controller_capability_absent_from_signed_admission() {
        let dir = tempfile::tempdir().unwrap();
        let mut daemon = daemon("local");
        let mut registration = register(dir.path(), "vm-1", "local", None);
        let descriptor = mvm_contract::assurance::probe_capability_descriptor();
        registration
            .services_bindings
            .push(descriptor.id.service.clone());
        registration.service_proxies.push(
            mvm_contract::protocol::broker_control::ServiceProxyBinding {
                service: descriptor.id.service.clone(),
                endpoint: dir
                    .path()
                    .join("controller.sock")
                    .to_string_lossy()
                    .into_owned(),
                capabilities: vec![descriptor],
            },
        );

        let error = daemon
            .apply(&register_control(registration))
            .expect_err("an unsigned controller capability must be refused");

        assert!(
            error
                .to_string()
                .contains("controller-backed capability is absent from signed admission")
        );
        assert_eq!(daemon.registration_count(), 0);
    }

    #[test]
    fn legacy_tool_service_binding_cannot_register_a_vm() {
        let dir = tempfile::tempdir().unwrap();
        let mut daemon = daemon("local");
        let mut registration = register(dir.path(), "vm-legacy-tool", "local", None);
        registration
            .services_bindings
            .push(ServiceId::parse(RETIRED_HOST_TOOL_SERVICE).unwrap());
        let error = daemon
            .apply(&register_control(registration))
            .expect_err("legacy tool service must be refused");
        assert!(
            error
                .to_string()
                .contains("host.tool.v1 is no longer supported")
        );
        assert_eq!(daemon.registration_count(), 0);
    }

    #[tokio::test]
    async fn registered_vm_dispatches_through_its_own_registry_with_server_correlation() {
        // No audit-signer registered ⇒ `host.audit.v1` is `NotBound`. The point
        // is that the call still *routes through the daemon's per-VM registry*
        // and comes back as a typed response with a server-reassigned
        // correlation id — i.e. bind + dispatch + server-derived identity work,
        // without depending on the audit-signer wire (covered elsewhere).
        let dir = tempfile::tempdir().unwrap();
        let mut d = daemon("local");
        let reg = register(dir.path(), "vm-1", "local", None);
        let sock = PathBuf::from(&reg.broker_listen_socket);
        d.apply(&register_control(reg)).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // A guest dials the VM's broker socket. Its `correlation_id` is its own
        // choosing — the server must not echo it back.
        let mut client = UnixStream::connect(&sock).await.unwrap();
        let call = ServiceCall {
            service: ServiceId::parse("host.audit.v1").unwrap(),
            verb: "emit".into(),
            correlation_id: mvm_core::protocol::broker::CorrelationId::new("guest-picked-id"),
            payload: serde_json::json!({"ts": "2026-06-16T00:00:00Z", "fields": {"a": 1}}),
            capability: None,
        };
        write_frame(&mut client, &call).await.unwrap();
        let resp: ServiceResponse = read_frame(&mut client, 64 * 1024).await.unwrap();
        let correlation_id = match resp {
            ServiceResponse::Ok { correlation_id, .. }
            | ServiceResponse::Err { correlation_id, .. } => correlation_id,
        };
        // Server-authoritative id (brk-*), never the guest's — even within a
        // shared daemon a guest can't choose its audit-chain correlation id.
        assert!(
            correlation_id.as_str().starts_with("brk-"),
            "server-derived correlation id, got {correlation_id:?}"
        );
        assert_ne!(correlation_id.as_str(), "guest-picked-id");
    }

    #[tokio::test]
    async fn host_time_binding_serves_time_without_widening_to_host_audit() {
        let dir = tempfile::tempdir().unwrap();
        let mut d = daemon("local");
        let mut reg = register(dir.path(), "vm-time", "local", None);
        reg.services_bindings = vec![ServiceId::parse("host.time.v1").unwrap()];
        let sock = PathBuf::from(&reg.broker_listen_socket);
        d.apply(&register_control(reg)).unwrap();

        let mut time_client = UnixStream::connect(&sock).await.unwrap();
        let time_call = ServiceCall {
            service: ServiceId::parse("host.time.v1").unwrap(),
            verb: "now".into(),
            correlation_id: mvm_core::protocol::broker::CorrelationId::new("guest-time"),
            payload: serde_json::json!({}),
            capability: None,
        };
        write_frame(&mut time_client, &time_call).await.unwrap();
        let time_response: ServiceResponse = read_frame(&mut time_client, 64 * 1024).await.unwrap();
        assert!(matches!(time_response, ServiceResponse::Ok { .. }));

        let audit_response = emit_audit(&sock, "not-bound").await;
        assert!(matches!(
            audit_response,
            ServiceResponse::Err {
                code: mvm_core::protocol::broker::ServiceErrorCode::NotBound,
                ..
            }
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn helper_backed_registered_vm_can_only_write_its_own_chain() {
        let dir = tempfile::tempdir().unwrap();
        let helper_sock = dir.path().join("signer-helper.sock");
        let key_path = dir.path().join("tenant-key.ed25519");
        std::fs::write(&key_path, [12u8; 32]).unwrap();
        let helper_task = start_helper(helper_sock.clone(), "local", key_path).await;

        let vk = SigningKey::from_bytes(&[5u8; 32]).verifying_key();
        let mut d = HostAgentDaemon::new("local", vk, 64 * 1024).with_signer_helper(&helper_sock);
        let mut reg_a = register(dir.path(), "vm-a", "local", None);
        reg_a.services_bindings = vec![ServiceId::parse("host.audit.v1").unwrap()];
        let sock_a = PathBuf::from(&reg_a.broker_listen_socket);
        let chain_a = PathBuf::from(&reg_a.workload_chain_path);
        let mut reg_b = register(dir.path(), "vm-b", "local", None);
        reg_b.services_bindings = vec![ServiceId::parse("host.audit.v1").unwrap()];
        let chain_b = PathBuf::from(&reg_b.workload_chain_path);

        d.apply(&register_control(reg_a)).unwrap();
        d.apply(&register_control(reg_b)).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut client = UnixStream::connect(&sock_a).await.unwrap();
        let call = ServiceCall {
            service: ServiceId::parse("host.audit.v1").unwrap(),
            verb: "emit".into(),
            correlation_id: mvm_core::protocol::broker::CorrelationId::new("guest-picked-id"),
            payload: serde_json::json!({
                "ts": "2026-06-17T00:00:00Z",
                "fields": {"vm": "a"}
            }),
            capability: None,
        };
        write_frame(&mut client, &call).await.unwrap();
        let resp: ServiceResponse = read_frame(&mut client, 64 * 1024).await.unwrap();
        assert!(matches!(resp, ServiceResponse::Ok { .. }));

        let emits = |chain: &Path| {
            chain_entries(chain)
                .into_iter()
                .filter(|entry| entry["category"] == "workload_audit")
                .count()
        };
        assert_eq!(emits(&chain_a), 1);
        assert_eq!(emits(&chain_b), 0, "vm-a socket must not write vm-b chain");
        assert!(
            chain_entries(&chain_b)
                .iter()
                .all(|entry| entry["workload_id"] == "wl-vm-b"),
            "every entry on vm-b's chain is vm-b's"
        );

        helper_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn helper_restart_rebinds_live_registration_and_preserves_chain() {
        let dir = tempfile::tempdir().unwrap();
        let helper_sock = dir.path().join("signer-helper.sock");
        let key_path = dir.path().join("tenant-key.ed25519");
        std::fs::write(&key_path, [12u8; 32]).unwrap();
        let helper_task = start_helper(helper_sock.clone(), "local", key_path.clone()).await;

        let vk = SigningKey::from_bytes(&[5u8; 32]).verifying_key();
        let mut d = HostAgentDaemon::new("local", vk, 64 * 1024).with_signer_helper(&helper_sock);
        let mut reg = register(dir.path(), "vm-a", "local", None);
        reg.services_bindings = vec![ServiceId::parse("host.audit.v1").unwrap()];
        let sock = PathBuf::from(&reg.broker_listen_socket);
        let chain = PathBuf::from(&reg.workload_chain_path);
        d.apply(&register_control(reg)).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let before = emit_audit(&sock, "before-restart").await;
        assert!(matches!(before, ServiceResponse::Ok { .. }));

        helper_task.abort();
        let _ = helper_task.await;
        let _ = std::fs::remove_file(&helper_sock);
        let restarted = start_helper(helper_sock.clone(), "local", key_path).await;

        // Aborting the accept loop is not the same as the old helper being
        // gone. `audit_signer::helper::serve` spawns a detached task per
        // connection, each holding its own `SharedSignerHelper` clone, and
        // those are not cancelled with the loop — so the previous helper, and
        // the exclusive chain-file lock its `Chain` holds, can outlive the
        // `await` above. Registering the restarted helper then fails with
        // "chain already held by another writer".
        //
        // Production never hits this: the helper is its own process
        // (`mvm-signer-helper`), so shutdown releases the lock at exit. This
        // test is the only place a helper is torn down by cancelling a task,
        // so it has to wait for the same condition process exit would give it.
        // A fixed sleep would only make the window bigger, not closed.
        assert_eq!(rebind_when_chain_released(&d).await, 1);
        let after = emit_audit(&sock, "after-restart").await;
        assert!(matches!(after, ServiceResponse::Ok { .. }));

        let verifying_key = SigningKey::from_bytes(&[12u8; 32]).verifying_key();
        let count = verify_workload_chain(&chain, &verifying_key).unwrap();
        let entries = chain_entries(&chain);
        assert_eq!(count, entries.len());
        let emits = entries
            .iter()
            .filter(|entry| entry["category"] == "workload_audit")
            .count();
        assert_eq!(emits, 2);

        restarted.abort();
    }

    #[test]
    fn health_audit_sink_is_noop_without_helper() {
        // A daemon with no signer helper yields a sink whose append is a silent
        // success — health observability degrades cleanly rather than erroring.
        let d = daemon("local");
        let sink = d.health_audit_sink();
        sink.append("vm-a", serde_json::json!({"event": "health.transition"}))
            .unwrap();
    }

    #[test]
    fn health_audit_sink_is_noop_for_unregistered_vm() {
        // With nothing registered, the snapshot carries no workload id for the
        // VM, so append no-ops before it ever connects to the helper (which
        // isn't running here).
        let dir = tempfile::tempdir().unwrap();
        let vk = SigningKey::from_bytes(&[5u8; 32]).verifying_key();
        let d = HostAgentDaemon::new("local", vk, 64 * 1024)
            .with_signer_helper(dir.path().join("helper.sock"));
        let sink = d.health_audit_sink();
        sink.append("ghost", serde_json::json!({"event": "x"}))
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn health_audit_sink_appends_host_category_entry_to_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let helper_sock = dir.path().join("signer-helper.sock");
        let key_path = dir.path().join("tenant-key.ed25519");
        std::fs::write(&key_path, [12u8; 32]).unwrap();
        let helper_task = start_helper(helper_sock.clone(), "local", key_path).await;

        let vk = SigningKey::from_bytes(&[5u8; 32]).verifying_key();
        let mut d = HostAgentDaemon::new("local", vk, 64 * 1024).with_signer_helper(&helper_sock);
        let reg = register(dir.path(), "vm-a", "local", None);
        let chain = PathBuf::from(&reg.workload_chain_path);
        d.apply(&register_control(reg)).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // The append does blocking helper I/O, so run it off the reactor.
        let sink = d.health_audit_sink();
        let fields = serde_json::json!({"event": "health.transition", "state": "unhealthy"});
        tokio::task::spawn_blocking(move || sink.append("vm-a", fields))
            .await
            .unwrap()
            .unwrap();

        // The health entry landed on vm-a's per-VM chain, chain-signed under the
        // helper's tenant key, recording the host category (not workload_audit).
        let verifying_key = SigningKey::from_bytes(&[12u8; 32]).verifying_key();
        assert_eq!(verify_workload_chain(&chain, &verifying_key).unwrap(), 1);

        // The entry's fields are stored as base64-encoded JCS bytes in the
        // on-disk `canonical` field; decode it to inspect the recorded category.
        let raw = std::fs::read_to_string(&chain).unwrap();
        let line: serde_json::Value = serde_json::from_str(raw.lines().next().unwrap()).unwrap();
        let canonical = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(line["canonical"].as_str().unwrap())
                .unwrap()
        };
        let entry: serde_json::Value = serde_json::from_slice(&canonical).unwrap();
        assert_eq!(entry["category"], "host");
        assert_eq!(entry["fields"]["event"], "health.transition");
        assert_eq!(entry["fields"]["state"], "unhealthy");
        assert_ne!(entry["category"], "workload_audit");

        helper_task.abort();
    }

    /// The decoded `canonical` entry of every line on a workload chain.
    fn chain_entries(chain: &Path) -> Vec<serde_json::Value> {
        use base64::Engine;
        std::fs::read_to_string(chain)
            .unwrap()
            .lines()
            .map(|line| {
                let line: serde_json::Value = serde_json::from_str(line).unwrap();
                let canonical = base64::engine::general_purpose::STANDARD
                    .decode(line["canonical"].as_str().unwrap())
                    .unwrap();
                serde_json::from_slice(&canonical).unwrap()
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn typed_capability_calls_reach_the_chain_without_argument_values() {
        use mvm_contract::protocol::agent_capability::CapabilityInvocation;
        use mvm_contract::protocol::agent_session::AgentRequestId;

        let dir = tempfile::tempdir().unwrap();
        let helper_sock = dir.path().join("signer-helper.sock");
        let key_path = dir.path().join("tenant-key.ed25519");
        std::fs::write(&key_path, [12u8; 32]).unwrap();
        let helper_task = start_helper(helper_sock.clone(), "local", key_path).await;

        let vk = SigningKey::from_bytes(&[5u8; 32]).verifying_key();
        let mut d = HostAgentDaemon::new("local", vk, 64 * 1024).with_signer_helper(&helper_sock);
        let emit = HostAuditV1Handler::capability_descriptors()
            .into_iter()
            .find(|descriptor| descriptor.id.verb == "emit")
            .unwrap();
        let mut reg = register(dir.path(), "vm-a", "local", None);
        reg.services_bindings = vec![ServiceId::parse("host.audit.v1").unwrap()];
        reg.capability_bindings = vec![emit.binding()];
        let sock = PathBuf::from(&reg.broker_listen_socket);
        let chain = PathBuf::from(&reg.workload_chain_path);
        d.apply(&register_control(reg)).unwrap();

        let call = |id: &str, digested: &serde_json::Value, sent: serde_json::Value| ServiceCall {
            service: ServiceId::parse("host.audit.v1").unwrap(),
            verb: "emit".into(),
            correlation_id: mvm_core::protocol::broker::CorrelationId::new("guest-picked-id"),
            payload: sent,
            capability: Some(
                CapabilityInvocation::from_payload(
                    emit.binding(),
                    AgentRequestId::parse(id).unwrap(),
                    digested,
                )
                .unwrap(),
            ),
        };
        let accepted = serde_json::json!({
            "ts": "2026-06-17T00:00:00Z",
            "fields": {"note": "accepted-argument-value"}
        });
        let refused = serde_json::json!({
            "ts": "2026-06-17T00:00:00Z",
            "fields": {"note": "refused-argument-value"}
        });
        for (call, expect_ok) in [
            (call("call-ok", &accepted, accepted.clone()), true),
            // The digest names one payload and the frame carries another.
            (call("call-refused", &accepted, refused), false),
        ] {
            let mut client = UnixStream::connect(&sock).await.unwrap();
            write_frame(&mut client, &call).await.unwrap();
            let resp: ServiceResponse = read_frame(&mut client, 64 * 1024).await.unwrap();
            assert_eq!(
                matches!(resp, ServiceResponse::Ok { .. }),
                expect_ok,
                "{resp:?}"
            );
        }

        let verifying_key = SigningKey::from_bytes(&[12u8; 32]).verifying_key();
        let entries = chain_entries(&chain);
        assert_eq!(
            verify_workload_chain(&chain, &verifying_key).unwrap(),
            entries.len()
        );
        let capability_events: Vec<&str> = entries
            .iter()
            .filter(|entry| entry["category"] == "host")
            .map(|entry| entry["fields"]["event"].as_str().unwrap())
            .collect();
        assert_eq!(
            capability_events,
            [
                "capability.registration",
                "capability.invoked",
                "capability.completed",
                "capability.refused",
            ]
        );
        // One call's entries share its invocation id as correlation id.
        let call_ok: Vec<_> = entries
            .iter()
            .filter(|entry| entry["correlation_id"] == "call-ok")
            .map(|entry| entry["fields"]["event"].as_str().unwrap())
            .collect();
        assert_eq!(call_ok, ["capability.invoked", "capability.completed"]);
        for entry in entries.iter().filter(|entry| entry["category"] == "host") {
            let text = entry.to_string();
            assert!(!text.contains("argument-value"), "{text}");
        }
        assert!(
            !entries
                .iter()
                .any(|entry| entry.to_string().contains("refused-argument-value")),
            "a refused argument never reaches the chain"
        );

        helper_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unbound_call_reaches_the_chain_without_the_guest_chosen_name() {
        let dir = tempfile::tempdir().unwrap();
        let helper_sock = dir.path().join("signer-helper.sock");
        let key_path = dir.path().join("tenant-key.ed25519");
        std::fs::write(&key_path, [12u8; 32]).unwrap();
        let helper_task = start_helper(helper_sock.clone(), "local", key_path).await;

        let vk = SigningKey::from_bytes(&[5u8; 32]).verifying_key();
        let mut d = HostAgentDaemon::new("local", vk, 64 * 1024).with_signer_helper(&helper_sock);
        let reg = register(dir.path(), "vm-a", "local", None);
        let sock = PathBuf::from(&reg.broker_listen_socket);
        let chain = PathBuf::from(&reg.workload_chain_path);
        d.apply(&register_control(reg)).unwrap();

        // host.audit.v1 is not bound for this VM.
        let response = emit_audit(&sock, "a").await;
        assert!(matches!(
            response,
            ServiceResponse::Err {
                code: mvm_core::protocol::broker::ServiceErrorCode::NotBound,
                ..
            }
        ));

        let entries = chain_entries(&chain);
        let refused: Vec<_> = entries
            .iter()
            .filter(|entry| entry["fields"]["event"] == "capability.refused")
            .collect();
        assert_eq!(refused.len(), 1, "{entries:?}");
        assert_eq!(refused[0]["fields"]["code"], "not_registered");
        assert!(!refused[0].to_string().contains("host.audit.v1"));

        helper_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_registration_that_fails_late_is_removed_from_the_signer_helper() {
        use mvm_core::protocol::audit_signer::{AppendEntryRequest, AppendEntryResponse};

        let dir = tempfile::tempdir().unwrap();
        let helper_sock = dir.path().join("signer-helper.sock");
        let key_path = dir.path().join("tenant-key.ed25519");
        std::fs::write(&key_path, [12u8; 32]).unwrap();
        let helper_task = start_helper(helper_sock.clone(), "local", key_path).await;

        let vk = SigningKey::from_bytes(&[5u8; 32]).verifying_key();
        let mut d = HostAgentDaemon::new("local", vk, 64 * 1024).with_signer_helper(&helper_sock);
        let emit = HostAuditV1Handler::capability_descriptors().remove(0);
        let mut reg = register(dir.path(), "vm-a", "local", None);
        // A repeated admission fails after the helper has taken the VM.
        reg.capability_bindings = vec![emit.binding(), emit.binding()];
        d.apply(&register_control(reg)).unwrap_err();
        assert!(!d.is_registered("vm-a"));

        let response = AuditClient::new_signer_helper(helper_sock, "vm-a".to_string())
            .append(&AppendEntryRequest::AppendEntry {
                request_id: "after-failure".into(),
                category: HOST_AUDIT_CATEGORY.into(),
                ts: "2026-06-17T00:00:00Z".into(),
                workload_id: "wl-vm-a".into(),
                tenant_id: "local".into(),
                session_id: "wl-vm-a".into(),
                correlation_id: "after-failure".into(),
                fields: serde_json::json!({"event": "probe"}),
            })
            .await
            .unwrap();
        assert!(
            matches!(response, AppendEntryResponse::Err { .. }),
            "the helper still serves the failed VM: {response:?}"
        );

        helper_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_skipped_restore_is_recorded_on_that_vms_chain() {
        let dir = tempfile::tempdir().unwrap();
        let helper_sock = dir.path().join("signer-helper.sock");
        let key_path = dir.path().join("tenant-key.ed25519");
        std::fs::write(&key_path, [12u8; 32]).unwrap();
        let helper_task = start_helper(helper_sock.clone(), "local", key_path).await;
        let blocker = dir.path().join("not-a-dir");
        std::fs::write(&blocker, b"").unwrap();
        let mut bad = register(dir.path(), "vm-1", "local", None);
        bad.broker_listen_socket = blocker.join("b.sock").to_string_lossy().into_owned();
        let good = register(dir.path(), "vm-2", "local", None);
        let journal_path = dir.path().join("registrations.json");
        RegistrationJournal::new(journal_path.clone())
            .store([&bad, &good].into_iter())
            .unwrap();

        let vk = SigningKey::from_bytes(&[5u8; 32]).verifying_key();
        let mut d = HostAgentDaemon::new("local", vk, 64 * 1024)
            .with_signer_helper(&helper_sock)
            .with_registration_journal(&journal_path);
        assert_eq!(d.restore_journaled_registrations().unwrap(), 1);

        let entries = chain_entries(Path::new(&bad.workload_chain_path));
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0]["category"], HOST_AUDIT_CATEGORY);
        assert_eq!(entries[0]["fields"]["event"], "registration.restore_failed");

        helper_task.abort();
    }

    #[tokio::test]
    async fn a_restore_that_serves_nothing_fails_and_keeps_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let journal_path = dir.path().join("registrations.json");
        let journal = RegistrationJournal::new(journal_path.clone());
        let other_tenant = register(dir.path(), "vm-1", "someone-else", None);
        journal.store([&other_tenant].into_iter()).unwrap();

        let mut d = daemon("local").with_registration_journal(&journal_path);
        d.restore_journaled_registrations().unwrap_err();
        assert_eq!(journal.load().unwrap(), [other_tenant]);
    }

    #[tokio::test]
    async fn one_unrestorable_registration_does_not_stop_or_forget_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let journal_path = dir.path().join("registrations.json");
        let blocker = dir.path().join("not-a-dir");
        std::fs::write(&blocker, b"").unwrap();
        // Sorted first by vm id, so it is replayed before the good one.
        let mut bad = register(dir.path(), "vm-1", "local", None);
        bad.broker_listen_socket = blocker.join("b.sock").to_string_lossy().into_owned();
        let good = register(dir.path(), "vm-2", "local", None);
        let journal = RegistrationJournal::new(journal_path.clone());
        journal.store([&bad, &good].into_iter()).unwrap();

        let mut d = daemon("local").with_registration_journal(&journal_path);
        assert_eq!(d.restore_journaled_registrations().unwrap(), 1);
        assert!(d.is_registered("vm-2"));
        assert!(!d.is_registered("vm-1"));

        // A later write keeps the failed one for the next restart to retry.
        d.apply(&register_control(register(
            dir.path(),
            "vm-3",
            "local",
            None,
        )))
        .unwrap();
        let ids = |journal: &RegistrationJournal| {
            let loaded = journal.load().unwrap();
            loaded.into_iter().map(|r| r.vm_id).collect::<Vec<_>>()
        };
        assert_eq!(ids(&journal), ["vm-1", "vm-2", "vm-3"]);

        d.apply(&ControlRequest::Deregister(DeregisterVm {
            vm_id: "vm-1".into(),
        }))
        .unwrap();
        assert_eq!(ids(&journal), ["vm-2", "vm-3"]);
    }
}

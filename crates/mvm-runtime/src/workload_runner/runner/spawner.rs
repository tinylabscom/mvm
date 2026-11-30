//! The per-VM gating-endpoint spawn seam.
//!
//! Behind a trait so the runner is unit-testable with no real VM and no real
//! endpoint process; the production impl is the one host-side egress bridge
//! (the claim-10 gate plus claims 12/13 substitution).

use super::*;

use mvm_core::crypto::secret_binding::FileBindingStore;
use mvm_vmm::host::network_endpoint_spawn::{
    EgressTlsDelivery, build_egress_tls_delivery, load_egress_tls_delivery,
    persist_egress_tls_delivery,
};

/// Where this boot's FlowMux identity comes from.
///
/// A cold boot mints one and hands the guest a drive carrying it. A warm claim
/// cannot: the child restores from its parent's memory image, so it already
/// holds the parent's signing key and there is no path back into a running
/// guest's memory to replace it. The child's endpoint therefore pins the key
/// its guest actually has, read from what the parent persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowMuxIdentitySource<'a> {
    /// Mint a fresh identity for this boot and emit a drive to attach.
    Mint,
    /// Inherit the identity the parent at this state dir persisted.
    InheritFrom(&'a Path),
}

/// What the workload runner needs to stand up the per-VM gating endpoint.
pub struct NetworkEndpointSpawnRequest<'a> {
    pub vm_name: &'a str,
    pub state_dir: &'a Path,
    pub tenant: &'a str,
    pub audit: Option<&'a mvm_core::audit_sink::AuditContext>,
    pub secrets: &'a [SecretBinding],
    pub redaction: &'a RedactionPolicy,
    pub network_policy: &'a NetworkPolicy,
    /// Transport-neutral resource ceilings from the admitted plan.
    pub network_limits: mvm_core::plan::NetworkLimits,
    /// Exact signed ingress mappings owned by this endpoint.
    pub ingress: &'a [mvm_core::plan::IngressMapping],
    /// Verified cold plan for optional per-boot mailbox reader key delivery.
    pub reader_plan: Option<&'a mvm_core::plan::ExecutionPlan>,
    /// Exact public mailbox target supplied by the admitted VM-scoped provider.
    pub mailbox_conversation: Option<&'a mvm_core::mailbox::conversation_wire::ConversationTarget>,
    /// Guest-only actor material minted once by the admitted cold-boot owner.
    pub actor: Option<mvm_vmm::host::actor_identity::ActorGuestProjection<'a>>,
    /// Where the guest's half of the authenticated session comes from.
    pub identity: FlowMuxIdentitySource<'a>,
}

/// A stood-up endpoint: the channel, and the drive the guest reads its identity
/// from when this boot minted one.
pub struct SpawnedEndpoint {
    /// The host UDS the guest's `EGRESS_PORT` relays to.
    pub egress_uds: PathBuf,
    /// The identity drive to attach to the guest. `None` for a warm claim,
    /// whose guest already holds its key in restored memory.
    pub identity_drive: Option<PathBuf>,
}

/// Stand up the per-VM gating endpoint. The one host-side egress bridge
/// (claim-10 gate + claims 12/13 substitution).
pub trait NetworkEndpointSpawner: Send + Sync {
    fn spawn(&self, req: &NetworkEndpointSpawnRequest<'_>) -> Result<SpawnedEndpoint>;
    /// Provision authentication without starting an endpoint or granting egress.
    fn prepare_identity(&self, req: &NetworkEndpointSpawnRequest<'_>) -> Result<Option<PathBuf>>;
    /// For a boot with no endpoint, start its VM-lifetime telemetry collector
    /// on its own and record whether the boot is provisioned for it. Never
    /// fails a launch: a collector that cannot start costs telemetry only.
    fn start_telemetry_without_endpoint(
        &self,
        _req: &NetworkEndpointSpawnRequest<'_>,
    ) -> TelemetryStart {
        TelemetryStart::default()
    }
}

/// What [`NetworkEndpointSpawner::start_telemetry_without_endpoint`] did:
/// whether the boot asserts telemetry, and the collector start it owes.
///
/// A cold boot's start runs beside the boot, so it costs the launch nothing.
/// A warm claim's is held until the claim has succeeded: the claim is the
/// launch's critical path, and a collector starting during it competes with
/// it for the host and the guest.
#[derive(Default)]
pub struct TelemetryStart {
    /// The boot is provisioned: its guest serves the telemetry listener.
    pub provisioned: bool,
    pending: Option<std::thread::JoinHandle<()>>,
    deferred: Option<Box<dyn FnOnce() + Send>>,
}

impl TelemetryStart {
    /// A provisioned boot with no collector start owed (a test double's).
    pub fn provisioned(provisioned: bool) -> Self {
        Self {
            provisioned,
            ..Self::default()
        }
    }

    fn running(pending: std::thread::JoinHandle<()>) -> Self {
        Self {
            provisioned: true,
            pending: Some(pending),
            deferred: None,
        }
    }

    fn deferred(start: Box<dyn FnOnce() + Send>) -> Self {
        Self {
            provisioned: true,
            pending: None,
            deferred: Some(start),
        }
    }

    /// The launch succeeded: start a held collector now, beside the
    /// workload, without waiting for it.
    pub fn release(&mut self) {
        if let Some(start) = self.deferred.take() {
            let _ = std::thread::Builder::new()
                .name("mvm-telemetry-start".into())
                .spawn(start);
        }
    }

    /// The launch failed: a held start is dropped, never begun; one already
    /// running is waited for, so whoever reaps finds what it started.
    pub fn abandon(&mut self) {
        self.deferred = None;
        if let Some(pending) = self.pending.take() {
            let _ = pending.join();
        }
    }
}

/// The production `NetworkEndpointSpawner`: spawns the real `mvm-network-endpoint`
/// over the in-process-VMM UDS transport.
pub struct RealNetworkEndpointSpawner;

fn workload_audit<'a>(
    req: &'a NetworkEndpointSpawnRequest<'_>,
) -> Result<&'a mvm_core::audit_sink::AuditContext> {
    let audit = req
        .audit
        .context("workload endpoint has no admitted audit context")?;
    let plan = audit
        .plan()
        .context("workload endpoint cannot use builder audit identity")?;
    audit.validate_for(req.tenant, &plan.workload.0)?;
    Ok(audit)
}

pub(super) fn telemetry_for_boot(
    collection_enabled: bool,
    identity: FlowMuxIdentitySource<'_>,
) -> bool {
    // A fresh boot asserts telemetry on its own command line. A restored guest
    // keeps its standby parent's, so it serves the listener exactly when the
    // parent asserted it; a collector for a child whose parent did not would
    // dial a guest that never listens.
    collection_enabled
        && match identity {
            FlowMuxIdentitySource::Mint => true,
            FlowMuxIdentitySource::InheritFrom(parent) => {
                mvm_vmm::host::telemetry_provisioning::boot_is_provisioned(parent)
            }
        }
}

/// Assert telemetry on a standby parent's command line when collection is on,
/// and record it, so every child claimed from it serves the listener its own
/// collector dials. The parent itself gets no collector: nothing it records
/// before it is snapshotted belongs to a workload. A parent whose provisioning
/// cannot be recorded asserts nothing, and its children are simply not
/// collected; the pool is not refused over telemetry.
pub(super) fn assert_standby_telemetry(state_dir: &Path, cmdline: &mut String) {
    let enabled = mvm_vmm::host::telemetry_provisioning::telemetry_collection_enabled();
    let recorded =
        mvm_vmm::host::telemetry_provisioning::record_boot_provisioning(state_dir, enabled);
    if let Err(error) = &recorded {
        tracing::warn!(
            state_dir = %state_dir.display(),
            error = %error,
            "standby parent telemetry provisioning not recorded; its children are not collected"
        );
    }
    if enabled && recorded.is_ok() {
        if !cmdline.is_empty() {
            cmdline.push(' ');
        }
        cmdline.push_str("mvm.telemetry=1");
    }
}

/// Provision a parent's guest key without tenant workload authority or egress.
pub(super) fn prepare_standby_identity(
    spawner: &dyn NetworkEndpointSpawner,
    spec: &StandbySpec,
) -> std::result::Result<Option<PathBuf>, StandbyError> {
    spawner
        .prepare_identity(&NetworkEndpointSpawnRequest {
            vm_name: &spec.id,
            state_dir: Path::new(&spec.vm_state_dir),
            tenant: "local",
            audit: None,
            secrets: &[],
            redaction: &RedactionPolicy::default(),
            network_policy: &NetworkPolicy::deny_all(),
            network_limits: mvm_core::plan::NetworkLimits::default(),
            ingress: &[],
            reader_plan: None,
            mailbox_conversation: None,
            actor: None,
            identity: FlowMuxIdentitySource::Mint,
        })
        .map_err(|error| {
            StandbyError::SpawnFailed(format!("provision standby guest identity: {error:#}"))
        })
}

impl NetworkEndpointSpawner for RealNetworkEndpointSpawner {
    fn prepare_identity(&self, req: &NetworkEndpointSpawnRequest<'_>) -> Result<Option<PathBuf>> {
        let anchor_path = mvm_core::config::mvm_keys_dir()
            .join(mvm_vmm::host::broker_services_spawn::HOST_SIGNER_PUB);
        mvm_vmm::host::telemetry_provisioning::record_boot_provisioning(req.state_dir, false)
            .context("clearing telemetry provisioning for a boot without an endpoint")?;
        prepare_observation_identity(req, &anchor_path)
    }

    fn start_telemetry_without_endpoint(
        &self,
        req: &NetworkEndpointSpawnRequest<'_>,
    ) -> TelemetryStart {
        if !telemetry_for_boot(
            mvm_vmm::host::telemetry_provisioning::telemetry_collection_enabled(),
            req.identity,
        ) {
            return TelemetryStart::default();
        }
        // The provisioning decision is made now, because the guest's command
        // line is built from it; the collector itself starts beside the boot.
        // If it cannot start, its absent status says so and the guest's
        // listener simply waits to be dialed.
        if let Err(error) =
            mvm_vmm::host::telemetry_provisioning::record_boot_provisioning(req.state_dir, true)
        {
            tracing::warn!(
                vm = req.vm_name,
                error = %error,
                "recording telemetry provisioning failed; booting without it"
            );
            return TelemetryStart::default();
        }
        let vm_name = req.vm_name.to_string();
        let tenant = req.tenant.to_string();
        let state_dir = req.state_dir.to_path_buf();
        let redaction = req.redaction.clone();
        let start = move || {
            let started = std::time::Instant::now();
            let outcome = mvm_vmm::host::network_endpoint_spawn::spawn_telemetry_collector(
                &vm_name, &tenant, &state_dir, &redaction,
            );
            tracing::debug!(
                vm = vm_name,
                started = outcome.is_ok(),
                elapsed_us = started.elapsed().as_micros() as u64,
                "telemetry collector start"
            );
            if let Err(error) = outcome {
                tracing::warn!(
                    vm = vm_name,
                    error = format!("{error:#}"),
                    "telemetry collector did not start; the VM runs without it"
                );
            }
        };
        if matches!(req.identity, FlowMuxIdentitySource::InheritFrom(_)) {
            return TelemetryStart::deferred(Box::new(start));
        }
        match std::thread::Builder::new()
            .name("mvm-telemetry-start".into())
            .spawn(start)
        {
            Ok(pending) => TelemetryStart::running(pending),
            Err(error) => {
                tracing::warn!(vm = req.vm_name, error = %error, "telemetry start thread failed");
                let _ = mvm_vmm::host::telemetry_provisioning::record_boot_provisioning(
                    req.state_dir,
                    false,
                );
                TelemetryStart::default()
            }
        }
    }

    fn spawn(&self, req: &NetworkEndpointSpawnRequest<'_>) -> Result<SpawnedEndpoint> {
        self.spawn_retained(req).map(|(endpoint, _child)| endpoint)
    }
}

impl RealNetworkEndpointSpawner {
    /// Preserve the original helper while using the ordinary identity and handshake path.
    pub(crate) fn spawn_retained(
        &self,
        req: &NetworkEndpointSpawnRequest<'_>,
    ) -> Result<(SpawnedEndpoint, std::process::Child)> {
        self.spawn_retained_with_profile(
            req,
            mvm_vmm::host::network_endpoint_spawn::EndpointLifetime::Vm,
            true,
        )
    }

    /// Actor-owned helpers have no asynchronous telemetry collector.
    pub(crate) fn spawn_actor_retained(
        &self,
        req: &NetworkEndpointSpawnRequest<'_>,
    ) -> Result<(SpawnedEndpoint, std::process::Child)> {
        self.spawn_retained_with_profile(
            req,
            mvm_vmm::host::network_endpoint_spawn::EndpointLifetime::Launcher,
            false,
        )
    }

    fn spawn_retained_with_profile(
        &self,
        req: &NetworkEndpointSpawnRequest<'_>,
        lifetime: mvm_vmm::host::network_endpoint_spawn::EndpointLifetime,
        collection: bool,
    ) -> Result<(SpawnedEndpoint, std::process::Child)> {
        let audit = workload_audit(req)?;
        use mvm_vmm::host::flowmux_identity::{
            FlowMuxIdentityMaterial, IDENTITY_DRIVE_FILE, IdentityDriveContents,
            load_inheritable_identity,
        };
        use mvm_vmm::host::network_endpoint_spawn::FlowMuxIdentitySpawnConfig;

        let uds = vm_network_endpoint_socket(req.vm_name);
        let egress_ca = BootEgressCa::resolve(req)?;
        let (identity, identity_drive) = match req.identity {
            FlowMuxIdentitySource::Mint => {
                let material = FlowMuxIdentityMaterial::mint_from_host_signer(req.vm_name)
                    .context("minting this boot's FlowMux identity")?;
                let reader_boot = mint_mailbox_reader_boot(req, material.guest_verifying_key())?;
                let conversation = mailbox_conversation_binding(
                    req,
                    reader_boot.as_ref().map(|(_, binding)| binding),
                )?;
                let drive = req.state_dir.join(IDENTITY_DRIVE_FILE);
                material.write_drive_with(
                    &drive,
                    &IdentityDriveContents {
                        ingress: req.ingress,
                        egress_ca_cert_pem: egress_ca.guest_cert_pem(),
                        mailbox_ack_key: reader_boot.as_ref().map(|(key, _)| key),
                        mailbox_reader_boot: reader_boot.as_ref().map(|(_, binding)| binding),
                        mailbox_conversation: conversation.as_ref(),
                        actor: req.actor,
                    },
                )?;
                persist_mailbox_reader_boot(req, reader_boot.as_ref().map(|(_, binding)| binding))?;
                // Persisted so a warm child claimed from this VM pins the key
                // its restored guest actually holds.
                material.persist_inheritable(req.state_dir)?;
                (material.spawn_config().clone(), Some(drive))
            }
            FlowMuxIdentitySource::InheritFrom(parent_state_dir) => {
                anyhow::ensure!(
                    req.actor.is_none() && req.mailbox_conversation.is_none(),
                    "actor identity cannot be inherited by a warm boot"
                );
                clear_mailbox_reader_boot(req.state_dir)?;
                let inherited =
                    load_inheritable_identity(parent_state_dir)?.with_context(|| {
                        format!(
                            "parent at {} persisted no FlowMux identity, so a claimed child's \
                         endpoint has no key to pin — refusing rather than minting one the \
                         restored guest does not hold",
                            parent_state_dir.display()
                        )
                    })?;
                (
                    FlowMuxIdentitySpawnConfig {
                        session_id: inherited.session_id,
                        host_signing_key_base64: host_signer_key_base64()?,
                        guest_verifying_key_base64: inherited.guest_verifying_key_base64,
                    },
                    None,
                )
            }
        };

        // Same seam for minted and inherited identities: the boot the endpoint
        // authenticates is the boot the telemetry dialer must expect.
        mvm_vmm::host::telemetry_registration::register_telemetry_boot(
            req.state_dir,
            req.vm_name,
            &identity.guest_verifying_key_base64,
        )
        .context("registering this boot's telemetry identity")?;

        let telemetry = collection
            && telemetry_for_boot(
                mvm_vmm::host::telemetry_provisioning::telemetry_collection_enabled(),
                req.identity,
            );
        let child = mvm_vmm::host::network_endpoint_spawn::spawn_network_endpoint_retained(
            SubstitutionSpawnParams {
                vm_name: req.vm_name,
                state_dir: req.state_dir,
                // Owned actors retain the direct serving child, never a keeper
                // whose separate secret-holding child could outlive its exit.
                lifetime,
                telemetry,
                tenant: req.tenant,
                audit: audit.clone(),
                secrets: req.secrets,
                redaction: req.redaction,
                transport: EndpointTransport::Uds { path: uds.clone() },
                // None ⇒ resolve host config, then ambient proxy variables inside
                // `spawn_network_endpoint` for every backend.
                egress_proxy: None,
                session_marker: None,
                tls_intermediate: egress_ca.endpoint_tls(),
                network_policy: Some(req.network_policy),
                network_limits: req.network_limits,
                ingress: req.ingress,
                resolver_remote: None,
                binding_store_dir: None,
                flowmux_identity: Some(identity),
            },
        )?;
        let endpoint = finish_endpoint_spawn(
            req.vm_name,
            req.state_dir,
            telemetry,
            SpawnedEndpoint {
                egress_uds: uds,
                identity_drive,
            },
        );
        match endpoint {
            Ok(endpoint) => Ok((endpoint, child)),
            Err(error) => Err(mvm_vmm::host::retained_spawn::rollback(error, child)),
        }
    }
}

fn mint_mailbox_reader_boot(
    req: &NetworkEndpointSpawnRequest<'_>,
    guest_identity: ed25519_dalek::VerifyingKey,
) -> Result<
    Option<(
        mvm_vmm::host::flowmux_identity::MailboxAckKeyMaterial,
        mvm_vmm::host::flowmux_identity::MailboxReaderBootBinding,
    )>,
> {
    req.reader_plan
        .filter(|plan| plan.mailbox.is_some())
        .map(|plan| {
            let key = mvm_vmm::host::flowmux_identity::MailboxAckKeyMaterial::mint()?;
            let mut binding = mvm_vmm::host::flowmux_identity::MailboxReaderBootBinding::mint(
                plan,
                guest_identity,
                key.verifying_key().to_bytes(),
            )?;
            if let Some(actor) = req.actor {
                let mut boot = [0u8; 32];
                hex::decode_to_slice(&actor.binding().boot_id, &mut boot)
                    .context("actor boot identity must be canonical hex")?;
                binding.boot = mvm_contract::protocol::mailbox::BootId::from_bytes(boot);
            }
            Ok((key, binding))
        })
        .transpose()
}

fn mailbox_conversation_binding(
    req: &NetworkEndpointSpawnRequest<'_>,
    reader: Option<&mvm_core::mailbox::reader::MailboxReaderBootBinding>,
) -> Result<Option<mvm_core::mailbox::conversation_wire::ConversationBinding>> {
    let Some(target) = req.mailbox_conversation else {
        return Ok(None);
    };
    let plan = req
        .reader_plan
        .context("mailbox conversation requires an admitted reader plan")?;
    anyhow::ensure!(
        plan.workflow.is_some() && req.audit.and_then(|audit| audit.plan()) == Some(plan),
        "mailbox conversation requires exact admitted workflow context"
    );
    let reader = reader.context("mailbox conversation requires fresh reader credentials")?;
    reader.check_plan(plan)?;
    target
        .bind(reader)
        .map(Some)
        .map_err(|_| anyhow::anyhow!("provider mailbox target differs from admitted reader grant"))
}

fn clear_mailbox_reader_boot(state_dir: &Path) -> Result<()> {
    let path = state_dir.join(mvm_vmm::host::flowmux_identity::MAILBOX_READER_BOOT_FILE);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("retire {}", path.display())),
    }
}

fn persist_mailbox_reader_boot(
    req: &NetworkEndpointSpawnRequest<'_>,
    binding: Option<&mvm_vmm::host::flowmux_identity::MailboxReaderBootBinding>,
) -> Result<()> {
    match (req.reader_plan, binding) {
        (Some(plan), Some(binding)) => {
            binding.check_plan(plan)?;
            binding.persist(req.state_dir)
        }
        (None, None) => clear_mailbox_reader_boot(req.state_dir),
        _ => anyhow::bail!("mailbox reader key projection disagrees with admitted plan"),
    }
}

fn prepare_observation_identity(
    req: &NetworkEndpointSpawnRequest<'_>,
    anchor_path: &Path,
) -> Result<Option<PathBuf>> {
    use base64::Engine as _;
    use mvm_vmm::host::flowmux_identity::{
        GuestIdentityMaterial, IDENTITY_DRIVE_FILE, IdentityDriveContents, InheritableIdentity,
        load_inheritable_identity,
    };

    let (identity, drive) = match req.identity {
        FlowMuxIdentitySource::Mint => {
            let anchor = mvm_agentd::vsock::load_host_signer_verifying_key(anchor_path)?
                .context("guest observations require the host signer public anchor")?;
            let guest = GuestIdentityMaterial::mint(anchor)?;
            let reader_boot = mint_mailbox_reader_boot(req, guest.verifying_key())?;
            let conversation = mailbox_conversation_binding(
                req,
                reader_boot.as_ref().map(|(_, binding)| binding),
            )?;
            let drive = req.state_dir.join(IDENTITY_DRIVE_FILE);
            guest.write_drive_with(
                &drive,
                &IdentityDriveContents {
                    mailbox_ack_key: reader_boot.as_ref().map(|(key, _)| key),
                    mailbox_reader_boot: reader_boot.as_ref().map(|(_, binding)| binding),
                    mailbox_conversation: conversation.as_ref(),
                    actor: req.actor,
                    ..IdentityDriveContents::default()
                },
            )?;
            persist_mailbox_reader_boot(req, reader_boot.as_ref().map(|(_, binding)| binding))?;
            (
                InheritableIdentity {
                    session_id: req.vm_name.to_string(),
                    guest_verifying_key_base64: base64::engine::general_purpose::STANDARD
                        .encode(guest.verifying_key().as_bytes()),
                },
                Some(drive),
            )
        }
        FlowMuxIdentitySource::InheritFrom(parent) => {
            anyhow::ensure!(
                req.actor.is_none() && req.mailbox_conversation.is_none(),
                "actor identity cannot be inherited by a warm boot"
            );
            clear_mailbox_reader_boot(req.state_dir)?;
            let identity = load_inheritable_identity(parent)?
                .context("restored guest has no registered observation identity")?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(&identity.guest_verifying_key_base64)
                .context("invalid registered guest public key encoding")?;
            let key: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid registered guest public key length"))?;
            ed25519_dalek::VerifyingKey::from_bytes(&key)
                .context("invalid registered guest public key")?;
            (identity, None)
        }
    };
    identity.persist(req.state_dir)?;
    mvm_vmm::host::telemetry_registration::register_telemetry_boot(
        req.state_dir,
        req.vm_name,
        &identity.guest_verifying_key_base64,
    )
    .context("registering this boot's telemetry identity")?;
    Ok(drive)
}

/// This boot's egress CA, in the two shapes its two consumers need.
///
/// Both come off one value, so an endpoint cannot be configured to terminate
/// for a guest that was handed no certificate. That pairing is the whole point:
/// terminating under a certificate the guest does not trust turns a clean
/// refusal into a TLS verification failure the workload cannot act on.
// allow(secret-debug): `EgressTlsDelivery`'s own `Debug` is hand-written and
// redacts the key, so deriving here cannot print one.
#[derive(Debug)]
struct BootEgressCa(Option<EgressTlsDelivery>);

impl BootEgressCa {
    /// Resolve the CA for this boot, or nothing when it terminates nothing.
    ///
    /// A cold boot mints one over the destinations the plan's secret bindings
    /// admit and persists it; a warm claim reads its parent's, because the
    /// restored child already trusts the parent's certificate in memory and
    /// there is no path back into a running guest to replace it. A boot whose
    /// plan binds no destination gets nothing, which is what leaves the
    /// endpoint refusing rather than terminating.
    fn resolve(req: &NetworkEndpointSpawnRequest<'_>) -> Result<Self> {
        // Both arms need this. A claimed child's substitution registry is built
        // from the *child's* plan, so its bound destinations are the ones the
        // inherited certificate has to cover.
        let bindings = FileBindingStore::default_location()
            .context("opening the host secret-binding store")?;
        let mut hosts =
            mvm_core::crypto::secret_binding::bound_hosts(req.secrets, req.tenant, &bindings)
                .context("resolving the destinations this workload's secrets are bound to")?;
        // A route whose rules the plan grants interception for is terminated
        // too, so the certificate has to cover it.
        for host in req.network_policy.intercepted_route_hosts() {
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        match req.identity {
            FlowMuxIdentitySource::InheritFrom(parent_state_dir) => {
                Self::inherit(parent_state_dir, req.state_dir, &hosts)
            }
            FlowMuxIdentitySource::Mint => Self::mint(&hosts, req.state_dir),
        }
    }

    /// Mint and persist a CA name-constrained to `bound_hosts`. An empty set is
    /// not an error: a workload with nothing bound has nothing terminated.
    fn mint(bound_hosts: &[String], state_dir: &Path) -> Result<Self> {
        if bound_hosts.is_empty() {
            return Ok(Self(None));
        }
        let borrowed: Vec<&str> = bound_hosts.iter().map(String::as_str).collect();
        let delivery = build_egress_tls_delivery(&borrowed)?;
        persist_egress_tls_delivery(state_dir, &delivery)?;
        Ok(Self(Some(delivery)))
    }

    /// Take the CA the parent persisted, recording it in the child's own state
    /// dir — which is where the child's stop path and any further claim look.
    ///
    /// A claimed child gets its parent's certificate because that is the one its
    /// restored guest trusts, but it gets its **own** plan's secret bindings, so
    /// the two can disagree: a child binding a destination the parent did not
    /// would otherwise be handed a terminating endpoint whose leaves fall
    /// outside the certificate's permitted subtrees. Every conforming verifier
    /// rejects those inside the guest's own TLS stack, after the flow was
    /// admitted and with nothing recorded about why. Refuse the claim instead,
    /// naming the destination — the same fail-closed shape as a parent that
    /// persisted no FlowMux identity.
    fn inherit(parent_state_dir: &Path, state_dir: &Path, bound_hosts: &[String]) -> Result<Self> {
        let Some(inherited) = load_egress_tls_delivery(parent_state_dir)? else {
            // The parent terminated nothing. A child that binds a destination
            // has no certificate for it and no way to be given one.
            if let Some(host) = bound_hosts.first() {
                anyhow::bail!(
                    "this workload binds a secret to {host}, but the parent it is claimed \
                     from terminated nothing, so its guest trusts no egress certificate — \
                     refusing rather than admitting a flow whose TLS the guest would reject"
                );
            }
            return Ok(Self(None));
        };
        if let Some(host) = inherited.first_unpermitted(bound_hosts) {
            anyhow::bail!(
                "this workload binds a secret to {host}, which the egress certificate \
                 inherited from the parent at {} does not permit (it permits {:?}). A claimed \
                 child cannot be handed a different certificate — its guest already trusts \
                 the parent's — so the claim is refused rather than terminating under one \
                 the guest would reject.",
                parent_state_dir.display(),
                inherited.bound_hosts(),
            );
        }
        persist_egress_tls_delivery(state_dir, &inherited)?;
        Ok(Self(Some(inherited)))
    }

    /// The certificate to put on the guest's identity drive. Never the key.
    fn guest_cert_pem(&self) -> Option<&str> {
        self.0.as_ref().map(EgressTlsDelivery::cert_pem)
    }

    /// The cert+key the endpoint terminates under — `Some` only when the guest
    /// was handed the matching certificate above.
    fn endpoint_tls(&self) -> Option<(String, String)> {
        self.0
            .as_ref()
            .map(|ca| (ca.cert_pem().to_string(), ca.key_pem().to_string()))
    }
}

/// The host signer, base64-encoded for the endpoint's stdin.
fn host_signer_key_base64() -> Result<String> {
    use base64::Engine as _;
    let path = mvm_core::config::mvm_keys_dir()
        .join(mvm_vmm::host::broker_services_spawn::HOST_SIGNER_KEY);
    let bytes = std::fs::read(&path)
        .with_context(|| format!("reading the host signer key at {}", path.display()))?;
    anyhow::ensure!(
        bytes.len() == 32,
        "host signer key at {} is {} bytes, expected 32",
        path.display(),
        bytes.len()
    );
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

fn finish_endpoint_spawn(
    vm_name: &str,
    state_dir: &Path,
    telemetry: bool,
    spawned: SpawnedEndpoint,
) -> Result<SpawnedEndpoint> {
    // The caller receives its cleanup guard only after this fallible handoff.
    let mut guard = mvm_vmm::host::network_endpoint_spawn::EndpointGuard::new(vm_name);
    mvm_vmm::host::telemetry_provisioning::record_boot_provisioning(state_dir, telemetry)
        .context("recording this boot's telemetry provisioning")?;
    guard.defuse();
    Ok(spawned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actor_owned_spawn_retains_direct_endpoint_process_not_vm_keeper() {
        use mvm_core::util::test_env::TestEnv;
        use std::os::unix::fs::PermissionsExt;
        let _guard = crate::base::runtime_meta::HOME_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let home = tempfile::tempdir().unwrap();
        let mut env = TestEnv::new();
        env.isolate_mvm_home(home.path());
        let keys = mvm_core::config::mvm_keys_dir();
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::write(
            keys.join(mvm_vmm::host::broker_services_spawn::HOST_SIGNER_KEY),
            [7u8; 32],
        )
        .unwrap();
        let pid_capture = home.path().join("serving.pid");
        let stub = home.path().join("endpoint");
        std::fs::write(&stub, format!(
            "#!/bin/sh\nif [ \"$1\" = '{}' ]; then printf '%s' '{}'; exit 0; fi\n[ \"$#\" -eq 0 ] || exit 91\nprintf '%s' \"$$\" > '{}'\ncat >/dev/null\nprintf '%s\\n' '{{\"env\":[],\"input_fingerprints\":[]}}'\nexec sleep 30\n",
            mvm_core::helper_contract::CONTRACT_PROBE_FLAG,
            mvm_core::helper_contract::probe_response("mvm-network-endpoint"),
            pid_capture.display(),
        )).unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
        env.set("MVM_SUBSTITUTION_ENDPOINT_PATH", &stub);
        let state = vm_state_dir("actor-direct-endpoint");
        std::fs::create_dir_all(&state).unwrap();
        let audit = mvm_core::audit_sink::AuditContext::Workload {
            plan: Box::new(
                mvm_core::plan::test_support::PlanFixture::new()
                    .tenant("local")
                    .build(),
            ),
        };
        let request = NetworkEndpointSpawnRequest {
            vm_name: "actor-direct-endpoint",
            state_dir: &state,
            tenant: "local",
            audit: Some(&audit),
            secrets: &[],
            redaction: &RedactionPolicy::default(),
            network_policy: &NetworkPolicy::deny_all(),
            network_limits: mvm_core::plan::NetworkLimits::default(),
            ingress: &[],
            reader_plan: None,
            mailbox_conversation: None,
            actor: None,
            identity: FlowMuxIdentitySource::Mint,
        };
        let (_, mut child) = RealNetworkEndpointSpawner
            .spawn_actor_retained(&request)
            .unwrap();
        let reported = std::fs::read_to_string(pid_capture)
            .unwrap()
            .parse::<u32>()
            .unwrap();
        let original = child.id();
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(
            original, reported,
            "the retained process is the serving child itself"
        );
        assert!(!mvm_vmm::host::telemetry_provisioning::boot_is_provisioned(
            &state
        ));
    }

    #[test]
    fn endpoint_provisioning_failure_reaps_the_spawned_process_and_sidecars() {
        check_endpoint_provisioning_handoff(true);
    }

    #[test]
    fn endpoint_provisioning_success_preserves_the_spawned_process_and_sidecars() {
        check_endpoint_provisioning_handoff(false);
    }

    fn check_endpoint_provisioning_handoff(fail: bool) {
        use mvm_core::util::test_env::TestEnv;
        use mvm_vmm::host::network_endpoint_spawn::{EndpointPid, SUBST_PID_FILE};
        use std::os::unix::process::ExitStatusExt;

        let home = tempfile::tempdir().unwrap();
        let mut env = TestEnv::new();
        env.set("MVM_HOME", home.path());
        let name = "endpoint-provisioning-handoff";
        let state = vm_state_dir(name);
        std::fs::create_dir_all(&state).unwrap();
        let env_path = mvm_core::config::vm_substitution_env_path(name);
        std::fs::create_dir_all(env_path.parent().unwrap()).unwrap();
        std::fs::write(&env_path, b"[]").unwrap();
        if fail {
            std::fs::create_dir(state.join("telemetry-provisioned")).unwrap();
        }
        // A bounded stand-in for an already-handshaken endpoint; wait observes
        // termination directly even if cleanup regresses.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid_path = state.join(SUBST_PID_FILE);
        std::fs::write(&pid_path, EndpointPid::of_child(child.id()).render()).unwrap();
        let socket = state.join("endpoint.sock");
        let result = finish_endpoint_spawn(
            name,
            &state,
            true,
            SpawnedEndpoint {
                egress_uds: socket.clone(),
                identity_drive: None,
            },
        );
        if fail {
            let status = child.wait().unwrap();
            assert_eq!(
                status.signal(),
                Some(libc::SIGTERM),
                "endpoint was not reaped"
            );
            assert!(
                format!("{:#}", result.err().expect("provisioning must fail"))
                    .contains("recording this boot's telemetry provisioning")
            );
            assert!(!pid_path.exists());
            assert!(!env_path.exists());
        } else {
            let alive = child.try_wait().unwrap().is_none();
            child.kill().unwrap();
            child.wait().unwrap();
            assert!(alive, "successful handoff terminated the endpoint");
            assert_eq!(result.unwrap().egress_uds, socket);
            assert!(pid_path.exists());
            assert!(env_path.exists());
            assert!(mvm_vmm::host::telemetry_provisioning::boot_is_provisioned(
                &state
            ));
        }
    }

    #[test]
    fn workload_audit_refuses_missing_or_builder_identity_but_accepts_a_warm_alias() {
        use mvm_core::audit_sink::AuditContext;
        let mut request = NetworkEndpointSpawnRequest {
            vm_name: "physical-warm-alias",
            state_dir: Path::new("/unused"),
            tenant: "local",
            audit: None,
            secrets: &[],
            redaction: &RedactionPolicy::default(),
            network_policy: &NetworkPolicy::deny_all(),
            network_limits: mvm_core::plan::NetworkLimits::default(),
            ingress: &[],
            reader_plan: None,
            mailbox_conversation: None,
            actor: None,
            identity: FlowMuxIdentitySource::Mint,
        };
        assert!(workload_audit(&request).is_err());
        let builder = AuditContext::Builder {
            tenant: mvm_core::plan::TenantId("local".into()),
            name: request.vm_name.into(),
        };
        request.audit = Some(&builder);
        assert!(workload_audit(&request).is_err());
        let workload = AuditContext::Workload {
            plan: Box::new(
                mvm_core::plan::test_support::PlanFixture::new()
                    .tenant("local")
                    .build(),
            ),
        };
        request.audit = Some(&workload);
        assert!(workload_audit(&request).is_ok());
    }

    #[test]
    fn telemetry_follows_the_boot_that_asserted_it() {
        let quiet = tempfile::tempdir().unwrap();
        let asserted = tempfile::tempdir().unwrap();
        mvm_vmm::host::telemetry_provisioning::record_boot_provisioning(asserted.path(), true)
            .unwrap();
        assert!(telemetry_for_boot(true, FlowMuxIdentitySource::Mint));
        assert!(!telemetry_for_boot(false, FlowMuxIdentitySource::Mint));
        // A child serves the listener only when its parent asserted it.
        assert!(!telemetry_for_boot(
            true,
            FlowMuxIdentitySource::InheritFrom(quiet.path())
        ));
        assert!(telemetry_for_boot(
            true,
            FlowMuxIdentitySource::InheritFrom(asserted.path())
        ));
        assert!(!telemetry_for_boot(
            false,
            FlowMuxIdentitySource::InheritFrom(asserted.path())
        ));
    }
    use base64::Engine as _;
    use mvm_vmm::host::flowmux_identity::{
        IDENTITY_DRIVE_FILE, InheritableIdentity, PUBLIC_IDENTITY_FILE, load_inheritable_identity,
    };
    use mvm_vmm::host::telemetry_registration::{
        TELEMETRY_REGISTRATION_FILE, resolve_expected_telemetry_peer,
    };

    /// Only a route that both inspects and grants interception is terminated,
    /// so only those hosts go into the egress certificate.
    #[test]
    fn only_intercepted_inspecting_routes_widen_the_certificate() {
        use mvm_contract::policy::routes::{EgressRoute, EndpointRule, RouteOutcome};
        let route = |id: &str, host: &str, intercept: bool, rules: bool| EgressRoute {
            id: id.into(),
            host: host.into(),
            port: 443,
            rules: if rules {
                vec![EndpointRule {
                    id: None,
                    method: Some("GET".into()),
                    path: "/**".into(),
                    outcome: RouteOutcome::Allow,
                }]
            } else {
                Vec::new()
            },
            otherwise: if rules {
                RouteOutcome::Deny
            } else {
                RouteOutcome::Allow
            },
            intercept,
        };
        let policy = NetworkPolicy::deny_all().with_routes(vec![
            route("a", "a.example.com", true, true),
            route("b", "b.example.com", false, true),
            route("c", "c.example.com", true, false),
        ]);
        assert_eq!(policy.intercepted_route_hosts(), ["a.example.com"]);
    }

    fn prepare_test_identity(
        state: &Path,
        anchor: &Path,
        identity: FlowMuxIdentitySource<'_>,
    ) -> Result<Option<PathBuf>> {
        prepare_observation_identity(
            &NetworkEndpointSpawnRequest {
                vm_name: "isolated-guest",
                state_dir: state,
                tenant: "tenant",
                audit: None,
                secrets: &[],
                redaction: &RedactionPolicy::default(),
                network_policy: &NetworkPolicy::deny_all(),
                network_limits: mvm_core::plan::NetworkLimits::default(),
                ingress: &[],
                reader_plan: None,
                mailbox_conversation: None,
                actor: None,
                identity,
            },
            anchor,
        )
    }

    #[test]
    fn observation_identity_needs_only_a_public_anchor_and_creates_no_endpoint() {
        let root = tempfile::tempdir().unwrap();
        let anchor = root.path().join("host-signer.pub");
        let host = ed25519_dalek::SigningKey::from_bytes(&[37; 32]);
        std::fs::write(&anchor, host.verifying_key().as_bytes()).unwrap();
        let state = root.path().join("guest");
        let drive = prepare_test_identity(&state, &anchor, FlowMuxIdentitySource::Mint)
            .unwrap()
            .unwrap();
        assert_eq!(drive, state.join(IDENTITY_DRIVE_FILE));
        let image = std::fs::read(&drive).unwrap();
        assert!(
            image
                .windows(32)
                .any(|bytes| bytes == host.verifying_key().as_bytes())
        );
        assert!(!image.windows(32).any(|bytes| bytes == host.as_bytes()));
        let identity = load_inheritable_identity(&state).unwrap().unwrap();
        assert_eq!(identity.session_id, "isolated-guest");
        let mut files: Vec<_> = std::fs::read_dir(&state)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        files.sort();
        assert_eq!(
            files,
            vec![
                std::ffi::OsString::from(IDENTITY_DRIVE_FILE),
                std::ffi::OsString::from(PUBLIC_IDENTITY_FILE),
                std::ffi::OsString::from(TELEMETRY_REGISTRATION_FILE),
            ]
        );
        let peer = resolve_expected_telemetry_peer(&state, "isolated-guest").unwrap();
        assert_eq!(peer.generation, 1);
        assert_eq!(
            base64::engine::general_purpose::STANDARD.encode(peer.key.as_bytes()),
            identity.guest_verifying_key_base64,
            "the registered telemetry peer is this boot's minted guest key"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&drive).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let sibling = root.path().join("sibling");
        prepare_test_identity(&sibling, &anchor, FlowMuxIdentitySource::Mint).unwrap();
        assert_ne!(
            identity.guest_verifying_key_base64,
            load_inheritable_identity(&sibling)
                .unwrap()
                .unwrap()
                .guest_verifying_key_base64
        );
    }

    #[test]
    fn mailbox_conversation_projects_exact_provider_target_for_controller_and_worker() {
        use mvm_contract::assurance::Sha256Digest;
        use mvm_contract::protocol::mailbox::{
            AuthorizationDomainId, BootId, ExecutionEpoch, MailboxAddress, MailboxGrant, MailboxId,
            PrincipalId, TenantId,
        };
        use mvm_contract::protocol::workload_actor::{
            ActorBindingId, ActorProtocolVersion, ControllerIdentity, DelegationDepth,
            LifecycleGrant, LifecycleOperation, ParentIdentity, TemplateBinding, WorkflowBinding,
            WorkflowRole,
        };
        use mvm_core::mailbox::conversation_wire::{CONVERSATION_BINDING_FILE, ConversationTarget};
        let root = tempfile::tempdir().unwrap();
        let anchor = root.path().join("host.pub");
        let host = ed25519_dalek::SigningKey::from_bytes(&[37; 32]);
        std::fs::write(&anchor, host.verifying_key().as_bytes()).unwrap();
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        let controller = ControllerIdentity {
            tenant: plan.tenant.clone(),
            workload: plan.workload.clone(),
            execution_epoch: ExecutionEpoch::new(plan.execution_epoch).unwrap(),
            boot_id: BootId::from_bytes([7; 32]),
            generation: std::num::NonZeroU64::new(1).unwrap(),
        };
        let roles = [
            WorkflowRole::Worker {
                parent: ParentIdentity {
                    controller: controller.clone(),
                    plan_id: plan.plan_id.clone(),
                },
            },
            WorkflowRole::Controller {
                grant: LifecycleGrant {
                    id: ActorBindingId::new("grant").unwrap(),
                    controller,
                    depth: DelegationDepth::One,
                    templates: vec![TemplateBinding {
                        id: ActorBindingId::new("worker").unwrap(),
                        digest: Sha256Digest::from_bytes(&[1; 32]),
                    }],
                    operations: vec![LifecycleOperation::Launch],
                    not_before_unix_ms: 1,
                    expires_at_unix_ms: 2,
                    workflow_deadline_unix_ms: 3,
                },
            },
        ];
        plan.mailbox = Some(MailboxGrant {
            mailbox: MailboxId::from_bytes([9; 32]),
            authority_key: host.verifying_key().to_bytes(),
            epoch: ExecutionEpoch::new(plan.execution_epoch).unwrap(),
            report: None,
            retention: None,
            service_blind: None,
        });
        let target = ConversationTarget {
            address: MailboxAddress {
                tenant: TenantId::from_bytes([11; 32]),
                authorization_domain: AuthorizationDomainId::from_bytes([12; 32]),
                mailbox: plan.mailbox.unwrap().mailbox,
                recipient: PrincipalId::from_bytes([13; 32]),
            },
            policy_epoch: 19,
        };
        for (index, role) in roles.into_iter().enumerate() {
            plan.workflow = Some(WorkflowBinding {
                version: ActorProtocolVersion::V1,
                workflow_id: ActorBindingId::new("workflow").unwrap(),
                constraint_snapshot_digest: Sha256Digest::from_bytes(&[2; 32]),
                role,
            });
            plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
            let audit = mvm_core::audit_sink::AuditContext::Workload {
                plan: Box::new(plan.clone()),
            };
            let state = root.path().join(index.to_string());
            let mut request = NetworkEndpointSpawnRequest {
                vm_name: "mailbox-actor",
                state_dir: &state,
                tenant: &plan.tenant.0,
                audit: Some(&audit),
                secrets: &[],
                redaction: &RedactionPolicy::default(),
                network_policy: &NetworkPolicy::deny_all(),
                network_limits: Default::default(),
                ingress: &[],
                reader_plan: Some(&plan),
                mailbox_conversation: Some(&target),
                actor: None,
                identity: FlowMuxIdentitySource::Mint,
            };
            let drive = prepare_observation_identity(&request, &anchor)
                .unwrap()
                .unwrap();
            let reader = mvm_core::mailbox::reader::MailboxReaderBootBinding::load(&state).unwrap();
            let expected = target.bind(&reader).unwrap();
            let bytes = serde_json::to_vec(&expected).unwrap();
            let image = std::fs::read(drive).unwrap();
            assert!(
                image
                    .windows(bytes.len())
                    .any(|part| part == bytes.as_slice())
            );
            assert!(
                image
                    .windows(CONVERSATION_BINDING_FILE.len())
                    .any(|part| part == CONVERSATION_BINDING_FILE.as_bytes())
            );
            request.audit = None;
            assert!(mailbox_conversation_binding(&request, Some(&reader)).is_err());
            request.audit = Some(&audit);
            let mut wrong = target;
            wrong.address.mailbox = MailboxId::from_bytes([99; 32]);
            request.mailbox_conversation = Some(&wrong);
            assert!(mailbox_conversation_binding(&request, Some(&reader)).is_err());
            request.mailbox_conversation = Some(&target);
            request.identity = FlowMuxIdentitySource::InheritFrom(&state);
            assert!(prepare_observation_identity(&request, &anchor).is_err());
        }
    }

    #[test]
    fn cold_mailbox_boot_projects_a_distinct_ack_key_and_warm_child_refuses_inheritance() {
        use mvm_contract::protocol::mailbox::{ExecutionEpoch, MailboxGrant, MailboxId};
        use mvm_vmm::host::flowmux_identity::{
            MAILBOX_ACK_SIGNING_KEY_FILE, MAILBOX_READER_BOOT_FILE, MailboxReaderBootBinding,
        };
        let root = tempfile::tempdir().unwrap();
        let anchor = root.path().join("host-signer.pub");
        let host = ed25519_dalek::SigningKey::from_bytes(&[37; 32]);
        std::fs::write(&anchor, host.verifying_key().as_bytes()).unwrap();
        let mut plan = mvm_core::plan::test_support::PlanFixture::new().build();
        plan.mailbox = Some(MailboxGrant {
            mailbox: MailboxId::from_bytes([9; 32]),
            authority_key: host.verifying_key().to_bytes(),
            epoch: ExecutionEpoch::new(3).unwrap(),
            report: None,
            retention: None,
            service_blind: None,
        });
        plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
        let redaction = RedactionPolicy::default();
        let policy = NetworkPolicy::deny_all();
        let parent = root.path().join("parent");
        let request = NetworkEndpointSpawnRequest {
            vm_name: "mailbox-parent",
            state_dir: &parent,
            tenant: "tenant",
            audit: None,
            secrets: &[],
            redaction: &redaction,
            network_policy: &policy,
            network_limits: mvm_core::plan::NetworkLimits::default(),
            ingress: &[],
            reader_plan: Some(&plan),
            mailbox_conversation: None,
            actor: None,
            identity: FlowMuxIdentitySource::Mint,
        };
        let drive = prepare_observation_identity(&request, &anchor)
            .unwrap()
            .unwrap();
        let binding = MailboxReaderBootBinding::load(&parent).unwrap();
        binding.check_plan(&plan).unwrap();
        let image = std::fs::read(&drive).unwrap();
        assert!(
            image
                .windows(MAILBOX_ACK_SIGNING_KEY_FILE.len())
                .any(|part| { part == MAILBOX_ACK_SIGNING_KEY_FILE.as_bytes() })
        );
        assert_ne!(binding.ack_public_key, binding.guest_identity_key);

        let child = root.path().join("child");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::copy(
            parent.join(MAILBOX_READER_BOOT_FILE),
            child.join(MAILBOX_READER_BOOT_FILE),
        )
        .unwrap();
        assert!(
            prepare_observation_identity(
                &NetworkEndpointSpawnRequest {
                    state_dir: &child,
                    identity: FlowMuxIdentitySource::InheritFrom(&parent),
                    reader_plan: None,
                    ..request
                },
                &anchor,
            )
            .unwrap()
            .is_none()
        );
        assert!(!child.join(MAILBOX_READER_BOOT_FILE).exists());
    }

    #[test]
    fn restored_observation_identity_preserves_the_key_without_minting_a_drive() {
        use base64::Engine as _;
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("parent");
        let child = root.path().join("child");
        let identity = InheritableIdentity {
            session_id: "parent-session".into(),
            guest_verifying_key_base64: base64::engine::general_purpose::STANDARD.encode(
                ed25519_dalek::SigningKey::from_bytes(&[38; 32])
                    .verifying_key()
                    .as_bytes(),
            ),
        };
        identity.persist(&parent).unwrap();
        assert_eq!(
            prepare_test_identity(
                &child,
                &root.path().join("absent-anchor"),
                FlowMuxIdentitySource::InheritFrom(&parent)
            )
            .unwrap(),
            None
        );
        assert_eq!(
            load_inheritable_identity(&child).unwrap(),
            Some(identity.clone())
        );
        assert!(!child.join(IDENTITY_DRIVE_FILE).exists());
        // The child registers its own boot under the inherited key: same key,
        // fresh boot binding, so the parent's boot cannot be confused for it.
        let peer = resolve_expected_telemetry_peer(&child, "isolated-guest").unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD.encode(peer.key.as_bytes()),
            identity.guest_verifying_key_base64
        );
        assert_eq!(peer.generation, 1);
    }

    #[test]
    fn observation_identity_refuses_missing_or_malformed_anchors_before_writing() {
        let root = tempfile::tempdir().unwrap();
        let anchor = root.path().join("anchor");
        let state = root.path().join("guest");
        assert!(prepare_test_identity(&state, &anchor, FlowMuxIdentitySource::Mint).is_err());
        std::fs::write(&anchor, b"invalid-anchor").unwrap();
        assert!(prepare_test_identity(&state, &anchor, FlowMuxIdentitySource::Mint).is_err());
        assert!(!state.exists());
    }

    #[test]
    fn observation_identity_refuses_missing_and_malformed_parent_registration() {
        use base64::Engine as _;
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("parent");
        let child = root.path().join("child");
        let anchor = root.path().join("unused-anchor");
        assert!(
            prepare_test_identity(&child, &anchor, FlowMuxIdentitySource::InheritFrom(&parent))
                .is_err()
        );
        for encoded in [
            "not-base64".to_string(),
            base64::engine::general_purpose::STANDARD.encode([1; 31]),
        ] {
            InheritableIdentity {
                session_id: "parent".into(),
                guest_verifying_key_base64: encoded,
            }
            .persist(&parent)
            .unwrap();
            assert!(
                prepare_test_identity(&child, &anchor, FlowMuxIdentitySource::InheritFrom(&parent))
                    .is_err()
            );
        }
        std::fs::write(parent.join(PUBLIC_IDENTITY_FILE), b"invalid-json").unwrap();
        assert!(
            prepare_test_identity(&child, &anchor, FlowMuxIdentitySource::InheritFrom(&parent))
                .is_err()
        );
        assert!(!child.exists());
    }

    #[test]
    fn observation_identity_propagates_drive_and_registration_write_errors() {
        let root = tempfile::tempdir().unwrap();
        let anchor = root.path().join("anchor");
        std::fs::write(
            &anchor,
            ed25519_dalek::SigningKey::from_bytes(&[39; 32])
                .verifying_key()
                .as_bytes(),
        )
        .unwrap();
        let state = root.path().join("file-not-directory");
        std::fs::write(&state, b"occupied").unwrap();
        assert!(prepare_test_identity(&state, &anchor, FlowMuxIdentitySource::Mint).is_err());
        let state = root.path().join("guest");
        std::fs::create_dir_all(state.join(PUBLIC_IDENTITY_FILE)).unwrap();
        assert!(prepare_test_identity(&state, &anchor, FlowMuxIdentitySource::Mint).is_err());
    }

    fn hosts(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_string()).collect()
    }

    #[test]
    fn a_warm_claimed_child_inherits_its_parents_egress_intermediate() {
        // The child restores its parent's memory, so it trusts the certificate
        // the parent's guest already holds. Minting a fresh one would leave the
        // endpoint terminating under an identity nothing in that guest trusts.
        let parent = tempfile::tempdir().expect("tempdir");
        let child = tempfile::tempdir().expect("tempdir");
        let minted =
            BootEgressCa::mint(&hosts(&["api.openai.com"]), parent.path()).expect("parent mints");

        let inherited =
            BootEgressCa::inherit(parent.path(), child.path(), &hosts(&["api.openai.com"]))
                .expect("child inherits");

        assert_eq!(
            inherited.guest_cert_pem(),
            minted.guest_cert_pem(),
            "a claimed child must terminate under the certificate its restored guest trusts"
        );
        assert_eq!(inherited.endpoint_tls(), minted.endpoint_tls());
        assert_eq!(
            load_egress_tls_delivery(child.path())
                .expect("load")
                .as_ref()
                .map(|ca| ca.cert_pem().to_string()),
            minted.guest_cert_pem().map(str::to_string),
            "the child records the inherited identity in its own state dir"
        );
    }

    #[test]
    fn a_claim_is_refused_when_the_inherited_certificate_does_not_permit_its_bound_hosts() {
        // The child's substitution registry comes from the CHILD's plan, so it
        // can bind a destination the parent never did. Terminating there would
        // mint a leaf outside the inherited certificate's permitted subtrees,
        // which the guest's own TLS stack rejects after the flow was admitted
        // and with nothing recorded about why.
        let parent = tempfile::tempdir().expect("tempdir");
        let child = tempfile::tempdir().expect("tempdir");
        BootEgressCa::mint(&hosts(&["api.openai.com"]), parent.path()).expect("parent mints");

        let refused = BootEgressCa::inherit(
            parent.path(),
            child.path(),
            &hosts(&["api.openai.com", "api.anthropic.com"]),
        )
        .expect_err("a destination the inherited certificate cannot cover must refuse the claim");

        let message = format!("{refused:#}");
        assert!(
            message.contains("api.anthropic.com"),
            "the refusal must name the destination that cannot be covered: {message}"
        );
        assert!(
            load_egress_tls_delivery(child.path())
                .expect("load")
                .is_none(),
            "a refused claim must not leave the child holding a key it may not use"
        );
    }

    #[test]
    fn a_claim_binding_nothing_new_inherits_a_subset_without_complaint() {
        let parent = tempfile::tempdir().expect("tempdir");
        let child = tempfile::tempdir().expect("tempdir");
        BootEgressCa::mint(
            &hosts(&["api.openai.com", "api.anthropic.com"]),
            parent.path(),
        )
        .expect("parent mints");

        let inherited =
            BootEgressCa::inherit(parent.path(), child.path(), &hosts(&["api.anthropic.com"]))
                .expect("a child binding a subset of the parent's destinations is covered");

        assert!(inherited.endpoint_tls().is_some());
    }

    /// A parent bound by wildcard holds a certificate for that whole subtree,
    /// so a child binding a name the wildcard admits is covered by it — and the
    /// child's own record keeps the parent's pattern, not the lowered subtree.
    /// The wildcard's apex is not admitted by the binding, so a child naming it
    /// is refused even though the certificate would accept it.
    #[test]
    fn a_child_binding_a_subdomain_of_its_parents_wildcard_inherits_it() {
        let parent = tempfile::tempdir().expect("tempdir");
        BootEgressCa::mint(&hosts(&["*.example.com"]), parent.path()).expect("parent mints");

        for child_hosts in [
            &["api.example.com"][..],
            &["a.b.example.com", "*.example.com"][..],
            &["*.api.example.com"][..],
        ] {
            let child = tempfile::tempdir().expect("tempdir");
            let inherited = BootEgressCa::inherit(parent.path(), child.path(), &hosts(child_hosts))
                .unwrap_or_else(|e| {
                    panic!("{child_hosts:?} is under the parent's wildcard: {e:#}")
                });
            assert!(inherited.endpoint_tls().is_some());
            assert_eq!(
                load_egress_tls_delivery(child.path())
                    .expect("load")
                    .expect("recorded")
                    .bound_hosts(),
                ["*.example.com"],
            );
        }

        let child = tempfile::tempdir().expect("tempdir");
        let refused = BootEgressCa::inherit(parent.path(), child.path(), &hosts(&["example.com"]))
            .expect_err("the apex is not bound by the parent's wildcard");
        assert!(format!("{refused:#}").contains("example.com"));
    }

    #[test]
    fn a_child_of_a_parent_that_terminated_nothing_terminates_nothing() {
        let parent = tempfile::tempdir().expect("tempdir");
        let child = tempfile::tempdir().expect("tempdir");

        let inherited = BootEgressCa::inherit(parent.path(), child.path(), &[])
            .expect("absence is not an error");

        assert!(inherited.guest_cert_pem().is_none());
        assert!(
            inherited.endpoint_tls().is_none(),
            "a child must not invent a certificate its restored guest never saw"
        );
    }

    #[test]
    fn a_child_that_binds_a_destination_cannot_claim_a_parent_that_terminated_nothing() {
        let parent = tempfile::tempdir().expect("tempdir");
        let child = tempfile::tempdir().expect("tempdir");

        let refused =
            BootEgressCa::inherit(parent.path(), child.path(), &hosts(&["api.openai.com"]))
                .expect_err(
                    "there is no certificate for the destination and no way to deliver one",
                );

        assert!(format!("{refused:#}").contains("api.openai.com"));
    }

    #[test]
    fn termination_is_not_enabled_when_no_ca_could_be_delivered() {
        // A workload whose plan binds no destination has nothing to terminate.
        // The endpoint must be configured without TLS material, so `terminable`
        // keeps returning `None` and the flow stays refused rather than failing
        // certificate verification inside the guest.
        let dir = tempfile::tempdir().expect("tempdir");
        let ca = BootEgressCa::mint(&[], dir.path()).expect("an empty host set is not an error");

        assert!(ca.guest_cert_pem().is_none(), "nothing is delivered");
        assert!(ca.endpoint_tls().is_none(), "so nothing is terminated");
        assert!(
            load_egress_tls_delivery(dir.path())
                .expect("load")
                .is_none(),
            "and nothing is persisted for a claim to inherit"
        );
    }

    #[test]
    fn a_delivered_ca_enables_termination_under_exactly_the_delivered_certificate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ca = BootEgressCa::mint(&hosts(&["api.openai.com"]), dir.path()).expect("mint");

        let delivered = ca
            .guest_cert_pem()
            .expect("the guest is handed a certificate");
        let (endpoint_cert, endpoint_key) =
            ca.endpoint_tls().expect("so the endpoint may terminate");
        assert_eq!(
            delivered, endpoint_cert,
            "the endpoint's leaves must chain to the certificate the guest trusts"
        );
        assert!(
            !delivered.contains("PRIVATE KEY"),
            "the key never rides along with the certificate"
        );
        assert!(endpoint_key.contains("PRIVATE KEY"));
    }
}

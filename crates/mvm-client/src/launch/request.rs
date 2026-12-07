//! The typed launch request for the in-process local lifecycle.
//!
//! One request shape drives both lifecycle modes: a [`LifecycleMode::Transient`]
//! machine boots without a persisted definition and is cleaned up when it
//! exits (or its TTL lapses); a [`LifecycleMode::Persistent`] machine persists
//! a declarative spec first and is managed by name across starts and stops.
//!
//! Every field is validated at the client boundary, in
//! [`LaunchRequestBuilder::build`]. Fields the in-process backend cannot
//! honor are **refused**, never silently dropped: an untyped network policy
//! other than deny-all fails the build with an error naming what does support
//! it. Egress is expressed as a grant, which the plan is signed over and the
//! gate reads.
//!
//! A command override runs once the machine is up, through the guest agent's
//! process start, with its environment filtered by the host denylist. It is
//! the same contract `mvmctl machine run -d -- <argv>` has: the machine is
//! admitted without the attenuated ProdSafe grant, because it is booted to
//! run an ad-hoc command.

use std::collections::BTreeMap;

use mvm_core::client::{MvmError, Result};
use mvm_core::rootfs_source::RootfsSource;

pub use crate::secret::MachineSecretRef;
pub use crate::volume::AccessMode;

/// Whether the launched machine outlives this client's session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleMode {
    /// No persisted definition: the machine exists only while running and its
    /// session-owned resources are released by the cleanup path.
    Transient,
    /// A declarative spec is persisted under the machine's name before any
    /// boot; stopping never deletes it, and removal is a separate confirmed
    /// caller action.
    Persistent,
}

/// Untyped network policy for the launch. Superseded by the egress grant on
/// [`LaunchRequestBuilder::allow_egress`], which is derived into the policy the
/// gate reads and is covered by the plan's signature.
///
/// This one is not: it is a bare carrier travelling next to the plan rather
/// than inside it, so an allow-list here would authorize egress that nothing
/// signed. Anything but deny-all is refused at validation rather than
/// persisted-but-not-enforced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum LaunchNetworkPolicy {
    /// Deny all egress (the only value this carrier admits).
    #[default]
    DenyAll,
    /// Named host allow-list — refused by [`LaunchRequestBuilder::build`];
    /// express it as an egress grant instead.
    AllowHosts(Vec<String>),
}

/// One typed volume attachment: a managed volume from the local encrypted
/// volume catalog, mounted at `guest_path`. Resolved through
/// [`crate::volume::VolumeService`] at launch, which owns the mount-root
/// policy, the read-write profile gate, and the exclusive lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchVolumeSpec {
    /// Managed volume name in the local catalog.
    pub volume: String,
    /// Absolute guest mount point (validated against the mount allow-roots).
    pub guest_path: String,
    /// Requested access mode; read-write requires a profile that grants
    /// writable disk images (`standard`, `dev`, `permissive`).
    pub access: AccessMode,
}

/// What a launch boots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchSource {
    /// A rootfs declaration: an OCI reference, a rootfs path, or a flake
    /// output.
    Image(RootfsSource),
    /// Development OCI preparation selected by MVM, revalidated on every boot.
    /// Expected data is persisted without a legacy acquisition fallback.
    PreparedImage {
        selection: mvm_core::prepared_image::PreparedOciSelection,
    },
    /// A workload already built from a manifest into the local slot registry,
    /// named by its slot. Resolve one with [`LaunchSource::from_manifest`].
    Built {
        /// The 64-character slot address.
        slot_hash: String,
    },
    /// An installed built registry image, reopened under its exact pin on every
    /// start. No previously resolved host path is carried as authority.
    RegistryPack {
        pin: mvm_core::registry_pack::PackPin,
    },
}

impl LaunchSource {
    /// Resolve a manifest source — a manifest file, the directory holding one,
    /// or a built slot's 64-character address — to the slot it built into.
    /// Nothing is built here: a manifest that was never built is refused with
    /// the command that builds it.
    pub fn from_manifest(manifest: &str) -> Result<Self> {
        let invalid = |reason: String| MvmError::InvalidSpec { reason };
        let path = std::path::Path::new(manifest);
        let project_dir = if path.is_dir() {
            Some(path)
        } else if path.extension().is_some_and(|ext| ext == "toml") {
            mvm_core::manifest::project_dir_for_manifest_path(path)
        } else {
            None
        };
        if let Some(project_dir) = project_dir.filter(|dir| dir.is_dir()) {
            let barrier = mvm_core::host_interface::activation_barrier::ActivationBarrier::shared()
                .map_err(|error| invalid(error.to_string()))?;
            if let Some(candidate) =
                crate::policy_profiles::coordinator::read_if_activated(project_dir, &barrier)
                    .map_err(|error| invalid(error.to_string()))?
            {
                let slot_hash = candidate
                    .built_manifest_slot()
                    .map_err(|error| invalid(format!("{error:#}")))?;
                return Ok(Self::Built { slot_hash });
            }
        }
        match crate::launch::manifest_ref::resolve_manifest_arg(manifest)
            .map_err(|e| invalid(format!("manifest {manifest:?}: {e:#}")))?
        {
            crate::launch::manifest_ref::ManifestArgRef::Slot { slot_hash } => {
                Ok(Self::Built { slot_hash })
            }
            crate::launch::manifest_ref::ManifestArgRef::WasmModule { .. } => {
                Err(invalid(format!(
                    "manifest {manifest:?} selects a wasm module, which runs on the wasm backend \
                 rather than in a microVM"
                )))
            }
        }
    }

    /// Resolve a built template by the name its image was built under — the
    /// `name` its flake gave `mkGuest` — to the one slot whose current
    /// revision carries it. Nothing is built here: a name no slot carries, or
    /// one several do, is refused with how to build it or which manifests
    /// compete.
    pub fn from_template(name: &str) -> Result<Self> {
        let invalid = |reason: String| MvmError::InvalidSpec { reason };
        if name.trim().is_empty() {
            return Err(invalid("a template name must be non-empty".to_string()));
        }
        crate::entrypoint::workload::resolve_workload_slot(name)
            .map(|slot_hash| Self::Built { slot_hash })
            .map_err(|e| invalid(format!("template {name:?}: {e:#}")))
    }

    /// The written form a persisted definition records.
    fn written(&self) -> String {
        match self {
            Self::Image(image) => image.to_string(),
            Self::PreparedImage { selection } => selection.canonical_reference.clone(),
            Self::Built { slot_hash } => slot_hash.clone(),
            Self::RegistryPack { pin } => format!("pack:{}", pin.reference()),
        }
    }
}

impl std::fmt::Display for LaunchSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.written())
    }
}

/// A fully-validated launch request. Construct via [`LaunchRequest::builder`].
#[derive(Debug, Clone)]
pub struct LaunchRequest {
    pub(crate) name: Option<String>,
    pub(crate) mode: LifecycleMode,
    pub(crate) source: LaunchSource,
    pub(crate) policy_generation: Option<mvm_core::plan::AssetIdentity>,
    /// The command to start once the machine is up, with its environment and
    /// working directory. Empty when the machine boots without one.
    pub(crate) command: Vec<String>,
    pub(crate) env: BTreeMap<String, String>,
    pub(crate) cwd: Option<String>,
    pub(crate) cpus: u32,
    pub(crate) memory_mib: u32,
    pub(crate) backend: Option<String>,
    pub(crate) profile: String,
    pub(crate) ttl_seconds: Option<u64>,
    /// Opaque-TCP ingress as `host:guest` port specs, the written form the
    /// persisted spec carries and the start path lowers to ingress mappings.
    pub(crate) ports: Vec<String>,
    pub(crate) volumes: Vec<LaunchVolumeSpec>,
    pub(crate) secret_refs: Vec<MachineSecretRef>,
    pub(crate) force: bool,
    /// What the workload is permitted to consume or reach. Rides into the
    /// signed plan, and its egress dimension is projected onto the launch
    /// config the egress gate reads — so an allow-list here is authorized by
    /// the same plan that was signed over it, rather than by a carrier
    /// travelling alongside one.
    pub(crate) grants: Option<mvm_contract::grants::Grants>,
    /// Mailbox this launch grants; minted into the signed plan at admission.
    pub(crate) mailbox: Option<mvm_contract::protocol::mailbox::MailboxGrant>,
    /// Path to an operator-authored assurance campaign declaration.
    ///
    /// `None` on every ordinary launch. Present only when an operator asked
    /// for a campaign, which is what keeps campaign discovery off the launch
    /// critical path rather than merely cheap on it.
    pub(crate) assurance_campaign: Option<std::path::PathBuf>,
    /// A fleet-issued signed plan to admit instead of synthesizing one under
    /// the host key. When present, the plan is the authority: the host
    /// verifies it against the operator-pinned `trusted_plan_signers`, and
    /// sizing, grants, and teardown intent come from the verified plan body —
    /// `build()` refuses a request that also tries to set them. Transient
    /// launches only: a persisted definition cannot carry the plan, so a
    /// persistent one would silently re-admit under the host key on its next
    /// start.
    pub(crate) signed_plan: Option<mvm_core::plan::SignedExecutionPlan>,
}

/// Build the persisted declarative spec a persistent launch writes.
pub(crate) fn persisted_spec_from_request(
    request: &LaunchRequest,
    name: &str,
) -> mvm_runtime::machine::persist::MachineSpec {
    use mvm_runtime::machine::persist as mp;

    mp::MachineSpec {
        schema_version: mp::MACHINE_SPEC_SCHEMA_VERSION,
        name: name.to_string(),
        // The persisted record carries the written form — the same token the
        // caller declared, so a spec read back reconstructs the same value.
        image: match &request.source {
            LaunchSource::Image(image) => Some(image.to_string()),
            LaunchSource::Built { .. }
            | LaunchSource::RegistryPack { .. }
            | LaunchSource::PreparedImage { .. } => None,
        },
        prepared_image: match &request.source {
            LaunchSource::PreparedImage { selection } => Some(selection.clone()),
            _ => None,
        },
        manifest: match &request.source {
            LaunchSource::Image(_)
            | LaunchSource::RegistryPack { .. }
            | LaunchSource::PreparedImage { .. } => None,
            LaunchSource::Built { slot_hash } => Some(slot_hash.clone()),
        },
        policy_generation: request.policy_generation.clone(),
        deployment: None,
        resolved_digest: None,
        runtime_pack: false,
        registry_pack_image: match &request.source {
            LaunchSource::RegistryPack { pin } => Some(pin.clone()),
            _ => None,
        },
        net: false,
        allow_host: vec![],
        peer: Vec::new(),
        routes: Vec::new(),
        ai: None,
        ports: request.ports.clone(),
        cpus: request.cpus,
        memory: format!("{}M", request.memory_mib),
        mem_initial: None,
        profile: request.profile.clone(),
        volumes: vec![],
        declared_volumes: Vec::new(),
        init: vec![],
        agent_verb: vec![],
        // The daemon launch surface does not carry the GPU flag yet; the
        // CLI persistent path (`machine create/start --gpu`) is the
        // supported route for GPU machines.
        gpu: false,
        gpu_device: None,
        caller_commitment: None,
        workload_dir: None,
        created_at: Some(mvm_core::util::time::utc_now()),
        last_started_at: None,
        health_check: None,
        // The permission set the launch was admitted under, so a later
        // `start` by name re-admits under the same bounds.
        grants: request.grants.clone(),
    }
}

impl LaunchRequest {
    /// Start building a request for `mode` from the already-parsed rootfs
    /// declaration `image` — a registry reference, an unpacked rootfs
    /// directory, or a pre-materialized `rootfs.ext4` path. Taking the parsed
    /// value rather than a string is what keeps a request that names nothing
    /// unbuildable rather than merely refused.
    pub fn builder(mode: LifecycleMode, image: RootfsSource) -> LaunchRequestBuilder {
        Self::builder_for(mode, LaunchSource::Image(image))
    }

    /// Start building a request that boots `source`: an image, or a workload
    /// built from a manifest.
    pub fn builder_for(mode: LifecycleMode, source: LaunchSource) -> LaunchRequestBuilder {
        LaunchRequestBuilder {
            mode,
            source,
            name: None,
            command: Vec::new(),
            env: Vec::new(),
            cwd: None,
            cpus: 1,
            memory_mib: 512,
            backend: None,
            profile: "standard".to_string(),
            ttl_seconds: None,
            ports: Vec::new(),
            network: LaunchNetworkPolicy::DenyAll,
            volumes: Vec::new(),
            secret_refs: Vec::new(),
            force: false,
            grants: mvm_contract::grants::Grants::default(),
            mailbox: None,
            assurance_campaign: None,
            signed_plan: None,
        }
    }

    /// The machine name, when the caller supplied one. Transient launches
    /// without a name get a generated one at launch time.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn mode(&self) -> LifecycleMode {
        self.mode
    }

    /// What the launch boots.
    pub fn source(&self) -> &LaunchSource {
        &self.source
    }

    /// The command started once the machine is up; empty when there is none.
    pub fn command(&self) -> &[String] {
        &self.command
    }
}

/// Builder for [`LaunchRequest`]. `build` validates every field and refuses
/// unsupported ones — see the module docs.
#[derive(Debug, Clone)]
pub struct LaunchRequestBuilder {
    mode: LifecycleMode,
    source: LaunchSource,
    name: Option<String>,
    command: Vec<String>,
    env: Vec<(String, String)>,
    cwd: Option<String>,
    cpus: u32,
    memory_mib: u32,
    backend: Option<String>,
    profile: String,
    ttl_seconds: Option<u64>,
    /// Opaque-TCP ingress as `host:guest` port specs; see
    /// [`LaunchRequest::ports`].
    ports: Vec<String>,
    network: LaunchNetworkPolicy,
    volumes: Vec<LaunchVolumeSpec>,
    secret_refs: Vec<MachineSecretRef>,
    force: bool,
    grants: mvm_contract::grants::Grants,
    mailbox: Option<mvm_contract::protocol::mailbox::MailboxGrant>,
    assurance_campaign: Option<std::path::PathBuf>,
    signed_plan: Option<mvm_core::plan::SignedExecutionPlan>,
}

impl LaunchRequestBuilder {
    /// Machine name. Required for a persistent launch (the definition must be
    /// addressable later); optional for a transient one (generated if absent).
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// A command to start once the machine is up, in place of the image's
    /// own. Started through the guest agent's process start, which is a
    /// DevOnly verb: a sealed production image refuses it in the guest.
    #[must_use]
    pub fn command(mut self, argv: impl IntoIterator<Item = String>) -> Self {
        self.command.extend(argv);
        self
    }

    /// An environment variable for the command. Only a command receives
    /// environment, so `build` refuses one without a command; a loader, shell
    /// or credential variable the host denylist names is refused too.
    #[must_use]
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    /// The command's working directory; the agent's default when unset.
    #[must_use]
    pub fn cwd(mut self, cwd: impl Into<String>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    /// vCPU count (default 1, must be >= 1).
    #[must_use]
    pub fn cpus(mut self, cpus: u32) -> Self {
        self.cpus = cpus;
        self
    }

    /// Guest memory in MiB (default 512, must be >= 1).
    #[must_use]
    pub fn memory_mib(mut self, memory_mib: u32) -> Self {
        self.memory_mib = memory_mib;
        self
    }

    /// Hypervisor backend name override (`firecracker`, `libkrun`, `hvf`,
    /// `mock`, …). Checked for selectability at launch time; default is the
    /// client's own backend.
    #[must_use]
    pub fn backend(mut self, backend: impl Into<String>) -> Self {
        self.backend = Some(backend.into());
        self
    }

    /// Machine profile (default `standard`). Writable volume attachments
    /// follow [`crate::profile::ProfileGrants::writable_disk_images`]:
    /// `standard`, `dev` and `permissive` take them, `restrictive` and any
    /// name that is not a profile do not.
    #[must_use]
    pub fn profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = profile.into();
        self
    }

    /// Time-to-live in seconds. Recorded as the registry `expires_at`; the
    /// transient reaper stops and cleans an expired machine.
    #[must_use]
    pub fn ttl_seconds(mut self, ttl_seconds: u64) -> Self {
        self.ttl_seconds = Some(ttl_seconds);
        self
    }

    /// Add one opaque-TCP ingress mapping, written `host:guest`. Refused at
    /// `build` when the spec does not parse, so a malformed mapping fails
    /// before anything is persisted or booted.
    pub fn port(mut self, spec: impl Into<String>) -> Self {
        self.ports.push(spec.into());
        self
    }

    /// Guest network policy (default deny-all — the only admitted value).
    #[must_use]
    pub fn network(mut self, network: LaunchNetworkPolicy) -> Self {
        self.network = network;
        self
    }

    /// Bound the workload to `millicores` thousandths of one host core — a
    /// share of host CPU *time*, unrelated to [`cpus`], which is the vCPU count
    /// the guest sees.
    ///
    /// [`cpus`]: LaunchRequestBuilder::cpus
    #[must_use]
    pub fn cpu_millicores(mut self, millicores: u32) -> Self {
        self.grants.cpu = Some(mvm_contract::grants::CpuGrant::Share { millicores });
        self
    }

    /// Bound the workload's wall-clock runtime.
    #[must_use]
    pub fn wall_clock_secs(mut self, secs: std::num::NonZeroU32) -> Self {
        self.grants.wall_clock = Some(mvm_contract::grants::WallClockGrant::Secs { secs });
        self
    }

    /// Permit outbound access to one `host:port`. Repeatable; each call
    /// appends. Calling it at all is what lifts the workload off deny-all, and
    /// the allow-list lands in the signed plan the gate's policy is derived
    /// from.
    #[must_use]
    pub fn allow_egress(mut self, host: impl Into<String>, port: u16) -> Self {
        self.grants
            .egress
            .get_or_insert_with(Default::default)
            .allow
            .push(mvm_core::policy::network_policy::HostPort::new(host, port));
        self
    }

    /// Replace the whole permission set at once, for a caller that already has
    /// one in hand. Overwrites every dimension the setters above may have set.
    #[must_use]
    pub fn grants(mut self, grants: mvm_contract::grants::Grants) -> Self {
        self.grants = grants;
        self
    }

    /// Grant this launch a mailbox. Minted into the signed plan, so it is
    /// refused alongside a fleet-issued signed plan, which already carries its own.
    #[must_use]
    pub fn mailbox(mut self, grant: mvm_contract::protocol::mailbox::MailboxGrant) -> Self {
        self.mailbox = Some(grant);
        self
    }

    /// Run a declared assurance campaign against this launch.
    #[must_use]
    pub fn assurance_campaign(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.assurance_campaign = Some(path.into());
        self
    }

    /// Admit a fleet-issued signed plan instead of synthesizing one under the
    /// host key. The host verifies the envelope against its operator-pinned
    /// `trusted_plan_signers` at admission; a host that pins none refuses.
    /// Transient launches only, and mutually exclusive with request-level
    /// grants — both enforced at `build()`.
    #[must_use]
    pub fn signed_plan(mut self, plan: mvm_core::plan::SignedExecutionPlan) -> Self {
        self.signed_plan = Some(plan);
        self
    }

    /// Attach a managed volume at `guest_path`.
    #[must_use]
    pub fn volume(mut self, spec: LaunchVolumeSpec) -> Self {
        self.volumes.push(spec);
        self
    }

    /// Declare a typed secret reference (metadata only — never a value).
    /// Validated fail-closed at admission and recorded in the machine's
    /// `secret-refs.json` sidecar.
    #[must_use]
    pub fn secret_ref(mut self, secret_ref: MachineSecretRef) -> Self {
        self.secret_refs.push(secret_ref);
        self
    }

    /// Persistent mode only: allow recreating an existing same-name
    /// definition whose config differs (the reviewed recreate flow).
    #[must_use]
    pub fn force(mut self, force: bool) -> Self {
        self.force = force;
        self
    }

    /// Validate every field and build the request. Unsupported fields are
    /// refused with an error naming the supported path, never ignored.
    pub fn build(self) -> Result<LaunchRequest> {
        let invalid = |reason: String| MvmError::InvalidSpec { reason };

        if let LaunchSource::PreparedImage { selection } = &self.source {
            crate::image_cache::prepared::validate_profile(
                &self.profile,
                &selection.canonical_reference,
            )
            .map_err(|refusal| MvmError::PreparedImage { refusal })?;
            if self.mode != LifecycleMode::Persistent || self.force || self.signed_plan.is_some() {
                return Err(MvmError::PreparedImage {
                    refusal: crate::prepared_image::PreparedImageError {
                        kind: crate::prepared_image::PreparedImageErrorKind::UnsupportedMode,
                        reference: selection.canonical_reference.clone(),
                        detail: "prepared OCI reuse supports persistent launches only, without force replacement or an external plan".into(),
                    },
                });
            }
        }
        if let Some(name) = self.name.as_deref() {
            mvm_core::naming::validate_vm_name(name)
                .map_err(|e| invalid(format!("invalid machine name {name:?}: {e}")))?;
        } else if self.mode == LifecycleMode::Persistent {
            return Err(invalid(
                "a persistent machine requires a name (its definition is managed by name)".into(),
            ));
        }
        if self.cpus == 0 {
            return Err(invalid("cpus must be >= 1".into()));
        }
        if self.memory_mib == 0 {
            return Err(invalid("memory_mib must be >= 1".into()));
        }
        let ValidatedCommand {
            argv: command,
            env,
            cwd,
        } = validated_command(self.command, self.env, self.cwd)?;
        if matches!(self.source, LaunchSource::RegistryPack { .. }) {
            super::built_pack::validate_built_pack_profile(&self.profile)
                .map_err(|error| invalid(error.to_string()))?;
        }
        if matches!(self.source, LaunchSource::Built { .. })
            && self.mode == LifecycleMode::Transient
        {
            return Err(invalid(
                "a workload built from a manifest boots as a persistent machine; launch it \
                 persistent (and remove it when done)"
                    .into(),
            ));
        }
        if self.assurance_campaign.is_some() && self.mode == LifecycleMode::Persistent {
            return Err(invalid(
                "an assurance campaign runs against a transient launch; a persisted definition \
                 does not carry it, so a later start would silently run without it"
                    .into(),
            ));
        }
        if self.network != LaunchNetworkPolicy::DenyAll {
            return Err(invalid(
                "the in-process local backend admits only the deny-all network policy; \
                 an egress allow-list needs the CLI boot path, which enforces the \
                 resolved policy"
                    .into(),
            ));
        }
        if self.profile.trim().is_empty() {
            return Err(invalid("profile must not be empty".into()));
        }
        if self.ttl_seconds == Some(0) {
            return Err(invalid("ttl_seconds must be > 0 when set".into()));
        }
        for port in &self.ports {
            if let Err(reason) = crate::launch::persistent::parse_port_spec(port) {
                return Err(invalid(format!("invalid port spec {port:?}: {reason}")));
            }
        }
        for volume in &self.volumes {
            if volume.volume.trim().is_empty() {
                return Err(invalid("volume name must not be empty".into()));
            }
            if volume.guest_path.trim().is_empty() {
                return Err(invalid(format!(
                    "volume {:?} guest path must not be empty",
                    volume.volume
                )));
            }
        }
        // A signed plan is the launch's authority: grants are signed into it,
        // so a request-level set would either duplicate or contradict them.
        // And it cannot persist — a stored definition would re-admit under
        // the host key on its next start, silently dropping the fleet's
        // authority after the first boot.
        if self.signed_plan.is_some() {
            if self.mode == LifecycleMode::Persistent {
                return Err(invalid(
                    "a signed plan admits a transient launch only; a persisted definition \
                     cannot carry it and would re-admit under the host key on the next start"
                        .into(),
                ));
            }
            if self.grants != mvm_contract::grants::Grants::default() {
                return Err(invalid(
                    "grants ride inside the signed plan; setting them on the request too \
                     would contradict it"
                        .into(),
                ));
            }
        }
        // Read sizing out of the envelope so the request reports what the
        // plan authorizes. Verification happens at admission — these values
        // only shape the request; the boot path re-derives them from the
        // verified plan body.
        let (cpus, memory_mib) = match &self.signed_plan {
            Some(signed) => {
                let plan: mvm_core::plan::ExecutionPlan = serde_json::from_slice(&signed.0.payload)
                    .map_err(|e| {
                        invalid(format!("the signed plan's payload does not parse: {e}"))
                    })?;
                let memory_mib = u32::try_from(plan.resources.mem_mib).map_err(|_| {
                    invalid(format!(
                        "the signed plan's memory ({} MiB) does not fit this surface",
                        plan.resources.mem_mib
                    ))
                })?;
                (plan.resources.cpus, memory_mib)
            }
            None => (self.cpus, self.memory_mib),
        };
        Ok(LaunchRequest {
            name: self.name,
            mode: self.mode,
            source: self.source,
            policy_generation: None,
            command,
            env,
            cwd,
            cpus,
            memory_mib,
            backend: self.backend,
            profile: self.profile,
            ttl_seconds: self.ttl_seconds,
            ports: self.ports,
            volumes: self.volumes,
            secret_refs: self.secret_refs,
            force: self.force,
            // An untouched permission set stays absent, so a request that
            // granted nothing produces exactly the plan it produced before
            // grants were expressible.
            grants: (self.grants != mvm_contract::grants::Grants::default()).then_some(self.grants),
            mailbox: self.mailbox,
            assurance_campaign: self.assurance_campaign,
            signed_plan: self.signed_plan,
        })
    }
}

/// Check a command, its environment and working directory together: the
/// environment and directory belong to the command, so either without one is
/// refused rather than dropped; an empty argument, a duplicate or malformed
/// variable name, or a name the host environment denylist refuses fails too.
fn validated_command(
    command: Vec<String>,
    env: Vec<(String, String)>,
    cwd: Option<String>,
) -> Result<ValidatedCommand> {
    let invalid = |reason: String| MvmError::InvalidSpec { reason };
    if command.is_empty() {
        if !env.is_empty() {
            return Err(invalid(
                "guest environment is delivered to a command; pass the command it is for".into(),
            ));
        }
        if cwd.is_some() {
            return Err(invalid(
                "a working directory is for a command; pass the command it is for".into(),
            ));
        }
        return Ok(ValidatedCommand::default());
    }
    if command.iter().any(String::is_empty) {
        return Err(invalid("command arguments must not be empty".into()));
    }
    if cwd.as_deref().is_some_and(str::is_empty) {
        return Err(invalid("the working directory must not be empty".into()));
    }
    let mut vars = BTreeMap::new();
    for (key, value) in env {
        let well_formed = !key.is_empty()
            && !key.starts_with(|c: char| c.is_ascii_digit())
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !well_formed {
            return Err(invalid(format!(
                "{key:?} is not a valid environment variable name"
            )));
        }
        if vars.insert(key.clone(), value).is_some() {
            return Err(invalid(format!(
                "environment variable {key:?} is set twice"
            )));
        }
    }
    mvm_core::env_hygiene::EnvFilter::new(mvm_core::env_hygiene::EnvReadmit::none())
        .refuse_denied(vars.keys().map(String::as_str))
        .map_err(|e| invalid(format!("command environment: {e}")))?;
    Ok(ValidatedCommand {
        argv: command,
        env: vars,
        cwd,
    })
}

/// A launch's command once [`validated_command`] has accepted it: empty when
/// the launch carries none.
#[derive(Debug, Default)]
struct ValidatedCommand {
    argv: Vec<String>,
    env: BTreeMap<String, String>,
    cwd: Option<String>,
}

/// Refusals for persisted-spec shapes a library start cannot honor (fail
/// closed, never silently ignore a persisted field): the start path boots an
/// image, a built manifest or a deployment, and its volumes arrive as typed
/// attachments; the CLI-only shapes stay with `mvmctl machine start`.
pub(super) fn ensure_spec_bootable_in_process(
    spec: &mvm_runtime::machine::persist::MachineSpec,
) -> Result<()> {
    spec.validate_prepared_source()
        .map_err(|error| MvmError::InvalidSpec {
            reason: error.to_string(),
        })?;
    let unsupported = |what: &str| MvmError::InvalidSpec {
        reason: format!(
            "machine {:?} declares {what}, which a library start cannot honor; use the CLI's \
             `machine start`",
            spec.name
        ),
    };
    if spec.runtime_pack {
        return Err(unsupported("a runtime-pack source"));
    }
    if !spec.volumes.is_empty() {
        return Err(unsupported(
            "CLI-grammar volume strings (use typed attachments)",
        ));
    }
    if !spec.init.is_empty() {
        return Err(unsupported("init commands"));
    }
    if spec.registry_pack_image.is_some() {
        super::machine_start::validate_registry_pack_source(spec).map_err(|error| {
            MvmError::InvalidSpec {
                reason: format!("invalid registry pack source: {error:#}"),
            }
        })?;
    }
    if spec.image.is_none()
        && spec.prepared_image.is_none()
        && spec.manifest.is_none()
        && spec.deployment.is_none()
        && spec.registry_pack_image.is_none()
    {
        return Err(MvmError::InvalidSpec {
            reason: format!(
                "machine {:?} has no image, manifest or deployment source",
                spec.name
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A parsed registry declaration — the shape a caller now has to arrive
    /// with, since the request type no longer accepts an uninterpreted string.
    fn oci(image_ref: &str) -> RootfsSource {
        image_ref.parse().expect("test image parses")
    }

    fn base(mode: LifecycleMode) -> LaunchRequestBuilder {
        LaunchRequest::builder(mode, oci("alpine:3.20")).name("web")
    }

    #[test]
    fn minimal_transient_request_builds_with_defaults() {
        let req = LaunchRequest::builder(LifecycleMode::Transient, oci("alpine:3.20"))
            .build()
            .expect("minimal transient request");
        assert_eq!(req.mode(), LifecycleMode::Transient);
        assert!(req.name().is_none(), "name is generated at launch time");
        assert_eq!((req.cpus, req.memory_mib), (1, 512));
        assert_eq!(req.profile, "standard");
        assert!(req.volumes.is_empty() && req.secret_refs.is_empty());
        assert!(!req.force);
    }

    #[test]
    fn persistent_request_requires_a_name() {
        let err = LaunchRequest::builder(LifecycleMode::Persistent, oci("alpine:3.20"))
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("requires a name"), "got: {err}");
        base(LifecycleMode::Persistent)
            .build()
            .expect("named persistent request");
    }

    #[test]
    fn an_empty_image_cannot_reach_a_request_at_all() {
        // An empty image is unrepresentable, not a `build()` refusal: the request names a parsed source, so the only way
        // to express an empty one is to fail the parse first.
        assert_eq!(
            "  ".parse::<RootfsSource>().unwrap_err(),
            mvm_core::rootfs_source::RootfsSourceParseError::Empty
        );
    }

    #[test]
    fn an_invalid_name_is_refused() {
        let err = LaunchRequest::builder(LifecycleMode::Transient, oci("img"))
            .name("Bad Name!")
            .build()
            .unwrap_err();
        assert!(
            err.to_string().contains("invalid machine name"),
            "got: {err}"
        );
    }

    #[test]
    fn zero_resources_are_refused() {
        let err = base(LifecycleMode::Transient).cpus(0).build().unwrap_err();
        assert!(err.to_string().contains("cpus"), "got: {err}");
        let err = base(LifecycleMode::Transient)
            .memory_mib(0)
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("memory_mib"), "got: {err}");
    }

    #[test]
    fn a_command_with_its_environment_and_directory_is_carried() {
        let req = base(LifecycleMode::Persistent)
            .command(["python".to_string(), "app.py".to_string()])
            .env("MODE", "test")
            .cwd("/app")
            .build()
            .expect("a command with env and cwd builds");
        assert_eq!(req.command(), ["python", "app.py"]);
        assert_eq!(req.env.get("MODE").map(String::as_str), Some("test"));
        assert_eq!(req.cwd.as_deref(), Some("/app"));
    }

    /// Environment and a working directory belong to a command; without one
    /// they would reach nothing, so they are refused rather than dropped.
    #[test]
    fn env_or_cwd_without_a_command_is_refused_not_ignored() {
        let err = base(LifecycleMode::Transient)
            .env("API_KEY", "value")
            .build()
            .unwrap_err();
        assert!(
            err.to_string().contains("delivered to a command"),
            "got: {err}"
        );
        let err = base(LifecycleMode::Transient)
            .cwd("/app")
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("working directory"), "got: {err}");
    }

    #[test]
    fn a_denied_or_malformed_variable_is_refused() {
        for (key, needle) in [
            ("LD_PRELOAD", "LD_PRELOAD"),
            ("1BAD", "not a valid"),
            ("A-B", "not a valid"),
            ("", "not a valid"),
        ] {
            let err = base(LifecycleMode::Persistent)
                .command(["true".to_string()])
                .env(key, "x")
                .build()
                .unwrap_err();
            assert!(err.to_string().contains(needle), "{key:?}: {err}");
        }
        let err = base(LifecycleMode::Persistent)
            .command(["true".to_string()])
            .env("A", "1")
            .env("A", "2")
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("set twice"), "{err}");
    }

    #[test]
    fn an_empty_command_argument_is_refused() {
        let err = base(LifecycleMode::Persistent)
            .command(["python".to_string(), String::new()])
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("must not be empty"), "{err}");
    }

    /// A built workload is persistent; a campaign is transient-only.
    #[test]
    fn sources_and_campaigns_are_held_to_their_lifecycle() {
        let built = LaunchSource::Built {
            slot_hash: "a".repeat(64),
        };
        let err = LaunchRequest::builder_for(LifecycleMode::Transient, built.clone())
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("persistent machine"), "{err}");
        LaunchRequest::builder_for(LifecycleMode::Persistent, built)
            .name("tmpl")
            .build()
            .expect("a built workload launches persistent");
        let err = base(LifecycleMode::Persistent)
            .assurance_campaign("/campaign.toml")
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("transient launch"), "{err}");
    }

    #[test]
    fn an_unbuilt_manifest_source_is_refused_with_the_path() {
        let err = LaunchSource::from_manifest("/nonexistent/mvm.toml").unwrap_err();
        assert!(err.to_string().contains("does not exist"), "{err}");
        assert!(matches!(err, MvmError::InvalidSpec { .. }));
    }

    #[test]
    fn a_template_nothing_was_built_as_is_refused_with_how_to_build_it() {
        let home = tempfile::tempdir().expect("tempdir");
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(home.path());
        let err = LaunchSource::from_template("chromium").unwrap_err();
        assert!(matches!(err, MvmError::InvalidSpec { .. }), "{err}");
        assert!(err.to_string().contains("\"chromium\""), "{err}");
        assert!(err.to_string().contains("mvmctl machine build"), "{err}");
        let err = LaunchSource::from_template("  ").unwrap_err();
        assert!(err.to_string().contains("non-empty"), "{err}");
    }

    #[test]
    fn network_policy_defaults_deny_all_and_allow_list_is_refused() {
        assert_eq!(LaunchNetworkPolicy::default(), LaunchNetworkPolicy::DenyAll);
        let err = base(LifecycleMode::Transient)
            .network(LaunchNetworkPolicy::AllowHosts(vec![
                "api.example.com".into(),
            ]))
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("deny-all"), "got: {err}");
    }

    #[test]
    fn zero_ttl_and_malformed_volumes_are_refused() {
        let err = base(LifecycleMode::Transient)
            .ttl_seconds(0)
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("ttl_seconds"), "got: {err}");

        let err = base(LifecycleMode::Transient)
            .volume(LaunchVolumeSpec {
                volume: "".into(),
                guest_path: "/data/work".into(),
                access: AccessMode::ReadOnly,
            })
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("volume name"), "got: {err}");

        let err = base(LifecycleMode::Transient)
            .volume(LaunchVolumeSpec {
                volume: "work".into(),
                guest_path: " ".into(),
                access: AccessMode::ReadOnly,
            })
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("guest path"), "got: {err}");
    }

    /// A fleet-issued plan, signed by a key the request tests never verify —
    /// signature verification is admission's job, not the builder's.
    fn fleet_signed_plan() -> mvm_core::plan::SignedExecutionPlan {
        let plan = mvm_core::plan::test_support::PlanFixture::new().build();
        mvm_core::plan::signing::sign_plan(
            &plan,
            &ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]),
            "fleet-prod",
        )
    }

    #[test]
    fn a_signed_plan_launch_derives_sizing_from_the_plan() {
        // The plan is the authority: the request reports the plan's sizing
        // (the fixture's 1 cpu / 128 MiB), not the builder's defaults and not
        // anything the caller set.
        let req = base(LifecycleMode::Transient)
            .cpus(8)
            .memory_mib(4096)
            .signed_plan(fleet_signed_plan())
            .build()
            .expect("a transient signed-plan request builds");
        assert!(req.signed_plan.is_some());
        assert_eq!((req.cpus, req.memory_mib), (1, 128));
        assert!(req.grants.is_none());
    }

    #[test]
    fn request_grants_with_a_signed_plan_are_refused() {
        // Grants are signed into the plan; a request-level set would either
        // duplicate or contradict them, so the combination cannot build.
        let err = base(LifecycleMode::Transient)
            .cpu_millicores(500)
            .signed_plan(fleet_signed_plan())
            .build()
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("grants ride inside the signed plan"),
            "got: {err}"
        );
    }

    #[test]
    fn a_signed_plan_is_transient_only() {
        // A persisted definition cannot carry the plan; without the refusal a
        // machine's first boot would honor the fleet's signature and every
        // later start would silently re-admit under the host key.
        let err = base(LifecycleMode::Persistent)
            .signed_plan(fleet_signed_plan())
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("transient"), "got: {err}");
    }

    #[test]
    fn a_signed_plan_with_an_unparseable_payload_is_refused() {
        let malformed =
            mvm_core::plan::SignedExecutionPlan(mvm_core::protocol::signing::SignedPayload {
                payload: b"not a plan".to_vec(),
                signature: vec![0u8; 64],
                signer_id: "fleet-prod".to_string(),
            });
        let err = base(LifecycleMode::Transient)
            .signed_plan(malformed)
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("does not parse"), "got: {err}");
    }
}

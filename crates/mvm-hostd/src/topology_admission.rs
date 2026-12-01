//! Host admission of a signed topology generation.
//!
//! A topology names a whole deployment, so it is admitted once, before any of
//! its units boots from its own plan. Admission runs, in order: a configured
//! audit witness, the signature against the signers a plan may carry (the
//! host's own key and the operator's pinned plan signers), the tenant, the
//! validity window against the caller's clock, the tenant's running machines
//! against the units the topology names, the generation against the last one
//! admitted for the tenant, the backend's enforcement of every stated
//! requirement, the host's cores against every exclusive placement, and the
//! host budget over the sum of the units. Every state cell the topology declares is then
//! reserved at full size in the host's cell store. Only then is the generation sealed into a record and
//! `topology.admitted` written to the tenant's chain, and a root covering it
//! published and sent to the witness, fail-open.
//!
//! Every refusal writes `topology.admission_refused` with the stage and the
//! reason, and persists nothing. Before the signature verifies, the body is an
//! unauthenticated claim, so a refusal at that stage records only the hash of
//! the bytes presented, never a digest or generation read out of them.
//!
//! Re-admitting the generation already on record with the same digest is
//! idempotent: every check runs again, but nothing is rewritten and no second
//! `topology.admitted` is written, because nothing new was authorized.

use mvm_contract::timestamp::UtcTimestamp;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ed25519_dalek::VerifyingKey;
use mvm_contract::assurance::Sha256Digest;
use mvm_contract::grants::budget::MachineCharge;
use mvm_contract::plan::topology::{
    MeasuredFailoverMs, SignedTopology, Topology, TopologySignatureError, check_requirements,
    check_topology_binding, verify_topology,
};
use mvm_contract::protocol::resource_controls::ResourceControls;
use mvm_contract::protocol::vm_backend::BackendKind;
use mvm_core::plan::TenantId;
use mvm_core::time::Clock;

use crate::audit::emitter::AuditEmitter;
use crate::audit::host_keypair::host_signer_id;
use crate::audit::witness::WitnessSink;

pub(crate) mod placement;
mod record;
pub use placement::{
    HostCpus, HostPlacementRefusal, LiveMachine, PlacementOwner, exclusive_cores_held_on_host,
};
pub use record::AdmittedTopologyRecord;
pub use record::pending_records;

/// Chain event for an admitted topology generation.
pub const TOPOLOGY_ADMITTED_EVENT: &str = "topology.admitted";
/// Chain event for a refused topology generation.
pub const TOPOLOGY_ADMISSION_REFUSED_EVENT: &str = "topology.admission_refused";
/// Chain event for a pending generation a higher one supersedes: it was
/// written, perhaps audited as admitted, and never came into force.
pub const TOPOLOGY_ADMISSION_ABANDONED_EVENT: &str = "topology.admission_abandoned";

/// Name the transient budget hold is taken under. It is released before
/// admission returns: each unit reserves its own capacity when its plan is
/// admitted, so the topology only proves that the whole system fits now.
const BUDGET_PROBE_NAME: &str = "topology-admission";

/// Where admission stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalStage {
    Document,
    Witness,
    Tenant,
    Signature,
    Window,
    RunningUnits,
    Generation,
    Requirements,
    Budget,
    StateCells,
    Record,
}

impl RefusalStage {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Witness => "witness",
            Self::Tenant => "tenant",
            Self::Signature => "signature",
            Self::Window => "validity_window",
            Self::RunningUnits => "running_units",
            Self::Generation => "generation",
            Self::Requirements => "requirements",
            Self::Budget => "budget",
            Self::StateCells => "state_cells",
            Self::Record => "record",
        }
    }
}

impl std::fmt::Display for RefusalStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A topology the host refused. The returned error's root cause, so a caller
/// can `downcast_ref` it even when the refusal's own audit write failed.
///
/// Only `stage` and `reason` are written to the chain. `reason` is one of a
/// fixed set of strings, so nothing a document, a signer or an error carries
/// reaches the chain; `detail` is for the operator alone.
#[derive(Debug, thiserror::Error)]
pub struct TopologyRefused {
    pub stage: RefusalStage,
    pub reason: &'static str,
    pub detail: String,
}

impl std::fmt::Display for TopologyRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "topology admission refused at {}: {}",
            self.stage, self.reason
        )?;
        if !self.detail.is_empty() {
            write!(f, " ({})", self.detail)?;
        }
        Ok(())
    }
}

fn refused(
    stage: RefusalStage,
    reason: &'static str,
    detail: impl std::fmt::Display,
) -> TopologyRefused {
    TopologyRefused {
        stage,
        reason,
        detail: detail.to_string(),
    }
}

/// What to admit and against what.
pub struct TopologyAdmissionRequest<'a> {
    /// The tenant the caller is admitting for. The topology must name the
    /// same one, and every entry goes to this tenant's chain.
    pub tenant: &'a TenantId,
    pub signed: &'a SignedTopology,
    /// The backend the units will run on; its declared controls decide which
    /// requirements are enforced.
    pub backend: BackendKind,
    /// The failover time measured on this host and backend, if any.
    pub measured_failover: Option<MeasuredFailoverMs>,
    /// This host's cores and whether its spawn scope can carry an
    /// allowed-CPU set, its isolated cores and its running machines;
    /// [`HostCpus::probe`] outside tests.
    pub host_cpus: &'a HostCpus,
    pub clock: &'a dyn Clock,
    /// Where the host signer lives; `None` for the default keys directory.
    pub host_signer_keys_dir: Option<&'a Path>,
    pub emitter: &'a AuditEmitter,
    /// Where the roots of the tenant's chain are witnessed off this host.
    /// Admission is refused without one.
    pub witness: Option<&'a dyn WitnessSink>,
}

/// An admitted generation and where its sealed record lives.
#[derive(Debug, Clone)]
pub struct AdmittedTopology {
    pub topology: Topology,
    pub digest: Sha256Digest,
    pub signer_id: String,
    pub record_path: PathBuf,
    /// What became of the root covering this admission at the witness.
    pub witness: WitnessDelivery,
}

/// Whether the root covering a new admission reached the witness. A failure
/// does not undo the admission: the root stays queued for the next flush.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessDelivery {
    Sent,
    Failed(String),
    /// Nothing new was admitted, so nothing was sent.
    NotSent,
}

/// How an admission succeeded.
#[derive(Debug, Clone)]
pub enum TopologyAdmission {
    /// A new generation, sealed and audited.
    Admitted(AdmittedTopology),
    /// The generation on record, with the same digest. Nothing was written.
    AlreadyAdmitted(AdmittedTopology),
}

/// The signers a topology may be signed by: the host's own key, which signs
/// locally, and the operator's pinned plan signers, which sign in managed
/// mode. The same two sets plan admission trusts, read from the same places.
pub fn trusted_topology_signers(
    host_signer_keys_dir: Option<&Path>,
) -> Result<Vec<(String, VerifyingKey)>> {
    let host = load_host_signer(host_signer_keys_dir)?;
    let mut trusted = vec![(host_signer_id(), host.verifying)];
    trusted.extend(mvm_core::user_config::load(None).trusted_plan_signer_keys()?);
    Ok(trusted)
}

/// Sign `topology` with the host signer, as a local deployment does.
#[cfg(any(test, feature = "test-support"))]
pub fn sign_topology_as_host(
    topology: &Topology,
    host_signer_keys_dir: Option<&Path>,
) -> Result<SignedTopology> {
    let host = load_host_signer(host_signer_keys_dir)?;
    mvm_contract::plan::topology::sign_topology(topology, &host.signing, &host_signer_id())
        .context("signing the topology")
}

/// The highest generation admitted for `tenant` under `home`, verified again
/// against the trusted signers, or `None` when none has been admitted.
///
/// # Errors
///
/// A tenant that is not one path component, whose topology store cannot be
/// named; a record that cannot be read, does not verify, or whose digest is
/// not the one it was sealed with.
pub(crate) fn last_admitted_topology(
    home: &Path,
    tenant: &TenantId,
    host_signer_keys_dir: Option<&Path>,
) -> Result<Option<Topology>> {
    crate::audit::prune_pins::validate_tenant(&tenant.0).with_context(|| {
        format!(
            "tenant {:?} is not a single path component, so no topology store can be named",
            tenant.0
        )
    })?;
    if record::last_admitted(home, &tenant.0)?.is_none() {
        return Ok(None);
    }
    let trusted = trusted_topology_signers(host_signer_keys_dir)?;
    verified_last_record(home, tenant, &trusted)
}

/// [`last_admitted_topology`] against signers the caller already loaded, so
/// reading every tenant's record loads them once.
pub(crate) fn verified_last_record(
    home: &Path,
    tenant: &TenantId,
    trusted: &[(String, VerifyingKey)],
) -> Result<Option<Topology>> {
    let Some(last) = record::last_admitted(home, &tenant.0)? else {
        return Ok(None);
    };
    let trusted_refs: Vec<(&str, &VerifyingKey)> =
        trusted.iter().map(|(id, key)| (id.as_str(), key)).collect();
    let topology = verify_topology(&last.signed, &trusted_refs)
        .with_context(|| format!("verifying admitted topology generation {}", last.generation))?;
    anyhow::ensure!(
        topology.digest() == last.digest,
        "admitted topology generation {} does not have the digest it was sealed with",
        last.generation
    );
    Ok(Some(topology))
}

fn load_host_signer(dir: Option<&Path>) -> Result<crate::audit::host_keypair::HostSigner> {
    match dir {
        Some(dir) => crate::audit::host_keypair::load_or_init_at(dir),
        None => crate::audit::host_keypair::load_or_init(),
    }
}

/// Admit one signed topology generation. See the module docs for the order
/// and the outcomes.
///
/// # Errors
///
/// A [`TopologyRefused`] for every refusal, audited. If the refusal's audit
/// write fails too, the refusal still stands and the error says both. If the
/// admitted entry cannot be written, the admission fails and the previous
/// generation stays in force: a new generation is written pending and put in
/// force by a rename only after its entry is written, so no generation is in
/// force without its entry, even across a crash.
pub fn admit_topology(request: &TopologyAdmissionRequest<'_>) -> Result<TopologyAdmission> {
    refuse_unnamed_tenant(request.tenant)?;
    let mut known = None;
    match decide(request, &mut known) {
        Ok(Decision::Same(admitted)) => Ok(TopologyAdmission::AlreadyAdmitted(admitted)),
        Ok(Decision::New {
            admitted,
            home,
            reserved,
            lock,
        }) => {
            let tenant = request.tenant.0.as_str();
            let generation = admitted.topology.generation;
            // In force only once audited, by the rename, last.
            let committed = match audit_admitted(request, &admitted) {
                Err(audit) => {
                    // Not audited: the pending record and the cells go.
                    crate::state_cells::release(&reserved);
                    record::discard_pending(&home, tenant, generation);
                    // A first generation leaves no empty tenant directory.
                    let _ = std::fs::remove_dir(record::tenant_dir(&home, tenant));
                    Err(audit.context("the new generation is not in force"))
                }
                // Audited: the pending record and its cells stay, and the
                // generation is reserved for this digest until it completes
                // or a higher one abandons it in the chain.
                Ok(()) => {
                    record::activate(&home, tenant, generation).map_err(|error| match error {
                        record::ActivateError::NotRenamed(error) => error.context(
                            "topology.admitted is written, but the generation is not in force; \
                         admit the same document again to complete it",
                        ),
                        record::ActivateError::NotDurable(error) => error.context(
                            "the generation is in force but may not survive a power loss; \
                         nothing the previous generation declared was removed",
                        ),
                    })
                }
            };
            let result = match committed {
                Ok(_) => {
                    // Only now, still under the lock, is the cache rebuilt
                    // from the records, the new one among them. Until it is,
                    // readers verify the records themselves.
                    if let Err(error) =
                        placement::rebuild_held(&lock, &home, request.host_signer_keys_dir)
                    {
                        tracing::warn!(
                            error = %format!("{error:#}"),
                            "the held-cores index was not rebuilt; launches verify every record"
                        );
                    }
                    // The generation is admitted; a cell it dropped is now
                    // refused to every caller, and its storage can go.
                    if let Err(e) = crate::state_cells::remove_undeclared(&home, &admitted.topology)
                    {
                        tracing::warn!("removing cells the new generation dropped: {e:#}");
                    }
                    Ok(admitted)
                }
                Err(error) => Err(error),
            };
            // Released before the witness is contacted: a slow witness must not
            // hold back launches, whose post-start recheck takes this lock.
            drop(lock);
            let admitted = result?;
            Ok(TopologyAdmission::Admitted(AdmittedTopology {
                witness: witness_admission(request),
                ..admitted
            }))
        }
        Err(refusal) => Err(audit_refusal(request, known.as_ref(), refusal)),
    }
}

enum Decision {
    New {
        admitted: AdmittedTopology,
        home: PathBuf,
        /// Cells this admission created, removed again if it fails.
        reserved: Vec<PathBuf>,
        lock: mvm_core::atomic_io::FileLock,
    },
    Same(AdmittedTopology),
}

/// The digest and generation of a topology whose signature verified.
struct Known {
    digest: Sha256Digest,
    generation: u64,
}

fn decide(
    request: &TopologyAdmissionRequest<'_>,
    known: &mut Option<Known>,
) -> Result<Decision, TopologyRefused> {
    let tenant = request.tenant.0.as_str();
    check_witness(request.witness)?;
    let (topology, signer_id) = verify(request)?;
    let digest = topology.digest();
    *known = Some(Known {
        digest: digest.clone(),
        generation: topology.generation,
    });
    if topology.tenant != *request.tenant {
        return Err(refused(
            RefusalStage::Tenant,
            OTHER_TENANT,
            format_args!("it names {}, admission is for {tenant}", topology.tenant.0),
        ));
    }
    check_window(&topology, request.clock.now())?;

    let home = mvm_core::config::mvm_home_strict()
        .map_err(|e| refused(RefusalStage::Record, "the mvm home cannot be resolved", e))?;
    let unreadable = |e: anyhow::Error| {
        refused(
            RefusalStage::Record,
            RECORDS_UNREADABLE,
            format_args!("{e:#}"),
        )
    };
    let lock = record::lock(&home).map_err(unreadable)?;
    let last = record::last_admitted(&home, tenant).map_err(unreadable)?;
    let same = check_generation(&topology, &digest, last.as_ref())?;
    settle_pending(request, &home, &topology, &digest)?;
    let previous = last_admitted_topology(&home, request.tenant, request.host_signer_keys_dir)
        .map_err(unreadable)?;
    // The authoritative snapshot of running machines is this one, under the
    // record lock: the caller's probe is older than the signature.
    let live = live_under_lock(&lock, &home)?;
    check_running_units(request.tenant, &home, &live, previous.as_ref(), &topology)?;
    let host_cpus = HostCpus {
        live,
        ..request.host_cpus.clone()
    };

    check_requirements(
        &topology,
        ResourceControls::on_host(request.backend, request.host_cpus.scope_cpuset),
        request.measured_failover,
    )
    .map_err(|unmet| {
        refused(
            RefusalStage::Requirements,
            "the backend does not enforce a stated requirement",
            unmet,
        )
    })?;
    check_placement(request, &home, &topology, &host_cpus)?;
    check_budget(&topology)?;

    if let Some(last) = same.then_some(last).flatten() {
        return Ok(Decision::Same(AdmittedTopology {
            topology,
            digest,
            signer_id: last.signer_id,
            record_path: record::record_path(&home, tenant, last.generation),
            witness: WitnessDelivery::NotSent,
        }));
    }
    let new = AdmittedTopologyRecord {
        generation: topology.generation,
        digest: digest.clone(),
        signer_id: signer_id.clone(),
        admitted_at: request.clock.now(),
        signed: request.signed.clone(),
    };
    let reserved = crate::state_cells::reserve(&home, &topology).map_err(|e| {
        refused(
            RefusalStage::StateCells,
            "the state cells cannot be reserved",
            format_args!("{e:#}"),
        )
    })?;
    record::remove_held(&home).map_err(|e| {
        crate::state_cells::release(&reserved);
        unreadable(e)
    })?;
    // Written under its pending name: not in force until it is audited and
    // renamed, so a failure or crash before then leaves the previous one.
    record::persist_pending(&home, tenant, &new).map_err(|e| {
        crate::state_cells::release(&reserved);
        // A first generation that failed leaves no empty tenant directory.
        let _ = std::fs::remove_dir(record::tenant_dir(&home, tenant));
        refused(
            RefusalStage::Record,
            "the record cannot be written",
            format_args!("{e:#}"),
        )
    })?;
    let record_path = record::record_path(&home, tenant, new.generation);

    Ok(Decision::New {
        admitted: AdmittedTopology {
            topology,
            digest,
            signer_id,
            record_path,
            witness: WitnessDelivery::NotSent,
        },
        home,
        reserved,
        lock,
    })
}

fn verify(request: &TopologyAdmissionRequest<'_>) -> Result<(Topology, String), TopologyRefused> {
    let trusted = trusted_topology_signers(request.host_signer_keys_dir).map_err(|e| {
        refused(
            RefusalStage::Signature,
            "the trusted signers cannot be loaded",
            format_args!("{e:#}"),
        )
    })?;
    let trusted_refs: Vec<(&str, &VerifyingKey)> =
        trusted.iter().map(|(id, key)| (id.as_str(), key)).collect();
    let topology = verify_topology(request.signed, &trusted_refs)
        .map_err(|e| refused(RefusalStage::Signature, signature_reason(&e), e))?;
    Ok((topology, request.signed.signed.signer_id.clone()))
}

/// The audited reason for a signature refusal: the kind only, never the
/// signer ID or anything out of the payload.
fn signature_reason(error: &TopologySignatureError) -> &'static str {
    use mvm_contract::protocol::signing::SignedPayloadError;
    match error {
        TopologySignatureError::UnsupportedAlgorithm(_) => {
            "the signature algorithm is not implemented in this build"
        }
        TopologySignatureError::AlgorithmMismatch { .. } => {
            "the envelope algorithm differs from the signed suite"
        }
        TopologySignatureError::Envelope(SignedPayloadError::UnknownSigner { .. }) => {
            "unknown signer"
        }
        TopologySignatureError::Envelope(SignedPayloadError::SignatureInvalid(_)) => {
            "signature invalid"
        }
        TopologySignatureError::Envelope(SignedPayloadError::UnsupportedSchema { .. }) => {
            "the schema is newer than this build"
        }
        TopologySignatureError::Envelope(SignedPayloadError::Parse(_)) => {
            "payload is not a topology"
        }
        TopologySignatureError::Invalid(_) => "the topology is structurally invalid",
    }
}

fn check_window(topology: &Topology, now: UtcTimestamp) -> Result<(), TopologyRefused> {
    if now < topology.valid_from {
        return Err(refused(
            RefusalStage::Window,
            "not yet valid",
            format_args!("valid from {}; now is {now}", topology.valid_from),
        ));
    }
    if now >= topology.valid_until {
        return Err(refused(
            RefusalStage::Window,
            "expired",
            format_args!("expired at {}; now is {now}", topology.valid_until),
        ));
    }
    Ok(())
}

const WITNESS_REQUIRED: &str = "the critical-systems profile requires an off-host audit \
     witness; set MVM_AUDIT_WITNESS to an http(s) URL or a path the host cannot rewrite";
const WITNESS_UNUSABLE: &str = "MVM_AUDIT_WITNESS must be an http(s) URL or an absolute path \
     to a regular file outside /dev";

/// Refuse a missing witness, or one that cannot keep what it is sent. The
/// configured value is never echoed: it may carry credentials.
///
/// # Errors
///
/// The refusal, at stage witness.
pub fn check_witness(witness: Option<&dyn WitnessSink>) -> Result<(), TopologyRefused> {
    match witness {
        None => Err(refused(RefusalStage::Witness, WITNESS_REQUIRED, "")),
        Some(sink) if !sink.keeps_roots() => Err(refused(
            RefusalStage::Witness,
            WITNESS_UNUSABLE,
            "<invalid witness sink>",
        )),
        Some(_) => Ok(()),
    }
}

/// A document naming another tenant than admission is for.
pub const OTHER_TENANT: &str = "the topology names another tenant";
/// The running machines, or what one of them holds, cannot be read.
pub const MACHINES_UNREADABLE: &str = "which machines run cannot be read";
const RECORDS_UNREADABLE: &str = "the admitted topology records cannot be read";

/// Refuse while a machine of the tenant runs that the topology would not
/// admit: once a generation is admitted, every later plan of the tenant must
/// be bound to it.
///
/// Machines are probed under the record lock. One may keep running only when
/// the plan persisted beside it is bound to the generation admitted before
/// this one and boots, at its size and with the same placement and isolation,
/// a unit this topology still declares, so a first admission refuses every
/// running machine of the tenant. A machine whose plan cannot be read is the
/// tenant's unless its pid-bound placement owner record names another tenant,
/// and one whose owner record names another unit than its plan is a stray.
/// The running machines, read while `_held`, the record lock, is held: a
/// machine whose live marker appears after this read is one whose own launch
/// recheck takes the lock after this admission and sees its record. The guard
/// parameter keeps the read from moving outside the lock.
fn live_under_lock(
    _held: &mvm_core::atomic_io::FileLock,
    home: &Path,
) -> Result<Vec<LiveMachine>, TopologyRefused> {
    placement::live_machines(home).map_err(|e| {
        refused(
            RefusalStage::RunningUnits,
            MACHINES_UNREADABLE,
            format_args!("{e:#}"),
        )
    })
}

/// How long a launch's post-start recheck waits for an admission in progress.
pub(crate) const RECHECK_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Re-read the admitted topologies, under the record lock, once a launch's
/// live marker is on disk, and refuse a launch they no longer admit: a plan
/// unbound (or bound to an older generation) while its tenant has a topology,
/// or a launch that may use cores some topology now holds exclusively, which
/// `allowed` (the cores it was confined to, `None` for unconfined) says.
/// Either this read sees an admission's record, or that admission, which
/// probes the running machines under the same lock afterwards, sees this one.
///
/// # Errors
///
/// As above; or the lock is not free within `wait`; or a record cannot be read.
pub(crate) fn recheck_admission(
    home: &Path,
    plan: &mvm_core::plan::ExecutionPlan,
    allowed: Option<&mvm_contract::protocol::cpu_set::CpuSet>,
    wait: std::time::Duration,
) -> Result<()> {
    // No topology store yet: no admission has taken the lock, and any later
    // one probes after this machine's marker exists.
    if !mvm_core::config::topologies_dir_at(home).exists() {
        return Ok(());
    }
    let _lock = record::lock_within(home, wait)?;
    // Only the launch's own record is verified; the others' cores come from
    // the index the admissions under the exclusive lock derived from theirs.
    let own = last_admitted_topology(home, &plan.tenant, None)?;
    let unit = check_topology_binding(plan, own.as_ref())?;
    use mvm_contract::plan::topology::CorePlacement;
    use mvm_contract::protocol::cpu_set::CpuSet;
    // The launch's own exclusive cores are its to use.
    let own_cores = match unit.map(|unit| &unit.placement) {
        Some(CorePlacement::Exclusive(cores)) => CpuSet::from_cores(cores),
        Some(CorePlacement::Floating) | None => CpuSet::default(),
    };
    let held = placement::admitted_cores(home, None)?.difference(&own_cores);
    let collides = match allowed {
        None => !held.is_empty(),
        Some(cores) => !cores.intersection(&held).is_empty(),
    };
    anyhow::ensure!(
        !collides,
        "cores {held} are now held exclusively on this host, and this launch may use them"
    );
    Ok(())
}

/// Whether any admitted topology holds a core exclusively, read under the
/// admission lock shared, so an admission in progress finishes first. A host
/// with no topology store holds none.
///
/// # Errors
///
/// The lock is not free within [`RECHECK_LOCK_WAIT`], or the held cores cannot
/// be read; a caller deciding whether to spawn treats either as "held".
pub fn any_core_held(home: &Path) -> Result<bool> {
    hold_off_admissions(home).map(|(_, held)| held)
}

/// Topology admissions are held off while this lives: it holds the admission
/// lock shared. Empty when the host has no topology store, where there is no
/// lock to hold; a caller that starts something then checks
/// [`any_core_held`] again before it publishes it.
pub struct AdmissionsHeldOff {
    _lock: Option<mvm_core::atomic_io::FileLock>,
}

/// Hold off topology admissions, and say whether any admitted topology holds
/// a core exclusively.
///
/// # Errors
///
/// As [`any_core_held`].
pub fn hold_off_admissions(home: &Path) -> Result<(AdmissionsHeldOff, bool)> {
    if !mvm_core::config::topologies_dir_at(home).exists() {
        return Ok((AdmissionsHeldOff { _lock: None }, false));
    }
    let lock = record::lock_within(home, RECHECK_LOCK_WAIT)?;
    let held = !placement::admitted_cores(home, None)?.is_empty();
    Ok((AdmissionsHeldOff { _lock: Some(lock) }, held))
}

fn check_running_units(
    tenant: &TenantId,
    home: &Path,
    live: &[LiveMachine],
    previous: Option<&Topology>,
    topology: &Topology,
) -> Result<(), TopologyRefused> {
    let stray: Vec<String> = live
        .iter()
        .filter_map(|machine| {
            let plan_path = mvm_core::config::vm_state_dir_at(home, &machine.name)
                .join(crate::audit::plan_persist::PLAN_FILENAME);
            let owner = machine.owner.as_ref();
            match crate::audit::plan_persist::read_plan_at(&plan_path) {
                Ok(plan)
                    if owner.is_some_and(|owner| {
                        owner.tenant != plan.tenant || owner.workload != plan.workload
                    }) =>
                {
                    Some(format!(
                        "{} (its placement record names another unit)",
                        machine.name
                    ))
                }
                Ok(plan) if plan.tenant != *tenant => None,
                Ok(plan) if still_admitted(&plan, previous, topology) => None,
                Ok(_) => Some(machine.name.clone()),
                Err(_) if owner.is_some_and(|owner| owner.tenant != *tenant) => None,
                // A machine that runs no workload: a builder VM, an idle warm
                // standby, or the process of a machine judged by its own plan.
                Err(_) if machine.runs_no_workload.is_some() => None,
                Err(_) => Some(format!("{} (its plan cannot be read)", machine.name)),
            }
        })
        .collect();
    if stray.is_empty() {
        return Ok(());
    }
    Err(refused(
        RefusalStage::RunningUnits,
        "machines are running that this topology would not admit",
        format_args!("stop them first: {}", stray.join(", ")),
    ))
}

/// Whether `plan` is bound to `previous` and would be admitted, unchanged but
/// for its digest, as the same unit of `topology`, booted with the same
/// placement and isolation it was booted with.
fn still_admitted(
    plan: &mvm_core::plan::ExecutionPlan,
    previous: Option<&Topology>,
    topology: &Topology,
) -> bool {
    let Ok(Some(booted)) = check_topology_binding(plan, previous) else {
        return false;
    };
    let mut rebound = plan.clone();
    if let Some(binding) = rebound.topology.as_mut() {
        binding.topology = topology.digest();
    }
    let Ok(Some(declared)) = check_topology_binding(&rebound, Some(topology)) else {
        return false;
    };
    booted.placement == declared.placement
        && booted.require_isolated_cores == declared.require_isolated_cores
        && booted.min_isolation == declared.min_isolation
}

/// Returns whether this is the generation already on record.
/// Settle a pending record an earlier admission left: a lower generation is
/// refused, the same generation only with the same digest (which completes
/// it), and a higher generation abandons it, recorded in the chain first,
/// since it may already be audited as admitted.
fn settle_pending(
    request: &TopologyAdmissionRequest<'_>,
    home: &Path,
    topology: &Topology,
    digest: &Sha256Digest,
) -> Result<(), TopologyRefused> {
    let tenant = request.tenant.0.as_str();
    let pending = record::pending_record(home, tenant).map_err(|e| {
        refused(
            RefusalStage::Record,
            RECORDS_UNREADABLE,
            format_args!("{e:#}"),
        )
    })?;
    let Some(pending) = pending else {
        return Ok(());
    };
    match topology.generation.cmp(&pending.generation) {
        std::cmp::Ordering::Less => Err(refused(
            RefusalStage::Generation,
            "the generation is lower than a pending generation",
            format_args!(
                "generation {} is lower than pending generation {}",
                topology.generation, pending.generation
            ),
        )),
        std::cmp::Ordering::Equal if pending.digest != *digest => Err(refused(
            RefusalStage::Generation,
            "the generation is pending with another digest",
            format_args!(
                "generation {} is pending with digest {}; this topology's digest is {digest}",
                pending.generation, pending.digest
            ),
        )),
        std::cmp::Ordering::Equal => Ok(()),
        std::cmp::Ordering::Greater => {
            request
                .emitter
                .emit_topology_decision(
                    request.tenant,
                    TOPOLOGY_ADMISSION_ABANDONED_EVENT,
                    [
                        ("generation".to_string(), pending.generation.to_string()),
                        ("topology_digest".to_string(), pending.digest.to_string()),
                        ("superseded_by".to_string(), topology.generation.to_string()),
                        authorizer(),
                    ],
                )
                .map_err(|e| {
                    refused(
                        RefusalStage::Record,
                        "the pending generation cannot be abandoned",
                        format_args!("{e:#}"),
                    )
                })?;
            record::discard_pending(home, tenant, pending.generation);
            Ok(())
        }
    }
}

fn check_generation(
    topology: &Topology,
    digest: &Sha256Digest,
    last: Option<&AdmittedTopologyRecord>,
) -> Result<bool, TopologyRefused> {
    let Some(last) = last else {
        return Ok(false);
    };
    match topology.generation.cmp(&last.generation) {
        std::cmp::Ordering::Greater => Ok(false),
        std::cmp::Ordering::Less => Err(refused(
            RefusalStage::Generation,
            "the generation is lower than the last admitted",
            format_args!(
                "generation {} is lower than the last admitted generation {}",
                topology.generation, last.generation
            ),
        )),
        std::cmp::Ordering::Equal if last.digest == *digest => Ok(true),
        std::cmp::Ordering::Equal => Err(refused(
            RefusalStage::Generation,
            "the generation was admitted with another digest",
            format_args!(
                "generation {} was admitted with digest {}; this topology's digest is {digest}",
                last.generation, last.digest
            ),
        )),
    }
}

/// Refuse an exclusive core the host lacks or another tenant holds. Skipped
/// for a topology holding no core, so an ordinary admission reads no other
/// tenant's records.
fn check_placement(
    request: &TopologyAdmissionRequest<'_>,
    home: &Path,
    topology: &Topology,
    host_cpus: &HostCpus,
) -> Result<(), TopologyRefused> {
    if placement::exclusive_cores(topology).is_empty() {
        return Ok(());
    }
    let admitted =
        placement::admitted_topologies(home, request.host_signer_keys_dir).map_err(|e| {
            refused(
                RefusalStage::Record,
                RECORDS_UNREADABLE,
                format_args!("{e:#}"),
            )
        })?;
    placement::check_host_placement(request.tenant, topology, host_cpus, &admitted).map_err(|e| {
        refused(
            RefusalStage::Requirements,
            "an exclusive core is missing, held, or not isolated",
            e,
        )
    })
}

/// What the whole topology would charge the host if every unit ran at once.
/// A unit's vCPUs count as whole host cores, since a critical unit is sized
/// to the cores it may use rather than to a share.
fn topology_charge(topology: &Topology) -> Option<MachineCharge> {
    topology
        .units
        .iter()
        .try_fold(MachineCharge::default(), |sum, unit| {
            Some(MachineCharge {
                memory_mib: sum.memory_mib.checked_add(unit.resources.mem_mib)?,
                cpu_millicores: sum
                    .cpu_millicores
                    .checked_add(unit.resources.cpus.checked_mul(1000)?)?,
            })
        })
}

fn check_budget(topology: &Topology) -> Result<(), TopologyRefused> {
    let charge = topology_charge(topology)
        .ok_or_else(|| refused(RefusalStage::Budget, "the units' resources overflow", ""))?;
    let probe =
        crate::admission_budget::HostBudgetPermit::reserve_ordinary(BUDGET_PROBE_NAME, charge)
            .map_err(|e| {
                refused(
                    RefusalStage::Budget,
                    "the host budget cannot hold every unit at once",
                    format_args!("{e:#}"),
                )
            })?;
    probe.release_pre_dispatch().map_err(|e| {
        refused(
            RefusalStage::Budget,
            "the budget probe could not be released",
            format_args!("{e:#}"),
        )
    })
}

fn authorizer() -> (String, String) {
    ("authorizer_principal".to_string(), host_signer_id())
}

fn audit_admitted(
    request: &TopologyAdmissionRequest<'_>,
    admitted: &AdmittedTopology,
) -> Result<()> {
    request.emitter.emit_topology_decision(
        request.tenant,
        TOPOLOGY_ADMITTED_EVENT,
        [
            ("topology_digest".to_string(), admitted.digest.to_string()),
            (
                "generation".to_string(),
                admitted.topology.generation.to_string(),
            ),
            ("signer_id".to_string(), admitted.signer_id.clone()),
            ("backend".to_string(), request.backend.as_str().to_string()),
            authorizer(),
        ],
    )
}

/// Publish a root covering the admission and send it to the witness once.
/// Sent only when that root went out: a flush that sends nothing (an
/// unreadable history, or a mark already past the root) is not a delivery.
/// The reason names the sink only by its redacted name, never the error text,
/// which can carry the URL.
fn witness_admission(request: &TopologyAdmissionRequest<'_>) -> WitnessDelivery {
    let tenant = &request.tenant.0;
    let Some(sink) = request.witness else {
        return WitnessDelivery::NotSent;
    };
    if let Err(e) = request.emitter.publish_root(tenant) {
        tracing::warn!(error = %format!("{e:#}"), "publishing the admission's audit root");
        return WitnessDelivery::Failed("the admission's audit root could not be published".into());
    }
    match crate::audit::witness::flush_to_sink(request.emitter.audit_dir(), tenant, sink) {
        Ok(sent) if sent > 0 => WitnessDelivery::Sent,
        Ok(_) => WitnessDelivery::Failed(format!(
            "nothing was sent to {}: the root history is unreadable or its mark is past this root",
            sink.name()
        )),
        Err(_) => WitnessDelivery::Failed(format!("{} did not accept the root", sink.name())),
    }
}

fn audit_refusal(
    request: &TopologyAdmissionRequest<'_>,
    known: Option<&Known>,
    refusal: TopologyRefused,
) -> anyhow::Error {
    record_refusal(
        request.emitter,
        request.tenant,
        &request.signed.signed.payload,
        request.backend,
        known,
        refusal,
    )
}

/// Refuse a topology document before admission sees it, audited as admission
/// audits a refusal: with the hash of the bytes presented and nothing read out
/// of them. For a caller that reads, checks or signs the document first.
pub fn refuse_before_admission(
    emitter: &AuditEmitter,
    tenant: &TenantId,
    payload: &[u8],
    backend: BackendKind,
    stage: RefusalStage,
    reason: &'static str,
    detail: impl std::fmt::Display,
) -> anyhow::Error {
    record_refusal(
        emitter,
        tenant,
        payload,
        backend,
        None,
        refused(stage, reason, detail),
    )
}

/// A tenant that is not one path component names no chain this host could
/// write to, so this one refusal cannot be audited.
///
/// # Errors
///
/// The unaudited [`TopologyRefused`] at stage tenant.
pub fn refuse_unnamed_tenant(tenant: &TenantId) -> Result<()> {
    if crate::audit::prune_pins::validate_tenant(&tenant.0).is_err() {
        return Err(refused(
            RefusalStage::Tenant,
            "the tenant is not a single path component, so no audit chain can be named",
            "",
        )
        .into());
    }
    Ok(())
}

fn record_refusal(
    emitter: &AuditEmitter,
    tenant: &TenantId,
    payload: &[u8],
    backend: BackendKind,
    known: Option<&Known>,
    refusal: TopologyRefused,
) -> anyhow::Error {
    if let Err(unnamed) = refuse_unnamed_tenant(tenant) {
        return unnamed;
    }
    let mut labels = vec![
        ("stage".to_string(), refusal.stage.as_str().to_string()),
        ("reason".to_string(), refusal.reason.to_string()),
        (
            "payload_sha256".to_string(),
            Sha256Digest::from_bytes(&sha256(payload)).to_string(),
        ),
        ("backend".to_string(), backend.as_str().to_string()),
        authorizer(),
    ];
    if let Some(known) = known {
        labels.push(("topology_digest".to_string(), known.digest.to_string()));
        labels.push(("generation".to_string(), known.generation.to_string()));
    }
    match emitter.emit_topology_decision(tenant, TOPOLOGY_ADMISSION_REFUSED_EVENT, labels) {
        Ok(()) => refusal.into(),
        Err(e) => anyhow::Error::new(refusal).context(format!(
            "the refusal could not be written to the audit chain: {e:#}"
        )),
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

#[cfg(test)]
pub(crate) mod tests;

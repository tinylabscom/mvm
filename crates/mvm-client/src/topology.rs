//! Admitting a deployment topology on this host. The CLI calls
//! [`admit_as_host`]; a fleet agent that carries a topology its own key signed
//! calls [`admit`]. The checks, the record and the audit live in
//! `mvm_hostd::topology_admission`.
//!
//! The host's topology signature is made by the tenant's resident signer
//! helper, never with a key loaded here. This process still opens the tenant's
//! audit chain under the host key, as every admission does today.

use anyhow::{Context, Result, bail};
use mvm_contract::plan::topology::{SignatureSuite, SignedTopology, Topology};
use mvm_contract::protocol::signing::SignedPayload;
use mvm_contract::protocol::vm_backend::BackendKind;
use mvm_core::plan::TenantId;
use mvm_core::protocol::host_signer::{SignRequest, SignResponse};
use mvm_core::signer_helper::SignerHelperClient;
use mvm_hostd::audit::emitter::AuditEmitter;
use mvm_hostd::audit::host_keypair;
use mvm_hostd::topology_admission::{
    HostCpus, MACHINES_UNREADABLE, OTHER_TENANT, RefusalStage, TopologyAdmissionRequest,
    admit_topology, refuse_before_admission, refuse_unnamed_tenant,
};

pub use mvm_hostd::topology_admission::{AdmittedTopology, TopologyAdmission, TopologyRefused};

/// Sign `topology` as this host through `tenant`'s signer helper, starting the
/// tenant's host-agent daemon if it is not running.
///
/// # Errors
///
/// The daemon cannot be started, or the helper refuses: it signs only the
/// canonical encoding of a structurally valid Ed25519 topology.
pub fn sign_as_host(topology: &Topology, tenant: &TenantId) -> Result<SignedTopology> {
    refuse_unnamed_tenant(tenant)?;
    let payload = serde_json::to_vec(topology).context("encoding the topology")?;
    mvm_runtime::ensure_host_agent_daemon(&tenant.0)
        .context("starting the tenant's signer helper")?;
    let helper =
        SignerHelperClient::new(mvm_core::config::host_agent_signer_helper_socket(&tenant.0));
    let response = helper.sign_host(SignRequest::SignTopology {
        bytes: payload.clone(),
        request_id: format!("topology-{}-{}", tenant.0, topology.generation),
    })?;
    match response {
        SignResponse::Ok {
            sig_alg, signature, ..
        } if sig_alg == mvm_core::security::SIG_ALG_ED25519 => Ok(SignedTopology {
            sig_alg: SignatureSuite::Ed25519,
            signed: SignedPayload {
                payload,
                signature,
                signer_id: host_keypair::host_signer_id(),
            },
        }),
        SignResponse::Ok { sig_alg, .. } => {
            bail!("the signer helper signed the topology with algorithm {sig_alg}, not Ed25519")
        }
        SignResponse::Err { code, message, .. } => {
            bail!("the signer helper refused to sign the topology ({code:?}): {message}")
        }
    }
}

/// Admit `signed` for `tenant`, for units that will run on `backend`, with the
/// witness `MVM_AUDIT_WITNESS` configures.
///
/// # Errors
///
/// A [`TopologyRefused`], audited on the tenant's chain, or a failure to open
/// that chain.
pub fn admit(
    signed: &SignedTopology,
    tenant: &TenantId,
    backend: BackendKind,
) -> Result<TopologyAdmission> {
    refuse_unnamed_tenant(tenant)?;
    let emitter = emitter()?;
    let host_cpus = probe(&emitter, tenant, &signed.signed.payload, backend)?;
    admit_with(signed, tenant, backend, &emitter, &host_cpus)
}

/// Admit the topology `document` holds (its JSON, as read) for `tenant`,
/// signed as this host through the signer helper. Every refusal from here on,
/// including a document that could not be read or parsed, is audited on the
/// tenant's chain; only failing to open that chain is not. The chain is opened
/// first, so a host's first command can be this one.
///
/// # Errors
///
/// A [`TopologyRefused`], audited, or a failure to open the chain.
pub fn admit_as_host(
    document: Result<Vec<u8>>,
    tenant: &TenantId,
    backend: BackendKind,
) -> Result<TopologyAdmission> {
    refuse_unnamed_tenant(tenant)?;
    let emitter = emitter()?;
    let refuse = |payload: &[u8], stage, reason, detail: String| {
        refuse_before_admission(&emitter, tenant, payload, backend, stage, reason, detail)
    };
    let bytes = document.map_err(|e| {
        refuse(
            &[],
            RefusalStage::Document,
            "the document cannot be read",
            format!("{e:#}"),
        )
    })?;
    let topology: Topology = serde_json::from_slice(&bytes).map_err(|e| {
        refuse(
            &bytes,
            RefusalStage::Document,
            "the document is not a topology",
            e.to_string(),
        )
    })?;
    if topology.tenant != *tenant {
        return Err(refuse(
            &bytes,
            RefusalStage::Tenant,
            OTHER_TENANT,
            format!(
                "it names {}, admission is for {}",
                topology.tenant.0, tenant.0
            ),
        ));
    }
    let host_cpus = probe(&emitter, tenant, &bytes, backend)?;
    let signed = sign_as_host(&topology, tenant).map_err(|e| {
        refuse(
            &bytes,
            RefusalStage::Signature,
            "the host did not sign it",
            format!("{e:#}"),
        )
    })?;
    admit_with(&signed, tenant, backend, &emitter, &host_cpus)
}

fn emitter() -> Result<AuditEmitter> {
    AuditEmitter::new(host_keypair::load_or_init()?.signing).context("opening the audit chain")
}

/// This host's cores and running machines, or an audited refusal when they
/// cannot be read.
fn probe(
    emitter: &AuditEmitter,
    tenant: &TenantId,
    payload: &[u8],
    backend: BackendKind,
) -> Result<HostCpus> {
    HostCpus::probe(std::path::Path::new(&mvm_core::config::mvm_home())).map_err(|e| {
        refuse_before_admission(
            emitter,
            tenant,
            payload,
            backend,
            RefusalStage::RunningUnits,
            MACHINES_UNREADABLE,
            format_args!("{e:#}"),
        )
    })
}

fn admit_with(
    signed: &SignedTopology,
    tenant: &TenantId,
    backend: BackendKind,
    emitter: &AuditEmitter,
    host_cpus: &HostCpus,
) -> Result<TopologyAdmission> {
    let witness = mvm_hostd::audit::witness::configured_sink();
    admit_topology(&TopologyAdmissionRequest {
        tenant,
        signed,
        backend,
        measured_failover: None,
        host_cpus,
        clock: &mvm_core::time::SystemClock,
        host_signer_keys_dir: None,
        emitter,
        witness: witness.as_deref(),
    })
}

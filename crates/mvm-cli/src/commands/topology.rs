//! `mvmctl topology admit`: put a tenant under a sealed deployment topology.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Args as ClapArgs, Subcommand};
use mvm_contract::protocol::vm_backend::BackendKind;
use mvm_core::plan::TenantId;
use mvm_core::user_config::MvmConfig;
use serde::Serialize;

use super::Cli;

#[derive(ClapArgs, Debug, Clone)]
pub(in crate::commands) struct Args {
    #[command(subcommand)]
    pub action: TopologyAction,
}

#[derive(Subcommand, Debug, Clone)]
pub(in crate::commands) enum TopologyAction {
    /// Admit a deployment topology for a tenant
    #[command(long_about = ADMIT_ABOUT)]
    Admit {
        /// Topology JSON, the format `bench fit --topology` reads
        file: PathBuf,
        /// Tenant to admit for (default: MVM_TENANT, then the config, then `local`)
        #[arg(long)]
        tenant: Option<String>,
        /// Backend the units run on (default: the one this host selects)
        #[arg(long, value_name = "NAME")]
        backend: Option<String>,
        /// Emit machine-readable JSON to stdout
        #[arg(long)]
        json: bool,
    },
}

const ADMIT_ABOUT: &str = "\
Admit a deployment topology for a tenant.

The host signs FILE through the tenant's signer helper and admits it. From
then on every plan for the tenant must name a unit of the topology, and its
units are sealed after boot. Admitting the same generation again changes
nothing in force (it completes an interrupted admission and sends the
witness a root); a higher generation replaces it. A tenant cannot leave the
profile. A unit left running across a new generation keeps running, but every
change the seal gate guards is refused for it until it is relaunched.
FILE reaches the signer helper in one 64 KiB frame that encodes each byte
as a number, which bounds it to about 16 KiB of compact JSON: roughly 100
units with no cells or edges. `machine run` launches always run as tenant
local, so a topology admitted for another tenant binds only launches whose
signed plan names that tenant, such as a fleet controller's.

Refused, audited as topology.admission_refused, and nothing persisted:
  - when MVM_AUDIT_WITNESS is not an http(s) URL or an absolute path to a
    regular file outside /dev (a file on this host's own disk is accepted,
    and witnesses nothing against this host);
  - when FILE names a tenant other than the resolved one;
  - outside FILE's validity window, or below the last admitted generation;
  - while a machine of the tenant runs that is not a unit bound to the
    last admitted generation and still declared here, listed by name: a
    first admission refuses every running machine of the tenant, and a
    machine of any tenant whose plan cannot be read counts (builder VMs
    and idle warm standbys excepted, a Firecracker preloaded standby child
    included, by the pool's own record);
  - when the backend cannot enforce a requirement, a core is missing or
    held, or the host budget cannot hold every unit at once. A running
    machine counts as holding every core it may use: a floating unit started
    before any core was held is unconfined, so `mvmctl machine stop <unit>`
    it before admitting a generation that adds an exclusive core (an idle
    standby, which executes nothing, does not count; a builder VM does).

An admission interrupted after it wrote its record leaves it pending: not
in force, never blocking a launch, and listed by `mvmctl doctor`. Admit the
same document again while it is valid to complete it, or a higher
generation to abandon it; a pending record that cannot be parsed refuses
every admission for its tenant until it is deleted. Admission waits at most
30 seconds for the topology lock (a standby being prepared holds it).

While any tenant on this host holds cores exclusively, every launch on a
backend other than Firecracker (libkrun, QEMU, HVF, apple-container,
Wasm) is refused, for every tenant; Firecracker launches of floating units
run on the cores left over. A launch admitted just before a topology is
stopped after it starts if the topology does not bind it, except a Wasm
launch, which has already run by then.";

pub(in crate::commands) fn run(_cli: &Cli, args: Args, _cfg: &MvmConfig) -> Result<()> {
    match args.action {
        TopologyAction::Admit {
            file,
            tenant,
            backend,
            json,
        } => admit(&file, tenant.as_deref(), backend.as_deref(), json),
    }
}

#[derive(Serialize)]
struct Admitted<'a> {
    tenant: &'a str,
    outcome: &'static str,
    generation: u64,
    digest: String,
    record: String,
    /// `sent`, `failed` or `not_sent` (nothing new was admitted).
    witness: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    witness_error: Option<String>,
}

fn admit(
    file: &std::path::Path,
    tenant: Option<&str>,
    backend: Option<&str>,
    json: bool,
) -> Result<()> {
    let tenant = TenantId(super::vm::tenant_resolution::resolve_tenant(tenant));
    let backend = match backend {
        Some(name) => {
            BackendKind::from_label(name).with_context(|| format!("unknown backend {name:?}"))?
        }
        None => mvm_client::backend_kind_for(&mvm_client::auto_selected_backend_name()),
    };
    let (outcome, admitted) = match mvm_client::topology::admit_as_host(
        super::shared::read_signed_input(file),
        &tenant,
        backend,
    )? {
        mvm_client::topology::TopologyAdmission::Admitted(a) => ("admitted", a),
        mvm_client::topology::TopologyAdmission::AlreadyAdmitted(a) => ("already admitted", a),
    };
    use mvm_client::topology::WitnessDelivery;
    let (witness, witness_error) = match &admitted.witness {
        WitnessDelivery::Sent => ("sent", None),
        WitnessDelivery::Failed(e) => ("failed", Some(e.clone())),
        WitnessDelivery::NotSent => ("not_sent", None),
    };
    let row = Admitted {
        tenant: &tenant.0,
        outcome,
        generation: admitted.topology.generation,
        digest: admitted.digest.to_string(),
        record: admitted.record_path.display().to_string(),
        witness,
        witness_error,
    };
    if json {
        return crate::json_out::emit_json(&row);
    }
    println!(
        "topology generation {} {} for tenant {} on {}\n  digest {}\n  record {}",
        row.generation,
        row.outcome,
        row.tenant,
        backend.as_str(),
        row.digest,
        row.record
    );
    match &row.witness_error {
        Some(e) => {
            println!("  witness NOT delivered; the root stays queued for the next flush: {e}")
        }
        None => println!("  witness {}", row.witness.replace('_', " ")),
    }
    Ok(())
}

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
nothing; a higher generation replaces it. A tenant cannot leave the profile.

Refused, audited as topology.admission_refused, and nothing persisted:
  - when MVM_AUDIT_WITNESS is unset (an http(s) URL or a path the host
    cannot rewrite; a file on this host's own disk is accepted, and
    witnesses nothing against this host);
  - when FILE names a tenant other than the resolved one;
  - outside FILE's validity window, or below the last admitted generation;
  - while a machine of the tenant runs that is not a unit bound to the
    last admitted generation and still declared here, listed by name: a
    first admission refuses every running machine of the tenant, and a
    machine whose plan cannot be read counts;
  - when the backend cannot enforce a requirement, a core is missing or
    held, or the host budget cannot hold every unit at once.

While any tenant on this host holds cores exclusively, every launch on a
backend other than Firecracker (libkrun, QEMU) is refused, for every
tenant; Firecracker launches of floating units run on the cores left over.";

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
    let row = Admitted {
        tenant: &tenant.0,
        outcome,
        generation: admitted.topology.generation,
        digest: admitted.digest.to_string(),
        record: admitted.record_path.display().to_string(),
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
    Ok(())
}

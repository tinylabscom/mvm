//! Where a persistent machine's defaults come from when it is sourced from
//! an image-backed `mvm.toml`: the machine workflow and the manifest's
//! contribution to the machine's policy.

use std::path::Path;

use anyhow::{Context, Result, anyhow};
use mvm_contract::policy::routes::EgressRoute;
use mvm_core::manifest::{Manifest, ManifestMachineWorkflow, resolve_manifest_config_path};

#[derive(Debug)]
pub(super) struct MachineManifestSource {
    pub(super) workflow: ManifestMachineWorkflow,
    pub(super) routes: Vec<EgressRoute>,
    /// The manifest's `[policy]` and `[network] allow_hosts`.
    pub(super) project: mvm_client::policy_profiles::ProjectPolicy,
}

pub(super) fn load_machine_manifest_source(arg: &Path) -> Result<MachineManifestSource> {
    let manifest_path = resolve_manifest_config_path(arg)
        .with_context(|| format!("resolving machine manifest {}", arg.display()))?;
    let manifest = Manifest::read_file(&manifest_path)
        .with_context(|| format!("reading machine manifest {}", manifest_path.display()))?;
    let routes = manifest.network.routes.clone();
    let workflow = manifest.machine_workflow().ok_or_else(|| {
        anyhow!(
            "machine create --manifest requires an image-backed manifest; flake-backed manifests belong to `mvmctl machine run --flake`"
        )
    })?;
    anyhow::ensure!(
        workflow.volumes.is_empty(),
        "declared volumes are not supported by machine create yet; remove `volumes` from {}",
        manifest_path.display()
    );
    let project =
        mvm_client::policy_profiles::ProjectPolicy::from_manifest(&manifest_path, &manifest);
    Ok(MachineManifestSource {
        workflow,
        routes,
        project,
    })
}

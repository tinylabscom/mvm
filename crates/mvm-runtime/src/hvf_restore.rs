//! The HVF end of the checkpoint fork seam.
//!
//! The [`ForkRestore`](crate::checkpoint::ForkRestore) callback reduces to one
//! operation on HVF: start a supervisor that maps the saved RAM privately and
//! restores the captured vCPU and device frame. The mechanics live one layer
//! down in [`mvm_vmm::driver::hvf_restore`]; this module is the thin adapter
//! that keeps the checkpoint layer free of supervisor-config knowledge.

use anyhow::{Context, Result};
use mvm_vmm::driver::hvf_restore::{VERIFIED_ON_LOAD, restore_hvf_vm};

pub use mvm_vmm::driver::hvf_restore::{
    HvfRestoreRequest, RestoredHvfVm, hvf_child_restore_config,
};

/// Boots a forked child from an HVF checkpoint cloned into its state dir.
///
/// Verifies the saved RAM and frame itself, on the private copies it maps, so
/// the fork walk leaves those two blobs to it.
pub struct HvfForkRestorer;

impl crate::checkpoint::ForkRestorer for HvfForkRestorer {
    fn verifies_on_load(&self) -> &'static [&'static str] {
        VERIFIED_ON_LOAD
    }

    fn restore(&self, child: &crate::checkpoint::RestoredChild<'_>) -> Result<()> {
        restore_hvf_vm(&HvfRestoreRequest {
            vm_name: child.vm_name,
            state_dir: child.state_dir,
            cpu_grant: child.cpu_grant,
            content: child.content,
            plan_json: child
                .plan_json
                .context("HVF forked child is missing its admitted plan")?,
        })
        .with_context(|| format!("HVF warm-restore for forked child '{}'", child.vm_name))?;
        Ok(())
    }
}

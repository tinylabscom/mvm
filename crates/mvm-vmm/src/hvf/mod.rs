//! HVF (`Hypervisor.framework`) backend for macOS / Apple Silicon.
//!
//! The raw substrate modules live here; the `VmmDriver` implementation is
//! `crate::driver::hvf` and is re-exported below.

mod boot_smoke;
mod console_smoke;
mod guest_ram;
mod host_channels;
mod hv_impl;
mod kernel_boot;
mod mmio_layout;
mod page_release;
mod smp;
pub mod snapshot;
mod snapshot_capture;
mod stop_wake;
mod sys;
mod vcpu;

pub use crate::driver::hvf::HvfDriver;
pub use crate::driver::hvf_bootargs::{default_bootargs, workload_bootargs};
pub use crate::vmm::virtio::DiskImage;

pub use boot_smoke::{BootFault, BootProof, HvfError, MAGIC, boot_smoke, probe_available};
pub use console_smoke::{ConsoleProof, console_smoke};
pub use hv_impl::{HvfHandle, HvfVcpu, HvfVm};
pub use kernel_boot::{
    HostChannels, KernelBootResult, KernelBootUntilParams, KernelShutdownTiming, boot_kernel,
    boot_kernel_until,
};

/// Compatibility alias for examples/tests that still reach `hvf::driver::HvfDriver`.
pub mod driver {
    pub use super::HvfDriver;
}

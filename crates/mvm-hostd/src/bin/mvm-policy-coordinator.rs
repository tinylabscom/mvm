//! Automatically managed local lifecycle policy coordinator.
//!
//! Run with [`REAPER_MODE_ARG`] it is instead the reaper of one idle
//! Firecracker: a separate process that never opens the policy store or binds
//! the coordinator socket.

use mvm_vmm::fc::idle_pool::{REAPER_MODE_ARG, run_reaper};

fn main() -> anyhow::Result<()> {
    mvm_core::helper_contract::exit_with_probe_answer_if_requested("mvm-policy-coordinator");
    let mut args = std::env::args_os().skip(1);
    if args.next().is_some_and(|mode| mode == REAPER_MODE_ARG) {
        return run_reaper(args);
    }
    mvm_hostd::policy_generation::coordinator::serve()
}

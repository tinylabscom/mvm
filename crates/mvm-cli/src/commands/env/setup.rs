//! Setup helpers used by `bootstrap`. The standalone `mvmctl setup`
//! verb is gone — `bootstrap` runs the full flow idempotently, so the
//! separate subcommand was redundant. `bootstrap.rs` imports
//! `run_setup_steps`.

use anyhow::Result;

use crate::ui;

use mvm_client::firecracker_setup::firecracker;

/// True when this host provisions Firecracker as its workload backend, so
/// `bootstrap` should install it and report on the jailer. Firecracker only
/// runs on Linux KVM (see the workspace root docs' backend split); on macOS the
/// workload backend is libkrun/HVF and none of this step applies —
/// running it there previously crashed at the first Firecracker probe,
/// which shells through a VM that no longer exists on macOS 26+.
fn firecracker_provisioning_applies() -> bool {
    cfg!(target_os = "linux")
}

pub(super) fn run_setup_steps(force: bool, _builder_cpus: u32, _builder_mem: u32) -> Result<()> {
    if !firecracker_provisioning_applies() {
        ui::info(
            "Firecracker runs on Linux only \u{2014} skipping Firecracker asset provisioning.",
        );
        return Ok(());
    }

    // The builder-VM sizing args are inert until direct-launch is wired up for
    // the no-KVM Linux path.
    let total = 2;

    // Step 1: Firecracker (+ jailer from same release tarball)
    if !force && firecracker::is_installed()? {
        ui::step(1, total, "Firecracker already installed — skipping.");
    } else {
        ui::step(1, total, "Installing Firecracker...");
        firecracker::install()?;
    }

    // Step 2: Jailer
    ui::step(2, total, "Checking the jailer...");
    report_jailer();

    Ok(())
}

/// Report whether the jailer is there (installed by `firecracker::install`).
fn report_jailer() {
    use mvm_client::firecracker_setup::jailer;

    match jailer::jailer_available() {
        Ok(true) => ui::info("  Jailer binary available."),
        _ => ui::warn("  Jailer binary not found (may not be in this Firecracker release)."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "linux")]
    fn firecracker_provisioning_applies_on_linux() {
        assert!(firecracker_provisioning_applies());
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn firecracker_provisioning_does_not_apply_off_linux() {
        assert!(!firecracker_provisioning_applies());
    }

    // Firecracker is fetched over the network, so this only runs for real off
    // Linux, where the gate must make it a no-op. This is the exact call `mvmctl
    // bootstrap` makes; before the platform gate it failed here on macOS
    // 26+ because the first Firecracker probe shelled through the removed
    // dev-VM path.
    #[test]
    #[cfg(not(target_os = "linux"))]
    fn run_setup_steps_is_a_no_op_off_linux() {
        run_setup_steps(false, 1, 1).expect("must not provision Firecracker off Linux");
    }
}

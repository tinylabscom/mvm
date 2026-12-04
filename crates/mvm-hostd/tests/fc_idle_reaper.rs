//! The shipped helper's idle-Firecracker reaper mode, run as the pool runs it.

use std::process::{Command, Stdio};

use mvm_core::helper_contract::{CONTRACT_PROBE_FLAG, parse_probe_version};

const HELPER: &str = env!("CARGO_BIN_EXE_mvm-policy-coordinator");

/// The pool resolves the helper through the contract probe, so a binary that
/// predates the reaper mode is refused rather than started and lost.
#[test]
fn the_reaper_helper_answers_the_contract_probe() {
    let output = Command::new(HELPER)
        .arg(CONTRACT_PROBE_FLAG)
        .stdin(Stdio::null())
        .output()
        .expect("run the helper");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        parse_probe_version(&String::from_utf8_lossy(&output.stdout)),
        Some(mvm_core::helper_contract::HOST_HELPER_CONTRACT_VERSION)
    );
}

/// A stand-in Firecracker (a shell under that name) in an unclaimed entry is
/// stopped and the entry removed.
#[cfg(target_os = "linux")]
#[test]
fn the_reaper_mode_stops_an_unclaimed_process_and_removes_its_entry() {
    use mvm_vmm::fc::idle_pool::REAPER_MODE_ARG;

    let scratch = tempfile::tempdir().expect("tempdir");
    let pool = scratch.path().join("fc-idle");
    let entry = pool.join("idle-live");
    std::fs::create_dir_all(&entry).expect("entry");
    let firecracker = scratch.path().join("firecracker");
    std::fs::copy("/bin/sh", &firecracker).expect("copy a shell");
    let mut vmm = Command::new(&firecracker)
        .args([
            "-c",
            "while :; do sleep 1; done",
            "firecracker",
            "--api-sock",
        ])
        .arg(entry.join("fc.socket"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn a stand-in");
    std::fs::write(entry.join("fc.pid"), vmm.id().to_string()).expect("pid marker");

    let reaper = Command::new(HELPER)
        .arg(REAPER_MODE_ARG)
        .arg(&entry)
        .arg("1")
        .stdin(Stdio::null())
        .status();

    let reaped = (0..300).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(100));
        vmm.try_wait().expect("try_wait").is_some()
    });
    let _ = vmm.kill();
    let _ = vmm.wait();
    assert!(reaper.expect("run the reaper").success());
    assert!(reaped, "the unclaimed process still runs");
    assert!(!entry.exists());
    assert!(!pool.join("idle-live.expired").exists());
}

use std::process::Command;

#[test]
fn reusable_gcp_kvm_runner_cleans_up_and_preserves_command_arguments() {
    let status = Command::new("bash")
        .arg("scripts/run-gcp-kvm-test.test.sh")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .expect("run the reusable GCP KVM runner test");
    assert!(status.success(), "runner lifecycle test failed");
}

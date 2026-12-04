//! Properties of the embedded Linux host-binary payload. Only present when
//! `embed-host-bins` is on; `unembedded_host_binaries.rs` covers the default
//! build, so neither configuration is left asserting nothing.
#![cfg(feature = "embed-host-bins")]

use mvm_cli::host_binaries::embedded::EMBEDDED;
use mvm_cli::host_binaries::extract::ensure_extracted;
use mvm_cli::host_binaries::manifest::{BOOTSTRAP_SUPPORT_BINARIES, HOST_BINARIES, SEED_BINARIES};

#[test]
fn embedded_set_is_only_builder_bootstrap_payloads() {
    let mut expected: Vec<&str> = HOST_BINARIES.iter().map(|binary| binary.name).collect();
    expected.extend(SEED_BINARIES.iter().copied());
    expected.extend(BOOTSTRAP_SUPPORT_BINARIES.iter().map(|binary| binary.name));
    expected.sort_unstable();

    let mut actual: Vec<&str> = EMBEDDED.iter().map(|binary| binary.name).collect();
    actual.sort_unstable();

    assert_eq!(
        actual, expected,
        "workload guest binaries belong to the initramfs/runtime artifacts, not mvmctl"
    );
}

#[test]
fn the_compressed_payload_extracts_original_elf_binaries() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = ensure_extracted(tmp.path()).expect("extract the verified payload");
    let mut compressed = 0;
    let mut extracted = 0;
    for bin in EMBEDDED {
        let bytes = std::fs::read(dir.join(bin.name)).unwrap();
        assert_eq!(bytes.len(), bin.len, "{}: length drift", bin.name);
        assert!(
            bytes.len() > 1024 && bytes.starts_with(b"\x7fELF"),
            "{}: expected a real ELF binary",
            bin.name
        );
        compressed += bin.compressed.len();
        extracted += bytes.len();
    }
    assert!(
        compressed < extracted,
        "compression must reduce payload size ({compressed} vs {extracted} bytes)"
    );
}

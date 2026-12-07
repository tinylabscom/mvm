//! Fixtures for offline host verbs: committed release fixtures copied into a
//! scratch directory, and a boot image cache entry recording a release tag.

use std::path::Path;

use cucumber::given;

use crate::world::CliWorld;

fn scratch(world: &CliWorld) -> &Path {
    world
        .scratch_dir
        .as_ref()
        .expect("`Given a scratch working directory` must run before this step")
        .path()
}

#[given(expr = "the repository fixture {string} copied to {string} in the scratch directory")]
fn copy_repository_fixture(world: &mut CliWorld, source: String, rel: String) {
    let from = super::cli::workspace_root().join(&source);
    let to = scratch(world).join(rel);
    std::fs::copy(&from, &to).unwrap_or_else(|e| panic!("copy {}: {e}", from.display()));
}

#[given(expr = "one byte of {string} in the scratch directory is altered")]
fn alter_one_byte(world: &mut CliWorld, rel: String) {
    let path = scratch(world).join(rel);
    let mut bytes = std::fs::read(&path).expect("read fixture");
    bytes[0] ^= 0x01;
    std::fs::write(&path, bytes).expect("write altered fixture");
}

fn record_boot_image_tag(world: &CliWorld, tag: &str) {
    let home = world
        .isolated_home
        .as_ref()
        .expect("`Given an isolated mvm home` must run before this step")
        .path();
    let dir = home.join("cache/default-microvm/dev");
    std::fs::create_dir_all(&dir).expect("create boot image cache entry");
    let sidecar = serde_json::json!({
        "name": "default-microvm",
        "accessible": false,
        "sealed": true,
        "entrypointKind": "services",
        "initSystem": "initramfs-agent",
        "expectedBootMs": 300,
        "agentBinary": "real",
        "rootlessEntrypoint": true,
        "hypervisor": "firecracker",
        "imageTag": tag,
        "source": "fetched",
        "builtAt": "2026-01-01T00:00:00Z",
        "protocolVersion": 1,
    });
    std::fs::write(
        dir.join("mvm-meta.json"),
        serde_json::to_vec_pretty(&sidecar).expect("serialize sidecar"),
    )
    .expect("write boot image sidecar");
}

#[given(expr = "the cached dev boot image records the image set tag {string}")]
fn cached_boot_image_tag(world: &mut CliWorld, tag: String) {
    record_boot_image_tag(world, &tag);
}

#[given("the cached dev boot image records the image set tag this build locks")]
fn cached_boot_image_current_tag(world: &mut CliWorld) {
    let locked = mvm_core::image_set::image_train_lock()
        .image_set
        .release_tag
        .as_str()
        .to_string();
    record_boot_image_tag(world, &locked);
}

//! A real checkpoint record, anchored in the host-signed audit chain the way
//! the capture path anchors it, for the offline lineage verifier.

use std::path::Path;

use cucumber::given;
use mvm_core::checkpoint::{CheckpointClass, CheckpointId, CheckpointMeta, ContentBlob};
use mvm_core::plan::test_support::PlanFixture;
use mvm_core::util::test_env::TestEnv;
use mvm_runtime::checkpoint::CheckpointStore;

use crate::world::CliWorld;

fn home(world: &CliWorld) -> &Path {
    world
        .isolated_home
        .as_ref()
        .expect("`Given an isolated mvm home` must run before this step")
        .path()
}

fn record(id: &str, rootfs_sha256: &str) -> CheckpointMeta {
    CheckpointMeta::builder(CheckpointId::new(id), CheckpointClass::FsQuick, "bdd-vm")
        .content(vec![ContentBlob {
            name: "rootfs.ext4".into(),
            sha256: rootfs_sha256.into(),
        }])
        .supervisor_config_digest("bdd-supervisor-config")
        .created_unix(1)
        .build()
}

#[given(expr = "a checkpoint {string} anchored in the host audit chain")]
fn anchored_checkpoint(world: &mut CliWorld, id: String) {
    let mut env = TestEnv::new();
    env.isolate_mvm_home(home(world));
    let meta = record(&id, "aa");
    CheckpointStore::open()
        .write_meta(&meta)
        .expect("write checkpoint record");
    let signer = mvm_client::host_keypair::load_or_init().expect("host signing key");
    let emitter = mvm_client::audit::chain::emitter::AuditEmitter::new(signer.signing)
        .expect("open audit emitter");
    let plan = PlanFixture::new()
        .tenant("local")
        .plan_id("bdd-checkpoint-plan")
        .build();
    mvm_client::checkpoint::bind_checkpoint_created(&emitter, &plan, &meta)
        .expect("anchor the checkpoint in the audit chain");
}

/// What containment reads to tell a real machine from a typo: a launch the
/// host-signed chain recorded under that name.
#[given(expr = "a machine {string} this host has launched")]
fn launched_machine(world: &mut CliWorld, name: String) {
    let mut env = TestEnv::new();
    env.isolate_mvm_home(home(world));
    let signer = mvm_client::host_keypair::load_or_init().expect("host signing key");
    let emitter = mvm_client::audit::chain::emitter::AuditEmitter::new(signer.signing)
        .expect("open audit emitter");
    let plan = PlanFixture::new().tenant("local").workload(&name).build();
    emitter
        .emit_launched(&plan, "hvf")
        .expect("record the launch in the audit chain");
}

/// The record's own digest is recomputed to match its edited content, so only
/// the digest the signed chain recorded at creation can expose the swap.
#[given(expr = "the checkpoint {string} record is replaced by a self-consistent forgery")]
fn reforge_checkpoint(world: &mut CliWorld, id: String) {
    let mut env = TestEnv::new();
    env.isolate_mvm_home(home(world));
    let forged = record(&id, "forged");
    assert_eq!(forged.meta_digest, forged.compute_meta_digest());
    CheckpointStore::open()
        .write_meta(&forged)
        .expect("overwrite checkpoint record");
}

#[given(expr = "the checkpoint {string} record names another machine without a new digest")]
fn rename_checkpoint_machine(world: &mut CliWorld, id: String) {
    let path = home(world).join("checkpoints").join(id).join("meta.json");
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read checkpoint record"))
            .expect("parse checkpoint record");
    meta["vm_name"] = serde_json::json!("changed-after-signing");
    std::fs::write(
        &path,
        serde_json::to_vec(&meta).expect("serialize checkpoint record"),
    )
    .expect("write edited checkpoint record");
}

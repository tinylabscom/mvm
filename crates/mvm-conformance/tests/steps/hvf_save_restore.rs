//! Step definitions for the HVF save/restore surface.
//!
//! Hermetic: every scenario drives the real host-side seams — the launch-config
//! rewrite an HVF restore performs, the checkpoint origin classifier, and the
//! fork owner's fail-closed source checks — with no hypervisor. The
//! properties under test are refusals and what a restored machine comes up
//! holding, neither of which needs a booted guest to observe.

use std::path::PathBuf;

use cucumber::{given, then, when};

use mvm_core::checkpoint::{
    CheckpointClass, CheckpointId, CheckpointMeta, ContentBlob, DeviceAnchors, HVF_FRAME_BLOB,
    MEMORY_BLOB, ROOTFS_BLOB, SUPERVISOR_CONFIG_BLOB, VmFullOrigin, vm_full_origin,
};
use mvm_runtime::checkpoint::CheckpointStore;
use mvm_runtime::hvf_restore::{HvfRestoreRequest, hvf_child_restore_config};
use mvm_vmm::host::hvf_supervisor::{HostDialSocket, HvfDisk, HvfSupervisorConfig};

use crate::world::{CliWorld, MvmHomeGuard};

// ── the launch-config rewrite ───────────────────────────────────────────────

/// A parent config whose per-VM paths, relays and console sockets all point at
/// the parent — the shape a live, admitted, dev-console HVF workload has.
fn parent_config(state_dir: &std::path::Path) -> HvfSupervisorConfig {
    HvfSupervisorConfig {
        console_capture: mvm_vmm::host::hvf_supervisor::HvfConsoleCapture::Encrypted,
        vm_name: "parent".into(),
        builder_egress_endpoint: None,
        kernel: state_dir.join("Image"),
        kernel_fd: None,
        boot_image_fds: None,
        writable_disk_fds: Vec::new(),
        readonly_data_disk_fds: Vec::new(),
        cmdline: Some("console=ttyAMA0 root=/dev/vda ro".into()),
        memory_mib: 512,
        vcpus: 1,
        initramfs: None,
        disks: vec![HvfDisk {
            path: PathBuf::from("/parent/state/rootfs.ext4"),
            read_only: true,
            ephemeral: false,
        }],
        vsock: true,
        trusted_builder_egress: false,
        console_log: PathBuf::from("/parent/state/console.log"),
        pid_file: PathBuf::from("/parent/state/hvf.pid"),
        workload_exit: PathBuf::from("/parent/state/workload.exit"),
        pause_state: Some(PathBuf::from("/parent/state/pause.state")),
        snapshot_request: Some(PathBuf::from("/parent/state/snapshot.request")),
        snapshot_ram: Some(PathBuf::from("/parent/state/snapshot.ram")),
        snapshot_frame: Some(PathBuf::from("/parent/state/snapshot.frame")),
        restore_ram: None,
        restore_frame: None,
        restore_fds: None,
        timeout_secs: 0,
        plan: None,
        caller_registration: None,
        audit_dir: None,
        signing_key_path: None,
        agent_socket: Some(PathBuf::from("/parent/state/hvf-agent.sock")),
        substitution_socket: Some(PathBuf::from("/parent/state/substitution.sock")),
        egress_relay_socket: Some(PathBuf::from("/parent/state/egress.sock")),
        broker_socket: Some(PathBuf::from("/parent/state/broker.sock")),
        gpu_socket: None,
        display_socket: None,
        console_data_sockets: vec![HostDialSocket {
            guest_port: 20001,
            host_socket: PathBuf::from("/parent/state/vsock/vsock-20001.sock"),
        }],
        builder_control_sockets: Vec::new(),
        exclusive_image_lock: None,
        handoff_socket: Some(PathBuf::from("/parent/state/hvf-handoff.sock")),
        handoff_root: Some(PathBuf::from("/parent/vms")),
        handoff_verify_key: Some("ab".repeat(32)),
        cpu_millicores: None,
        quota_record: None,
    }
}

/// Lay down everything a restore needs in the child's state dir.
fn materialize_child_state(world: &mut CliWorld) -> PathBuf {
    let tmp = tempfile::tempdir().expect("create HVF restore scenario tempdir");
    let dir = tmp.path().to_path_buf();
    std::fs::write(dir.join("Image"), b"kernel").expect("write kernel");
    std::fs::write(dir.join(MEMORY_BLOB), b"saved-ram").expect("write saved RAM");
    std::fs::write(dir.join(HVF_FRAME_BLOB), b"saved-frame").expect("write saved frame");
    std::fs::write(dir.join(ROOTFS_BLOB), b"child-rootfs").expect("write child rootfs");
    world.hvf_restore_tmp = Some(tmp);
    dir
}

#[given(
    expr = "a captured HVF launch config carrying an egress relay, a broker and a console socket"
)]
fn captured_config_with_relays(world: &mut CliWorld) {
    let dir = materialize_child_state(world);
    world.hvf_parent_config = Some(parent_config(&dir));
}

#[given(expr = "a captured HVF launch config whose per-VM paths all point at the parent")]
fn captured_config_with_parent_paths(world: &mut CliWorld) {
    let dir = materialize_child_state(world);
    world.hvf_parent_config = Some(parent_config(&dir));
}

#[when(expr = "the captured config is rewritten for a restored child")]
fn rewrite_for_child(world: &mut CliWorld) {
    let dir = world
        .hvf_restore_tmp
        .as_ref()
        .expect("a captured config must be prepared first")
        .path()
        .to_path_buf();
    let parent = world
        .hvf_parent_config
        .as_ref()
        .expect("a captured config must be prepared first");
    let anchors = DeviceAnchors {
        rootfs: PathBuf::from("/parent/state/rootfs.ext4"),
        rootfs_verity: None,
        config: None,
        secrets: None,
        identity: None,
        vsock: PathBuf::from("/parent/state/hvf-agent.sock"),
    };
    let child = hvf_child_restore_config(
        parent,
        &anchors,
        &HvfRestoreRequest {
            vm_name: "restored-child",
            state_dir: &dir,
            cpu_grant: None,
            content: &[],
            plan_json: r#"{"child":"plan"}"#,
        },
    )
    .expect("rewrite the captured config for a restored child");
    world.hvf_child_config = Some(child);
}

fn child_config(world: &CliWorld) -> &HvfSupervisorConfig {
    world
        .hvf_child_config
        .as_ref()
        .expect("the config must be rewritten first")
}

#[then(expr = "the restored config carries no egress relay, broker or console socket")]
fn child_has_no_relays(world: &mut CliWorld) {
    let child = child_config(world);
    assert_eq!(child.egress_relay_socket, None, "egress relay survived");
    assert_eq!(child.substitution_socket, None, "substitution survived");
    assert_eq!(child.broker_socket, None, "broker survived");
    assert!(
        child
            .console_data_sockets
            .iter()
            .all(|socket| socket.guest_port == mvm_core::protocol::telemetry::TELEMETRY_PORT),
        "console data sockets survived"
    );
}

#[then(expr = "the restored config carries only a child-local telemetry listener")]
fn child_has_telemetry(world: &mut CliWorld) {
    let child = child_config(world);
    let state_dir = child.pid_file.parent().expect("child state directory");
    assert_eq!(
        child.console_data_sockets,
        vec![HostDialSocket {
            guest_port: mvm_core::protocol::telemetry::TELEMETRY_PORT,
            host_socket: mvm_core::config::vm_hvf_vsock_port_socket_at(
                state_dir,
                mvm_core::protocol::telemetry::TELEMETRY_PORT,
            ),
        }]
    );
}

#[then(expr = "the restored config carries no live-handoff control socket")]
fn child_has_no_handoff(world: &mut CliWorld) {
    let child = child_config(world);
    assert_eq!(child.handoff_socket, None, "handoff socket survived");
    assert_eq!(child.handoff_root, None, "handoff root survived");
    assert_eq!(child.handoff_verify_key, None, "handoff key survived");
}

#[then(expr = "the restored config loads the saved machine state instead of booting a kernel")]
fn child_loads_saved_state(world: &mut CliWorld) {
    let dir = world
        .hvf_restore_tmp
        .as_ref()
        .expect("scenario tempdir")
        .path();
    let child = child_config(world);
    assert_eq!(child.restore_ram, Some(dir.join(MEMORY_BLOB)));
    assert_eq!(child.restore_frame, Some(dir.join(HVF_FRAME_BLOB)));
}

#[then(expr = "every per-VM path in the restored config points at the child's own state directory")]
fn child_paths_are_rehomed(world: &mut CliWorld) {
    let dir = world
        .hvf_restore_tmp
        .as_ref()
        .expect("scenario tempdir")
        .path()
        .to_path_buf();
    let child = child_config(world);
    assert_eq!(child.pid_file, dir.join("hvf.pid"));
    assert_eq!(child.console_log, dir.join("console.log"));
    assert_eq!(child.workload_exit, dir.join("workload.exit"));
    assert_eq!(child.pause_state, Some(dir.join("pause.state")));
    assert_eq!(child.snapshot_ram, Some(dir.join("snapshot.ram")));
    assert_eq!(child.snapshot_frame, Some(dir.join("snapshot.frame")));
    assert_eq!(
        child.agent_socket,
        Some(mvm_core::config::vm_hvf_agent_socket_at(&dir))
    );
}

#[then(expr = "the restored config reads its rootfs from the child's own clone")]
fn child_rootfs_is_its_own(world: &mut CliWorld) {
    let dir = world
        .hvf_restore_tmp
        .as_ref()
        .expect("scenario tempdir")
        .path();
    let child = child_config(world);
    assert_eq!(child.disks.len(), 1, "one rootfs disk");
    assert_eq!(child.disks[0].path, dir.join(ROOTFS_BLOB));
    assert!(child.disks[0].read_only, "a restored disk stays read-only");
}

// ── checkpoint origin + the lineage gate ────────────────────────────────────

/// Seal a vm_full checkpoint carrying `content` into a scenario-local store.
fn seed_checkpoint(world: &mut CliWorld, id: &str, content: Vec<ContentBlob>) -> CheckpointMeta {
    let tmp = world
        .hvf_ckpt_tmp
        .get_or_insert_with(|| tempfile::tempdir().expect("create checkpoint scenario tempdir"));
    let store = CheckpointStore::at(tmp.path().join("checkpoints"));
    let content_dir = store.content_dir(&CheckpointId::new(id));
    std::fs::create_dir_all(&content_dir).expect("create checkpoint content dir");
    for blob in &content {
        std::fs::write(content_dir.join(&blob.name), blob.name.as_bytes())
            .expect("write checkpoint blob");
    }
    let content = content
        .into_iter()
        .map(|blob| ContentBlob {
            sha256: mvm_core::crypto::image_verify::sha256_file(&content_dir.join(&blob.name))
                .expect("hash checkpoint blob"),
            name: blob.name,
        })
        .collect();
    let meta = CheckpointMeta::builder(CheckpointId::new(id), CheckpointClass::VmFull, "hvf-vm")
        .created_unix(1)
        .content(content)
        .build();
    store.write_meta(&meta).expect("seal checkpoint");
    world.hvf_ckpt_store = Some(store);
    world.hvf_ckpt_meta = Some(meta.clone());
    // The fork owner reads the signed chain of the scenario's own home.
    if world.mvm_home_guard.is_none() {
        // Replacing a live guard would restore the previous home on drop.
        world.mvm_home_guard = Some(MvmHomeGuard::new(&tmp_home(world)));
    }
    meta
}

fn tmp_home(world: &CliWorld) -> PathBuf {
    let tmp = world.hvf_ckpt_tmp.as_ref().expect("a scenario directory");
    tmp.path().join("home")
}

/// Record the checkpoint's creation on the scenario host's signed chain.
fn audit_creation(meta: &CheckpointMeta) {
    let mut plan = mvm_core::plan::test_support::PlanFixture::new()
        .tenant("local")
        .workload(&meta.vm_name)
        .build();
    plan.plan_id = mvm_core::plan::compute_plan_id(&plan);
    let signer = mvm_hostd::audit::host_keypair::load_or_init().expect("a host signer");
    let emitter =
        mvm_hostd::audit::emitter::AuditEmitter::new(signer.signing).expect("an audit emitter");
    mvm_hostd::audit::bind::bind_checkpoint_created(&emitter, &plan, meta)
        .expect("audit the checkpoint");
}

fn hvf_content() -> Vec<ContentBlob> {
    [
        "rootfs.ext4",
        MEMORY_BLOB,
        HVF_FRAME_BLOB,
        SUPERVISOR_CONFIG_BLOB,
    ]
    .into_iter()
    .map(|name| ContentBlob {
        name: name.into(),
        sha256: String::new(),
    })
    .collect()
}

#[given(expr = "an audited HVF vm_full checkpoint")]
fn audited_hvf_checkpoint(world: &mut CliWorld) {
    let meta = seed_checkpoint(world, "hvf-audited", hvf_content());
    audit_creation(&meta);
}

#[given(expr = "an HVF vm_full checkpoint that no signed audit entry covers")]
fn unaudited_hvf_checkpoint(world: &mut CliWorld) {
    let audited = seed_checkpoint(world, "hvf-neighbour", hvf_content());
    audit_creation(&audited);
    seed_checkpoint(world, "hvf-unaudited", hvf_content());
    world.hvf_refusal = Some("has no signed audit entry");
}

#[given(expr = "a vm_full checkpoint carrying a launch config but no machine-state blob")]
fn retired_backend_checkpoint(world: &mut CliWorld) {
    let content = ["rootfs.ext4", MEMORY_BLOB, SUPERVISOR_CONFIG_BLOB]
        .into_iter()
        .map(|name| ContentBlob {
            name: name.into(),
            sha256: String::new(),
        })
        .collect();
    let meta = seed_checkpoint(world, "retired", content);
    audit_creation(&meta);
    world.hvf_refusal = Some("no authenticated paused-runtime evidence");
}

#[when(expr = "the sealed record is edited after it was audited")]
fn edit_after_seal(world: &mut CliWorld) {
    let store = world.hvf_ckpt_store.as_ref().expect("a seeded checkpoint");
    let mut meta = world.hvf_ckpt_meta.clone().expect("a seeded checkpoint");
    meta.vm_name = "renamed-after-seal".into();
    store.write_meta(&meta).expect("rewrite the sealed record");
    world.hvf_refusal = Some("meta_digest drift");
}

/// Ask the production fork owner to load the saved machine state. It must
/// refuse before anything is written for a child.
#[then(expr = "loading the checkpoint is refused before the VMM is started")]
fn load_is_refused(world: &mut CliWorld) {
    let store = world.hvf_ckpt_store.as_ref().expect("a seeded checkpoint");
    let meta = world.hvf_ckpt_meta.as_ref().expect("a seeded checkpoint");
    let tmp = world.hvf_ckpt_tmp.as_ref().expect("a scenario directory");
    let child = tmp.path().join("hvf-child");
    let error = mvm_client::checkpoint::vm_full::prepare_vm_full_fork(
        store,
        mvm_client::checkpoint::vm_full::VmFullForkRequest {
            checkpoint: &meta.id,
            child_id: CheckpointId::new("hvf-child"),
            child_name: "hvf-child".into(),
            destination: child.clone(),
            created_unix: 2,
            declared_secrets: &[],
            allow_secret_drop: false,
            intent: mvm_client::checkpoint::vm_full::VmFullForkIntent::Ordinary,
            fallback_network_mode: mvm_contract::plan::NetworkMode::HostVsockProxy,
        },
    )
    .err()
    .expect("loading the checkpoint must be refused");
    let rendered = format!("{error:#}");
    let expected = world.hvf_refusal.expect("the scenario names its refusal");
    assert!(
        rendered.contains(expected),
        "expected {expected:?}: {rendered}"
    );
    assert!(!child.exists(), "no saved state was cloned for a child");
}

#[then(expr = "restoring it into its original machine is refused in favour of a fork")]
fn same_identity_restore_is_refused(world: &mut CliWorld) {
    let store = world.hvf_ckpt_store.as_ref().expect("a seeded checkpoint");
    let meta = world.hvf_ckpt_meta.as_ref().expect("a seeded checkpoint");
    let error = mvm_runtime::checkpoint::restore_same_identity_checkpoint(&meta.id)
        .expect_err("same-identity restore is refused");
    let rendered = format!("{error:#}");
    assert!(rendered.contains("machine checkpoint fork"), "{rendered}");
    assert_eq!(
        &store.read_meta(&meta.id).expect("the record is kept"),
        meta
    );
}

#[then(expr = "its origin is reported as a removed backend")]
fn origin_is_retired(world: &mut CliWorld) {
    let meta = world.hvf_ckpt_meta.as_ref().expect("a seeded checkpoint");
    assert_eq!(vm_full_origin(meta), Some(VmFullOrigin::Retired));
}

#[then(expr = "its origin is reported as the in-house HVF VMM")]
fn origin_is_hvf(world: &mut CliWorld) {
    let meta = world.hvf_ckpt_meta.as_ref().expect("a seeded checkpoint");
    assert_eq!(vm_full_origin(meta), Some(VmFullOrigin::Hvf));
}

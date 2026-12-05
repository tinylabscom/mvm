//! Explicit managed-volume deletion: what it removes, and every reason it
//! refuses. Each test runs under its own `MVM_HOME` (`TestVolumeHome`).

use std::fs;
use std::path::{Path, PathBuf};

use mvm_runtime::vm::volume_registry::{
    LocalVolumeCatalog, LocalVolumeEncryption, LocalVolumeEntry, LocalVolumeKind, LocalVolumeState,
    VolumeMountRegistry,
};

use super::dto::{
    AccessMode, AttachmentRequest, CreateBlockVolumeRequest, LaunchLeaseRequest, UnlockPolicy,
};
use super::lifecycle;
use super::service::VolumeService;
use super::test_support::{TEST_VOLUME_MIB, TestVolumeHome, service};
use crate::profile::RunProfile;

fn attach(owner: &str, volume: &str) -> AttachmentRequest {
    AttachmentRequest::builder(owner, volume)
        .unwrap()
        .guest_path("/data/work")
        .access(AccessMode::ReadWrite)
        .profile(RunProfile::Dev)
        .build()
        .unwrap()
}

fn entry(name: &str) -> LocalVolumeEntry {
    LocalVolumeCatalog::load()
        .unwrap()
        .get(name)
        .expect("volume in catalog")
        .clone()
}

fn ciphertext(entry: &LocalVolumeEntry) -> PathBuf {
    match &entry.encryption {
        LocalVolumeEncryption::MvmManaged(enc) => PathBuf::from(&enc.ciphertext_path),
        LocalVolumeEncryption::HostBacked => panic!("expected mvm-managed encryption"),
    }
}

fn refusal(name: &str) -> String {
    format!("{:#}", service().delete_volume(name).unwrap_err())
}

fn assert_kept(name: &str) {
    let kept = entry(name);
    assert!(
        ciphertext(&kept).is_file(),
        "ciphertext must survive a refusal"
    );
}

#[test]
fn delete_removes_catalog_entry_and_ciphertext() {
    let home = TestVolumeHome::new();
    home.create_block("work", TEST_VOLUME_MIB);
    service().unlock_volume("work").unwrap();
    let before = entry("work");
    let sealed = ciphertext(&before);
    let plaintext = PathBuf::from(&before.host_path);
    assert!(sealed.is_file() && plaintext.is_file());

    service().delete_volume("work").unwrap();

    assert!(LocalVolumeCatalog::load().unwrap().get("work").is_none());
    assert!(!sealed.exists());
    assert!(!plaintext.exists());
    let audit = fs::read_to_string(mvm_core::policy::audit::default_audit_log()).unwrap();
    assert!(audit.contains("\"volume_delete\""), "audit log: {audit}");
    // The name is free again.
    home.create_block("work", TEST_VOLUME_MIB);
}

#[test]
fn delete_refuses_attached_volume() {
    let home = TestVolumeHome::new();
    home.create_block("work", TEST_VOLUME_MIB);
    service().unlock_volume("work").unwrap();
    service()
        .prepare_attachment(&attach("vm-1", "work"))
        .unwrap();
    service().lock_volume("work").unwrap();

    let error = refusal("work");
    assert!(error.contains("\"vm-1\""), "names the machine: {error}");
    assert_kept("work");
}

#[test]
fn delete_refuses_a_volume_a_machine_spec_declares_after_a_hand_detach() {
    let home = TestVolumeHome::new();
    home.create_block("m1_state", TEST_VOLUME_MIB);
    let spec = mvm_core::config::machine_spec_path("m1");
    fs::create_dir_all(spec.parent().unwrap()).unwrap();
    fs::write(
        &spec,
        serde_json::json!({
            "schema_version": 1,
            "name": "m1",
            "image": "example/image:latest",
            "net": false,
            "allow_host": [],
            "cpus": 1,
            "memory": "256M",
            "profile": "dev",
            "declared_volumes": ["m1_state"],
        })
        .to_string(),
    )
    .unwrap();

    let error = refusal("m1_state");
    assert!(error.contains("\"m1\""), "names the machine: {error}");
    assert_kept("m1_state");
}

#[test]
fn delete_refuses_leased_volume() {
    let home = TestVolumeHome::new();
    home.create_block("work", TEST_VOLUME_MIB);
    service().unlock_volume("work").unwrap();
    service()
        .prepare_attachment(&attach("vm-1", "work"))
        .unwrap();
    let launch = LaunchLeaseRequest::builder("vm-1")
        .unwrap()
        .profile(RunProfile::Dev)
        .build();
    let mut prepared = service().acquire_launch_lease(&launch).unwrap();
    prepared.commit();
    // Only the lease is left once the registration is gone.
    service().detach("vm-1", "/data/work").unwrap();

    let error = refusal("work");
    assert!(error.contains("\"vm-1\""), "names the machine: {error}");
    assert_kept("work");
}

#[test]
fn delete_refuses_when_an_attachment_registry_is_unreadable() {
    let home = TestVolumeHome::new();
    home.create_block("work", TEST_VOLUME_MIB);
    let registry = VolumeMountRegistry::path_for("vm-9");
    fs::create_dir_all(registry.parent().unwrap()).unwrap();
    fs::write(&registry, b"{not json").unwrap();

    let error = refusal("work");
    assert!(error.contains("vm-9"), "{error}");
    assert_kept("work");
}

#[test]
fn delete_refuses_when_a_machine_spec_is_unreadable() {
    let home = TestVolumeHome::new();
    home.create_block("work", TEST_VOLUME_MIB);
    let spec = mvm_core::config::machine_spec_path("broken");
    fs::create_dir_all(spec.parent().unwrap()).unwrap();
    fs::write(&spec, b"{not json").unwrap();

    let error = refusal("work");
    assert!(
        error.contains("machines/broken/machine.json"),
        "names the spec: {error}"
    );
    assert_kept("work");
}

#[test]
fn delete_refuses_a_host_backed_volume_and_keeps_its_host_data() {
    let home = TestVolumeHome::new();
    let outside = home.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let image = outside.join("data.ext4");
    fs::write(&image, b"host data").unwrap();
    let mut catalog = LocalVolumeCatalog::load().unwrap();
    catalog
        .add(LocalVolumeEntry {
            volume_name: "hosted".into(),
            host_path: image.to_string_lossy().into_owned(),
            encrypted: true,
            kind: LocalVolumeKind::BlockImage { size_mib: 3 },
            encryption: LocalVolumeEncryption::HostBacked,
            created_at: mvm_core::util::time::utc_now(),
        })
        .unwrap();
    catalog.save().unwrap();

    let error = refusal("hosted");
    assert!(error.contains("host-backed"), "{error}");
    assert_eq!(fs::read(&image).unwrap(), b"host data");
    assert!(LocalVolumeCatalog::load().unwrap().get("hosted").is_some());
}

#[test]
fn delete_refuses_a_ciphertext_path_outside_the_managed_layout() {
    let home = TestVolumeHome::new();
    home.create_block("work", TEST_VOLUME_MIB);
    let elsewhere = home.path().join("elsewhere.mvve");
    let mut catalog = LocalVolumeCatalog::load().unwrap();
    let LocalVolumeEncryption::MvmManaged(enc) = &mut catalog.get_mut("work").unwrap().encryption
    else {
        unreachable!()
    };
    fs::copy(&enc.ciphertext_path, &elsewhere).unwrap();
    enc.ciphertext_path = elsewhere.to_string_lossy().into_owned();
    catalog.save().unwrap();

    let error = refusal("work");
    assert!(error.contains("outside"), "{error}");
    assert!(elsewhere.is_file());
}

#[test]
fn delete_refuses_a_symlinked_artifact_and_keeps_its_target() {
    let home = TestVolumeHome::new();
    home.create_block("work", TEST_VOLUME_MIB);
    let sealed = ciphertext(&entry("work"));
    let target = home.path().join("precious.bin");
    fs::rename(&sealed, &target).unwrap();
    std::os::unix::fs::symlink(&target, &sealed).unwrap();

    let error = refusal("work");
    assert!(error.contains("regular file"), "{error}");
    assert!(target.is_file());
    assert!(
        fs::symlink_metadata(&sealed)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(LocalVolumeCatalog::load().unwrap().get("work").is_some());
}

#[test]
fn delete_refuses_a_volume_with_snapshots() {
    let home = TestVolumeHome::new();
    home.create_block("work", TEST_VOLUME_MIB);
    service().snapshot_volume("work", "before").unwrap();

    let error = refusal("work");
    assert!(error.contains("snapshot"), "{error}");
    assert_kept("work");
}

#[test]
fn an_interrupted_delete_is_finished_by_recovery() {
    let home = TestVolumeHome::new();
    home.create_block("work", TEST_VOLUME_MIB);
    service().unlock_volume("work").unwrap();
    let before = entry("work");
    let sealed = ciphertext(&before);
    // Interrupted after the plaintext went and before the ciphertext did.
    let mut catalog = LocalVolumeCatalog::load().unwrap();
    lifecycle::set_local_volume_state(&mut catalog, "work", LocalVolumeState::Deleting).unwrap();
    catalog.save().unwrap();
    fs::remove_file(&before.host_path).unwrap();

    // A deleting volume is never handed out again: every operation recovers
    // first, and recovery finishes the deletion.
    assert!(service().describe_volume("work").is_err());
    assert!(!sealed.exists());
    assert!(!Path::new(&before.host_path).exists());
    assert!(LocalVolumeCatalog::load().unwrap().get("work").is_none());
    drop(home);
}

fn delete_audit_count() -> usize {
    fs::read_to_string(mvm_core::policy::audit::default_audit_log())
        .unwrap_or_default()
        .matches("\"volume_delete\"")
        .count()
}

#[test]
fn rerunning_rm_after_a_stuck_deletion_succeeds_and_audits_once() {
    let home = TestVolumeHome::new();
    let writable = Writable(stuck_deleting_volume(&home));
    assert!(refusal("stuck").contains("removing"));
    assert_eq!(delete_audit_count(), 0);

    // The cause is fixed; the rerun's recovery finishes the deletion.
    drop(writable);
    service().delete_volume("stuck").unwrap();

    assert!(LocalVolumeCatalog::load().unwrap().get("stuck").is_none());
    assert!(!home.path().join("stuck-root/encrypted/stuck.mvve").exists());
    assert_eq!(delete_audit_count(), 1);
}

#[test]
fn an_interrupted_delete_finished_by_recovery_is_audited() {
    let home = TestVolumeHome::new();
    home.create_block("work", TEST_VOLUME_MIB);
    let mut catalog = LocalVolumeCatalog::load().unwrap();
    lifecycle::set_local_volume_state(&mut catalog, "work", LocalVolumeState::Deleting).unwrap();
    catalog.save().unwrap();

    assert!(service().describe_volume("work").is_err());
    assert_eq!(delete_audit_count(), 1);
    // A later rm of the same name is an unknown volume, not a second audit.
    assert!(refusal("work").contains("no managed local volume"));
    assert_eq!(delete_audit_count(), 1);
}

#[test]
fn delete_of_an_unknown_volume_is_refused() {
    let _home = TestVolumeHome::new();
    assert!(refusal("nope").contains("no managed local volume"));
}

fn set_paths(name: &str, plaintext: &str, ciphertext: &str) {
    let mut catalog = LocalVolumeCatalog::load().unwrap();
    let entry = catalog.get_mut(name).unwrap();
    entry.host_path = plaintext.into();
    let LocalVolumeEncryption::MvmManaged(enc) = &mut entry.encryption else {
        unreachable!()
    };
    enc.ciphertext_path = ciphertext.into();
    catalog.save().unwrap();
}

#[test]
fn delete_refuses_relative_and_dot_dot_paths() {
    let home = TestVolumeHome::new();
    home.create_block("work", TEST_VOLUME_MIB);
    set_paths("work", "rel/unlocked/work.ext4", "rel/encrypted/work.mvve");
    assert!(refusal("work").contains("not absolute and normalized"));

    let root = home.path().join("volumes/x/../mvm-managed");
    set_paths(
        "work",
        &root.join("unlocked/work.ext4").to_string_lossy(),
        &root.join("encrypted/work.mvve").to_string_lossy(),
    );
    assert!(refusal("work").contains("not absolute and normalized"));
    assert!(
        home.path()
            .join("volumes/mvm-managed/encrypted/work.mvve")
            .is_file()
    );
}

/// A managed volume under its own root whose `encrypted/` directory is read
/// only, so its ciphertext cannot be unlinked, left in `Deleting`.
fn stuck_deleting_volume(home: &TestVolumeHome) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let request = CreateBlockVolumeRequest::builder("stuck")
        .unwrap()
        .capacity_mib(TEST_VOLUME_MIB)
        .root(home.path().join("stuck-root"))
        .build()
        .unwrap();
    service().create_block_volume(&request).unwrap();
    let mut catalog = LocalVolumeCatalog::load().unwrap();
    lifecycle::set_local_volume_state(&mut catalog, "stuck", LocalVolumeState::Deleting).unwrap();
    catalog.save().unwrap();
    let dir = home.path().join("stuck-root/encrypted");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    dir
}

/// Restores write access so the temp home can be removed.
struct Writable(PathBuf);

impl Drop for Writable {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
    }
}

fn state(name: &str) -> LocalVolumeState {
    match entry(name).encryption {
        LocalVolumeEncryption::MvmManaged(enc) => enc.state,
        LocalVolumeEncryption::HostBacked => panic!("expected mvm-managed encryption"),
    }
}

#[test]
fn a_stuck_deletion_does_not_block_other_volumes() {
    let home = TestVolumeHome::new();
    home.create_block("work", TEST_VOLUME_MIB);
    let _writable = Writable(stuck_deleting_volume(&home));

    service().unlock_volume("work").unwrap();
    service().lock_volume("work").unwrap();
    assert_eq!(state("work"), LocalVolumeState::Locked);

    // The stuck one stays `Deleting`, is refused, and `rm` names the cause.
    assert_eq!(state("stuck"), LocalVolumeState::Deleting);
    let unlock = format!("{:#}", service().unlock_volume("stuck").unwrap_err());
    assert!(unlock.contains("being deleted"), "{unlock}");
    let lock = format!("{:#}", service().lock_volume("stuck").unwrap_err());
    assert!(lock.contains("being deleted"), "{lock}");
    let rm = refusal("stuck");
    assert!(rm.contains("removing"), "{rm}");
}

#[test]
fn a_stuck_deletion_does_not_stop_lease_release_resealing_another_volume() {
    let home = TestVolumeHome::new();
    home.create_block("work", TEST_VOLUME_MIB);
    service().unlock_volume("work").unwrap();
    service()
        .prepare_attachment(&attach("vm-1", "work"))
        .unwrap();
    service().lock_volume("work").unwrap();
    let launch = LaunchLeaseRequest::builder("vm-1")
        .unwrap()
        .profile(RunProfile::Dev)
        .unlock(UnlockPolicy::JustInTime)
        .build();
    let mut prepared = service().acquire_launch_lease(&launch).unwrap();
    prepared.commit();
    drop(prepared);
    assert_eq!(state("work"), LocalVolumeState::Unlocked);
    let _writable = Writable(stuck_deleting_volume(&home));

    let outcome = service().release_owner_leases("vm-1").unwrap();
    assert_eq!(outcome.relocked, vec!["work".to_string()]);
    assert_eq!(state("work"), LocalVolumeState::Locked);
    assert!(!Path::new(&entry("work").host_path).exists());
}

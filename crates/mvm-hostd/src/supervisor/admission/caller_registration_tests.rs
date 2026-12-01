use super::*;
use mvm_core::crypto::entrypoint_delegation::test_support;
use mvm_core::plan::test_support::PlanFixture;
use mvm_core::util::test_env::TestEnv;

use crate::plan_admission::{InMemoryNonceLedger, RunPosture, admit_plan_for_run};
use crate::stream::protected::{CaptureAuthority, CaptureOwner, CaptureParams};

fn readonly_data_fixture() -> (tempfile::TempDir, std::fs::File) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input.img");
    std::fs::write(&path, [17; 512]).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    // Pin the unlinked inode for the process: once freed, another thread's file
    // can reuse its fd and inode numbers and make a closed descriptor look open.
    std::mem::forget(file.try_clone().unwrap());
    (dir, file)
}

fn readonly_data_config(fd: i32) -> mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig {
    serde_json::from_value(serde_json::json!({
        "console_capture":"encrypted", "vm_name":"data-fixture", "kernel":"/unused",
        "timeout_secs":0,
        "disks": [
            {"path":"/unused-root", "read_only":true},
            {"path":"/unused-store", "read_only":true},
            {"path":"/unused-input", "read_only":true}
        ],
        "readonly_data_disk_fds": [{
            "disk":2, "fd":fd,
            "expected":{"len":512, "sha256":mvm_core::plan::bundle::sha256_hex(&[17; 512])}
        }],
        "console_log":"/unused", "pid_file":"/unused", "workload_exit":"/unused"
    }))
    .unwrap()
}

#[test]
fn readonly_data_startup_consumes_original_unlinked_file_into_virtio_without_path_fallback() {
    use mvm_vmm::vmm::virtio::DiskImage;
    use std::os::fd::{AsRawFd, IntoRawFd};
    use std::os::unix::fs::{FileExt, MetadataExt};

    let (dir, file) = readonly_data_fixture();
    let inode = file.metadata().unwrap().ino();
    let path = dir.path().join("input.img");
    std::fs::write(&path, [99; 512]).unwrap();
    let mut cfg = readonly_data_config(file.as_raw_fd());
    cfg.disks[2].path = path.clone();
    let raw = serde_json::to_vec(&cfg).unwrap();
    let cfg = serde_json::from_slice(&raw).unwrap();
    assert_eq!(
        // SAFETY: model exec's cleared flag on this synthetic transferred descriptor.
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) },
        0
    );
    let fd = file.into_raw_fd();
    let mut startup = adopt_startup_files(&cfg).unwrap();
    assert_ne!(
        // SAFETY: production adoption owns this fd; inspection does not adopt it.
        unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
        0
    );
    let mut data = startup.take_readonly_data();
    assert!(startup.into_legacy_kernel().unwrap().is_none());
    assert!(
        data.take_disk(0).unwrap().is_none(),
        "DATA must not occupy a boot role"
    );
    let backing = data.take_disk(2).unwrap().unwrap();
    assert!(
        data.take_disk(2).is_err(),
        "a supplied slot must never reopen its path"
    );
    let image = DiskImage::readonly_file(backing).unwrap();
    let DiskImage::File {
        file,
        read_only,
        dirty,
        ..
    } = &image
    else {
        panic!("DATA must use the existing file-backed device, not a memory copy");
    };
    assert!(*read_only && !*dirty);
    assert_eq!(file.as_raw_fd(), fd);
    assert_eq!(file.metadata().unwrap().ino(), inode);
    assert_eq!(file.metadata().unwrap().nlink(), 0);
    assert_ne!(std::fs::metadata(path).unwrap().ino(), inode);
    let mut bytes = [0; 512];
    file.read_exact_at(&mut bytes, 0).unwrap();
    assert_eq!(bytes, [17; 512]);
}

#[test]
fn readonly_data_startup_refuses_bad_slots_recipes_aliases_and_restore_without_adoption() {
    use std::os::fd::AsRawFd;
    let (_dir, file) = readonly_data_fixture();
    let cfg = readonly_data_config(file.as_raw_fd());
    for slot in [0, 1, 3, usize::MAX] {
        let mut wrong = cfg.clone();
        wrong.readonly_data_disk_fds[0].disk = slot;
        assert!(preflight_startup_files(&wrong).is_err());
    }
    for mutate in [
        |cfg: &mut mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig| {
            cfg.disks[2].read_only = false
        },
        |cfg: &mut mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig| {
            cfg.disks[2].ephemeral = true
        },
        |cfg: &mut mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig| {
            cfg.readonly_data_disk_fds
                .push(cfg.readonly_data_disk_fds[0].clone());
        },
        |cfg: &mut mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig| {
            cfg.restore_ram = Some("/unused-restore".into());
        },
        |cfg: &mut mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig| {
            cfg.handoff_socket = Some("/unused-handoff".into());
        },
    ] {
        let mut wrong = cfg.clone();
        mutate(&mut wrong);
        assert!(preflight_startup_files(&wrong).is_err());
    }
    for kernel in [&file, &file.try_clone().unwrap()] {
        let mut alias = cfg.clone();
        alias.kernel_fd = Some(kernel.as_raw_fd());
        assert!(
            preflight_startup_files(&alias).is_err(),
            "cross-role fd/object alias"
        );
    }
    assert_eq!(
        file.metadata().unwrap().len(),
        512,
        "preflight must leave custody intact"
    );
}

#[test]
fn readonly_data_startup_rechecks_content_and_cleans_up_adopted_bad_files() {
    use std::os::fd::IntoRawFd;
    for mutate in [
        |expected: &mut mvm_vmm::driver::readonly_data::DataDiskExpectation| expected.len = 513,
        |expected: &mut mvm_vmm::driver::readonly_data::DataDiskExpectation| {
            expected.sha256 = "00".repeat(32)
        },
    ] {
        let (_dir, file) = readonly_data_fixture();
        let fd = file.into_raw_fd();
        let before = descriptor_identity(fd);
        assert!(
            before.is_some(),
            "fixture fd {fd} must be open before adoption"
        );
        let mut cfg = readonly_data_config(fd);
        mutate(&mut cfg.readonly_data_disk_fds[0].expected);
        assert!(adopt_startup_files(&cfg).is_err());
        assert_ne!(
            descriptor_identity(fd),
            before,
            "adoption must close the original file even if another test reuses fd {fd}"
        );
    }
}

#[test]
fn readonly_data_startup_lock_failure_closes_the_complete_transferred_set() {
    assert_startup_lock_failure_cleanup(false);
}

#[test]
fn startup_lock_failure_closes_the_complete_set_including_later_restore_files() {
    assert_startup_lock_failure_cleanup(true);
}

#[test]
fn startup_restore_files_retain_original_custody_and_transfer_once() {
    use std::os::fd::{AsRawFd, IntoRawFd};

    let (_ram_dir, ram) = readonly_data_fixture();
    let (_frame_dir, frame) = readonly_data_fixture();
    let mut cfg = readonly_data_config(ram.as_raw_fd());
    cfg.readonly_data_disk_fds.clear();
    cfg.restore_ram = Some("/unused-ram".into());
    cfg.restore_frame = Some("/unused-frame".into());
    let raw = [ram.into_raw_fd(), frame.into_raw_fd()];
    cfg.restore_fds = Some(mvm_vmm::host::hvf_supervisor::HvfRestoreFds {
        ram: raw[0],
        frame: raw[1],
    });
    let mut startup = adopt_startup_files(&cfg).unwrap();
    let files = startup
        .take_restore()
        .expect("original owned restore files");
    assert!(
        startup.take_restore().is_none(),
        "restore custody transfers once"
    );
    assert!(startup.into_legacy_kernel().unwrap().is_none());
    for (file, fd) in files.iter().zip(raw) {
        assert_eq!(
            file.as_raw_fd(),
            fd,
            "never readopt or duplicate the locator"
        );
        assert_ne!(
            // SAFETY: inspect the live file owned by the transfer result.
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }
    let identities = raw.map(descriptor_identity);
    drop(files);
    for (fd, before) in raw.into_iter().zip(identities) {
        assert_ne!(
            descriptor_identity(fd),
            before,
            "restore custody must close the original file even if fd {fd} is reused"
        );
    }
}

fn assert_startup_lock_failure_cleanup(restore: bool) {
    use std::os::fd::{AsRawFd, IntoRawFd};

    let (dir, data) = readonly_data_fixture();
    let (_kernel_dir, kernel) = readonly_data_fixture();
    let open_writable = |name: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, [0; 512]).unwrap();
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap()
    };
    let backing = open_writable("store.img");
    let sidecar = open_writable("store.lock");
    let later_backing = open_writable("output.img");
    let later_sidecar = open_writable("output.lock");
    // A separate open description must keep its exclusion after failed adoption.
    let lock_owner = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.path().join("store.lock"))
        .unwrap();
    lock_owner.try_lock().unwrap();
    let mut cfg = readonly_data_config(data.as_raw_fd());
    cfg.kernel_fd = Some(kernel.as_raw_fd());
    cfg.disks[1].read_only = false;
    cfg.disks.push(mvm_vmm::host::hvf_supervisor::HvfDisk {
        path: dir.path().join("output.img"),
        read_only: false,
        ephemeral: false,
    });
    cfg.writable_disk_fds = vec![
        mvm_vmm::host::hvf_supervisor::HvfWritableDiskFds {
            disk: 1,
            backing: backing.as_raw_fd(),
            sidecar: sidecar.as_raw_fd(),
        },
        mvm_vmm::host::hvf_supervisor::HvfWritableDiskFds {
            disk: 3,
            backing: later_backing.as_raw_fd(),
            sidecar: later_sidecar.as_raw_fd(),
        },
    ];
    let mut files = vec![kernel, backing, sidecar, later_backing, later_sidecar, data];
    let (_frame_dir, frame) = readonly_data_fixture();
    if restore {
        cfg.readonly_data_disk_fds.clear();
        cfg.restore_ram = Some("/unused-ram".into());
        cfg.restore_frame = Some("/unused-frame".into());
        cfg.restore_fds = Some(mvm_vmm::host::hvf_supervisor::HvfRestoreFds {
            ram: files.last().unwrap().as_raw_fd(),
            frame: frame.as_raw_fd(),
        });
        files.push(frame);
    }
    preflight_startup_files(&cfg).unwrap();
    let identities = files
        .iter()
        .map(|file| descriptor_identity(file.as_raw_fd()).expect("transferred file is open"))
        .collect::<Vec<_>>();
    let transferred = files
        .into_iter()
        .map(IntoRawFd::into_raw_fd)
        .collect::<Vec<_>>();
    let result = adopt_startup_files(&cfg);
    let failed = result.is_err();
    drop(result);
    // A parallel test can reuse a closed fd number. Inspect the original
    // inode rather than adopting and closing a number now owned elsewhere.
    let closed = transferred
        .iter()
        .zip(identities)
        .map(|(fd, identity)| descriptor_identity(*fd) != Some(identity))
        .collect::<Vec<_>>();
    assert!(failed, "the separately held sidecar must refuse adoption");
    assert!(
        closed.iter().all(|closed| *closed),
        "all transferred files must close: {closed:?}"
    );
    assert!(
        lock_owner.metadata().is_ok(),
        "the independent owner remains live"
    );
    let contender = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.path().join("store.lock"))
        .unwrap();
    assert!(
        contender.try_lock().is_err(),
        "failed adoption must not unlock another description"
    );
    // A flock belongs to the open description, which a child forked by another
    // test thread shares until it execs; unlock explicitly so dropping suffices.
    lock_owner.unlock().unwrap();
    drop(lock_owner);
    contender.try_lock().unwrap();
}

#[test]
fn readonly_data_startup_refuses_linked_writable_and_append_descriptors() {
    use std::os::fd::AsRawFd;
    let (dir, private) = readonly_data_fixture();
    let path = dir.path().join("linked");
    std::fs::write(&path, [17; 512]).unwrap();
    let linked = std::fs::File::open(&path).unwrap();
    assert!(preflight_startup_files(&readonly_data_config(linked.as_raw_fd())).is_err());
    let writable = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(preflight_startup_files(&readonly_data_config(writable.as_raw_fd())).is_err());
    assert_eq!(
        // SAFETY: change only status flags on the synthetic private fixture.
        unsafe { libc::fcntl(private.as_raw_fd(), libc::F_SETFL, libc::O_APPEND) },
        0
    );
    assert!(preflight_startup_files(&readonly_data_config(private.as_raw_fd())).is_err());
    assert!(private.metadata().is_ok());
}

#[test]
fn readonly_data_never_expands_checked_entrypoint_authority() {
    use mvm_vmm::host::hvf_supervisor::BootImageFds;
    use std::os::fd::AsRawFd;
    let (_dir, file) = readonly_data_fixture();
    let mut cfg = readonly_data_config(file.as_raw_fd());
    cfg.boot_image_fds = Some(BootImageFds {
        rootfs: 10,
        verity: 11,
        metadata: 12,
        root_hash: 13,
    });
    let error = preflight_startup_files(&cfg).unwrap_err();
    assert!(error.to_string().contains("entrypoint authority"));
    assert!(
        prepare_startup(&cfg)
            .err()
            .expect("checked DATA refusal")
            .to_string()
            .contains("entrypoint authority")
    );
    assert!(file.metadata().is_ok());
}

#[test]
fn caller_image_reopen_requires_an_authenticated_registry_boot_identity() {
    let plan = PlanFixture::new().build();
    let file = tempfile::tempfile().unwrap();
    let projection = mvm_core::vm_backend::VmStartConfig::default();
    let error = reopen_caller_image(&plan, "caller-reopen", &projection, &file, &file).unwrap_err();
    assert!(error.to_string().contains("no authenticated boot image"));
}

#[test]
fn startup_preflight_refuses_collisions_aliases_linked_and_writable_without_closing_inputs() {
    use std::os::fd::AsRawFd;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input");
    std::fs::write(&path, b"nonnative bytes").unwrap();
    let held = std::fs::File::open(&path).unwrap();
    assert!(validate_startup_descriptors(&[held.as_raw_fd()]).is_err());
    std::fs::remove_file(&path).unwrap();
    assert!(validate_startup_descriptors(&[held.as_raw_fd()]).is_ok());
    let alias = held.try_clone().unwrap();
    for invalid in [
        vec![held.as_raw_fd(), held.as_raw_fd()],
        vec![held.as_raw_fd(), alias.as_raw_fd()],
        vec![held.as_raw_fd(), 0],
        vec![held.as_raw_fd(), -1],
    ] {
        assert!(validate_startup_descriptors(&invalid).is_err());
        assert_eq!(held.metadata().unwrap().len(), 15);
    }
    let writable = std::fs::File::create(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert!(validate_startup_descriptors(&[writable.as_raw_fd()]).is_err());
    // A number a sibling test could have reopened after a close proves nothing; no process
    // can hold i32::MAX (descriptor limits are far lower), so it is never open.
    assert!(validate_startup_descriptors(&[i32::MAX]).is_err());
    // These are descriptor-policy negatives, never native or signed-open proof.
}

#[test]
fn startup_without_image_table_rejects_namespace_collisions_before_adoption() {
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kernel");
    std::fs::write(&path, b"untrusted kernel fixture").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    let pin = file.try_clone().unwrap();
    let identity = descriptor_identity(file.as_raw_fd());
    let fd = file.into_raw_fd();
    let cfg = serde_json::from_value(serde_json::json!({
        "console_capture":"encrypted", "vm_name":"fd-collision", "kernel":"/unused",
        "timeout_secs":0, "kernel_fd":fd,
        "restore_ram":"/unused-ram", "restore_frame":"/unused-frame",
        "restore_fds":{"ram":fd,"frame":fd},
        "console_log":"/unused", "pid_file":"/unused", "workload_exit":"/unused"
    }))
    .unwrap();

    let result = adopt_startup_files(&cfg);

    if result.is_err() {
        assert_eq!(
            descriptor_identity(fd),
            identity,
            "namespace refusal must not adopt or close any input"
        );
        // SAFETY: a refused preflight leaves the sole transferred descriptor
        // unadopted; its original live object was checked above and remains pinned.
        drop(unsafe { std::fs::File::from_raw_fd(fd) });
    }
    assert!(
        result.is_err(),
        "absence of a read-only image table must not bypass namespace preflight"
    );
    assert!(pin.metadata().is_ok());
}

#[test]
fn writable_startup_adopts_the_original_locked_object_and_retains_its_sidecar() {
    use std::os::fd::{AsRawFd, IntoRawFd};
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().unwrap();
    let image_path = dir.path().join("image");
    std::fs::write(&image_path, b"original").unwrap();
    std::fs::write(dir.path().join("image.lock"), []).unwrap();
    let held = mvm_core::util::writable_image::LockedWritableImage::open(
        &image_path,
        &dir.path().join("image.lock"),
    )
    .unwrap();
    let original = held.backing().metadata().unwrap();
    let (backing, sidecar) = held.into_files();
    let backing_fd = backing.as_raw_fd();
    let sidecar_fd = sidecar.as_raw_fd();
    let _backing = backing.into_raw_fd();
    let _sidecar = sidecar.into_raw_fd();
    std::fs::rename(&image_path, dir.path().join("renamed")).unwrap();
    std::fs::write(&image_path, b"replacement").unwrap();
    let cfg = serde_json::from_value(serde_json::json!({
        "console_capture":"encrypted", "vm_name":"writable-fd", "kernel":"/unused",
        "timeout_secs":0,
        "disks":[{"path":image_path,"read_only":false,"ephemeral":false}],
        "writable_disk_fds":[{"disk":0,"backing":backing_fd,"sidecar":sidecar_fd}],
        "console_log":"/unused", "pid_file":"/unused", "workload_exit":"/unused"
    }))
    .unwrap();

    let mut adopted = adopt_startup_files(&cfg).unwrap();
    for fd in [backing_fd, sidecar_fd] {
        assert_ne!(
            // SAFETY: descriptor flags are inspected after the production adoption.
            unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }
    let mut writable = adopted.take_writable();
    let backing = writable.take_disk(0).unwrap().unwrap();
    let metadata = backing.metadata().unwrap();
    assert_eq!(
        (metadata.dev(), metadata.ino()),
        (original.dev(), original.ino())
    );
    assert_ne!(
        std::fs::metadata(&image_path).unwrap().ino(),
        original.ino(),
        "the replacement is a different object"
    );
    drop(backing);
    assert!(
        mvm_core::util::writable_image::LockedWritableImage::open(
            &dir.path().join("renamed"),
            &dir.path().join("image.lock"),
        )
        .is_err(),
        "the inherited sidecar must retain lock custody after the disk takes its backing"
    );
}

#[test]
fn incomplete_writable_table_is_refused_before_adoption() {
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};

    let dir = tempfile::tempdir().unwrap();
    let image_path = dir.path().join("image");
    std::fs::write(&image_path, b"original").unwrap();
    std::fs::write(dir.path().join("image.lock"), []).unwrap();
    let backing = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&image_path)
        .unwrap();
    let sidecar = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.path().join("image.lock"))
        .unwrap();
    let backing_fd = backing.as_raw_fd();
    let sidecar_fd = sidecar.as_raw_fd();
    let _backing = backing.into_raw_fd();
    let _sidecar = sidecar.into_raw_fd();
    let cfg = serde_json::from_value(serde_json::json!({
        "console_capture":"encrypted", "vm_name":"writable-fd", "kernel":"/unused",
        "timeout_secs":0,
        "disks":[{"path":image_path,"read_only":false,"ephemeral":false}],
        "writable_disk_fds":[{"disk":1,"backing":backing_fd,"sidecar":sidecar_fd}],
        "console_log":"/unused", "pid_file":"/unused", "workload_exit":"/unused"
    }))
    .unwrap();
    assert!(adopt_startup_files(&cfg).is_err());
    for fd in [backing_fd, sidecar_fd] {
        // SAFETY: preflight refusal must not close or adopt either input.
        assert!(unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0);
        // SAFETY: the test transfers the still-unadopted descriptor back exactly once.
        drop(unsafe { std::fs::File::from_raw_fd(fd) });
    }
}

#[test]
fn trusted_builder_sidecar_protocol_does_not_require_volume_descriptors() {
    let cfg = serde_json::from_value(serde_json::json!({
        "console_capture":"encrypted", "vm_name":"builder", "kernel":"/unused",
        "timeout_secs":0, "trusted_builder_egress":true,
        "disks":[{"path":"/store","read_only":false,"ephemeral":false}],
        "console_log":"/unused", "pid_file":"/unused", "workload_exit":"/unused"
    }))
    .unwrap();
    validate_writable_disk_table(&cfg).unwrap();
}

#[test]
fn startup_reader_is_zero_origin_and_preserves_shared_cursor() {
    use std::io::{Read, Seek, SeekFrom};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("input");
    std::fs::write(&path, b"whole-member").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let mut alias = file.try_clone().unwrap();
    alias.seek(SeekFrom::Start(5)).unwrap();
    let mut reader = BootReader {
        file: &file,
        offset: 0,
    };
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"whole-member");
    assert_eq!(alias.stream_position().unwrap(), 5);
}

#[test]
fn held_kernel_verifier_rejects_substitution_size_changes_and_reader_errors() {
    use std::io::{Read, Seek, SeekFrom};
    let original = b"synthetic-kernel-bytes";
    let declaration: mvm_core::image_set::MemberArtifact =
        serde_json::from_value(serde_json::json!({
            "name":"kernel", "format":{"kernel":mvm_core::kernel_format::KernelFormat::Image},
            "size":original.len(), "sha256":mvm_core::packs::Sha256Hex::from_bytes(original),
        }))
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("kernel");
    let mut changed = original.to_vec();
    changed[0] ^= 1;
    for bytes in [
        changed.as_slice(),
        &original[..original.len() - 1],
        b"synthetic-kernel-bytes-extra",
    ] {
        std::fs::write(&path, bytes).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        assert!(verify_kernel_contents(&file, &declaration).is_err());
    }
    std::fs::write(&path, original).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let mut alias = file.try_clone().unwrap();
    alias.seek(SeekFrom::Start(4)).unwrap();
    verify_kernel_contents(&file, &declaration).unwrap();
    assert_eq!(alias.stream_position().unwrap(), 4);
    struct ReadFailure;
    impl Read for ReadFailure {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("nonnative fixture read failure"))
        }
    }
    assert!(verify_kernel_digest(ReadFailure, &declaration).is_err());
    assert!(verify_kernel_digest(std::io::repeat(0), &declaration).is_err());
    // Private mechanics with a SYNTHETIC declaration, not an authenticated
    // contract/BoundCallerBoot/ConsumedCallerLaunch positive construction.
}

#[test]
fn startup_diagnostics_collisions_refuse_without_adopting_or_closing_pipe() {
    use std::os::fd::AsRawFd;
    let (_read, write) = std::io::pipe().unwrap();
    let fd = write.as_raw_fd();
    let text = fd.to_string();
    assert!(validate_diagnostics_descriptor(&[], Some(std::ffi::OsStr::new(&text))).is_ok());
    assert!(validate_diagnostics_descriptor(&[fd], Some(std::ffi::OsStr::new(&text))).is_err());
    assert!(validate_diagnostics_descriptor(&[], Some(std::ffi::OsStr::new("bad"))).is_err());
    // SAFETY: metadata query only, no ownership conversion.
    assert!(unsafe { libc::fcntl(fd, libc::F_GETFL) } >= 0);
}

#[test]
fn startup_adopts_distinct_untrusted_files_once_with_cloexec() {
    use std::os::fd::{AsRawFd, IntoRawFd};
    let dir = tempfile::tempdir().unwrap();
    let files = (0..5)
        .map(|index| {
            let path = dir.path().join(index.to_string());
            std::fs::write(&path, b"untrusted unit bytes").unwrap();
            let file = std::fs::File::open(&path).unwrap();
            std::fs::remove_file(path).unwrap();
            file
        })
        .collect::<Vec<_>>();
    let fds = files.iter().map(AsRawFd::as_raw_fd).collect::<Vec<_>>();
    // Pin each unlinked inode with a second descriptor so a concurrent test
    // cannot be handed the freed inode (and descriptor number) while the
    // post-drop identity check runs.
    let pins = files
        .iter()
        .map(|file| file.try_clone().unwrap())
        .collect::<Vec<_>>();
    for pin in &pins {
        assert!(!fds.contains(&pin.as_raw_fd()), "pin aliases an adopted fd");
    }
    validate_startup_descriptors(&fds).unwrap();
    let cfg = serde_json::from_value(serde_json::json!({
        "console_capture":"encrypted", "vm_name":"fd-mechanics", "kernel":"/unused",
        "timeout_secs":0,
        "kernel_fd":fds[0],
        "boot_image_fds":{"rootfs":fds[1],"verity":fds[2],"metadata":fds[3],"root_hash":fds[4]},
        "cmdline":format!("mvm.roothash={} mvm.data=/dev/vda mvm.hash=/dev/vdb", "a".repeat(64)),
        "disks":[{"path":"/unused-root","read_only":true},{"path":"/unused-tree","read_only":true}],
        "console_log":"/unused", "pid_file":"/unused", "workload_exit":"/unused"
    }))
    .unwrap();
    // Transfer ONLY to the production adoption seam; no authenticated owner.
    for file in files {
        let _ = file.into_raw_fd();
    }
    let identities = fds
        .iter()
        .map(|fd| descriptor_identity(*fd))
        .collect::<Vec<_>>();
    let adopted = adopt_startup_files(&cfg).unwrap();
    assert_eq!(adopted.kernel.as_ref().unwrap().as_raw_fd(), fds[0]);
    for fd in &fds {
        assert_ne!(
            // SAFETY: descriptors are now exclusively held by the untrusted group.
            unsafe { libc::fcntl(*fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
    }
    drop(adopted);
    for (fd, before) in fds.into_iter().zip(identities) {
        // A concurrent test may reuse the number, so closed means either no
        // descriptor or one that is no longer the file adopted above.
        // SAFETY: query only.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1 {
            assert_ne!(descriptor_identity(fd), before, "fd {fd} was not closed");
        }
    }
}

fn descriptor_identity(fd: i32) -> Option<(u64, u64)> {
    // SAFETY: zeroed stat is a valid out-parameter for fstat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat writes into `st` only.
    (unsafe { libc::fstat(fd, &mut st) } == 0).then_some((st.st_dev as u64, st.st_ino as u64))
}

fn isolate() -> (TestEnv, tempfile::TempDir) {
    let mut env = TestEnv::new();
    let home = tempfile::tempdir().unwrap();
    env.isolate_mvm_home(home.path());
    (env, home)
}

fn admit_fixture(vm: &str, nonce: u8) -> AdmittedPlan {
    admit_fixture_plan(PlanFixture::new().workload(vm).nonce([nonce; 16]).build())
}

fn admit_fixture_plan(mut plan: ExecutionPlan) -> AdmittedPlan {
    plan.plan_id = mvm_core::plan::content_id::compute_plan_id(&plan);
    admit_plan_for_run(
        &plan,
        &mvm_core::time::SystemClock,
        &InMemoryNonceLedger::default(),
        None,
        None,
        None,
        RunPosture::without_backend(mvm_core::plan::Variant::Dev),
    )
    .unwrap()
}

fn registration_fixture(admitted: &AdmittedPlan, vm: &str, seed: u8) -> CallerRegistration {
    let installation = serde_json::from_str("\"bdf189ab-9a9a-440b-a266-e95b19e58a5e\"").unwrap();
    let identity = test_support::identity([seed; 32], installation);
    let now = unix_now().unwrap();
    let challenge =
        CallerRegistration::challenge_for_plan(vm, admitted.plan(), identity, now).unwrap();
    let proof = test_support::proof([seed; 32], &challenge, now).unwrap();
    let verified = proof.verify(&challenge, now).unwrap();
    admit_caller(admitted, vm, challenge, verified).unwrap()
}

fn launch(admitted: &AdmittedPlan, registration: &CallerRegistration) -> VerifiedCallerLaunch {
    verify_cold_start(&registration.vm, admitted.signed(), registration).unwrap()
}

#[test]
fn activation_checks_exact_registration_deadline_and_rejects_clock_rollback() {
    let (_env, _home) = isolate();
    for case in 0..4 {
        let vm = format!("activation-{case}");
        let deadline = mvm_core::util::time::utc_timestamp_now().unix_secs() + 300;
        let mut plan = PlanFixture::new()
            .workload(&vm)
            .nonce([case + 1; 16])
            .build();
        plan.valid_until =
            mvm_contract::timestamp::UtcTimestamp::from_unix(deadline, 500_000_000).unwrap();
        let admitted = admit_fixture_plan(plan);
        let registration = registration_fixture(&admitted, &vm, 1);
        assert_eq!(
            registration.expected.binding.not_after,
            u64::try_from(deadline).unwrap()
        );
        let consumed = launch(&admitted, &registration).consume(&vm).unwrap();
        let activation = match case {
            0 => {
                mvm_contract::timestamp::UtcTimestamp::from_unix(deadline - 1, 999_999_999).unwrap()
            }
            1 => mvm_contract::timestamp::UtcTimestamp::from_unix(deadline, 1).unwrap(),
            2 => consumed
                .consumed_at
                .checked_sub(std::time::Duration::from_nanos(1))
                .unwrap(),
            3 => mvm_contract::timestamp::UtcTimestamp::from_unix(-1, 0).unwrap(),
            _ => unreachable!(),
        };
        if case == 1 {
            assert!(
                mvm_core::plan::validity::check_window(admitted.plan(), activation).is_ok(),
                "the signed plan alone still permits the final fractional second"
            );
        }
        assert_eq!(consumed.into_owner_at(&vm, activation).is_ok(), case == 0);
        assert!(
            launch(&admitted, &registration).consume(&vm).is_err(),
            "activation refusal must never undo durable consumption"
        );
    }
}

fn startup_config(
    admitted: &AdmittedPlan,
    registration: &CallerRegistration,
) -> mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig {
    let state = config::vm_state_dir(&registration.vm);
    let kernel = config::mvm_home_strict().unwrap().join("fixture-kernel");
    std::fs::write(&kernel, b"synthetic kernel input").unwrap();
    let initramfs = private_initramfs(&config::mvm_home_strict().unwrap(), b"fixture initramfs");
    serde_json::from_value(serde_json::json!({
        "console_capture": "encrypted",
        "vm_name": registration.vm,
        "kernel": kernel,
        "initramfs": initramfs,
        "console_log": state.join("console.log"),
        "pid_file": state.join("supervisor.pid"),
        "workload_exit": state.join("workload.exit"),
        "timeout_secs": 0,
        "plan": admitted.signed(),
        "caller_registration": registration,
        "signing_key_path": "/caller-selected-untrusted-root"
    }))
    .unwrap()
}

#[test]
fn actual_startup_wire_uses_canonical_root_and_refuses_warm_without_state_changes() {
    let (_env, _home) = isolate();
    let admitted = admit_fixture("startup-wire", 1);
    let registration = registration_fixture(&admitted, "startup-wire", 1);
    let cfg = startup_config(&admitted, &registration);
    let bytes = serde_json::to_vec(&cfg).unwrap();
    let mut decoded: mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig =
        serde_json::from_slice(&bytes).unwrap();
    assert!(!config::vm_state_dir("startup-wire").exists());
    decoded.handoff_socket = Some("/unused-handoff.sock".into());
    assert!(prepare_startup(&decoded).is_err());
    assert!(!config::vm_state_dir("startup-wire").exists());
    decoded.handoff_socket = None;
    decoded.restore_ram = Some("/unused-restore".into());
    assert!(prepare_startup(&decoded).is_err());
    decoded.restore_ram = None;
    decoded.vm_name = "retargeted".into();
    assert!(prepare_startup(&decoded).is_err());
    assert!(!config::vm_state_dir("retargeted").exists());
    decoded.vm_name = "startup-wire".into();
    assert!(prepare_startup(&decoded).unwrap().is_some());
    assert!(
        config::vm_state_dir("startup-wire")
            .join("caller-registration.used")
            .exists()
    );
    assert!(!decoded.pid_file.exists());
    assert!(prepare_startup(&decoded).is_err());
}

#[test]
fn frozen_images_cannot_substitute_for_consumed_caller_admission() {
    let (_env, _home) = isolate();
    let vm = "canonical-caller-unit";
    let admitted = admit_fixture(vm, 7);
    let registration = registration_fixture(&admitted, vm, 7);
    let mut cfg = startup_config(&admitted, &registration);
    // This test exercises admission only, not descriptor adoption or a VM.
    cfg.kernel_fd = Some(123);
    std::fs::remove_file(&cfg.kernel).unwrap();
    cfg.caller_registration = None;
    // A kernel descriptor alone is a canonical-kernel boot with no caller (a
    // signed bundle run directly); frozen images still need a consumed caller.
    assert!(prepare_startup(&cfg).unwrap().is_none());
    cfg.boot_image_fds = Some(mvm_vmm::host::hvf_supervisor::BootImageFds {
        rootfs: 124,
        verity: 125,
        metadata: 126,
        root_hash: 127,
    });
    assert!(prepare_startup(&cfg).is_err());
    cfg.boot_image_fds = None;
    cfg.caller_registration = Some(registration);
    assert!(prepare_startup(&cfg).unwrap().is_some());
    assert!(
        prepare_startup(&cfg).is_err(),
        "the actual launch capability is one-shot"
    );
    assert!(!cfg.pid_file.exists());
}

#[test]
fn actual_early_boot_input_failure_is_spent_before_status_or_capture_setup() {
    let (_env, _home) = isolate();
    for missing_kernel in [true, false] {
        let vm = if missing_kernel {
            "missing-kernel"
        } else {
            "missing-initramfs"
        };
        let admitted = admit_fixture(vm, 1);
        let registration = registration_fixture(&admitted, vm, 1);
        let mut cfg = startup_config(&admitted, &registration);
        let kernel = cfg.kernel.clone();
        let initramfs = cfg.initramfs.clone();
        if missing_kernel {
            cfg.kernel = kernel.with_file_name("missing-kernel-input");
        } else {
            cfg.initramfs = Some(mvm_vmm::host::hvf_supervisor::HvfInitramfs::Checked {
                path: kernel.with_file_name("missing-initramfs-input"),
                sha256: "0".repeat(64),
            });
        }
        let Err(error) = prepare_startup(&cfg) else {
            panic!("missing input must refuse startup")
        };
        assert!(error.to_string().contains(if missing_kernel {
            "kernel"
        } else {
            "initramfs"
        }));
        assert!(
            config::vm_state_dir(vm)
                .join("caller-registration.used")
                .exists()
        );
        assert!(!cfg.pid_file.exists());
        assert!(!config::vm_protected_stream_dir(vm).exists());
        cfg.kernel = kernel;
        cfg.initramfs = initramfs;
        assert!(
            prepare_startup(&cfg).is_err(),
            "repair must not reuse the spent record"
        );
        mvm_runtime::vm::reconcile::remove_runtime_dirs(&config::vm_state_dir(vm)).unwrap();
        assert!(
            prepare_startup(&cfg).is_err(),
            "teardown cannot revive that record"
        );
        let fresh = admit_fixture(vm, 2);
        let fresh_registration = registration_fixture(&fresh, vm, 1);
        let fresh_cfg = startup_config(&fresh, &fresh_registration);
        assert!(prepare_startup(&fresh_cfg).unwrap().is_some());
        assert!(!fresh_cfg.pid_file.exists());
    }
}

#[test]
fn resigned_own_key_or_instance_cannot_replace_the_trusted_launch_expectation() {
    let (_env, _home) = isolate();
    let admitted = admit_fixture("expected-cold", 1);
    let original = registration_fixture(&admitted, "expected-cold", 1);
    let other = registration_fixture(&admitted, "expected-cold", 2);
    let mut substituted = original.clone();
    substituted.proof = other.proof;
    assert!(verify_cold_start("expected-cold", admitted.signed(), &substituted).is_err());
    let now = unix_now().unwrap();
    let mut wrong_instance = original.expected.clone();
    wrong_instance.binding.instance = "expected-cold/00000000-0000-0000-0000-000000000001".into();
    substituted.proof = test_support::proof([1; 32], &wrong_instance, now).unwrap();
    assert!(verify_cold_start("expected-cold", admitted.signed(), &substituted).is_err());
    let mut widened = original.expected.clone();
    widened.binding.not_after += 1000;
    substituted.expected = widened.clone();
    substituted.proof = test_support::proof([1; 32], &widened, now).unwrap();
    assert!(verify_cold_start("expected-cold", admitted.signed(), &substituted).is_err());
    assert!(!config::vm_state_dir("expected-cold").exists());
}

#[test]
fn actual_admission_installs_once_in_real_owner_without_producer_readiness() {
    let (_env, _home) = isolate();
    let admitted = admit_fixture("registered-cold", 1);
    let registration = registration_fixture(&admitted, "registered-cold", 1);
    let startup = prepare_startup(&startup_config(&admitted, &registration))
        .unwrap()
        .unwrap();
    let (owner, producer) = CaptureOwner::start(CaptureParams {
        vm: &registration.vm,
        authority: CaptureAuthority::CallerRegistered(startup.launch),
        redaction: &admitted.plan().redaction,
    })
    .unwrap();
    assert_eq!(
        owner.registered_caller().unwrap().challenge(),
        &registration.proof.challenge,
    );
    let run = mvm_core::stream_client::protected::ProtectedRun::read(
        &config::vm_protected_stream_dir(&registration.vm),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        run.run,
        registration
            .proof
            .challenge
            .binding
            .run
            .as_u128()
            .to_string()
    );
    assert!(
        !config::vm_state_dir(&registration.vm)
            .join("supervisor.pid")
            .exists()
    );
    assert!(!config::vm_console_log(&registration.vm).exists());
    let replacement = registration_fixture(&admitted, "registered-cold", 2);
    assert!(
        launch(&admitted, &replacement)
            .consume("registered-cold")
            .is_err()
    );
    assert_eq!(
        owner.registered_caller().unwrap().challenge(),
        &registration.proof.challenge,
        "another valid native identity cannot replace an installed owner",
    );
    drop(producer);
    assert!(owner.finish());
    assert!(
        launch(&admitted, &registration)
            .consume("registered-cold")
            .is_err()
    );
}

#[test]
fn wrong_root_or_missing_public_root_is_refused_without_repair_or_consumption() {
    let (_env, _home) = isolate();
    let admitted = admit_fixture("root-check", 1);
    let registration = registration_fixture(&admitted, "root-check", 1);
    let root = config::mvm_keys_dir().join(host_keypair::PUBLIC_FILENAME);
    let original = std::fs::read(&root).unwrap();
    std::fs::write(
        &root,
        ed25519_dalek::SigningKey::from_bytes(&[9; 32])
            .verifying_key()
            .as_bytes(),
    )
    .unwrap();
    assert!(verify_cold_start("root-check", admitted.signed(), &registration).is_err());
    std::fs::remove_file(&root).unwrap();
    assert!(verify_cold_start("root-check", admitted.signed(), &registration).is_err());
    assert!(
        !root.exists(),
        "verification must never generate or repair a root"
    );
    assert!(!config::vm_state_dir("root-check").exists());
    std::fs::write(root, original).unwrap();
    // Public verification needs no access to the host private signing key.
    std::fs::remove_file(config::mvm_keys_dir().join(host_keypair::SECRET_FILENAME)).unwrap();
    assert!(verify_cold_start("root-check", admitted.signed(), &registration).is_ok());
}

#[test]
fn wrong_plan_tenant_instance_stale_key_and_tampering_cannot_burn_replay_slot() {
    let (_env, _home) = isolate();
    let admitted = admit_fixture("binding-check", 1);
    let registration = registration_fixture(&admitted, "binding-check", 1);
    for mutation in 0..6 {
        let mut changed = registration.clone();
        match mutation {
            0 => changed.proof.challenge.binding.tenant = "other-tenant".into(),
            1 => changed.proof.challenge.binding.plan_id = "other-plan".into(),
            2 => {
                changed.proof.challenge.binding.instance =
                    "other-vm/00000000-0000-0000-0000-000000000001".into()
            }
            3 => changed.proof.challenge.identity.public_key = [3; 32],
            4 => changed.proof.challenge.binding.not_after = 1,
            5 => changed.proof.signature[0] ^= 1,
            _ => unreachable!(),
        }
        assert!(verify_cold_start("binding-check", admitted.signed(), &changed).is_err());
        assert!(!config::vm_state_dir("binding-check").exists());
    }
    let other = admit_fixture("binding-check", 2);
    assert!(verify_cold_start("binding-check", other.signed(), &registration).is_err());
    assert!(verify_cold_start("renamed-child", admitted.signed(), &registration).is_err());
    assert!(
        launch(&admitted, &registration)
            .consume("binding-check")
            .is_ok()
    );
}

#[test]
fn signed_but_expired_plan_is_rejected_before_consumption() {
    let (_env, _home) = isolate();
    let admitted = admit_fixture("expired-cold", 1);
    let registration = registration_fixture(&admitted, "expired-cold", 1);
    let mut plan = admitted.plan().clone();
    plan.valid_from = mvm_core::util::time::utc_timestamp_now()
        .checked_sub(std::time::Duration::from_secs(20))
        .unwrap();
    plan.valid_until = mvm_core::util::time::utc_timestamp_now()
        .checked_sub(std::time::Duration::from_secs(10))
        .unwrap();
    plan.plan_id = mvm_core::plan::content_id::compute_plan_id(&plan);
    let signer = host_keypair::load_or_init().unwrap();
    let signed = mvm_core::plan::sign_plan(&plan, &signer.signing, &host_keypair::host_signer_id());
    assert!(verify_cold_start("expired-cold", &signed, &registration).is_err());
    assert!(!config::vm_state_dir("expired-cold").exists());
}

#[test]
fn concurrent_consumers_have_exactly_one_winner_and_restart_stays_spent() {
    let (_env, _home) = isolate();
    let admitted = admit_fixture("concurrent-cold", 1);
    let registration = registration_fixture(&admitted, "concurrent-cold", 1);
    let first = launch(&admitted, &registration);
    let second = launch(&admitted, &registration);
    let winners = std::thread::scope(|scope| {
        let first = scope.spawn(|| first.consume("concurrent-cold").is_ok());
        let second = scope.spawn(|| second.consume("concurrent-cold").is_ok());
        usize::from(first.join().unwrap()) + usize::from(second.join().unwrap())
    });
    assert_eq!(winners, 1);
    assert!(
        launch(&admitted, &registration)
            .consume("concurrent-cold")
            .is_err()
    );
    let state = config::vm_state_dir("concurrent-cold");
    let entries: Vec<_> = std::fs::read_dir(&state).unwrap().collect();
    assert_eq!(
        entries.len(),
        1,
        "no per-request ledger or leftover temporary files"
    );
    assert_eq!(
        mvm_core::private_fs::mode_bits(&state, &std::fs::metadata(&state).unwrap()).unwrap(),
        0o700,
    );
    let marker = state.join("caller-registration.used");
    assert_eq!(
        mvm_core::private_fs::mode_bits(&marker, &std::fs::metadata(&marker).unwrap()).unwrap(),
        0o600,
    );
}

#[test]
fn setup_failure_stays_spent_and_public_teardown_allows_fresh_admission() {
    let (_env, _home) = isolate();
    let admitted = admit_fixture("failed-cold", 1);
    let registration = registration_fixture(&admitted, "failed-cold", 1);
    let root = config::vm_protected_stream_dir("failed-cold");
    config::create_private_dir(root.parent().unwrap()).unwrap();
    std::fs::write(&root, b"force capture directory setup failure").unwrap();
    assert!(
        CaptureOwner::start(CaptureParams {
            vm: "failed-cold",
            authority: CaptureAuthority::CallerRegistered(
                launch(&admitted, &registration)
                    .consume("failed-cold")
                    .unwrap(),
            ),
            redaction: &admitted.plan().redaction,
        })
        .is_err()
    );
    assert!(
        launch(&admitted, &registration)
            .consume("failed-cold")
            .is_err()
    );
    // Repair the injected storage failure. Runtime teardown deliberately does
    // not delete independently retained diagnostic state.
    std::fs::remove_file(&root).unwrap();
    mvm_runtime::vm::reconcile::remove_runtime_dirs(&config::vm_state_dir("failed-cold")).unwrap();
    assert!(
        launch(&admitted, &registration)
            .consume("failed-cold")
            .is_err(),
        "runtime teardown must not revive the old registration"
    );
    let fresh = admit_fixture("failed-cold", 2);
    let fresh_registration = registration_fixture(&fresh, "failed-cold", 1);
    assert_ne!(
        registration.proof.challenge.binding.instance,
        fresh_registration.proof.challenge.binding.instance
    );
    let (owner, producer) = CaptureOwner::start(CaptureParams {
        vm: "failed-cold",
        authority: CaptureAuthority::CallerRegistered(
            launch(&fresh, &fresh_registration)
                .consume("failed-cold")
                .unwrap(),
        ),
        redaction: &fresh.plan().redaction,
    })
    .unwrap();
    drop(producer);
    assert!(owner.finish());
}

#[cfg(unix)]
#[test]
fn replay_slot_and_instance_symlinks_are_never_followed() {
    let (_env, _home) = isolate();
    let admitted = admit_fixture("linked-cold", 1);
    let registration = registration_fixture(&admitted, "linked-cold", 1);
    let outside = tempfile::tempdir().unwrap();
    let state = config::vm_state_dir("linked-cold");
    config::create_private_dir(state.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(outside.path(), &state).unwrap();
    assert!(
        launch(&admitted, &registration)
            .consume("linked-cold")
            .is_err()
    );
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    std::fs::remove_file(&state).unwrap();
    config::create_private_dir(&state).unwrap();
    let target = outside.path().join("unchanged");
    std::fs::write(&target, b"marker").unwrap();
    std::os::unix::fs::symlink(&target, state.join("caller-registration.used")).unwrap();
    assert!(
        launch(&admitted, &registration)
            .consume("linked-cold")
            .is_err()
    );
    assert_eq!(std::fs::read(target).unwrap(), b"marker");
}

/// A local-build plan as client admission signs it: four sized boot members,
/// the source runtime archive, and the kernel pinned by digest; no registry pack.
struct LocalBuildStartup {
    _env: TestEnv,
    _home: tempfile::TempDir,
    cfg: mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig,
    files: [std::path::PathBuf; 5],
}

fn local_build_startup(vm: &str) -> LocalBuildStartup {
    use mvm_core::plan::{AssetIdentity, AssetKind, EnvironmentRef};
    use mvm_core::registry_pack_boot::*;
    let (env, home) = isolate();
    let root_hash = "c".repeat(64);
    let members: [(&str, &str, Vec<u8>); 5] = [
        (LOCAL_BUILD_ROOTFS, "rootfs.ext4", vec![5; 8192]),
        (LOCAL_BUILD_VERITY, "rootfs.verity", vec![6; 4096]),
        (LOCAL_BUILD_METADATA, "mvm-meta.json", b"{}".to_vec()),
        (
            LOCAL_BUILD_ROOT_HASH,
            "rootfs.roothash",
            format!("{root_hash}\n").into_bytes(),
        ),
        ("", "vmlinux", b"local-build kernel".to_vec()),
    ];
    let files = members.clone().map(|(_, file, bytes)| {
        let path = home.path().join(file);
        std::fs::write(&path, bytes).unwrap();
        path
    });
    let sha = |bytes: &[u8]| mvm_core::plan::bundle::sha256_hex(bytes);
    let mut plan = PlanFixture::new().workload(vm).nonce([9; 16]).build();
    plan.image.sha256 = sha(&members[0].2);
    plan.environment = Some(EnvironmentRef {
        kernel_sha256: sha(&members[4].2),
    });
    for (name, _, bytes) in &members[..4] {
        plan.asset_identities.push(
            AssetIdentity::new(AssetKind::LocalBuildBootMember, *name, sha(bytes))
                .unwrap()
                .with_size_bytes(bytes.len() as u64),
        );
    }
    plan.asset_identities.push(
        AssetIdentity::new(
            AssetKind::LocalBuildBootMember,
            LOCAL_BUILD_RUNTIME_ARCHIVE,
            "e".repeat(64),
        )
        .unwrap(),
    );
    let admitted = admit_fixture_plan(plan);
    let registration = registration_fixture(&admitted, vm, 3);
    let mut cfg = startup_config(&admitted, &registration);
    cfg.disks = serde_json::from_value(serde_json::json!([
        {"path": files[0], "read_only": true},
        {"path": files[1], "read_only": true}
    ]))
    .unwrap();
    cfg.cmdline = Some(format!(
        "init=/init mvm.roothash={root_hash} mvm.data=/dev/vda mvm.hash=/dev/vdb"
    ));
    LocalBuildStartup {
        _env: env,
        _home: home,
        cfg,
        files,
    }
}

impl LocalBuildStartup {
    /// Consume the registration and bind the held files, as the supervisor does.
    fn bind(&self) -> Result<BoundCallerBoot> {
        let launch = prepare_startup(&self.cfg)?
            .context("caller startup")?
            .launch;
        let open = |index: usize| std::fs::File::open(&self.files[index]).unwrap();
        StartupFiles {
            kernel: Some(open(4)),
            images: Some([open(0), open(1), open(2), open(3)]),
            restore: None,
            writable: Vec::new(),
            readonly_data: ReadOnlyDataStartupFiles { disks: Vec::new() },
        }
        .bind(launch, &self.cfg)
    }
}

#[test]
fn checked_startup_binds_a_local_build_plan_against_its_signed_members() {
    let startup = local_build_startup("local-build-startup");

    startup
        .bind()
        .expect("a local-build plan binds its signed boot members");
}

#[test]
fn checked_startup_refuses_a_local_build_member_or_kernel_changed_after_signing() {
    let member = "built boot artifact reader differs from its signed size or digest";
    for (index, what, expected) in [
        (0, "rootfs", member),
        (1, "verity", member),
        (2, "mvm-meta.json", member),
        (
            3,
            "rootfs.roothash",
            "built image roothash differs from its signed digest",
        ),
        (
            4,
            "kernel",
            "held kernel differs from its authenticated bytes",
        ),
    ] {
        let startup = local_build_startup(&format!("local-build-changed-{index}"));
        let mut bytes = std::fs::read(&startup.files[index]).unwrap();
        bytes[0] ^= 1;
        std::fs::write(&startup.files[index], bytes).unwrap();

        let error = format!("{:#}", startup.bind().err().expect(what));
        assert!(error.contains(expected), "{what}: {error}");
    }
}

/// A private read-only initramfs, as hostd's retained runtime copy is, and the
/// checked-startup locator naming it with its digest.
fn private_initramfs(
    dir: &std::path::Path,
    bytes: &[u8],
) -> mvm_vmm::host::hvf_supervisor::HvfInitramfs {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("initramfs.cpio.gz");
    // A second fixture in the same home replaces the first, read-only, copy.
    if path.exists() {
        std::fs::remove_file(&path).unwrap();
    }
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    mvm_vmm::host::hvf_supervisor::HvfInitramfs::Checked {
        path,
        sha256: mvm_core::plan::bundle::sha256_hex(bytes),
    }
}

/// The buffer checked startup returns is the one the VMM loads: it holds the
/// file's bytes and hashes to the verified digest.
#[test]
fn checked_startup_returns_the_initramfs_bytes_it_verified() {
    let dir = tempfile::tempdir().unwrap();
    let initramfs = private_initramfs(dir.path(), b"verified initramfs");

    let loaded = read_initramfs(&initramfs).unwrap();

    assert_eq!(loaded, b"verified initramfs");
    assert_eq!(
        initramfs,
        mvm_vmm::host::hvf_supervisor::HvfInitramfs::Checked {
            path: initramfs.path().to_path_buf(),
            sha256: mvm_core::plan::bundle::sha256_hex(&loaded),
        }
    );
}

#[test]
fn checked_startup_refuses_a_swapped_linked_open_or_oversize_initramfs() {
    use std::os::unix::fs::PermissionsExt;
    type Change = fn(&mvm_vmm::host::hvf_supervisor::HvfInitramfs);
    let cases: [(&str, Change, &str); 4] = [
        (
            "swapped after the digest was taken",
            |initramfs| {
                std::fs::set_permissions(initramfs.path(), std::fs::Permissions::from_mode(0o600))
                    .unwrap();
                std::fs::write(initramfs.path(), b"swapped initramfs").unwrap();
                std::fs::set_permissions(initramfs.path(), std::fs::Permissions::from_mode(0o400))
                    .unwrap();
            },
            "differs from its verified runtime declaration",
        ),
        (
            "a symlink",
            |initramfs| {
                let target = initramfs.path().with_extension("target");
                std::fs::rename(initramfs.path(), &target).unwrap();
                std::os::unix::fs::symlink(&target, initramfs.path()).unwrap();
            },
            "opening initramfs",
        ),
        (
            "group- and world-readable",
            |initramfs| {
                std::fs::set_permissions(initramfs.path(), std::fs::Permissions::from_mode(0o644))
                    .unwrap();
            },
            "not a private read-only regular file",
        ),
        (
            "larger than the bound",
            |initramfs| {
                std::fs::set_permissions(initramfs.path(), std::fs::Permissions::from_mode(0o600))
                    .unwrap();
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(initramfs.path())
                    .unwrap()
                    .set_len(INITRAMFS_LIMIT + 1)
                    .unwrap();
                std::fs::set_permissions(initramfs.path(), std::fs::Permissions::from_mode(0o400))
                    .unwrap();
            },
            "exceeds",
        ),
    ];
    for (what, change, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let initramfs = private_initramfs(dir.path(), b"verified initramfs");
        change(&initramfs);

        let error = format!("{:#}", read_initramfs(&initramfs).expect_err(what));

        assert!(error.contains(expected), "{what}: {error}");
    }
}

/// Checked startup refuses the legacy bare-path initramfs, which carries no
/// verified digest, before its registration is spent; a wrong digest is
/// refused when the bytes are read.
#[test]
fn checked_startup_refuses_an_initramfs_without_its_digest() {
    let (_env, _home) = isolate();
    let admitted = admit_fixture("initramfs-digest", 1);
    let registration = registration_fixture(&admitted, "initramfs-digest", 1);
    let mut cfg = startup_config(&admitted, &registration);
    let checked = cfg.initramfs.clone().unwrap();
    let mut bare = serde_json::to_value(&cfg).unwrap();
    bare["initramfs"] = serde_json::json!(checked.path());
    let bare: mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig =
        serde_json::from_value(bare).unwrap();

    let error = format!("{:#}", prepare_startup(&bare).err().expect("refused"));

    assert!(error.contains("verified runtime digest"), "{error}");
    assert!(
        !config::vm_state_dir("initramfs-digest")
            .join("caller-registration.used")
            .exists(),
        "refused before the registration is spent"
    );
    cfg.initramfs = Some(mvm_vmm::host::hvf_supervisor::HvfInitramfs::Checked {
        path: checked.path().to_path_buf(),
        sha256: "0".repeat(64),
    });
    assert!(
        prepare_startup(&cfg).is_err(),
        "a mismatched digest is refused"
    );
}

/// No initramfs shape other than the checked `{ path, sha256 }` object reaches
/// a checked boot: each is refused at parse or at `prepare_startup`, before the
/// caller registration is spent.
#[test]
fn checked_startup_admits_only_the_checked_initramfs_shape() {
    let (_env, _home) = isolate();
    let admitted = admit_fixture("initramfs-shapes", 1);
    let registration = registration_fixture(&admitted, "initramfs-shapes", 1);
    let cfg = startup_config(&admitted, &registration);
    let checked = cfg.initramfs.clone().unwrap();
    let path = checked.path().to_path_buf();
    for (what, shape) in [
        ("bare path", serde_json::json!(path)),
        ("empty string", serde_json::json!("")),
        ("path-only object", serde_json::json!({ "path": path })),
        (
            "null digest",
            serde_json::json!({ "path": path, "sha256": null }),
        ),
        (
            "unknown extra field",
            serde_json::json!({ "path": path, "sha256": "0".repeat(64), "skip": true }),
        ),
    ] {
        let mut value = serde_json::to_value(&cfg).unwrap();
        value["initramfs"] = shape;
        if let Ok(parsed) =
            serde_json::from_value::<mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig>(value)
        {
            let error = format!("{:#}", prepare_startup(&parsed).err().expect(what));
            assert!(error.contains("verified runtime digest"), "{what}: {error}");
        }
        assert!(
            !config::vm_state_dir("initramfs-shapes")
                .join("caller-registration.used")
                .exists(),
            "{what}: refused before the registration is spent"
        );
    }
    assert!(
        prepare_startup(&cfg).unwrap().is_some(),
        "the checked shape boots"
    );
}

/// `load_boot_inputs` checks a checked initramfs whatever the startup policy,
/// with no caller registration involved. The supervisor binary's unregistered
/// branch that a standby parent takes is covered by the live HVF witness.
#[test]
fn load_boot_inputs_checks_a_checked_initramfs_without_a_registration() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = dir.path().join("Image");
    std::fs::write(&kernel, b"kernel").unwrap();
    let initramfs = private_initramfs(dir.path(), b"verified initramfs");
    let config = |initramfs: &mvm_vmm::host::hvf_supervisor::HvfInitramfs| {
        serde_json::from_value::<mvm_vmm::host::hvf_supervisor::HvfSupervisorConfig>(
            serde_json::json!({
                "console_capture":"encrypted", "vm_name":"standby-fixture",
                "kernel": kernel, "timeout_secs":0, "disks": [],
                "initramfs": initramfs,
                "console_log":"/unused/console.log", "pid_file":"/unused/hvf.pid",
                "workload_exit":"/unused/workload.exit"
            }),
        )
        .unwrap()
    };

    assert_eq!(
        load_boot_inputs(&config(&initramfs)).unwrap().as_deref(),
        Some(&b"verified initramfs"[..])
    );
    let mismatched = mvm_vmm::host::hvf_supervisor::HvfInitramfs::Checked {
        path: initramfs.path().to_path_buf(),
        sha256: "0".repeat(64),
    };
    let error = format!(
        "{:#}",
        load_boot_inputs(&config(&mismatched)).expect_err("refused")
    );
    assert!(
        error.contains("differs from its verified runtime declaration"),
        "{error}"
    );
}

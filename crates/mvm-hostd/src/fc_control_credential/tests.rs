use super::*;
use mvm_core::atomic_io::write_private_new;
use std::os::unix::fs::symlink;

fn test_pin() -> VerifyingKey {
    SigningKey::from_bytes(&[77; SEED_BYTES]).verifying_key()
}

fn private_home() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(PRIVATE_DIR_MODE))
        .tempdir()
        .unwrap()
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

#[test]
fn load_never_enrolls_or_creates_an_installation() {
    let home = private_home();
    assert!(load_at(home.path(), &test_pin()).is_err());
    assert!(std::fs::read_dir(home.path()).unwrap().next().is_none());
    let absent = home.path().join("not-provisioned");
    assert!(load_at(&absent, &test_pin()).is_err());
    assert!(enroll_at(&absent).is_err());
    assert!(!absent.exists());
}

#[test]
fn enrollment_is_private_and_the_pin_is_required() {
    let home = private_home();
    let pin = enroll_at(home.path()).unwrap();
    let path = home.path().join(FILE_NAME);
    assert_eq!(mode(&path), PRIVATE_FILE_MODE);
    assert_eq!(std::fs::metadata(&path).unwrap().nlink(), 1);
    assert_eq!(load_at(home.path(), &pin).unwrap().public_key(), pin);
    assert!(load_at(home.path(), &test_pin()).is_err());
    assert!(enroll_at(home.path()).is_err());
    assert_eq!(load_at(home.path(), &pin).unwrap().public_key(), pin);
}

#[test]
fn concurrent_enrollment_has_one_winner_without_loosening_permissions() {
    let home = private_home();
    let barrier = std::sync::Barrier::new(4);
    let results = std::thread::scope(|scope| {
        let callers: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    enroll_at(home.path())
                })
            })
            .collect();
        callers
            .into_iter()
            .map(|caller| caller.join().unwrap())
            .collect::<Vec<_>>()
    });
    let pins: Vec<_> = results.into_iter().filter_map(Result::ok).collect();
    assert_eq!(pins.len(), 1);
    assert_eq!(
        load_at(home.path(), &pins[0]).unwrap().public_key(),
        pins[0]
    );
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 1);
}

#[test]
fn insecure_directory_and_symlinked_ancestry_refuse_unchanged() {
    let base = private_home();
    let real = base.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(enroll_at(&real).is_err());
    assert!(load_at(&real, &test_pin()).is_err());
    assert_eq!(mode(&real), 0o755);
    assert!(std::fs::read_dir(&real).unwrap().next().is_none());

    let alias = base.path().join("alias");
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    let nested = real.join("home");
    std::fs::create_dir(&nested).unwrap();
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&real, &alias).unwrap();
    for path in [alias.clone(), alias.join("home")] {
        assert!(enroll_at(&path).is_err());
        assert!(load_at(&path, &test_pin()).is_err());
    }
    assert!(!real.join(FILE_NAME).exists());
    assert!(!nested.join(FILE_NAME).exists());
}

#[test]
fn unsafe_file_modes_and_hardlinks_are_not_repaired() {
    let home = private_home();
    let pin = enroll_at(home.path()).unwrap();
    let path = home.path().join(FILE_NAME);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(load_at(home.path(), &pin).is_err());
    assert!(enroll_at(home.path()).is_err());
    assert_eq!(mode(&path), 0o640);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::hard_link(&path, home.path().join("alias")).unwrap();
    assert!(load_at(home.path(), &pin).is_err());
    assert_eq!(std::fs::metadata(&path).unwrap().nlink(), 2);
}

#[test]
fn symlink_and_fifo_refuse_without_following_or_waiting() {
    let home = private_home();
    let other = tempfile::NamedTempFile::new().unwrap();
    let path = home.path().join(FILE_NAME);
    symlink(other.path(), &path).unwrap();
    assert!(load_at(home.path(), &test_pin()).is_err());
    assert!(enroll_at(home.path()).is_err());
    assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());
    assert_eq!(other.as_file().metadata().unwrap().len(), 0);

    std::fs::remove_file(&path).unwrap();
    rustix::fs::mkfifoat(rustix::fs::CWD, &path, Mode::RUSR | Mode::WUSR).unwrap();
    assert!(load_at(home.path(), &test_pin()).is_err());
    assert!(enroll_at(home.path()).is_err());
}

#[test]
fn malformed_existing_file_is_never_replaced() {
    for len in [SEED_BYTES - 1, SEED_BYTES + 1] {
        let home = private_home();
        let path = home.path().join(FILE_NAME);
        write_private_new(&path, &vec![0; len]).unwrap();
        assert!(enroll_at(home.path()).is_err());
        assert!(load_at(home.path(), &test_pin()).is_err());
        assert_eq!(std::fs::metadata(path).unwrap().len(), len as u64);
    }
}

#[test]
fn enrollment_publishes_only_in_the_verified_directory_after_a_path_swap() {
    let base = private_home();
    let home = base.path().join("control-home");
    std::fs::create_dir(&home).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(PRIVATE_DIR_MODE)).unwrap();
    let parked = base.path().join("parked-home");
    let substitute = base.path().join("substitute");
    std::fs::create_dir(&substitute).unwrap();
    let pin = enroll_at_with(&home, || {
        std::fs::rename(&home, &parked)?;
        symlink(&substitute, &home)?;
        Ok(())
    })
    .unwrap();

    assert!(parked.join(FILE_NAME).is_file());
    assert!(!substitute.join(FILE_NAME).exists());
    assert_eq!(load_at(&parked, &pin).unwrap().public_key(), pin);
    assert!(load_at(&home, &pin).is_err());
}

#[test]
fn changed_seed_cannot_use_the_enrolled_public_pin() {
    let home = private_home();
    let pin = enroll_at(home.path()).unwrap();
    let path = home.path().join(FILE_NAME);
    std::fs::write(&path, [41; SEED_BYTES]).unwrap();
    assert!(load_at(home.path(), &pin).is_err());
    assert!(enroll_at(home.path()).is_err());
}

#[test]
fn wrong_file_owner_refuses_when_run_as_root() {
    if rustix::process::geteuid().as_raw() != 0 {
        return;
    }
    let home = private_home();
    let pin = enroll_at(home.path()).unwrap();
    let path = home.path().join(FILE_NAME);
    std::os::unix::fs::chown(&path, Some(65534), None).unwrap();
    assert!(load_at(home.path(), &pin).is_err());
}

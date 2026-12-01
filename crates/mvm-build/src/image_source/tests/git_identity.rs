use super::*;
use crate::image_source::repository_fixture as fixture;

fn repo() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("a"), b"base\n").unwrap();
    fixture::commit_all(tmp.path(), "fixture");
    tmp
}

fn state(root: &Path) -> WorktreeState {
    probe_identity(root).unwrap().worktree
}

fn write(root: &Path, name: &str, body: &[u8]) {
    let path = root.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
}

/// Expected digests were computed from literal byte streams with Python's
/// `hashlib`/`struct`, independently of this encoder.
#[test]
fn hand_encoded_v3_vectors_exercise_the_encoder() {
    let seen = |mode, body: Option<&[u8]>| Observed {
        mode,
        digest: body.map_or([0; 32], |b| Sha256::digest(b).into()),
    };
    assert_eq!(
        hex::encode(fingerprint(&[0; 20], &BTreeMap::new())),
        "01ac587d6fe2531cb6154d1f9bea6bf5ec1b0a60377b7273790b14bd0a4e1472"
    );
    let observed = BTreeMap::from([
        (b"\xff".to_vec(), seen(0o100644, Some(b"\x00\xff\n"))),
        (b"l".to_vec(), seen(0o120000, Some(b"\xff\n"))),
        (b"m".to_vec(), seen(0, None)),
        (b"d".to_vec(), seen(0o040000, None)),
        (b"x".to_vec(), seen(0o100755, Some(b""))),
    ]);
    assert_eq!(
        hex::encode(fingerprint(&[0x11; 20], &observed)),
        "268c9e9960c1c2d56f85d0de7821ed976c69e4f2fb50ba1b9605011c0a538e72"
    );
}

#[test]
fn a_fresh_checkout_is_clean_at_its_head_and_any_edit_is_dirty() {
    let _env = mvm_core::util::test_env::TestEnv::new();
    let tmp = repo();
    let head = std::fs::read_to_string(tmp.path().join(".git/refs/heads/main")).unwrap();
    let identity = probe_identity(tmp.path()).unwrap();
    assert_eq!(identity.commit.as_str(), head.trim());
    assert_eq!(identity.worktree, WorktreeState::Clean);
    write(tmp.path(), "a", b"edit\n");
    let first = state(tmp.path());
    assert!(first.is_dirty());
    assert_eq!(first, state(tmp.path()), "the fingerprint is deterministic");
    write(tmp.path(), "a", b"other\n");
    assert_ne!(first, state(tmp.path()));
    write(tmp.path(), "a", b"base\n");
    assert_eq!(state(tmp.path()), WorktreeState::Clean);
    std::fs::remove_file(tmp.path().join("a")).unwrap();
    assert!(state(tmp.path()).is_dirty(), "a deleted tracked file");
}

#[test]
fn an_executable_head_entry_is_clean_only_with_the_exec_bit() {
    let _env = mvm_core::util::test_env::TestEnv::new();
    let tmp = repo();
    let root = tmp.path();
    let blob = fixture::object(root, "blob", b"base\n");
    let tree = fixture::object(root, "tree", &[b"100755 a\0".as_slice(), &blob].concat());
    fixture::commit_tree(root, tree, "executable");
    // Staging copies the mode it reads. Windows has no exec bit and reports
    // 100644, so there a checkout with a tracked executable is never clean.
    assert!(state(root).is_dirty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.join("a"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(state(root), WorktreeState::Clean);
    }
}

#[test]
fn the_index_plays_no_part() {
    let _env = mvm_core::util::test_env::TestEnv::new();
    let tmp = repo();
    // Staged-only changes, a stale stat cache or a corrupt index: the build
    // reads the working tree, which still equals HEAD.
    write(tmp.path(), ".git/index", b"not an index");
    assert_eq!(state(tmp.path()), WorktreeState::Clean);
    std::fs::remove_file(tmp.path().join(".git/index")).unwrap();
    assert_eq!(state(tmp.path()), WorktreeState::Clean);
}

#[test]
fn untracked_files_count_exactly_when_staging_copies_them() {
    let mut env = mvm_core::util::test_env::TestEnv::new();
    let tmp = repo();
    let root = tmp.path();
    // Git ignore rules play no part: ignored files are still staged.
    write(root, ".git/info/exclude", b"scratch\n");
    write(root, "scratch", b"ignored but staged\n");
    assert!(state(root).is_dirty());
    std::fs::remove_file(root.join("scratch")).unwrap();
    for pruned in [
        "target/obj",
        "nested/node_modules/x",
        ".trail/cache/graph",
        "result-x",
    ] {
        write(root, pruned, b"never staged\n");
    }
    env.set("MVM_HOME", root.join(".mvm-home"));
    write(
        root,
        ".mvm-home/vms/disk",
        b"the active home is never staged",
    );
    assert_eq!(state(root), WorktreeState::Clean);
    write(root, "nested/new", b"staged\n");
    assert!(state(root).is_dirty());
}

#[test]
fn tracked_files_under_pruned_names_are_still_compared() {
    let _env = mvm_core::util::test_env::TestEnv::new();
    let tmp = tempfile::tempdir().unwrap();
    write(tmp.path(), ".cargo/config.toml", b"[build]\n");
    write(tmp.path(), "a", b"base\n");
    fixture::commit_all(tmp.path(), "fixture");
    assert_eq!(state(tmp.path()), WorktreeState::Clean);
    write(tmp.path(), ".cargo/config.toml", b"[build]\njobs = 1\n");
    assert!(state(tmp.path()).is_dirty());
    std::fs::remove_dir_all(tmp.path().join(".cargo")).unwrap();
    assert!(state(tmp.path()).is_dirty());
}

#[test]
fn a_case_only_rename_or_a_directory_in_place_of_a_file_is_dirty() {
    let _env = mvm_core::util::test_env::TestEnv::new();
    let tmp = repo();
    std::fs::rename(tmp.path().join("a"), tmp.path().join("A")).unwrap();
    assert!(state(tmp.path()).is_dirty());
    std::fs::remove_file(tmp.path().join("A")).unwrap();
    write(tmp.path(), "a/inner", b"one\n");
    let first = state(tmp.path());
    assert!(first.is_dirty());
    write(tmp.path(), "a/inner", b"two\n");
    assert_ne!(first, state(tmp.path()), "the obstruction's content counts");
}

#[cfg(unix)]
#[test]
fn raw_paths_modes_symlinks_and_deletions_are_observed() {
    let _env = mvm_core::util::test_env::TestEnv::new();
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let tmp = repo();
    let mut raw = tmp.path().join(OsStr::from_bytes(b"x\xff\n"));
    if let Err(error) = std::fs::write(&raw, [0, 255, 10]) {
        assert_eq!(error.raw_os_error(), Some(libc::EILSEQ), "{error}");
        eprintln!("raw-byte filenames unavailable on this filesystem: {error}");
        raw = tmp.path().join("x-valid-utf8\n");
        std::fs::write(&raw, [0, 255, 10]).unwrap();
    }
    let first = state(tmp.path());
    std::fs::set_permissions(&raw, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_ne!(first, state(tmp.path()));
    std::fs::remove_file(&raw).unwrap();
    if let Err(error) = std::os::unix::fs::symlink(OsStr::from_bytes(b"target\xff"), &raw) {
        assert_eq!(error.raw_os_error(), Some(libc::EILSEQ), "{error}");
        std::os::unix::fs::symlink("a", &raw).unwrap();
    }
    let link = state(tmp.path());
    std::fs::remove_file(tmp.path().join("a")).unwrap();
    assert_ne!(link, state(tmp.path()));
}

#[cfg(unix)]
#[test]
fn a_committed_link_is_clean_only_as_the_same_link() {
    let _env = mvm_core::util::test_env::TestEnv::new();
    let tmp = repo();
    std::os::unix::fs::symlink("a", tmp.path().join("link")).unwrap();
    fixture::commit_all(tmp.path(), "link");
    assert_eq!(state(tmp.path()), WorktreeState::Clean);
    // A `core.symlinks=false` placeholder is a regular file.
    std::fs::remove_file(tmp.path().join("link")).unwrap();
    write(tmp.path(), "link", b"a");
    assert!(state(tmp.path()).is_dirty());
    std::fs::remove_file(tmp.path().join("link")).unwrap();
    std::os::unix::fs::symlink("elsewhere", tmp.path().join("link")).unwrap();
    assert!(state(tmp.path()).is_dirty());
}

#[test]
fn linked_worktree_uses_its_own_head() {
    let _env = mvm_core::util::test_env::TestEnv::new();
    let tmp = repo();
    let first = probe_identity(tmp.path()).unwrap().commit;
    write(tmp.path(), "a", b"second\n");
    fixture::commit_all(tmp.path(), "second");
    let linked = tempfile::tempdir().unwrap();
    let admin = tmp.path().join(".git/worktrees/witness");
    write(&admin, "HEAD", format!("{}\n", first.as_str()).as_bytes());
    write(&admin, "commondir", b"../..\n");
    write(
        linked.path(),
        ".git",
        format!("gitdir: {}\n", admin.display()).as_bytes(),
    );
    write(linked.path(), "a", b"base\n");
    let identity = probe_identity(linked.path()).unwrap();
    assert_eq!(
        (identity.commit, identity.worktree),
        (first, WorktreeState::Clean)
    );
    write(linked.path(), "a", b"linked edit\n");
    assert!(state(linked.path()).is_dirty());
    assert_eq!(state(tmp.path()), WorktreeState::Clean);
    assert_eq!(
        Path::new(&toplevel(linked.path()).unwrap()),
        linked.path().canonicalize().unwrap()
    );
}

#[test]
fn submodules_and_unsafe_tree_paths_are_refused() {
    let _env = mvm_core::util::test_env::TestEnv::new();
    let tmp = repo();
    let root = tmp.path();
    let blob = fixture::object(root, "blob", b"base\n");
    let head = probe_identity(root).unwrap().commit;
    let commit = hex::decode(head.as_str()).unwrap();
    let gitlink = fixture::object(root, "tree", &[b"160000 s\0".as_slice(), &commit].concat());
    fixture::commit_tree(root, gitlink, "gitlink");
    assert!(probe_identity(root).unwrap_err().contains("submodule s"));
    for name in [b"..".as_slice(), b".GIT", b"."] {
        let tree = fixture::object(root, "tree", &[b"100644 ", name, b"\0", &blob].concat());
        fixture::commit_tree(root, tree, "unsafe");
        assert!(probe_identity(root).unwrap_err().contains("unsafe"));
    }
    #[cfg(windows)]
    {
        let tree = fixture::object(root, "tree", &[b"100644 c:d\0".as_slice(), &blob].concat());
        fixture::commit_tree(root, tree, "unsafe");
        assert!(probe_identity(root).unwrap_err().contains("unsafe"));
    }
}

#[test]
fn unsafe_paths_are_refused() {
    for name in [
        b"../outside".as_slice(),
        b"/absolute",
        b"a/.git/config",
        b"a/.Git",
        b"a\0b",
    ] {
        assert!(validate_path(name).is_err());
    }
    #[cfg(windows)]
    for name in [b"C:/drive".as_slice(), b"\\rooted", b"a\\b"] {
        assert!(validate_path(name).is_err());
    }
}

#[test]
fn observation_ignores_git_environment_and_config() {
    let mut env = mvm_core::util::test_env::TestEnv::new();
    let tmp = repo();
    let other = repo();
    write(tmp.path(), "u", b"dirty\n");
    let expected = probe_identity(tmp.path()).unwrap();
    env.set("PATH", "");
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_CONFIG_GLOBAL",
    ] {
        env.set(key, other.path());
    }
    write(
        tmp.path(),
        ".git/config",
        b"[core]\nworktree = /elsewhere\nautocrlf = garbage\n[include]\npath = /missing\n",
    );
    write(tmp.path(), ".git/info/attributes", b"* filter=trap ident\n");
    assert_eq!(expected, probe_identity(tmp.path()).unwrap());
}

#[cfg(unix)]
#[test]
fn every_staged_file_is_covered_by_the_identity() {
    fn staged_files(dir: &Path, relative: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir.join(relative)).unwrap() {
            let path = relative.join(entry.unwrap().file_name());
            if std::fs::symlink_metadata(dir.join(&path)).unwrap().is_dir() {
                staged_files(dir, &path, out);
            } else {
                out.push(path);
            }
        }
    }
    let mut env = mvm_core::util::test_env::TestEnv::new();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(root, "a", b"$Id$\n");
    write(root, ".gitignore", b"gitignored\nnested-ignored/\nlink\n");
    fixture::commit_all(root, "fixture");
    write(root, ".git/info/exclude", b"info-only\n");
    write(root, ".git/info/attributes", b"a ident\n");
    env.set("MVM_HOME", root.join(".mvm-home"));
    write(root, ".mvm-home/vms/disk", b"not staged");
    assert_eq!(state(root), WorktreeState::Clean);
    for file in [
        "gitignored",
        "info-only",
        "nested-ignored/deep/file",
        "target-x.nix",
    ] {
        write(root, file, file.as_bytes());
    }
    std::os::unix::fs::symlink("a", root.join("link")).unwrap();
    write(root, "a", b"$Id: hidden edit $\n");
    let staging = tempfile::tempdir().unwrap();
    crate::source_copy::copy_dir_filtered(root, staging.path()).unwrap();
    let mut staged = Vec::new();
    staged_files(staging.path(), Path::new(""), &mut staged);
    staged.sort();
    assert_eq!(
        staged,
        [
            ".gitignore",
            "a",
            "gitignored",
            "info-only",
            "link",
            "nested-ignored/deep/file",
            "target-x.nix",
        ]
        .map(PathBuf::from)
    );
    let baseline = probe_identity(root).unwrap();
    assert!(baseline.worktree.is_dirty());
    let mut uncovered = Vec::new();
    for relative in &staged {
        let path = root.join(relative);
        let link = std::fs::read_link(&path).ok();
        let before = std::fs::read(&path).ok();
        std::fs::remove_file(&path).unwrap();
        match &link {
            Some(_) => std::os::unix::fs::symlink("elsewhere", &path).unwrap(),
            None => std::fs::write(&path, b"edited").unwrap(),
        }
        if probe_identity(root).unwrap() == baseline {
            uncovered.push(relative.clone());
        }
        std::fs::remove_file(&path).unwrap();
        match (link, before) {
            (Some(target), _) => std::os::unix::fs::symlink(target, &path).unwrap(),
            (None, Some(bytes)) => std::fs::write(&path, bytes).unwrap(),
            (None, None) => unreachable!(),
        }
        // Staging copies the exec bit too.
        if std::fs::read_link(&path).is_err() {
            use std::os::unix::fs::PermissionsExt;
            let mode = |bits| std::fs::Permissions::from_mode(bits);
            std::fs::set_permissions(&path, mode(0o755)).unwrap();
            if probe_identity(root).unwrap() == baseline {
                uncovered.push(relative.join("(exec bit)"));
            }
            std::fs::set_permissions(&path, mode(0o644)).unwrap();
        }
    }
    assert!(
        uncovered.is_empty(),
        "staged but outside the identity: {uncovered:?}"
    );
    write(root, "sub/.GIT", b"staged");
    assert!(
        probe_identity(root).is_err(),
        "a staged .GIT name was skipped"
    );
}

/// A file is hashed only while it is the regular file of the length opened; a
/// swapped-in link or FIFO refuses instead of blocking.
#[cfg(unix)]
#[test]
fn a_file_that_changes_while_observed_or_becomes_a_fifo_refuses() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("u");
    let rewrite = |bytes: &'static [u8]| {
        let path = path.clone();
        move |_| {
            std::fs::write(path, bytes).map_err(message)?;
            Ok(None)
        }
    };
    for replacement in [b"first and more".as_slice(), b"one"] {
        std::fs::write(&path, b"first").unwrap();
        let error = hash_file(&path, rewrite(replacement)).unwrap_err();
        assert!(error.contains("changed while"), "{error}");
    }
    std::fs::remove_file(&path).unwrap();
    std::fs::write(tmp.path().join("other"), b"other").unwrap();
    std::os::unix::fs::symlink("other", &path).unwrap();
    assert!(
        hash_file(&path, |_| Ok(None))
            .unwrap_err()
            .contains("changed while")
    );
    std::fs::remove_file(&path).unwrap();
    let fifo = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: `fifo` is a valid NUL-terminated path for the call's duration.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert!(
        hash_file(&path, |_| Ok(None))
            .unwrap_err()
            .contains("changed while")
    );
}

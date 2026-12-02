use super::*;
use std::io::Write;

const CORPUS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/git-corpus");

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::write(&target, std::fs::read(entry.path()).unwrap()).unwrap();
        }
    }
}

/// A checkout root whose `.git` is a copy of the named corpus repository.
fn corpus_repo(case: &str) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    copy_tree(
        &Path::new(CORPUS).join(format!("{case}.git")),
        &root.path().join(".git"),
    );
    root
}

fn expected() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../tests/fixtures/git-corpus.json")).unwrap()
}

fn id(hex_id: &str) -> Id {
    parse_id(hex_id).unwrap()
}

#[test]
fn the_corpus_reads_exactly_as_git_recorded_it() {
    let data = expected();
    let cases = data["cases"].as_object().unwrap();
    assert_eq!(cases.len(), 8);
    for (case, want) in cases {
        let root = corpus_repo(want["from"].as_str().unwrap_or(case));
        if let Some(head) = want["HEAD"].as_str() {
            std::fs::write(root.path().join(".git/HEAD"), head).unwrap();
        }
        let repo = Repository::open(root.path());
        if let Some(refused) = want["refused"].as_str() {
            assert!(repo.err().unwrap().contains(refused), "{case}");
            continue;
        }
        let repo = repo.unwrap();
        let head = repo.head().unwrap();
        assert_eq!(hex::encode(head), want["head"].as_str().unwrap(), "{case}");
        let entries = repo.entries(repo.commit_tree(head).unwrap()).unwrap();
        let recorded = want["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                let mode = u32::try_from(e[1].as_u64().unwrap()).unwrap();
                (
                    hex::decode(e[0].as_str().unwrap()).unwrap(),
                    (mode, id(e[2].as_str().unwrap())),
                )
            })
            .collect::<BTreeMap<_, _>>();
        assert_eq!(entries, recorded, "{case}");
        for (mode, blob) in entries.values() {
            if *mode != 0o160000 {
                assert_eq!(repo.read(*blob).unwrap().0, Kind::Blob, "{case}");
            }
        }
    }
}

#[test]
fn a_linked_worktree_reads_its_own_head_and_the_shared_objects() {
    let main = corpus_repo("packed");
    let admin = main.path().join(".git/worktrees/side");
    std::fs::create_dir_all(&admin).unwrap();
    std::fs::write(admin.join("commondir"), "../..\n").unwrap();
    let detached = expected()["cases"]["detached"]["head"]
        .as_str()
        .unwrap()
        .to_owned();
    std::fs::write(admin.join("HEAD"), format!("{detached}\n")).unwrap();
    let side = main.path().join("side");
    std::fs::create_dir(&side).unwrap();
    std::fs::write(side.join(".git"), "gitdir: ../.git/worktrees/side\n").unwrap();
    assert_eq!(
        hex::encode(Repository::open(&side).unwrap().head().unwrap()),
        detached
    );
}

#[test]
fn a_corrupt_pack_entry_refuses() {
    let root = corpus_repo("packed");
    let repo = Repository::open(root.path()).unwrap();
    let head = repo.head().unwrap();
    let offset = repo.find(&head).unwrap().unwrap().1;
    let pack = repo.packs[0].path.clone();
    let mut bytes = std::fs::read(&pack).unwrap();
    for at in [offset as usize + 4, offset as usize + 12] {
        bytes[at] ^= 0x55;
        std::fs::write(&pack, &bytes).unwrap();
        assert!(Repository::open(root.path()).unwrap().head().is_err());
    }
}

#[test]
fn a_truncated_pack_refuses() {
    let root = corpus_repo("packed");
    let pack = Repository::open(root.path()).unwrap().packs[0].path.clone();
    let bytes = std::fs::read(&pack).unwrap();
    std::fs::write(&pack, &bytes[..bytes.len() / 2]).unwrap();
    assert!(
        Repository::open(root.path())
            .err()
            .unwrap()
            .contains("corrupt pack index")
    );
}

#[test]
fn a_corrupt_pack_index_refuses() {
    let root = corpus_repo("packed");
    let index = Repository::open(root.path()).unwrap().packs[0]
        .path
        .with_extension("idx");
    let mut bytes = std::fs::read(&index).unwrap();
    bytes[8 + 1024 + 3] ^= 1;
    std::fs::write(&index, bytes).unwrap();
    assert!(Repository::open(root.path()).is_err());
}

fn loose(root: &Path, id: &Id, raw: &[u8]) {
    let hex_id = hex::encode(id);
    let path = root
        .join(".git/objects")
        .join(&hex_id[..2])
        .join(&hex_id[2..]);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
    encoder.write_all(raw).unwrap();
    std::fs::write(path, encoder.finish().unwrap()).unwrap();
}

/// Store `body` as a loose object under its real ID, so only parsing can refuse it.
fn loose_object(root: &Path, kind: &str, body: &[u8]) -> Id {
    let mut raw = format!("{kind} {}\0", body.len()).into_bytes();
    raw.extend(body);
    let id: Id = Sha1::digest(&raw).into();
    loose(root, &id, &raw);
    id
}

fn empty_repo() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join(".git/objects")).unwrap();
    root
}

#[test]
fn a_loose_object_that_fails_its_sha1_refuses() {
    let root = empty_repo();
    let claimed = [7; 20];
    loose(root.path(), &claimed, b"blob 5\0hello");
    let error = Repository::open(root.path())
        .unwrap()
        .read(claimed)
        .unwrap_err();
    assert!(error.contains("fails its SHA-1 check"), "{error}");
}

#[test]
fn oversized_and_corrupt_loose_objects_refuse_before_allocating() {
    let root = empty_repo();
    let repo = Repository::open(root.path()).unwrap();
    loose(root.path(), &[1; 20], b"blob 999999999999\0tiny");
    assert!(
        repo.read([1; 20])
            .unwrap_err()
            .contains("over the size limit")
    );
    loose(root.path(), &[2; 20], b"blob 9\0short");
    assert!(repo.read([2; 20]).unwrap_err().contains("wrong length"));
    loose(root.path(), &[3; 20], b"weird 1\0x");
    assert!(repo.read([3; 20]).unwrap_err().contains("malformed"));
    let path = root.path().join(".git/objects/04").join("04".repeat(19));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"\x78\x9cnot zlib at all").unwrap();
    assert!(repo.read([4; 20]).is_err());
}

enum Spec {
    Blob(&'static [u8]),
    /// A delta against the entry this many entries earlier.
    Ofs(usize, Vec<u8>),
    Ref(Id, Vec<u8>),
}

/// Write one pack and its v2 index. `ids` names each entry in the index.
fn write_pack(root: &Path, specs: &[Spec], ids: &[Id]) {
    let mut pack = b"PACK\0\0\0\x02".to_vec();
    pack.extend(u32::try_from(specs.len()).unwrap().to_be_bytes());
    let mut offsets = Vec::new();
    for spec in specs {
        let offset = pack.len() as u64;
        let (kind, payload) = match spec {
            Spec::Blob(body) => (3u8, body.to_vec()),
            Spec::Ofs(_, delta) => (6, delta.clone()),
            Spec::Ref(_, delta) => (7, delta.clone()),
        };
        let mut size = payload.len();
        let mut byte = (kind << 4) | (size & 15) as u8;
        size >>= 4;
        while size > 0 {
            pack.push(byte | 0x80);
            byte = (size & 0x7f) as u8;
            size >>= 7;
        }
        pack.push(byte);
        match spec {
            Spec::Ofs(back, _) => {
                let mut distance = offset - offsets[offsets.len() - back];
                let mut encoded = vec![(distance & 0x7f) as u8];
                distance >>= 7;
                while distance > 0 {
                    distance -= 1;
                    encoded.push(0x80 | (distance & 0x7f) as u8);
                    distance >>= 7;
                }
                pack.extend(encoded.iter().rev());
            }
            Spec::Ref(base, _) => pack.extend(base),
            Spec::Blob(_) => {}
        }
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
        encoder.write_all(&payload).unwrap();
        pack.extend(encoder.finish().unwrap());
        offsets.push(offset);
    }
    let pack_sum = Sha1::digest(&pack);
    pack.extend(pack_sum);
    let mut sorted = ids.iter().zip(&offsets).collect::<Vec<_>>();
    sorted.sort();
    let mut index = vec![0xff, b't', b'O', b'c', 0, 0, 0, 2];
    for first in 0..=255u8 {
        let count = sorted.iter().filter(|(id, _)| id[0] <= first).count();
        index.extend(u32::try_from(count).unwrap().to_be_bytes());
    }
    for (id, _) in &sorted {
        index.extend(*id);
    }
    index.extend(vec![0; 4 * sorted.len()]);
    for (_, offset) in &sorted {
        index.extend(u32::try_from(**offset).unwrap().to_be_bytes());
    }
    index.extend(pack_sum);
    let index_sum = Sha1::digest(&index);
    index.extend(index_sum);
    let dir = root.join(".git/objects/pack");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("pack-test.pack"), pack).unwrap();
    std::fs::write(dir.join("pack-test.idx"), index).unwrap();
}

fn blob_id(body: &[u8]) -> Id {
    let mut hash = Sha1::new();
    hash.update(format!("blob {}\0", body.len()));
    hash.update(body);
    hash.finalize().into()
}

/// A delta that copies all of a one-byte base.
fn copy_one() -> Vec<u8> {
    vec![1, 1, 0x91, 0, 1]
}

#[test]
fn synthetic_deltas_resolve_and_are_verified() {
    let root = empty_repo();
    let base = blob_id(b"x");
    // ofs: "x" -> "xy"; ref: "x" -> "x".
    let ofs = vec![1, 2, 0x91, 0, 1, 1, b'y'];
    write_pack(
        root.path(),
        &[
            Spec::Blob(b"x"),
            Spec::Ofs(1, ofs),
            Spec::Ref(base, copy_one()),
        ],
        &[base, blob_id(b"xy"), [9; 20]],
    );
    let repo = Repository::open(root.path()).unwrap();
    assert_eq!(
        repo.read(blob_id(b"xy")).unwrap(),
        (Kind::Blob, b"xy".to_vec())
    );
    // The REF entry yields "x" but is indexed under another ID.
    assert!(repo.read([9; 20]).unwrap_err().contains("SHA-1"));
}

#[test]
fn malformed_deltas_refuse() {
    for delta in [
        vec![2, 1, 1, b'z'],    // wrong base length
        vec![1, 3, 0x91, 0, 1], // result shorter than declared
        vec![1, 1, 0x91, 0, 2], // copy past the base
        vec![1, 1, 0],          // reserved instruction
        vec![1, 1, 5, b'a'],    // truncated insert
        vec![
            1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
        ], // oversized
    ] {
        assert!(apply_delta(b"x", &delta).is_err(), "{delta:?}");
    }
}

#[test]
fn a_ref_delta_loop_refuses() {
    let root = empty_repo();
    let (a, b) = ([0xa0; 20], [0xb0; 20]);
    write_pack(
        root.path(),
        &[Spec::Ref(b, copy_one()), Spec::Ref(a, copy_one())],
        &[a, b],
    );
    let error = Repository::open(root.path()).unwrap().read(a).unwrap_err();
    assert!(error.contains("too long"), "{error}");
}

#[test]
fn an_over_long_ofs_chain_refuses_and_the_longest_allowed_resolves() {
    for (deltas, resolves) in [(MAX_DELTA_CHAIN, true), (MAX_DELTA_CHAIN + 1, false)] {
        let root = empty_repo();
        let mut specs = vec![Spec::Blob(b"x")];
        specs.extend((0..deltas).map(|_| Spec::Ofs(1, copy_one())));
        let mut ids = (0..=deltas)
            .map(|i| {
                let mut id = [0xee; 20];
                id[16..].copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
                id
            })
            .collect::<Vec<_>>();
        ids[deltas] = blob_id(b"x");
        ids[0] = [0x11; 20];
        write_pack(root.path(), &specs, &ids);
        let result = Repository::open(root.path()).unwrap().read(blob_id(b"x"));
        assert_eq!(result.is_ok(), resolves, "{deltas}: {result:?}");
    }
}

fn with_head(head: &str) -> tempfile::TempDir {
    let root = corpus_repo("packed");
    std::fs::write(root.path().join(".git/HEAD"), head).unwrap();
    root
}

#[test]
fn reference_cycles_bad_names_and_other_object_formats_refuse() {
    let root = with_head("ref: refs/heads/a\n");
    let heads = root.path().join(".git/refs/heads");
    std::fs::create_dir_all(&heads).unwrap();
    std::fs::write(heads.join("a"), "ref: refs/heads/b\n").unwrap();
    std::fs::write(heads.join("b"), "ref: refs/heads/a\n").unwrap();
    let repo = Repository::open(root.path()).unwrap();
    assert!(repo.head().unwrap_err().contains("cyclic"));
    let missing = "ab".repeat(20);
    for (head, refusal) in [
        ("ref: refs/../../outside\n".to_owned(), "reference name"),
        ("ref: HEAD\n".to_owned(), "reference name"),
        ("ref: refs/heads/absent\n".to_owned(), "does not exist"),
        (format!("{}\n", "ab".repeat(32)), "only SHA-1"),
        (format!("{missing}\n"), missing.as_str()),
    ] {
        let root = with_head(&head);
        let error = Repository::open(root.path()).unwrap().head().unwrap_err();
        assert!(error.contains(refusal), "{head}: {error}");
    }
    // HEAD naming a tree, not a commit.
    let repo = Repository::open(root.path()).unwrap();
    let tree = repo.commit_tree(id(expected()["cases"]["packed"]["head"].as_str().unwrap()));
    let root = with_head(&format!("{}\n", hex::encode(tree.unwrap())));
    assert!(
        Repository::open(root.path())
            .unwrap()
            .head()
            .unwrap_err()
            .contains("not a commit")
    );
}

#[test]
fn unsupported_repository_features_refuse() {
    for (path, body) in [
        ("objects/info/alternates", "/elsewhere/objects\n"),
        ("reftable/tables.list", ""),
        ("refs/replace/0000000000000000000000000000000000000000", ""),
    ] {
        let root = corpus_repo("packed");
        let path = root.path().join(".git").join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
        assert!(
            Repository::open(root.path())
                .err()
                .unwrap()
                .contains("unsupported")
        );
    }
    let root = corpus_repo("packed");
    let sha256_index = format!("objects/pack/pack-{}.idx", "ab".repeat(32));
    std::fs::write(root.path().join(".git").join(sha256_index), b"").unwrap();
    assert!(
        Repository::open(root.path())
            .err()
            .unwrap()
            .contains("only SHA-1")
    );
    let root = corpus_repo("packed");
    let packed_refs = root.path().join(".git/packed-refs");
    let mut refs = std::fs::read_to_string(&packed_refs).unwrap();
    refs.push_str(&format!(
        "{} refs/replace/{}\n",
        "1".repeat(40),
        "2".repeat(40)
    ));
    std::fs::write(packed_refs, refs).unwrap();
    assert!(
        Repository::open(root.path())
            .err()
            .unwrap()
            .contains("replace")
    );
}

#[test]
fn malformed_trees_refuse() {
    let blob = blob_id(b"");
    for body in [
        [b"100664 odd\0".as_slice(), &blob].concat(),
        [b"100644 a/b\0".as_slice(), &blob].concat(),
        [b"100644 \0".as_slice(), &blob].concat(),
        b"100644 short\0abc".to_vec(),
        [
            b"100644 twice\0".as_slice(),
            &blob,
            b"100644 twice\0",
            &blob,
        ]
        .concat(),
        // No space before the NUL, a space later on.
        [b"40000\0".as_slice(), &[b' '; 20]].concat(),
        [b"+40000 d\0".as_slice(), &blob].concat(),
        [b"040000 d\0".as_slice(), &blob].concat(),
        [b"40000 d\0".as_slice(), &blob, b"40000 d\0", &[1; 20]].concat(),
        [b"40000 d\0".as_slice(), &blob, b"100644 d\0", &blob].concat(),
    ] {
        let root = empty_repo();
        let tree = loose_object(root.path(), "tree", &body);
        assert!(
            Repository::open(root.path())
                .unwrap()
                .entries(tree)
                .is_err()
        );
    }
}

#[cfg(unix)]
#[test]
fn a_symlinked_dot_git_refuses() {
    let real = corpus_repo("packed");
    let root = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(real.path().join(".git"), root.path().join(".git")).unwrap();
    assert!(
        Repository::open(root.path())
            .err()
            .unwrap()
            .contains("not a link")
    );
}

#[test]
fn deep_or_long_tree_paths_refuse() {
    let root = empty_repo();
    let blob = loose_object(root.path(), "blob", b"");
    let name = vec![b'n'; 200];
    let mut tree = loose_object(
        root.path(),
        "tree",
        &[b"100644 f\0".as_slice(), &blob].concat(),
    );
    // 21 levels of 200-byte names: a path over 4096 bytes.
    for _ in 0..21 {
        tree = loose_object(
            root.path(),
            "tree",
            &[b"40000 ".as_slice(), &name, b"\0", &tree].concat(),
        );
    }
    let error = Repository::open(root.path())
        .unwrap()
        .entries(tree)
        .unwrap_err();
    assert!(error.contains("too long or too deep"), "{error}");
}

/// Read everything a repository offers, as the identity does.
fn exercise(root: &Path) {
    let Ok(repo) = Repository::open(root) else {
        return;
    };
    let Ok(head) = repo.head() else { return };
    let Ok(tree) = repo.commit_tree(head) else {
        return;
    };
    if let Ok(entries) = repo.entries(tree) {
        for (_, id) in entries.values() {
            let _ = repo.read(*id);
        }
    }
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// Deterministic mutation: corrupt, truncate and re-hash repository data and
/// objects; every outcome must be a refusal or a value, never a panic.
#[test]
fn mutated_repositories_and_objects_refuse_without_panicking() {
    let survives = |what: &str, run: &dyn Fn()| {
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).is_ok(),
            "{what} panicked"
        );
    };
    for case in ["loose", "packed", "ref-delta", "shallow", "submodule"] {
        let root = corpus_repo(case);
        let mut all = Vec::new();
        files(&root.path().join(".git"), &mut all);
        for file in all {
            let original = std::fs::read(&file).unwrap();
            let len = original.len();
            let mut variants = Vec::new();
            for step in 0..24 {
                let at = step * len / 24;
                if at < len {
                    let mut bytes = original.clone();
                    bytes[at] ^= 0xff;
                    variants.push(bytes);
                }
            }
            for keep in [0, len / 2, len.saturating_sub(1)] {
                variants.push(original[..keep].to_vec());
            }
            for bytes in variants {
                std::fs::write(&file, &bytes).unwrap();
                survives(&format!("{}", file.display()), &|| exercise(root.path()));
            }
            std::fs::write(&file, &original).unwrap();
        }
    }
    // Re-hashed objects reach the parsers past the SHA-1 check.
    let corpus = corpus_repo("packed");
    let repo = Repository::open(corpus.path()).unwrap();
    let head = repo.head().unwrap();
    let tree = repo.commit_tree(head).unwrap();
    let tag = std::fs::read_to_string(corpus.path().join(".git/packed-refs"))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_suffix(" refs/tags/v1").map(parse_id))
        .unwrap()
        .unwrap();
    let target = empty_repo();
    let mut seed = 0x9e37_79b9_u32;
    for (kind, id) in [("commit", head), ("tree", tree), ("tag", tag)] {
        let body = repo.read(id).unwrap().1;
        for at in 0..body.len() {
            for value in [0u8, b' ', b'/', b'0', 0xff] {
                let mut mutated = body.clone();
                mutated[at] = value;
                for bytes in [&mutated[..], &body[..at]] {
                    let id = loose_object(target.path(), kind, bytes);
                    let target = Repository::open(target.path()).unwrap();
                    survives(kind, &|| {
                        let _ = target.entries(id);
                        let _ = target.commit_tree(id);
                        let _ = target.peel(id);
                    });
                }
            }
        }
    }
    for _ in 0..4000 {
        let mut delta = Vec::new();
        for _ in 0..(seed % 24) {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            delta.push((seed >> 16) as u8);
        }
        survives("delta", &|| {
            let _ = apply_delta(b"base bytes", &delta);
        });
    }
}

#[cfg(unix)]
#[test]
fn links_and_fifos_inside_the_repository_refuse() {
    let probe = |relative: &str| {
        let root = corpus_repo("packed");
        let git = root.path().join(".git");
        let target = git.join(relative);
        let outside = root.path().join("outside");
        std::fs::rename(&target, &outside).unwrap();
        std::os::unix::fs::symlink(&outside, &target).unwrap();
        let result = Repository::open(root.path()).and_then(|repo| repo.head());
        assert!(result.is_err(), "{relative} followed a link");
    };
    let root = corpus_repo("packed");
    let pack = Repository::open(root.path()).unwrap().packs[0].path.clone();
    let pack_name = pack.file_name().unwrap().to_str().unwrap().to_owned();
    probe("HEAD");
    probe("packed-refs");
    probe(&format!("objects/pack/{pack_name}"));
    probe(&format!(
        "objects/pack/{}",
        pack_name.replace(".pack", ".idx")
    ));
    let loose = corpus_repo("loose");
    let head = std::fs::read_to_string(loose.path().join(".git/refs/heads/main")).unwrap();
    let object = loose
        .path()
        .join(".git/objects")
        .join(&head[..2])
        .join(head[2..].trim());
    let outside = loose.path().join("outside");
    std::fs::rename(&object, &outside).unwrap();
    std::os::unix::fs::symlink(&outside, &object).unwrap();
    assert!(Repository::open(loose.path()).unwrap().head().is_err());
    // A FIFO in place of HEAD refuses instead of blocking.
    let fifo_root = corpus_repo("packed");
    let fifo = fifo_root.path().join(".git/HEAD");
    std::fs::remove_file(&fifo).unwrap();
    let path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: `path` is a valid NUL-terminated path for the call's duration.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let (send, receive) = std::sync::mpsc::channel();
    let dir = fifo_root.path().to_path_buf();
    std::thread::spawn(move || {
        let _ = send.send(Repository::open(&dir).and_then(|repo| repo.head()).is_err());
    });
    assert_eq!(
        receive.recv_timeout(std::time::Duration::from_secs(30)),
        Ok(true)
    );
}

/// One block of the SHA-1 chosen-prefix collision from "SHA-1 is a Shambles"
/// (Leurent and Peyrin, 2020), copied from the sha1-checked crate's tests. A
/// Git object header in front of it would break the attack's alignment, so it
/// cannot be stored as an object; the detector is checked directly.
#[test]
fn a_sha1_collision_attack_refuses() {
    let attack = std::fs::read(Path::new(CORPUS).join("sha-mbles-1.bin")).unwrap();
    let error = checked_sha1(Sha1::new_with_prefix(&attack)).unwrap_err();
    assert!(error.contains("collision"), "{error}");
    assert_eq!(
        hex::encode(checked_sha1(Sha1::new_with_prefix(b"hello world")).unwrap()),
        "2aae6c35c94fcfb415dbe95f408b9ce91ee846ed"
    );
}

#[test]
fn a_delta_chain_that_does_too_much_work_refuses() {
    const SIZE: usize = 2 << 20;
    let base: &'static [u8] = Box::leak(vec![0u8; SIZE].into_boxed_slice());
    // Copy the whole 2 MiB base, 64 KiB per instruction.
    let mut copy = vec![0x80, 0x80, 0x80, 0x01, 0x80, 0x80, 0x80, 0x01];
    for chunk in 0..(SIZE >> 16) as u8 {
        copy.extend([0x80 | 0x04, chunk]);
    }
    // 2,049 links of 2 MiB is over the 4 GiB bound, under the chain bound.
    let links = 2049;
    let mut specs = vec![Spec::Blob(base)];
    specs.extend((0..links).map(|_| Spec::Ofs(1, copy.clone())));
    let ids = (0..=links)
        .map(|i| {
            let mut id = [0xdd; 20];
            id[16..].copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
            id
        })
        .collect::<Vec<_>>();
    let root = empty_repo();
    write_pack(root.path(), &specs, &ids);
    let error = Repository::open(root.path())
        .unwrap()
        .read(ids[links])
        .unwrap_err();
    assert!(error.contains("too much work"), "{error}");
}

//! Versioned checkout identities, observed in-process without tool pipelines.
//!
//! The identity is HEAD's commit plus the state of exactly the files a build
//! reads: every entry the staging copy takes (`source_copy::is_staged`) and
//! every path in HEAD's tree. It is clean when those are the same set and each
//! has HEAD's mode and raw bytes. Git's index, ignore rules, attributes and
//! config play no part. See `checkout-identity-v3.md`.
use std::collections::BTreeMap;
#[cfg(unix)]
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use mvm_core::image_set::GitCommit;
pub use mvm_core::image_set::{RepoIdentity, WorktreeState};
use mvm_core::packs::Sha256Hex;
use sha2::{Digest, Sha256};

use git_objects::{Id, Kind, Repository};

const MAGIC: &[u8] = b"mvm-checkout-v3\0";

/// One working path: its Git mode and the SHA-256 of its raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Observed {
    mode: u32,
    digest: [u8; 32],
}

/// A path that is missing, or hidden behind a link or file ancestor.
const ABSENT: Observed = Observed {
    mode: 0,
    digest: [0; 32],
};

fn message(e: impl std::fmt::Display) -> String {
    e.to_string()
}

pub fn probe_identity(root: &Path) -> Result<RepoIdentity, String> {
    let root = repository(root)?;
    let repo = Repository::open(&root)?;
    let head = repo.head()?;
    let committed = repo.entries(repo.commit_tree(head)?)?;
    let mut paths = BTreeMap::new();
    let home = crate::source_copy::active_home();
    walk(&root, Path::new(""), home.as_deref(), &mut paths)?;
    let mut clean = paths.keys().all(|path| committed.contains_key(path));
    for (path, (mode, _)) in &committed {
        if *mode == 0o160000 {
            return Err(format!(
                "submodule {} is not supported in a checkout identity",
                String::from_utf8_lossy(path)
            ));
        }
        // Tracked files under pruned names (`.cargo/config.toml`) are not
        // staged, but cargo still reads them.
        paths.entry(path.clone()).or_insert(None);
    }
    let mut observed = BTreeMap::new();
    for (path, kind) in paths {
        let full = root.join(bytes_as_path(&path)?);
        let kind = match kind {
            Some(kind) => Some(kind),
            None => tracked_kind(&root, &path)?,
        };
        let (seen, same) = match kind {
            Some(kind) => observe(&repo, &full, kind, committed.get(&path).copied())?,
            None => (ABSENT, false),
        };
        clean &= same;
        observed.insert(path, seen);
    }
    let worktree = if clean {
        WorktreeState::Clean
    } else {
        WorktreeState::Dirty {
            fingerprint: Sha256Hex::new(hex::encode(fingerprint(&head, &observed)))
                .map_err(message)?,
        }
    };
    Ok(RepoIdentity {
        commit: GitCommit::new(hex::encode(head)).map_err(message)?,
        worktree,
    })
}

pub(super) fn toplevel(dir: &Path) -> Result<String, String> {
    repository(dir)?
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| "checkout root is not UTF-8".to_owned())
}

/// The nearest ancestor of `dir` holding a `.git` entry.
fn repository(dir: &Path) -> Result<PathBuf, String> {
    let dir = dir.canonicalize().map_err(message)?;
    for ancestor in dir.ancestors() {
        match ancestor.join(".git").symlink_metadata() {
            Ok(_) => return Ok(ancestor.to_path_buf()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "reading repository metadata in {}: {e}",
                    ancestor.display()
                ));
            }
        }
    }
    Err(format!("{} is not a Git worktree", dir.display()))
}

/// Every non-directory entry the staging copy takes below `relative`,
/// decided exactly as `copy_dir_filtered` decides it.
fn walk(
    root: &Path,
    relative: &Path,
    home: Option<&Path>,
    out: &mut BTreeMap<Vec<u8>, Option<std::fs::FileType>>,
) -> Result<(), String> {
    for entry in std::fs::read_dir(root.join(relative)).map_err(message)? {
        let entry = entry.map_err(message)?;
        let kind = entry.file_type().map_err(message)?;
        let path = relative.join(entry.file_name());
        if !crate::source_copy::is_staged(&root.join(&path), kind.is_dir(), home) {
            continue;
        }
        if kind.is_dir() {
            walk(root, &path, home, out)?;
        } else {
            let name = repository_path_bytes(&path)?;
            validate_path(&name)?;
            out.insert(name, Some(kind));
        }
    }
    Ok(())
}

/// What a tracked path holds, never followed through a link or file ancestor.
fn tracked_kind(root: &Path, name: &[u8]) -> Result<Option<std::fs::FileType>, String> {
    let mut components = bytes_as_path(name)?.components().peekable();
    let mut path = root.to_path_buf();
    while let Some(component) = components.next() {
        path.push(component);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if components.peek().is_none() => return Ok(Some(meta.file_type())),
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(message(e)),
        }
    }
    Ok(None)
}

/// Observe one entry, and whether it holds `expected`'s mode and exact bytes.
fn observe(
    repo: &Repository,
    path: &Path,
    kind: std::fs::FileType,
    expected: Option<(u32, Id)>,
) -> Result<(Observed, bool), String> {
    let blob = |mode: u32| match expected {
        Some((want, id)) if want == mode => match repo.read(id)? {
            (Kind::Blob, body) => Ok(Some(body)),
            _ => Err(format!("{} is not a blob", hex::encode(id))),
        },
        _ => Ok(None),
    };
    if kind.is_symlink() {
        let target = std::fs::read_link(path).map_err(message)?;
        let bytes = target.as_os_str().as_encoded_bytes();
        let seen = Observed {
            mode: 0o120000,
            digest: Sha256::digest(bytes).into(),
        };
        Ok((seen, blob(seen.mode)?.as_deref() == Some(bytes)))
    } else if kind.is_file() {
        hash_file(path, blob)
    } else if kind.is_dir() {
        let seen = Observed {
            mode: 0o040000,
            ..ABSENT
        };
        Ok((seen, false))
    } else {
        Err(format!("unsupported special file {}", path.display()))
    }
}

/// Hash a regular file in bounded chunks, comparing it with the blob `blob`
/// returns for its mode. It must still be a regular file when opened and keep
/// its length while read; a swapped-in link or FIFO refuses without blocking.
fn hash_file(
    path: &Path,
    blob: impl FnOnce(u32) -> Result<Option<Vec<u8>>, String>,
) -> Result<(Observed, bool), String> {
    use std::io::Read;
    let changed = || format!("{} changed while it was observed", path.display());
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("{}: {e}", changed()))?;
    let meta = file.metadata().map_err(message)?;
    if !meta.is_file() {
        return Err(changed());
    }
    #[cfg(unix)]
    let executable = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o100 != 0
    };
    // Without Unix execute bits every regular file is 100644.
    #[cfg(not(unix))]
    let executable = false;
    let mode = if executable { 0o100755 } else { 0o100644 };
    let length = meta.len();
    let expected = blob(mode)?;
    let mut same = expected.as_ref().is_some_and(|b| b.len() as u64 == length);
    let mut digest = Sha256::new();
    // One byte past `length` is enough to see that the file grew.
    let mut reader = file.take(length.saturating_add(1));
    let mut buffer = vec![0; 64 * 1024];
    let mut total = 0;
    loop {
        let read = reader.read(&mut buffer).map_err(message)?;
        if read == 0 {
            break;
        }
        let chunk = &buffer[..read];
        same = same
            && expected
                .as_ref()
                .and_then(|b| b.get(total..total + read))
                .is_some_and(|want| want == chunk);
        total += read;
        digest.update(chunk);
    }
    if total as u64 != length {
        return Err(changed());
    }
    let seen = Observed {
        mode,
        digest: digest.finalize().into(),
    };
    Ok((seen, same))
}

fn fingerprint(head: &Id, observed: &BTreeMap<Vec<u8>, Observed>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(MAGIC);
    h.update(head);
    h.update((observed.len() as u64).to_le_bytes());
    for (path, seen) in observed {
        h.update((path.len() as u64).to_le_bytes());
        h.update(path);
        h.update(seen.mode.to_le_bytes());
        h.update(seen.digest);
    }
    h.finalize().into()
}

#[cfg(unix)]
fn bytes_as_path(name: &[u8]) -> Result<&Path, String> {
    use std::os::unix::ffi::OsStrExt;
    validate_path(name)?;
    Ok(Path::new(OsStr::from_bytes(name)))
}
#[cfg(not(unix))]
fn bytes_as_path(name: &[u8]) -> Result<&Path, String> {
    validate_path(name)?;
    std::str::from_utf8(name).map(Path::new).map_err(message)
}
fn validate_path(name: &[u8]) -> Result<(), String> {
    if name.contains(&0)
        || (cfg!(windows) && (name.contains(&b'\\') || name.contains(&b':')))
        || name
            .split(|b| *b == b'/')
            .any(|p| p.is_empty() || p == b"." || p == b".." || p.eq_ignore_ascii_case(b".git"))
    {
        Err("unsafe repository path".to_owned())
    } else {
        Ok(())
    }
}
#[cfg(unix)]
fn repository_path_bytes(path: &Path) -> Result<Vec<u8>, String> {
    use std::os::unix::ffi::OsStrExt;
    Ok(path.as_os_str().as_bytes().to_vec())
}
#[cfg(not(unix))]
fn repository_path_bytes(path: &Path) -> Result<Vec<u8>, String> {
    path.to_str()
        .map(|p| p.replace('\\', "/").into_bytes())
        .ok_or_else(|| "repository path is not UTF-8".to_owned())
}
#[cfg(test)]
#[path = "tests/git_differential.rs"]
mod differential;
#[path = "git_objects.rs"]
mod git_objects;
#[cfg(test)]
#[path = "git_stage1.rs"]
mod stage1;
#[cfg(test)]
#[path = "tests/git_identity.rs"]
mod tests;

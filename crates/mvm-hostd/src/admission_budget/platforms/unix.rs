use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use mvm_core::{atomic_io, private_fs};
use mvm_vmm::host::network_endpoint_spawn::EndpointPid;

pub(super) fn prepare_directory(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                meta.is_dir() && meta.mode() & 0o077 == 0,
                "host reservation directory is not private"
            );
            private_fs::require_current_owner(&meta)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            private_fs::create_owned_private_dir(path)?;
            atomic_io::sync_dir(
                path.parent()
                    .context("reservation directory parent missing")?,
            )?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub(crate) fn acquire_lock(path: &Path) -> Result<atomic_io::FileLock> {
    atomic_io::write_private_new(path, b"")?;
    let file = open_owned(path, 0o077)?.context("host reservation lock disappeared")?;
    atomic_io::FileLock::acquire_opened(file)
}

pub(crate) fn read_private(path: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
    read_owned(path, limit, 0o077)
}

pub(super) fn read_legacy(path: &Path, limit: usize) -> Result<Option<Vec<u8>>> {
    read_owned(path, limit, 0o022)
}

fn read_owned(path: &Path, limit: usize, forbidden_mode: u32) -> Result<Option<Vec<u8>>> {
    let Some(file) = open_owned(path, forbidden_mode)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(u64::try_from(limit)? + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "host accounting file exceeds byte limit"
    );
    Ok(Some(bytes))
}

/// How often a file replaced between its open and its inspection is reopened.
const REPLACED_REOPENS: usize = 128;

#[cfg(test)]
thread_local! {
    /// Runs once on this thread, between the next open and its inspection.
    pub(super) static AFTER_OPEN: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

fn open_owned(path: &Path, forbidden_mode: u32) -> Result<Option<std::fs::File>> {
    for _ in 0..REPLACED_REOPENS {
        let fd = match rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let file = std::fs::File::from(fd);
        #[cfg(test)]
        if let Some(hook) = AFTER_OPEN.take() {
            hook();
        }
        let meta = file.metadata()?;
        // No link left: an atomic replace or a removal landed after the open,
        // and the path now answers for whatever took its place.
        if meta.nlink() == 0 {
            continue;
        }
        ensure!(
            meta.is_file() && meta.nlink() == 1,
            "host accounting file {} is not a regular file with a single link",
            path.display()
        );
        ensure!(
            meta.mode() & forbidden_mode == 0,
            "host accounting file {path} has unsafe permissions {mode:04o}, which open it \
             to group or others; restrict it to its owner (for example `chmod 600 {path}`)",
            path = path.display(),
            mode = meta.mode() & 0o7777
        );
        private_fs::require_current_owner(&meta)?;
        return Ok(Some(file));
    }
    anyhow::bail!(
        "host accounting file {} kept being replaced while it was opened",
        path.display()
    )
}

pub(super) fn current_owner() -> Result<String> {
    let record = EndpointPid::of_child(std::process::id());
    ensure!(
        record.started.is_some(),
        "cannot bind host reservation owner identity"
    );
    Ok(record.render())
}

pub(super) fn validate_owner(owner: &str) -> Result<()> {
    let record = EndpointPid::parse(owner).context("invalid host reservation owner")?;
    ensure!(
        record.started.is_some() && record.render() == owner,
        "host reservation owner lacks exact identity"
    );
    Ok(())
}

pub(super) fn owner_is_confirmed_dead(owner: &str) -> bool {
    let Some(record) = EndpointPid::parse(owner) else {
        return false;
    };
    // An exited child its parent has not reaped is dead too.
    if !mvm_vmm::host::process_liveness::pid_is_alive(record.pid) {
        return true;
    }
    let current = EndpointPid::of_child(record.pid as u32);
    matches!((record.started, current.started), (Some(old), Some(now)) if old != now)
}

pub(super) fn machine_is_confirmed_dead(directory: &Path) -> Result<bool> {
    let mut found = false;
    for name in mvm_vmm::host::process_liveness::PID_FILE_NAMES {
        let Some(bytes) = read_legacy(&directory.join(name), 256)? else {
            continue;
        };
        let owner = std::str::from_utf8(&bytes)?.trim();
        let record = EndpointPid::parse(owner).context("invalid machine PID evidence")?;
        ensure!(record.render() == owner, "malformed machine PID evidence");
        found = true;
        if !owner_is_confirmed_dead(&record.render()) {
            return Ok(false);
        }
    }
    Ok(found)
}

/// The bytes of `directory`'s `name` marker. A live-handoff child's marker is a
/// link to the same-named marker of the standby parent whose VMM it took over:
/// that one shape is followed, once, into a sibling state dir, and the file it
/// names is read with the same no-follow and ownership checks. Any other link is
/// read as itself, which the reader refuses.
fn read_marker(directory: &Path, name: &str) -> Result<Option<Vec<u8>>> {
    let path = directory.join(name);
    let parent = std::fs::read_link(&path).ok().filter(|target| {
        target.file_name() == Some(name.as_ref())
            && target.parent().is_some_and(|state| {
                state.file_name().is_some() && state.parent() == directory.parent()
            })
    });
    read_legacy(parent.as_deref().unwrap_or(&path), 256)
}

pub(super) fn machine_identity(directory: &Path) -> Result<Option<String>> {
    let mut found = None;
    for name in mvm_vmm::host::process_liveness::PID_FILE_NAMES {
        let Some(bytes) = read_marker(directory, name)? else {
            continue;
        };
        let text = std::str::from_utf8(&bytes)?.trim();
        let mut record = EndpointPid::parse(text).context("invalid machine identity")?;
        ensure!(record.render() == text, "malformed machine identity");
        if *name == "fc.pid" && record.started.is_none() {
            let Some(identity) = read_legacy(&directory.join("fc.identity"), 256)? else {
                return Ok(None);
            };
            let identity = std::str::from_utf8(&identity)?.trim();
            validate_owner(identity)?;
            let original = EndpointPid::parse(identity).context("invalid Firecracker identity")?;
            ensure!(
                original.pid == record.pid,
                "Firecracker PID and original identity differ"
            );
            record = original;
        }
        if record.started.is_none() || !record.is_live_and_ours() {
            // A legacy marker cannot prove the identity of the original child.
            // Keep the dispatch charged rather than inventing that evidence.
            return Ok(None);
        }
        let identity = record.render();
        ensure!(
            found.as_ref().is_none_or(|previous| previous == &identity),
            "machine has conflicting process identities"
        );
        found = Some(identity);
    }
    Ok(found)
}

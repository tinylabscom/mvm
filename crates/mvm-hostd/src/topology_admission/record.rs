//! Sealed records of admitted topology generations.
//!
//! One file per generation under `<mvm_home>/topologies/<tenant>/`, named so
//! the generation sorts lexically, written once and never rewritten. A higher
//! generation is a new file; earlier ones stay. Each record carries the
//! signed topology exactly as admitted, so it can be verified again later.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use mvm_contract::assurance::Sha256Digest;
use mvm_contract::plan::topology::SignedTopology;
use mvm_contract::protocol::cpu_set::CpuSet;
use mvm_contract::timestamp::UtcTimestamp;
use mvm_core::atomic_io;
use serde::{Deserialize, Serialize};

const PREFIX: &str = "generation-";
const SUFFIX: &str = ".json";
/// A record is a signed topology plus a few fields; anything larger is not one.
const MAX_RECORD_BYTES: u64 = 4 * 1024 * 1024;

/// What the host sealed when it admitted a generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedTopologyRecord {
    pub generation: u64,
    pub digest: Sha256Digest,
    pub signer_id: String,
    pub admitted_at: UtcTimestamp,
    pub signed: SignedTopology,
}

fn file_name(generation: u64) -> String {
    format!("{PREFIX}{generation:020}{SUFFIX}")
}

fn parse_file_name(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    (digits.len() == 20).then(|| digits.parse().ok()).flatten()
}

/// `<mvm_home>/topologies/<tenant>`. The caller has validated `tenant` as a
/// single path component.
pub(super) fn tenant_dir(home: &Path, tenant: &str) -> PathBuf {
    mvm_core::config::topologies_dir_at(home).join(tenant)
}

pub(super) fn record_path(home: &Path, tenant: &str, generation: u64) -> PathBuf {
    tenant_dir(home, tenant).join(file_name(generation))
}

/// [`lock`], shared, waiting at most `wait` for an admission in progress to
/// finish. Readers hold it together; only an admission excludes them. The
/// holder is another process with no event to wait on, so this retries on a
/// short backoff; admission holds the lock only while it decides, never
/// across a network call.
///
/// # Errors
///
/// The lock is still held after `wait`, or cannot be taken.
pub(crate) fn lock_within(home: &Path, wait: std::time::Duration) -> Result<atomic_io::FileLock> {
    wait_for(home, wait, atomic_io::FileLock::try_acquire_shared).map_err(|held| {
        held.context(format!(
            "a topology admission held the topology record for longer than {wait:?}"
        ))
    })
}

/// How long an admission waits for the lock: behind launch rechecks, and
/// behind a standby preparation, which holds it shared for one standby's
/// boot, capture and preload.
const ADMISSION_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Serialize admissions across tenants, waiting at most thirty seconds. One
/// lock keeps a refusal from creating anything under the tenant's own
/// directory.
///
/// # Errors
///
/// The lock is still held after the wait, or cannot be taken.
pub(super) fn lock(home: &Path) -> Result<atomic_io::FileLock> {
    let dir = mvm_core::config::topologies_dir_at(home);
    mvm_core::config::create_private_dir(&dir)
        .with_context(|| format!("creating {} privately", dir.display()))?;
    #[cfg(test)]
    let wait = LOCK_WAIT.get().unwrap_or(ADMISSION_LOCK_WAIT);
    #[cfg(not(test))]
    let wait = ADMISSION_LOCK_WAIT;
    wait_for(home, wait, atomic_io::FileLock::try_acquire).map_err(|held| {
        held.context(format!(
            "a standby being prepared, a launch's recheck or another admission held the \
             topology record for longer than {wait:?}; admit again"
        ))
    })
}

/// The admission lock stayed held for the whole wait.
#[derive(Debug)]
pub(super) struct LockHeld;

impl std::fmt::Display for LockHeld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the lock is held")
    }
}

impl std::error::Error for LockHeld {}

/// Take the admission lock with `take`, retrying on a short backoff until
/// `wait` runs out: the holder is another process with no event to wait on.
fn wait_for(
    home: &Path,
    wait: std::time::Duration,
    take: fn(&Path) -> Result<Option<atomic_io::FileLock>>,
) -> Result<atomic_io::FileLock> {
    let path = mvm_core::config::topologies_dir_at(home).join("admission");
    let deadline = std::time::Instant::now() + wait;
    let mut backoff = std::time::Duration::from_millis(2);
    loop {
        if let Some(lock) = take(&path)? {
            return Ok(lock);
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(LockHeld.into());
        }
        std::thread::sleep(backoff.min(deadline - now));
        backoff = (backoff * 2).min(std::time::Duration::from_millis(50));
    }
}

/// The highest generation on record for `tenant`, if any.
pub(super) fn last_admitted(home: &Path, tenant: &str) -> Result<Option<AdmittedTopologyRecord>> {
    last_generation(home, tenant)?
        .map(|g| read(home, tenant, g))
        .transpose()
}

fn last_generation(home: &Path, tenant: &str) -> Result<Option<u64>> {
    let dir = tenant_dir(home, tenant);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
    };
    let mut highest = None;
    for entry in entries {
        let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
        if let Some(generation) = entry.file_name().to_str().and_then(parse_file_name) {
            highest = highest.max(Some(generation));
        }
    }
    Ok(highest)
}

fn read(home: &Path, tenant: &str, generation: u64) -> Result<AdmittedTopologyRecord> {
    read_at(&record_path(home, tenant, generation), generation)
}

/// The record at `path`, which must hold `generation`.
fn read_at(path: &Path, generation: u64) -> Result<AdmittedTopologyRecord> {
    // Never a link, never a FIFO, never more than a record can be.
    let bytes = crate::audit::witness::read_regular(path, MAX_RECORD_BYTES)
        .with_context(|| format!("reading {}", path.display()))?;
    let record: AdmittedTopologyRecord =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
    ensure!(
        record.generation == generation,
        "{} records generation {}",
        path.display(),
        record.generation
    );
    Ok(record)
}

/// The suffix of a generation written but not yet in force. Readers match
/// only the active name, so a pending record is never read.
const PENDING: &str = ".pending";

/// Write `record` under its pending name and sync it and its directory. It is
/// not in force until [`activate`] renames it, after its admission is
/// audited. The caller has already settled any pending record left behind
/// (the same generation and digest, or abandoned in the audit chain); what is
/// left is removed first.
///
/// # Errors
///
/// The directory or the record cannot be written or synced; nothing pending
/// is left.
pub(super) fn persist_pending(
    home: &Path,
    tenant: &str,
    record: &AdmittedTopologyRecord,
) -> Result<()> {
    let dir = tenant_dir(home, tenant);
    mvm_core::config::create_private_dir(&dir)
        .with_context(|| format!("creating {} privately", dir.display()))?;
    for stale in pending_in(&dir)? {
        std::fs::remove_file(&stale).with_context(|| format!("removing {}", stale.display()))?;
    }
    #[cfg(test)]
    anyhow::ensure!(
        FAIL_PERSIST.get() != Some(PersistFailure::Write),
        "injected: the record cannot be written"
    );
    let path = pending_path(home, tenant, record.generation);
    let bytes = serde_json::to_vec_pretty(record).context("serializing the topology record")?;
    atomic_io::atomic_write_new(&path, &bytes)
        .with_context(|| format!("writing {}", path.display()))?;
    #[cfg(test)]
    let synced = if FAIL_PERSIST.get() == Some(PersistFailure::Sync) {
        Err(anyhow::anyhow!("injected: the directory cannot be synced"))
    } else {
        atomic_io::sync_dir(&dir)
    };
    #[cfg(not(test))]
    let synced = atomic_io::sync_dir(&dir);
    synced.inspect_err(|_| discard_pending(home, tenant, record.generation))
}

/// Put an audited generation in force: rename its pending record to its
/// active name and sync the directory. Until this returns, readers see the
/// previous generation.
///
/// # Errors
///
/// The rename failed; the generation stays pending, and an admission of it
/// again completes it.
pub(super) fn activate(
    home: &Path,
    tenant: &str,
    generation: u64,
) -> std::result::Result<PathBuf, ActivateError> {
    #[cfg(test)]
    if FAIL_PERSIST.get() == Some(PersistFailure::Activate) {
        return Err(ActivateError::NotRenamed(anyhow::anyhow!(
            "injected: the record cannot be put in force"
        )));
    }
    let active = record_path(home, tenant, generation);
    std::fs::rename(pending_path(home, tenant, generation), &active)
        .with_context(|| format!("putting {} in force", active.display()))
        .map_err(ActivateError::NotRenamed)?;
    // In force on disk, durable only once the directory is synced. One
    // attempt: a failed fsync can clear the error, so a later success would
    // prove nothing.
    #[cfg(test)]
    let synced = if FAIL_PERSIST.get() == Some(PersistFailure::SyncAfterRename) {
        Err(anyhow::anyhow!("injected: the directory cannot be synced"))
    } else {
        atomic_io::sync_dir(&tenant_dir(home, tenant))
    };
    #[cfg(not(test))]
    let synced = atomic_io::sync_dir(&tenant_dir(home, tenant));
    synced.map(|()| active).map_err(ActivateError::NotDurable)
}

/// Write the active record of `generation` afresh: a new inode with the same
/// bytes, synced, renamed over the old one, and the directory synced once.
///
/// # Errors
///
/// The record cannot be read, written or synced.
pub(super) fn rewrite_durably(home: &Path, tenant: &str, generation: u64) -> Result<()> {
    let path = record_path(home, tenant, generation);
    let bytes = crate::audit::witness::read_regular(&path, MAX_RECORD_BYTES)
        .with_context(|| format!("reading {}", path.display()))?;
    atomic_io::atomic_write(&path, &bytes)
        .with_context(|| format!("rewriting {}", path.display()))?;
    #[cfg(test)]
    anyhow::ensure!(
        FAIL_PERSIST.get() != Some(PersistFailure::SyncAfterRename),
        "injected: the directory cannot be synced"
    );
    atomic_io::sync_dir(&tenant_dir(home, tenant))
}

/// Why [`activate`] did not commit.
#[derive(Debug)]
pub(super) enum ActivateError {
    /// The record is still pending: the previous generation is in force.
    NotRenamed(anyhow::Error),
    /// The record is in force but may not survive a power loss.
    NotDurable(anyhow::Error),
}

/// The pending record of `tenant`, if one is left: written, perhaps audited,
/// not in force.
///
/// # Errors
///
/// The tenant's directory or the pending record cannot be read.
pub(super) fn pending_record(home: &Path, tenant: &str) -> Result<Option<AdmittedTopologyRecord>> {
    let mut highest: Option<(u64, PathBuf)> = None;
    for path in pending_in(&tenant_dir(home, tenant))? {
        let generation = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(PENDING))
            .and_then(parse_file_name);
        if let Some(generation) = generation
            && highest.as_ref().is_none_or(|(g, _)| generation > *g)
        {
            highest = Some((generation, path));
        }
    }
    highest
        .map(|(generation, path)| read_at(&path, generation))
        .transpose()
}

/// Remove a generation's pending record, best effort: a pending record is
/// never read. Only for a pending record whose admission was never audited.
pub(super) fn discard_pending(home: &Path, tenant: &str, generation: u64) {
    let _ = std::fs::remove_file(pending_path(home, tenant, generation));
}

fn pending_path(home: &Path, tenant: &str, generation: u64) -> PathBuf {
    tenant_dir(home, tenant).join(format!("{}{PENDING}", file_name(generation)))
}

fn pending_in(dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
    };
    let mut pending = Vec::new();
    for entry in entries {
        let path = entry
            .with_context(|| format!("reading {}", dir.display()))?
            .path();
        if path.to_str().is_some_and(|name| name.ends_with(PENDING)) {
            pending.push(path);
        }
    }
    Ok(pending)
}

/// Pending records an interrupted admission left under `home`, for a report.
///
/// # Errors
///
/// The store or a tenant's directory cannot be listed.
pub fn pending_records(home: &Path) -> Result<Vec<PathBuf>> {
    let dir = mvm_core::config::topologies_dir_at(home);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("listing {}", dir.display())),
    };
    let mut pending = Vec::new();
    for entry in entries {
        let path = entry
            .with_context(|| format!("listing {}", dir.display()))?
            .path();
        if path.is_dir() {
            pending.extend(pending_in(&path)?);
        }
    }
    Ok(pending)
}

/// What binds a held-cores entry to the record it came from, without reading
/// the record: the record directory's inode and change time (a record added
/// or removed there changes them), and the last record's generation, inode,
/// size and change time (a record rewritten or replaced in place changes
/// them). Change times are kept by the kernel and cannot be set back the way
/// a modification time can.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Stamp {
    dir: FileStamp,
    /// The last record's generation and stamp; `None` for a directory with
    /// no record, which holds no core and is bound by its directory alone.
    last: Option<(u64, FileStamp)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileStamp {
    inode: u64,
    len: u64,
    changed_s: i64,
    changed_ns: i64,
}

impl FileStamp {
    fn of(path: &Path) -> Result<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("reading {}", path.display()))?;
        Ok(Self {
            inode: meta.ino(),
            len: meta.len(),
            changed_s: meta.ctime(),
            changed_ns: meta.ctime_nsec(),
        })
    }
}

/// The stamp of `tenant`'s records, found by listing its directory. Only an
/// admission takes this, under the exclusive lock.
pub(super) fn stamp(home: &Path, tenant: &str) -> Result<Stamp> {
    let dir = FileStamp::of(&tenant_dir(home, tenant))?;
    let last = last_generation(home, tenant)?
        .map(|generation| {
            FileStamp::of(&record_path(home, tenant, generation)).map(|record| (generation, record))
        })
        .transpose()?;
    Ok(Stamp { dir, last })
}

/// Whether `stamp` still describes `tenant`'s records, by two `lstat`s and no
/// read. Any error reads as "no": the caller then verifies the records.
pub(super) fn stamp_holds(home: &Path, tenant: &str, stamp: &Stamp) -> bool {
    FileStamp::of(&tenant_dir(home, tenant)).is_ok_and(|dir| dir == stamp.dir)
        && stamp.last.is_none_or(|(generation, record)| {
            FileStamp::of(&record_path(home, tenant, generation)).is_ok_and(|now| now == record)
        })
}

/// One tenant's entry in the held-cores index: the record it was derived
/// from, and the cores that record's topology holds exclusively.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HeldEntry {
    pub(super) stamp: Stamp,
    cores: String,
}

impl HeldEntry {
    pub(super) fn new(stamp: Stamp, cores: &CpuSet) -> Self {
        Self {
            stamp,
            cores: cores.to_string(),
        }
    }

    pub(super) fn cores(&self) -> Option<CpuSet> {
        CpuSet::parse(&self.cores).ok()
    }
}

/// The held-cores cache: one entry per tenant on record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HeldIndex {
    pub(super) tenants: BTreeMap<String, HeldEntry>,
}

/// A cache of the exclusive cores each tenant's last record holds, so a
/// launch need not verify every tenant's record. Only a cache: the reader
/// checks every stamp, and `None` (no index, or one that does not parse)
/// means the records decide. Only an admission, holding the exclusive lock,
/// writes it.
pub(super) fn read_held(home: &Path) -> Option<HeldIndex> {
    let bytes = crate::audit::witness::read_regular(
        &mvm_core::config::held_cores_index_at(home),
        MAX_RECORD_BYTES,
    )
    .ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Drop the index before a record changes, so a crash or a failed audit
/// leaves the records to decide rather than an index that disagrees.
pub(super) fn remove_held(home: &Path) -> Result<()> {
    match std::fs::remove_file(mvm_core::config::held_cores_index_at(home)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).context("removing the held-cores index")
        }
        _ => Ok(()),
    }
}

pub(super) fn write_held(home: &Path, index: &HeldIndex) -> Result<()> {
    let bytes = serde_json::to_vec(index).context("serializing the held-cores index")?;
    atomic_io::atomic_write(&mvm_core::config::held_cores_index_at(home), &bytes)
        .context("writing the held-cores index")
}

/// Where an injected admission-commit failure strikes.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PersistFailure {
    /// After the tenant's directory exists, before the pending record is written.
    Write,
    /// After the pending record is written, when the directory is synced.
    Sync,
    /// After the admission is audited, when the record is put in force.
    Activate,
    /// After the rename, when the directory is synced.
    SyncAfterRename,
}

#[cfg(test)]
thread_local! {
    /// Fail one step of committing an admission.
    pub(super) static FAIL_PERSIST: std::cell::Cell<Option<PersistFailure>> = const { std::cell::Cell::new(None) };
    /// How long admission waits for the lock, in place of the 30 s.
    pub(super) static LOCK_WAIT: std::cell::Cell<Option<std::time::Duration>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_topology_record_file_name_round_trips_and_sorts_by_generation() {
        assert_eq!(parse_file_name(&file_name(7)), Some(7));
        assert_eq!(parse_file_name(&file_name(u64::MAX)), Some(u64::MAX));
        assert!(file_name(9) < file_name(10));
        assert_eq!(parse_file_name("admission.lock"), None);
        assert_eq!(parse_file_name("generation-7.json"), None);
    }
}

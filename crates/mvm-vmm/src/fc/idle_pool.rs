//! Idle Firecracker processes a cold launch claims instead of starting one.
//!
//! Starting a Firecracker on the launch path costs a `bash` launch script, a
//! `systemd-run --user --scope` round trip to the user manager, and a wait for
//! the API socket: tens of milliseconds, and the D-Bus leg alone varies from 6
//! to 30 on a loaded host. None of it depends on the guest. So after a launch
//! boots, a replacement process is started in the background — same launch
//! line, same `setsid` posture, already inside a scope carrying the
//! ceilings a launch of that shape would get — and the next launch of that
//! shape claims it.
//!
//! An idle process is a Firecracker with nothing configured: no kernel, no
//! drive, no vsock, no guest memory, no plan. Everything a launch gives its
//! VMM is still sent over the API after the claim, exactly as on a cold start.
//! A claimed process is never returned: the VM's stop kills it like any other.
//!
//! **What must match.** The scope is created with its limits, so only a launch
//! whose limits are the ones the idle process was scoped with may claim it: the
//! same guest memory (so `MemoryMax` is guest RAM plus the fixed overhead) and
//! no CPU grant (so there is no `CPUQuota` to differ). `TasksMax` is the same
//! for every spawn. Any other launch starts its own process, as before. The
//! scope's unit name moves into the VM's state dir with the process, so the
//! limits read back into `plan.grants_enforced` from the cgroup exactly as they
//! do for a process the launch started itself.
//!
//! **Claiming.** Each idle process lives in its own directory under
//! [`mvm_core::config::fc_idle_pool_dir`]. A claim is an atomic `rename` of
//! that directory, so two launches cannot claim one process. The claimant then
//! renames the API socket, the console and log files, the scope record and the
//! pid marker into the VM's state dir. Both directories are under the mvm
//! home, so these are renames on one filesystem; a VM whose sockets fall back
//! to the short `/tmp` namespace does not use the pool. Firecracker's command
//! line still names the socket it was started with, so the claim records that
//! path ([`CLAIM_ORIGIN_FILE`]) for the stop path's identity check.
//!
//! **Release.** Every idle process has a reaper beside it, a detached helper
//! process ([`run_reaper`]) that stops it once it has sat unclaimed for the
//! residency idle timeout, even when the pool directory is gone by then (a
//! deleted home). Claiming stops the reaper. [`drain`] stops every process and
//! reaper the pool holds; [`recover`] takes only what a crashed process left.
//! The pool holds at most one process per shape and [`MAX_IDLE_PROCESSES`] in
//! all, is off under `MVM_RESIDENCY=cold`, and is
//! off when [`IDLE_POOL_ENV`] is `0`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::host::aux_bin::POLICY_COORDINATOR;
use crate::host::broker_services_spawn::detach_session;
use crate::host::network_endpoint_spawn::EndpointPid;
use anyhow::{Context, Result, bail};

/// Set to `0` (or `false`) to start every Firecracker on the launch path.
pub const IDLE_POOL_ENV: &str = "MVM_FC_IDLE_POOL";

/// The most idle processes the pool keeps across all shapes.
pub const MAX_IDLE_PROCESSES: usize = 2;

/// Recorded in a VM's state dir when its Firecracker came from the pool: the
/// API socket path that process's command line names.
pub const CLAIM_ORIGIN_FILE: &str = "fc.api-sock-origin";

/// Prefix of a directory holding an unclaimed process.
const IDLE_PREFIX: &str = "idle-";
/// Prefix a claim renames that directory to.
const CLAIMED_PREFIX: &str = "claimed-";
/// The shape an idle process was scoped for.
const SHAPE_FILE: &str = "shape";
/// The reaper's pid and start time, so a claim can stop it.
const REAPER_PID_FILE: &str = "reaper.pid";
/// The idle Firecracker's pid and start time, recorded once its command line
/// was confirmed to name this entry's socket. Nothing in the pool signals a
/// pid that this record does not confirm.
pub(crate) const FC_IDENTITY_FILE: &str = "fc.identity";
/// Files a claim moves into the VM's state dir. The pid marker is moved last
/// and separately: its presence is what says the dir has a live VMM.
const MOVED_FILES: &[&str] = &["console.log", "firecracker.log", SPAWN_SCOPE_FILE];
/// The scope record `mvm_core::spawn_scope` writes beside the process.
const SPAWN_SCOPE_FILE: &str = "spawn-scope";
const API_SOCKET: &str = "fc.socket";
const PID_FILE: &str = "fc.pid";

/// Journal written into the claimed entry before adoption begins. Contains the
/// target `state_dir` as a single line, so crash recovery knows where the claim
/// was heading and can either finish or roll back.
const CLAIM_JOURNAL: &str = "claim.journal";

/// What an idle process was prepared for. Two launches of the same shape get
/// the same scope limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdleShape {
    guest_memory_mib: u32,
}

impl IdleShape {
    /// The shape of a launch, or `None` when it cannot use the pool: it carries
    /// a CPU grant or a CPU placement (which the idle scope does not have), its
    /// guest size is unknown, or it is a builder rather than a workload.
    #[must_use]
    pub fn for_launch(spec: &crate::driver::spec::VmmSpec) -> Option<Self> {
        if spec.trusted_builder || !spec.serves_guest_agent() || spec.allowed_cpus.is_some() {
            return None;
        }
        Self::for_bounds(spec.memory_mib, spec.cpu_grant.as_ref())
    }

    fn for_bounds(
        guest_memory_mib: u32,
        cpu_grant: Option<&mvm_contract::grants::CpuGrant>,
    ) -> Option<Self> {
        if cpu_grant.is_some() || guest_memory_mib == 0 {
            return None;
        }
        Some(Self { guest_memory_mib })
    }

    fn bounds(self) -> mvm_core::spawn_scope::SpawnBounds {
        mvm_core::spawn_scope::SpawnBounds::for_guest_memory(self.guest_memory_mib)
    }

    fn render(self) -> String {
        format!("memory_mib={}\n", self.guest_memory_mib)
    }

    fn parse(text: &str) -> Option<Self> {
        let mib = text.trim().strip_prefix("memory_mib=")?.parse().ok()?;
        Self::for_bounds(mib, None)
    }
}

/// Whether this host keeps idle Firecracker processes at all.
#[must_use]
pub fn enabled() -> bool {
    cfg!(target_os = "linux")
        && env_allows(std::env::var(IDLE_POOL_ENV).ok().as_deref())
        && residency_allows(mvm_core::residency::resolve_residency().0.kind())
}

fn env_allows(value: Option<&str>) -> bool {
    !matches!(value.map(str::trim), Some("0" | "false" | "FALSE" | "no"))
}

fn residency_allows(kind: mvm_core::residency::ResidencyKind) -> bool {
    kind != mvm_core::residency::ResidencyKind::Cold
}

/// How long an idle process may wait for a claim: the residency idle timeout a
/// warm standby gets.
fn idle_lifetime() -> Duration {
    mvm_core::residency::ResidencyPolicy::always_warm()
        .idle_timeout()
        .unwrap_or(Duration::from_secs(20 * 60))
}

/// Remove the record that this state dir's VMM came from the pool. Called
/// whenever a Firecracker is started for the dir directly.
pub fn forget_claim_origin(state_dir: &Path) {
    let _ = std::fs::remove_file(state_dir.join(CLAIM_ORIGIN_FILE));
}

/// The socket path the claimed process serving `api_socket` was started with,
/// when the VMM in that socket's directory came from the pool.
///
/// Read back only when it has the shape a pool socket has, so a hand-edited
/// record cannot widen which processes the stop path will signal to anything
/// outside the pool.
#[must_use]
pub fn claim_origin_for(api_socket: &Path) -> Option<PathBuf> {
    let recorded = read_private(&api_socket.parent()?.join(CLAIM_ORIGIN_FILE))?;
    let origin = PathBuf::from(recorded.trim());
    is_pool_socket_path(&origin).then_some(origin)
}

fn is_pool_socket_path(path: &Path) -> bool {
    let dir = path.parent();
    path.is_absolute()
        && path.file_name().is_some_and(|name| name == API_SOCKET)
        && dir
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(IDLE_PREFIX))
        && dir
            .and_then(Path::parent)
            .and_then(Path::file_name)
            .is_some_and(|name| {
                Some(name) == mvm_core::config::fc_idle_pool_dir_at("/").file_name()
            })
}

/// Claim an idle process of `shape` as the VMM for the VM whose state dir is
/// `state_dir` and whose API socket is to be `api_socket`.
///
/// Returns `true` when the VM now has a running, unconfigured Firecracker
/// exactly as a cold start would have left it. `Ok(false)` means the caller
/// starts one itself. Missing required bounds refuse before recovery or claim.
///
/// Crash recovery: the claim writes a journal inside the claimed entry before
/// it begins moving files, recording the target `state_dir`. If the process
/// dies mid-adopt, the next claim, [`recover`] or [`drain`] reads the journal back and
/// cleans up — destroying the process if it is still running. The journal
/// uses the same identity-stable signalling as the pool itself (`EndpointPid`
/// records), never bare numeric PIDs.
pub fn claim(
    shape: IdleShape,
    state_dir: &Path,
    api_socket: &Path,
    guard: &mut super::FirecrackerGuard,
) -> Result<bool> {
    let root = mvm_core::config::fc_idle_pool_dir();
    // Only a VM whose sockets live in its state dir can take a process whose
    // files are renamed there.
    if api_socket.parent() != Some(state_dir) {
        return Ok(false);
    }
    super::daemon::validate_required_scope("fc-idle-claim", &shape.bounds())?;
    // Clean up any claimed entries left by a crashed predecessor before
    // scanning for ready entries, so a stale claim does not block the pool.
    recover_incomplete_claims_in(&root);
    for entry in ready_entries(&root, shape) {
        let Some(claimed) = take_for_claim(&entry, state_dir, |_| {}) else {
            continue;
        };
        stop_reaper(&claimed, &entry);
        if let Err(error) = validate_adoption(&claimed, &entry) {
            tracing::warn!(error = %format!("{error:#}"), "idle candidate no longer eligible");
            destroy(&claimed, &entry, state_dir);
            continue;
        }
        if finish_claim(&claimed, &entry, state_dir, api_socket, guard)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Take `entry` for a claim targeting `state_dir`: record the target in a
/// journal named for this claim, then rename the entry. `None` when the
/// journal could not be written or another launch or the drain renamed the
/// entry first. `taken` runs right after the rename.
///
/// The journal goes in first so that recovery never sees this claim without
/// one: a journal-less claimed entry is an interrupted retire, which recovery
/// destroys. A losing claim's journal names another token, so wherever the
/// entry went, it is not read as that entry's journal.
fn take_for_claim(entry: &Path, state_dir: &Path, taken: impl FnOnce(&Path)) -> Option<PathBuf> {
    // A random hex token, not a PID, so the claimed name is identity-stable
    // across PID reuse.
    let token = claim_token();
    let name = entry.file_name()?.to_str()?;
    let claimed = entry.with_file_name(format!("{CLAIMED_PREFIX}{name}-{token}"));
    if let Err(error) = write_claim_journal(entry, &token, state_dir) {
        tracing::warn!(error = %format!("{error:#}"), "could not persist the claim journal");
        return None;
    }
    if std::fs::rename(entry, &claimed).is_err() {
        let _ = std::fs::remove_file(entry.join(claim_journal_name(&token)));
        return None;
    }
    taken(&claimed);
    Some(claimed)
}

fn finish_claim(
    claimed: &Path,
    entry: &Path,
    state_dir: &Path,
    api_socket: &Path,
    guard: &mut super::FirecrackerGuard,
) -> Result<bool> {
    if let Err(error) = guard.arm(&state_dir.to_string_lossy()) {
        // No target adoption occurred: clean only the pool-owned candidate.
        // A target preparation failure is not permission to try a cold launch.
        destroy(claimed, entry, claimed);
        return Err(error).context("retiring prior Firecracker markers before adoption");
    }
    match move_files(claimed, entry, state_dir, api_socket) {
        Ok(()) => {
            let _ = std::fs::remove_dir_all(claimed);
            Ok(true)
        }
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "claimed idle Firecracker could not be handed to the launch; starting one"
            );
            destroy(claimed, entry, state_dir);
            Ok(false)
        }
    }
}

/// A random hex token for a claimed directory name, independent of the
/// claimant's PID. Used only as a collision-avoidance suffix, never for
/// signalling — identity-stable signalling uses `EndpointPid` records.
fn claim_token() -> String {
    // Read 8 bytes from /dev/urandom (always available on Linux, where the
    // pool runs). Falls back to timestamp + pid, which is still not a bare
    // PID used for signalling.
    let mut buf = [0u8; 8];
    match std::fs::File::open("/dev/urandom").and_then(|mut f| {
        use std::io::Read as _;
        f.read_exact(&mut buf)
    }) {
        Ok(()) => {
            let mut hex = String::with_capacity(16);
            for b in &buf {
                use std::fmt::Write as _;
                let _ = write!(hex, "{b:02x}");
            }
            hex
        }
        Err(_) => {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            format!("{:x}{:x}", nanos & 0xffff_ffff, std::process::id())
        }
    }
}

/// The journal file of the claim whose claimed name ends in `token`.
fn claim_journal_name(token: &str) -> String {
    format!("{CLAIM_JOURNAL}.{token}")
}

/// Record, in `dir`, which `state_dir` the claim with `token` targets, so
/// crash recovery can clean up.
fn write_claim_journal(dir: &Path, token: &str, state_dir: &Path) -> Result<()> {
    write_private(
        &dir.join(claim_journal_name(token)),
        state_dir.to_string_lossy().as_bytes(),
    )
    .context("writing claim journal")
}

/// Read the state-dir target from a claimed entry's own journal: the one named
/// for the token its name ends in.
fn read_claim_journal(claimed: &Path) -> Option<PathBuf> {
    let token = claimed.file_name()?.to_str()?.rsplit('-').next()?;
    read_private(&claimed.join(claim_journal_name(token))).map(|s| PathBuf::from(s.trim()))
}

/// Clean up claimed entries left by a process that died mid-adopt.
///
/// For each `claimed-*` directory with a journal, the idle Firecracker inside
/// it is stopped (through its identity record, never a bare PID) and the entry
/// is removed. Files that were already moved into the target state dir are
/// cleaned up there too.
///
/// Called before every claim, and through [`recover`] and [`drain`]. Safe to
/// call concurrently — each entry is handled at most once because destroying
/// removes the directory.
///
/// Returns the stale entries it kept because they may still hold a live
/// process of ours: an interrupted retire whose process is not confirmed, or
/// one whose Firecracker was signalled and did not stop.
fn recover_incomplete_claims_in(root: &Path) -> Vec<KeptEntry> {
    let mut kept = Vec::new();
    let Ok(read) = std::fs::read_dir(root) else {
        return kept;
    };
    for entry in read.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with(CLAIMED_PREFIX) {
            continue;
        }
        let claimed = entry.path();
        let Some(state_dir) = read_claim_journal(&claimed) else {
            // No journal means either a pre-crash incomplete without a
            // journal (shouldn't happen with new code) or the cleanup
            // already ran. Either way, destroy if stale.
            let origin = infer_origin_dir(root, name_str);
            let api_socket = origin.join(API_SOCKET);
            if !older_than(&claimed, ABANDONED_AFTER) {
                continue;
            }
            let unconfirmed_but_ours = confirmed_firecracker(&claimed, &api_socket).is_none()
                && may_be_ours(&claimed, &api_socket);
            // An interrupted retire, which stops the reaper before the VMM.
            if unconfirmed_but_ours || {
                stop_reaper(&claimed, &origin);
                !destroy(&claimed, &origin, &claimed)
            } {
                kept.push(KeptEntry {
                    dir: claimed,
                    api_socket,
                });
            }
            continue;
        };
        // A claim another launch is adopting right now carries the same journal
        // as one whose claimant died; only the age tells them apart.
        if !older_than(&claimed, INTERRUPTED_CLAIM_AFTER) {
            continue;
        }
        let origin = infer_origin_dir(root, name_str);
        tracing::info!(
            claimed = %claimed.display(),
            state_dir = %state_dir.display(),
            "recovering incomplete idle-pool claim"
        );
        if !destroy(&claimed, &origin, &state_dir) {
            kept.push(KeptEntry {
                api_socket: origin.join(API_SOCKET),
                dir: claimed,
            });
        }
    }
    kept
}

/// Reconstruct the original `idle-*` directory path from a `claimed-*` name.
fn infer_origin_dir(root: &Path, claimed_name: &str) -> PathBuf {
    // claimed_name = "claimed-idle-XXXX-TOKEN". Strip the "claimed-" prefix,
    // then strip the last "-TOKEN" suffix to recover "idle-XXXX".
    let after_prefix = claimed_name
        .strip_prefix(CLAIMED_PREFIX)
        .unwrap_or(claimed_name);
    let origin_name = match after_prefix.rfind('-') {
        Some(pos) if pos > 0 => &after_prefix[..pos],
        _ => after_prefix,
    };
    root.join(origin_name)
}

/// Idle entries of `shape` whose process is running and whose socket has been
/// handed privately to the invoking user, oldest first.
fn ready_entries(root: &Path, shape: IdleShape) -> Vec<PathBuf> {
    let mut entries: Vec<(std::time::SystemTime, PathBuf)> = idle_entries(root)
        .into_iter()
        .filter(|dir| entry_shape(dir) == Some(shape))
        .filter(|dir| is_ready(dir))
        .map(|dir| {
            let created = std::fs::metadata(&dir)
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            (created, dir)
        })
        .collect();
    entries.sort();
    entries.into_iter().map(|(_, dir)| dir).collect()
}

fn idle_entries(root: &Path) -> Vec<PathBuf> {
    let Ok(read) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    read.flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(IDLE_PREFIX))
        })
        .map(|e| e.path())
        .collect()
}

fn entry_shape(dir: &Path) -> Option<IdleShape> {
    IdleShape::parse(&read_private(&dir.join(SHAPE_FILE))?)
}

fn is_ready(dir: &Path) -> bool {
    is_ready_socket(&dir.join(API_SOCKET), effective_uid())
        && confirmed_firecracker(dir, &dir.join(API_SOCKET)).is_some()
}

fn is_ready_socket(socket: &Path, uid: u32) -> bool {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    // The process and socket appear before refill finishes the ownership
    // handoff. Claiming earlier moves the root-owned socket out from under it.
    std::fs::symlink_metadata(socket)
        .is_ok_and(|m| m.file_type().is_socket() && m.uid() == uid && m.mode() & 0o7777 == 0o600)
}

fn read_pid(path: &Path) -> Option<u32> {
    read_private(path)?.trim().parse().ok()
}

/// The pid a record names, while the live process at that pid is the one the
/// record was written for: same pid, same start time. A bare pid, a pid whose
/// process has since been replaced, and an unreadable record all answer `None`.
fn confirmed_pid(record: &Path) -> Option<u32> {
    let record = EndpointPid::parse(&read_private(record)?)?;
    record
        .is_live_and_ours()
        .then(|| u32::try_from(record.pid).ok())
        .flatten()
}

/// The Firecracker an entry's files describe, when its identity record
/// confirms the live process (pid and start time), its pid marker agrees, and
/// that process is the Firecracker serving `entry_socket` — the socket the
/// entry was created with, which its command line still names after a claim
/// renames the entry.
fn confirmed_firecracker(dir: &Path, entry_socket: &Path) -> Option<u32> {
    let pid = confirmed_pid(&dir.join(FC_IDENTITY_FILE))?;
    (read_pid(&dir.join(PID_FILE)) == Some(pid)
        && super::is_firecracker_for_socket(pid, entry_socket).unwrap_or(false))
    .then_some(pid)
}

/// Write a pool-owned file: created fresh, mode 0600, and never through a
/// symlink someone left at the path.
fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(contents)
        .with_context(|| format!("writing {}", path.display()))
}

/// Read a pool-owned file without following a symlink at its path.
fn read_private(path: &Path) -> Option<String> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let mut text = String::new();
    // Pool files hold a pid, a path or a shape: a few hundred bytes at most.
    file.take(64 * 1024).read_to_string(&mut text).ok()?;
    Some(text)
}

/// Create a pool directory readable by its owner alone.
fn create_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .with_context(|| format!("creating {}", path.display()))
}

/// Recheck a claimed candidate before touching the target VM's state.
fn validate_adoption(claimed: &Path, origin_dir: &Path) -> Result<()> {
    if !is_ready_socket(&claimed.join(API_SOCKET), effective_uid()) {
        bail!("the claimed idle Firecracker socket is not private to the invoking user");
    }
    if confirmed_firecracker(claimed, &origin_dir.join(API_SOCKET)).is_none() {
        bail!("the claimed idle Firecracker is no longer the process its entry recorded");
    }
    Ok(())
}

/// The renames after adoption validation, split from its liveness check so they can be
/// exercised without a Firecracker.
fn move_files(
    claimed: &Path,
    origin_dir: &Path,
    state_dir: &Path,
    api_socket: &Path,
) -> Result<()> {
    // What a cold start's launch script clears before it starts a process:
    // a stale API socket and the vsock sockets a previous boot left behind.
    let abs_dir = state_dir.to_string_lossy();
    for stale in [
        api_socket.to_path_buf(),
        PathBuf::from(super::firecracker_vsock_uds_path(&abs_dir)),
        state_dir.join("v.sock"),
        state_dir.join(SPAWN_SCOPE_FILE),
    ] {
        remove_if_present(&stale)?;
    }
    std::fs::rename(claimed.join(API_SOCKET), api_socket)
        .with_context(|| format!("moving the API socket to {}", api_socket.display()))?;
    for name in MOVED_FILES {
        let from = claimed.join(name);
        if from.exists() {
            std::fs::rename(&from, state_dir.join(name))
                .with_context(|| format!("moving {name} into {}", state_dir.display()))?;
        }
    }
    let origin_record = state_dir.join(CLAIM_ORIGIN_FILE);
    remove_if_present(&origin_record)?;
    write_private(
        &origin_record,
        origin_dir.join(API_SOCKET).to_string_lossy().as_bytes(),
    )
    .context("recording the claimed process's original socket")?;
    // Linked, not moved: a hand-over that fails below still stops the process
    // through the entry's record.
    let identity = state_dir.join(FC_IDENTITY_FILE);
    remove_if_present(&identity)?;
    if claimed.join(FC_IDENTITY_FILE).exists() {
        std::fs::hard_link(claimed.join(FC_IDENTITY_FILE), &identity)
            .context("recording the claimed process's identity")?;
    }
    std::fs::rename(claimed.join(PID_FILE), state_dir.join(PID_FILE))
        .context("moving the pid marker")?;
    Ok(())
}

fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing stale {}", path.display())),
    }
}

/// Stop a claimed process that could not be handed over, and forget it.
/// Returns `false`, keeping the entry, when its Firecracker was signalled but
/// not confirmed stopped: its files are the only trace of a live process.
///
/// Only a process its entry's identity record confirms is signalled; a pid
/// marker on its own is never enough.
fn destroy(claimed: &Path, entry: &Path, state_dir: &Path) -> bool {
    let pid_file = [claimed.join(PID_FILE), state_dir.join(PID_FILE)]
        .into_iter()
        .find(|path| path.exists());
    if let Some(pid_file) = pid_file
        && let Some(pid) = confirmed_pid(&claimed.join(FC_IDENTITY_FILE))
        && read_pid(&pid_file) == Some(pid)
        && super::is_firecracker_for_socket(pid, &entry.join(API_SOCKET)).unwrap_or(false)
        && let Err(error) =
            crate::driver::fc::terminate_firecracker_pid("idle Firecracker", pid, &pid_file)
    {
        tracing::warn!(error = %format!("{error:#}"), entry = %claimed.display(), "could not stop a claimed idle Firecracker; its entry is kept");
        return false;
    }
    let _ = std::fs::remove_dir_all(claimed);
    forget_claim_origin(state_dir);
    true
}

/// Stop the reaper watching an entry that has just been claimed. Signalled
/// only while its record confirms the live process (pid and start time) and
/// its command line still names the entry, so a recycled pid is left alone.
fn stop_reaper(claimed: &Path, entry: &Path) {
    let Some(pid) = confirmed_pid(&claimed.join(REAPER_PID_FILE)) else {
        return;
    };
    if cmdline_names(pid, entry) {
        // SAFETY: `kill` takes plain integers and dereferences nothing.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    }
}

/// Whether the command line of `pid` has `path` as one of its arguments.
fn cmdline_names(pid: u32, path: &Path) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|cmdline| {
        let path = path.to_string_lossy();
        cmdline.split(|b| *b == 0).any(|arg| arg == path.as_bytes())
    })
}

/// Start a replacement process of `shape` in the background, unless the pool
/// already holds one or is full.
pub fn refill_in_background(shape: IdleShape) {
    let root = mvm_core::config::fc_idle_pool_dir();
    let spawned = std::thread::Builder::new()
        .name("fc-idle-refill".into())
        .spawn(move || {
            if let Err(error) = refill(&root, shape) {
                tracing::debug!(error = %format!("{error:#}"), "idle Firecracker not refilled");
            }
        });
    if let Err(error) = spawned {
        tracing::debug!(%error, "idle Firecracker refill thread not started");
    }
}

fn refill(root: &Path, shape: IdleShape) -> Result<()> {
    // The reaper is handed paths under `root` and refuses relative ones.
    anyhow::ensure!(
        root.is_absolute(),
        "the idle pool root {} is not absolute",
        root.display()
    );
    super::daemon::validate_required_scope("fc-idle-refill", &shape.bounds())?;
    discard_abandoned(root);
    let entries = idle_entries(root);
    if !needs_refill(&entries, shape) {
        return Ok(());
    }
    // No process is started that nothing would release.
    let reaper = match crate::host::aux_bin::resolve_verified(&POLICY_COORDINATOR) {
        Ok(reaper) => reaper,
        Err(error) => {
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "no idle Firecracker is kept: its reaper, mvm-policy-coordinator, is missing or stale"
                );
            });
            return Ok(());
        }
    };
    match std::fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => bail!("{} is not a directory", root.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_private_dir(root)?,
        Err(e) => return Err(e).with_context(|| format!("reading {}", root.display())),
    }
    let id = entry_id();
    let dir = root.join(format!("{IDLE_PREFIX}{id}"));
    let socket = dir.join(API_SOCKET);
    if !mvm_core::config::fits_unix_socket_path(&socket) {
        bail!("{} is too long for a Unix socket", socket.display());
    }
    create_private_dir(&dir)?;
    write_private(&dir.join(SHAPE_FILE), shape.render().as_bytes())?;
    let scope = super::spawn_scope_prefix(&format!("fc-idle-{id}"), &dir, &shape.bounds())?;
    // The reaper first: if this process dies anywhere below, the entry is still
    // released on time.
    if let Err(error) = spawn_reaper(&reaper, &dir) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(error);
    }
    let abs_dir = dir.to_string_lossy().into_owned();
    super::start_idle_firecracker(&abs_dir, &socket.to_string_lossy(), &scope)
        .context("starting an idle Firecracker")?;
    if confirmed_firecracker(&dir, &socket).is_none() {
        bail!("the idle Firecracker did not record an identity that confirms it");
    }
    // Owned by the invoking user from here, as a launch's socket is after
    // adoption; doing it now keeps it off the claim's path.
    super::adopt_api_socket(&socket.to_string_lossy())?;
    Ok(())
}

/// How long an entry may go without a running process before it is taken to
/// be a refill that died partway (its `mvmctl` exited first, say).
const ABANDONED_AFTER: Duration = Duration::from_secs(10);

/// How long a journaled claim may go without a file moving before its claimant
/// is taken to have died. Generous, because a live adoption on a loaded host
/// is slow and recovering it would kill the process it is handing over.
const INTERRUPTED_CLAIM_AFTER: Duration = Duration::from_secs(120);

/// Stop every idle process the pool holds, with its reaper, and finish any
/// claim whose launcher died. What `machine stop --all` and `machine rm --all`
/// call: afterwards the pool holds only what a live launcher owns — a claim
/// being adopted, and an entry a refill is still starting — and the entries
/// returned: each may still hold a live Firecracker its identity record does
/// not confirm, or holds one that was signalled and did not stop. Neither is
/// signalled again or loses its files. Its reaper, if one still runs, stops
/// the process when its timer ends; after a reboot or a killed reaper nothing
/// does, so the caller reports each entry with the `--api-sock` path the
/// process's command line names, which is how it can be found.
pub fn drain() -> Vec<KeptEntry> {
    drain_in(&mvm_core::config::fc_idle_pool_dir(), |_| {})
}

/// An idle-pool entry a drain left in place, and the `--api-sock` path on the
/// command line of the Firecracker it may hold: the entry's own socket for an
/// `idle-*` entry, the original one for an entry already renamed for retirement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptEntry {
    pub dir: PathBuf,
    pub api_socket: PathBuf,
}

/// `selected` runs after an entry is chosen and before it is taken: where a
/// concurrent claim can still rename it first.
fn drain_in(root: &Path, mut selected: impl FnMut(&Path)) -> Vec<KeptEntry> {
    let mut left = Vec::new();
    for dir in idle_entries(root) {
        let confirmed = confirmed_firecracker(&dir, &dir.join(API_SOCKET)).is_some();
        // An entry whose process is not confirmed yet belongs to a refill
        // still starting it, until it is old enough to be abandoned.
        if !confirmed && !older_than(&dir, ABANDONED_AFTER) {
            continue;
        }
        let api_socket = dir.join(API_SOCKET);
        if !confirmed && may_be_ours(&dir, &api_socket) {
            tracing::warn!(entry = %dir.display(), "an idle entry may still hold a live Firecracker its identity record does not confirm; left in place");
            left.push(KeptEntry { dir, api_socket });
            continue;
        }
        selected(&dir);
        left.extend(retire(&dir).map(|dir| KeptEntry { dir, api_socket }));
    }
    left.extend(recover_incomplete_claims_in(root));
    left
}

/// Whether an entry whose Firecracker is not confirmed may still hold a live
/// process of ours, so it must be neither signalled nor stripped of the files
/// that are its only trace: its identity record confirms a live pid (whatever
/// serves the socket), or the record has no start time to check (missing,
/// unreadable, a bare pid) and the pid marker names a live process. A record
/// whose start time differs proves the recorded process is gone and the pid
/// someone else's; that entry is retired, which signals nothing. Unless that
/// pid is a Firecracker whose command line names `entry_socket`, or its `/proc`
/// entry cannot be read: a start time is read in the reader's time namespace,
/// so a mismatch alone does not prove a process serving our socket is gone.
fn may_be_ours(dir: &Path, entry_socket: &Path) -> bool {
    match read_private(&dir.join(FC_IDENTITY_FILE))
        .as_deref()
        .and_then(EndpointPid::parse)
    {
        Some(record) if record.started.is_some() => {
            record.is_live_and_ours()
                || u32::try_from(record.pid).is_ok_and(|pid| serves_entry(pid, entry_socket))
        }
        _ => read_pid(&dir.join(PID_FILE))
            .and_then(|pid| i32::try_from(pid).ok())
            .is_some_and(crate::host::process_liveness::pid_is_alive),
    }
}

/// Whether `pid` is the Firecracker serving `entry_socket`, or a live process
/// whose `/proc` entry cannot be read to tell.
#[cfg(target_os = "linux")]
fn serves_entry(pid: u32, entry_socket: &Path) -> bool {
    super::is_firecracker_for_socket(pid, entry_socket).unwrap_or_else(|_| {
        std::fs::read(format!("/proc/{pid}/comm")).is_err()
            && i32::try_from(pid).is_ok_and(crate::host::process_liveness::pid_is_alive)
    })
}

/// The idle pool runs on Linux only; elsewhere no process serves an entry.
#[cfg(not(target_os = "linux"))]
fn serves_entry(_pid: u32, _entry_socket: &Path) -> bool {
    false
}

/// Remove only what a crashed process left: entries whose process never came
/// up and claims whose launcher died mid-adoption. A healthy idle process is
/// kept. What `reconcile` and `cache prune` call.
pub fn recover() {
    recover_in(&mvm_core::config::fc_idle_pool_dir());
}

fn recover_in(root: &Path) {
    discard_abandoned(root);
    recover_incomplete_claims_in(root);
}

/// Remove entries whose process never came up, so they do not hold a shape's
/// place in the pool until their reaper's timer runs out.
fn discard_abandoned(root: &Path) {
    for dir in idle_entries(root) {
        if !is_ready(&dir)
            && older_than(&dir, ABANDONED_AFTER)
            && (confirmed_firecracker(&dir, &dir.join(API_SOCKET)).is_some()
                || !may_be_ours(&dir, &dir.join(API_SOCKET)))
        {
            retire(&dir);
        }
    }
}

/// Take an entry out of the pool the way a claim does, by renaming it, so a
/// concurrent claim or reaper cannot act on it too; then stop its reaper and
/// its process. An interruption leaves a claim-shaped entry that
/// [`recover_incomplete_claims_in`] finishes. Returns the renamed entry when
/// its process did not stop and the entry was kept.
fn retire(dir: &Path) -> Option<PathBuf> {
    let name = dir.file_name()?.to_str()?;
    let taken = dir.with_file_name(format!("{CLAIMED_PREFIX}{name}-{}", claim_token()));
    if std::fs::rename(dir, &taken).is_err() {
        return None;
    }
    stop_reaper(&taken, dir);
    (!destroy(&taken, dir, &taken)).then_some(taken)
}

fn older_than(dir: &Path, age: Duration) -> bool {
    std::fs::metadata(dir)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|elapsed| elapsed > age)
}

/// Whether the pool should gain a process of `shape`, given its entries.
fn needs_refill(entries: &[PathBuf], shape: IdleShape) -> bool {
    entries.len() < MAX_IDLE_PROCESSES && !entries.iter().any(|dir| entry_shape(dir) == Some(shape))
}

fn entry_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{:x}{:x}", nanos & 0xffff_ffff_ffff, std::process::id())
}

/// The first argument that runs [`POLICY_COORDINATOR`] as an idle process's
/// reaper, followed by the pool entry and the seconds it may wait for a claim.
pub const REAPER_MODE_ARG: &str = "fc-idle-reap";

/// Seconds the reaper waits for a starting process to write its pid marker.
const PID_MARKER_WAIT_SECS: u32 = 30;

/// The reaper's whole life: wait for the process's pid marker, wait out the
/// idle lifetime, then [`expire`] the entry.
///
/// # Errors
///
/// `args` is not an unclaimed entry of an idle pool, by absolute path,
/// followed by a number of seconds.
pub fn run_reaper(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let (Some(entry), Some(lifetime), None) = (args.next(), args.next(), args.next()) else {
        bail!("usage: {REAPER_MODE_ARG} ENTRY SECONDS");
    };
    let entry = PathBuf::from(entry);
    anyhow::ensure!(
        is_pool_socket_path(&entry.join(API_SOCKET)),
        "{} is not an idle pool entry",
        entry.display()
    );
    let lifetime = lifetime
        .to_str()
        .and_then(|secs| secs.parse().ok())
        .map(Duration::from_secs)
        .context("the idle lifetime must be a number of seconds")?;
    let vmm = recorded_vmm(&entry, PID_MARKER_WAIT_SECS, Duration::from_secs(1));
    std::thread::sleep(lifetime);
    expire(&entry, vmm);
    Ok(())
}

/// The process the entry's pid marker names, with the start time it has now.
/// The marker is written by the starting process, so it is polled for.
fn recorded_vmm(entry: &Path, retries: u32, interval: Duration) -> Option<EndpointPid> {
    for left in (0..=retries).rev() {
        if let Some(pid) = read_pid(&entry.join(PID_FILE)).filter(|pid| *pid > 1) {
            return Some(EndpointPid::of_child(pid));
        }
        if left > 0 {
            std::thread::sleep(interval);
        }
    }
    None
}

/// Release an entry whose time is up. The reaper owns it only if it wins the
/// rename a claim also makes, or if the pool directory itself is gone, since
/// nothing is then left that could claim or find the process. `vmm` is
/// signalled only while it still has its recorded start time and is the
/// Firecracker serving the entry's socket.
fn expire(entry: &Path, vmm: Option<EndpointPid>) {
    let mut expired = entry.as_os_str().to_owned();
    expired.push(".expired");
    let owned =
        std::fs::rename(entry, &expired).is_ok() || !entry.parent().is_some_and(Path::is_dir);
    if owned
        && let Some(vmm) = vmm.filter(EndpointPid::is_live_and_ours)
        && let Ok(pid) = u32::try_from(vmm.pid)
        && super::is_firecracker_for_socket(pid, &entry.join(API_SOCKET)).unwrap_or(false)
    {
        // SAFETY: `kill` takes plain integers and dereferences nothing.
        unsafe { libc::kill(vmm.pid, libc::SIGTERM) };
    }
    let _ = std::fs::remove_dir_all(expired);
}

/// Start `helper` as the reaper of `dir`, in its own session so it outlives
/// the launch, and record it so a claim can stop it.
fn spawn_reaper(helper: &Path, dir: &Path) -> Result<()> {
    let mut command = mvm_core::env_hygiene::helper_command(helper);
    command
        .arg(REAPER_MODE_ARG)
        .arg(dir)
        .arg(idle_lifetime().as_secs().to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    detach_session(&mut command);
    let child = command
        .spawn()
        .context("starting the idle Firecracker reaper")?;
    write_private(
        &dir.join(REAPER_PID_FILE),
        EndpointPid::of_child(child.id()).render().as_bytes(),
    )?;
    Ok(())
}

fn effective_uid() -> u32 {
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(mib: u32) -> IdleShape {
        IdleShape::for_bounds(mib, None).expect("a plain shape")
    }

    #[test]
    fn missing_required_scope_refuses_before_pool_recovery_or_refill() {
        let scratch = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.set("MVM_HOME", scratch.path());
        let empty = scratch.path().join("empty-path");
        std::fs::create_dir(&empty).unwrap();
        env.set("PATH", &empty);
        env.remove("XDG_RUNTIME_DIR");
        env.remove("DBUS_SESSION_BUS_ADDRESS");
        let root = mvm_core::config::fc_idle_pool_dir();
        std::fs::create_dir_all(&root).unwrap();
        let abandoned = root.join("claimed-idle-preserve-1");
        std::fs::create_dir(&abandoned).unwrap();
        std::fs::write(abandoned.join(SHAPE_FILE), shape(512).render()).unwrap();
        let state = scratch.path().join("target");
        let _guard = crate::host::shell::mock::install_handler(|_| {
            panic!("missing bounds must not start an idle VMM")
        });
        let error = claim(
            shape(512),
            &state,
            &state.join(API_SOCKET),
            &mut super::super::FirecrackerGuard::pending(),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("scope unavailable"),
            "{error:#}"
        );
        assert!(abandoned.is_dir(), "refusal must precede claim recovery");
        assert!(!state.exists());
        let error = refill(&root, shape(512)).unwrap_err();
        assert!(
            format!("{error:#}").contains("scope unavailable"),
            "{error:#}"
        );
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        assert!(abandoned.is_dir(), "refusal must precede pool cleanup");
    }

    #[test]
    fn claim_retirement_error_propagates_after_pool_only_cleanup() {
        let scratch = tempfile::tempdir().unwrap();
        let state = scratch.path().join("target");
        std::fs::create_dir(&state).unwrap();
        std::fs::write(state.join(PID_FILE), b"11111").unwrap();
        std::fs::create_dir(state.join(".fc-pid")).unwrap();
        std::fs::write(state.join(API_SOCKET), b"prior socket").unwrap();
        std::fs::write(state.join(CLAIM_ORIGIN_FILE), b"prior origin").unwrap();
        let claimed = entry(scratch.path(), "claimed-idle-test-1", Some(512));
        write_claim_journal(&claimed, "1", &state).unwrap();
        let _handler = crate::host::shell::mock::install_handler(|_| {
            panic!("target retirement refusal must not launch or arm target cleanup");
        });
        let mut guard = super::super::FirecrackerGuard::pending();
        let error = finish_claim(
            &claimed,
            &scratch.path().join("idle-test"),
            &state,
            &state.join(API_SOCKET),
            &mut guard,
        )
        .expect_err("claim must propagate, not return the cold-fallback false");
        assert!(format!("{error:#}").contains("retiring prior Firecracker"));
        assert!(
            !claimed.exists(),
            "pool-owned candidate cleanup is retained"
        );
        assert!(!state.join(PID_FILE).exists(), "first retirement occurred");
        assert!(state.join(".fc-pid").is_dir());
        assert_eq!(
            std::fs::read(state.join(API_SOCKET)).unwrap(),
            b"prior socket"
        );
        assert_eq!(
            std::fs::read(state.join(CLAIM_ORIGIN_FILE)).unwrap(),
            b"prior origin"
        );
        drop(guard);
    }

    #[test]
    fn partial_target_adoption_keeps_cleanup_armed() {
        use std::sync::{Arc, Mutex};
        let scratch = tempfile::tempdir().unwrap();
        let state = scratch.path().join("target");
        std::fs::create_dir(&state).unwrap();
        let claimed = scratch.path().join("claimed");
        std::fs::create_dir(&claimed).unwrap();
        let api = state.join(API_SOCKET);
        std::fs::write(&api, b"old socket bytes").unwrap();
        std::fs::write(state.join(PID_FILE), b"11111").unwrap();
        std::fs::write(state.join(".fc-pid"), b"22222").unwrap();
        let scripts = Arc::new(Mutex::new(Vec::new()));
        let capture = Arc::clone(&scripts);
        let cleanup_state = state.clone();
        let _handler = crate::host::shell::mock::install_handler(move |script| {
            assert!(
                !cleanup_state.join(PID_FILE).exists(),
                "old PID must not reach cleanup"
            );
            assert!(
                !cleanup_state.join(".fc-pid").exists(),
                "no legacy fallback PID"
            );
            capture.lock().unwrap().push(script.to_string());
            crate::host::shell::mock::MockResponse::empty()
        });
        {
            let mut guard = super::super::FirecrackerGuard::pending();
            // Removing the stale target succeeds; moving the missing source fails.
            assert!(!finish_claim(&claimed, &claimed, &state, &api, &mut guard).unwrap());
            assert!(!api.exists(), "fixture reached a partial target effect");
        }
        let scripts = scripts.lock().unwrap();
        assert_eq!(scripts.len(), 1);
        assert!(scripts[0].contains("kill "));
        assert!(!scripts[0].contains("sudo"));
    }

    #[test]
    fn available_scope_with_no_idle_entry_preserves_the_cold_start_choice() {
        let scratch = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.set("MVM_HOME", scratch.path());
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path()).unwrap();
        let state = scratch.path().join("target");
        assert!(
            !claim(
                shape(512),
                &state,
                &state.join(API_SOCKET),
                &mut super::super::FirecrackerGuard::pending(),
            )
            .unwrap()
        );
    }

    /// A reaper is handed its entry's path, so a relative pool would start a
    /// process nothing releases.
    #[test]
    fn refill_refuses_a_relative_pool_root() {
        let error = refill(Path::new("relative/fc-idle"), shape(512)).unwrap_err();
        assert!(format!("{error:#}").contains("absolute"), "{error:#}");
    }

    #[test]
    fn a_missing_reaper_helper_leaves_the_pool_off_and_creates_nothing() {
        let scratch = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.set("MVM_HOME", scratch.path());
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path()).unwrap();
        env.set(POLICY_COORDINATOR.env_var, scratch.path().join("absent"));
        let root = mvm_core::config::fc_idle_pool_dir();

        refill(&root, shape(512)).expect("the pool is off, not broken");

        assert!(!root.exists());
    }

    #[test]
    fn a_launch_with_a_cpu_grant_or_no_memory_size_has_no_shape() {
        let grant = mvm_contract::grants::CpuGrant::Share { millicores: 500 };
        assert_eq!(IdleShape::for_bounds(512, Some(&grant)), None);
        assert_eq!(IdleShape::for_bounds(0, None), None);
        assert_eq!(IdleShape::for_bounds(512, None), Some(shape(512)));
    }

    #[test]
    fn a_shape_round_trips_through_its_file() {
        assert_eq!(IdleShape::parse(&shape(768).render()), Some(shape(768)));
        assert_eq!(IdleShape::parse("memory_mib=0\n"), None);
        assert_eq!(IdleShape::parse("garbage"), None);
    }

    /// The shape fixes the scope's limits, so two launches that would get
    /// different ceilings can never share one.
    #[test]
    fn a_shape_scopes_exactly_what_a_cold_start_of_it_would() {
        assert_eq!(
            shape(512).bounds(),
            mvm_core::spawn_scope::SpawnBounds::for_guest_memory(512).with_cpu_grant(None)
        );
        assert_ne!(shape(512).bounds(), shape(1024).bounds());
    }

    #[test]
    fn the_pool_is_off_when_asked_and_under_cold_residency() {
        assert!(env_allows(None));
        assert!(env_allows(Some("1")));
        assert!(!env_allows(Some("0")));
        assert!(!env_allows(Some("false")));
        assert!(!residency_allows(mvm_core::residency::ResidencyKind::Cold));
        assert!(residency_allows(mvm_core::residency::ResidencyKind::Parked));
        assert!(residency_allows(mvm_core::residency::ResidencyKind::Warm));
    }

    fn entry(root: &Path, name: &str, mib: Option<u32>) -> PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        if let Some(mib) = mib {
            std::fs::write(dir.join(SHAPE_FILE), shape(mib).render()).unwrap();
        }
        dir
    }

    #[test]
    fn the_pool_keeps_one_process_per_shape_and_a_bounded_total() {
        let root = tempfile::tempdir().unwrap();
        assert!(needs_refill(&idle_entries(root.path()), shape(512)));
        entry(root.path(), "idle-a", Some(512));
        assert!(!needs_refill(&idle_entries(root.path()), shape(512)));
        assert!(needs_refill(&idle_entries(root.path()), shape(1024)));
        entry(root.path(), "idle-b", Some(1024));
        assert!(
            !needs_refill(&idle_entries(root.path()), shape(2048)),
            "full at {MAX_IDLE_PROCESSES}"
        );
        // A claimed entry is not idle and does not count.
        entry(root.path(), "claimed-idle-c-1", Some(2048));
        assert_eq!(idle_entries(root.path()).len(), 2);
    }

    /// An entry whose process never came up, or whose socket is missing, is
    /// not offered to a launch.
    #[test]
    fn only_a_running_process_with_its_socket_is_claimable() {
        let root = tempfile::tempdir().unwrap();
        let dir = entry(root.path(), "idle-a", Some(512));
        assert!(ready_entries(root.path(), shape(512)).is_empty(), "no pid");
        std::fs::write(dir.join(PID_FILE), "999999999").unwrap();
        assert!(
            ready_entries(root.path(), shape(512)).is_empty(),
            "dead pid"
        );
    }

    #[test]
    fn an_idle_socket_is_not_claimable_before_its_private_ownership_handoff() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join(API_SOCKET);
        let uid = effective_uid();
        assert!(!is_ready_socket(&socket, uid), "missing socket");
        std::fs::write(&socket, b"not a socket").unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!is_ready_socket(&socket, uid), "regular file");
        std::fs::remove_file(&socket).unwrap();
        let _listener = UnixListener::bind(&socket).unwrap();
        for mode in [0o755, 0o644, 0o666, 0o400] {
            std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(!is_ready_socket(&socket, uid), "unadopted mode {mode:o}");
        }
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            !is_ready_socket(&socket, uid.wrapping_add(1)),
            "private socket still owned by the launcher, not the caller"
        );
        assert!(is_ready_socket(&socket, uid), "handoff complete");

        let claimed = dir.path().join("claimed.socket");
        std::fs::rename(&socket, &claimed).unwrap();
        assert!(is_ready_socket(&claimed, uid), "rename preserves custody");
        std::os::unix::fs::symlink(&claimed, &socket).unwrap();
        assert!(!is_ready_socket(&socket, uid), "symlink is not a socket");
        std::fs::set_permissions(&claimed, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            !is_ready_socket(&claimed, uid),
            "selection must recheck permissions after a rename"
        );
    }

    #[test]
    fn adoption_rechecks_socket_permissions_before_moving_any_files() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let claimed = root.path().join("claimed-idle-a-1");
        create_private_dir(&claimed).unwrap();
        let socket = claimed.join(API_SOCKET);
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o644)).unwrap();
        let state = tempfile::tempdir().unwrap();
        let api = state.path().join(API_SOCKET);
        let error = validate_adoption(&claimed, &root.path().join("idle-a")).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not private to the invoking user")
        );
        assert!(socket.exists(), "rejection must not move the socket");
        assert!(!api.exists(), "rejection must not adopt an unready socket");
    }

    #[test]
    fn a_claim_origin_is_honoured_only_when_it_names_a_pool_socket() {
        let state = tempfile::tempdir().unwrap();
        let api = state.path().join(API_SOCKET);
        assert_eq!(claim_origin_for(&api), None);

        let pool_socket = mvm_core::config::fc_idle_pool_dir_at("/srv/state")
            .join("idle-1f")
            .join(API_SOCKET);
        std::fs::write(
            state.path().join(CLAIM_ORIGIN_FILE),
            pool_socket.to_string_lossy().as_bytes(),
        )
        .unwrap();
        assert_eq!(claim_origin_for(&api), Some(pool_socket));

        for other in [
            "/srv/state/vms/other/fc.socket",
            "/srv/state/fc-idle/idle-1f/other.sock",
            "relative/fc-idle/idle-1f/fc.socket",
            "/srv/state/fc-idle/claimed-1f/fc.socket",
        ] {
            std::fs::write(state.path().join(CLAIM_ORIGIN_FILE), other).unwrap();
            assert_eq!(claim_origin_for(&api), None, "{other}");
        }
        forget_claim_origin(state.path());
        assert!(!state.path().join(CLAIM_ORIGIN_FILE).exists());
    }

    /// The hand-over moves every file a cold start would have put in the state
    /// dir, the pid marker last, and records where the socket came from.
    #[test]
    fn adopting_moves_the_process_files_into_the_state_dir() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let claimed = entry(root.path(), "claimed-idle-a-1", Some(512));
        let origin = root.path().join("idle-a");
        // A real socket, so the move is the move a launch makes.
        let listener = std::os::unix::net::UnixListener::bind(claimed.join(API_SOCKET)).unwrap();
        for name in MOVED_FILES {
            std::fs::write(claimed.join(name), name).unwrap();
        }
        // This test process stands in for Firecracker only through the pid
        // probe, so the hand-over is driven past it directly.
        std::fs::write(claimed.join(PID_FILE), "1").unwrap();
        std::fs::write(state.path().join(SPAWN_SCOPE_FILE), "stale.scope").unwrap();
        // A failed launch signals only a pid its state dir's record confirms.
        std::fs::write(claimed.join(FC_IDENTITY_FILE), "1 7\n").unwrap();
        std::fs::write(state.path().join(FC_IDENTITY_FILE), "9 9\n").unwrap();
        let api = state.path().join(API_SOCKET);

        move_files(&claimed, &origin, state.path(), &api).expect("moved");
        assert_eq!(
            std::fs::read_to_string(state.path().join(FC_IDENTITY_FILE)).unwrap(),
            "1 7\n"
        );

        assert!(
            std::os::unix::net::UnixStream::connect(&api).is_ok(),
            "same listener"
        );
        drop(listener);
        for name in MOVED_FILES {
            assert_eq!(
                std::fs::read_to_string(state.path().join(name)).unwrap(),
                *name
            );
        }
        assert_eq!(
            std::fs::read_to_string(state.path().join(PID_FILE)).unwrap(),
            "1"
        );
        assert_eq!(
            std::fs::read_to_string(state.path().join(CLAIM_ORIGIN_FILE)).unwrap(),
            origin.join(API_SOCKET).to_string_lossy()
        );
    }

    /// An idle process scoped without a mechanism leaves no scope record, and
    /// a stale one from an earlier boot of the VM must not be read back as
    /// this process's.
    #[test]
    fn adopting_without_a_scope_record_clears_a_stale_one() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let claimed = entry(root.path(), "claimed-idle-a-1", Some(512));
        let _listener = std::os::unix::net::UnixListener::bind(claimed.join(API_SOCKET)).unwrap();
        std::fs::write(claimed.join(PID_FILE), "1").unwrap();
        std::fs::write(state.path().join(SPAWN_SCOPE_FILE), "stale.scope").unwrap();
        move_files(
            &claimed,
            &root.path().join("idle-a"),
            state.path(),
            &state.path().join(API_SOCKET),
        )
        .expect("moved");
        assert!(!state.path().join(SPAWN_SCOPE_FILE).exists());
    }

    /// A VM whose sockets fell back to the short `/tmp` namespace cannot take
    /// a process whose socket is renamed into its state dir.
    #[test]
    fn a_vm_whose_socket_is_outside_its_state_dir_starts_its_own_process() {
        let state = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        assert!(
            !claim(
                shape(512),
                state.path(),
                &elsewhere.path().join(API_SOCKET),
                &mut super::super::FirecrackerGuard::pending(),
            )
            .expect("ineligible socket is not a claim")
        );
    }

    #[cfg(target_os = "linux")]
    /// A stand-in reaper whose argv names `entry`, in its own session.
    /// The shell blocks on its stdin without spawning a grandchild.
    fn session_child(entry: &Path) -> std::process::Child {
        // Another test may have emptied the process-wide PATH; taking the env lock keeps
        // this spawn out of that window.
        let _env = mvm_core::util::test_env::TestEnv::new();
        let child = std::process::Command::new("setsid")
            .args(["sh", "-c", "read -r idle", "mvm-fc-idle-reaper"])
            .arg(entry)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .expect("spawn a stand-in process");
        wait_until_exec(&child, entry);
        child
    }

    /// Wait until `child` runs its own program: its command line names `arg`.
    /// `spawn` can return while `/proc/<pid>/cmdline` still shows this test
    /// process's command line, or nothing mid-exec; a check that reads it then
    /// takes the child for a stranger, as a recycled pid would be.
    #[cfg(target_os = "linux")]
    fn wait_until_exec(child: &std::process::Child, arg: &Path) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !cmdline_names(child.id(), arg) {
            assert!(
                std::time::Instant::now() < deadline,
                "pid {} never named {} on its command line: {}",
                child.id(),
                arg.display(),
                proc_state(child.id())
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// What `/proc` says about `pid`, for a failure message.
    #[cfg(target_os = "linux")]
    fn proc_state(pid: u32) -> String {
        format!(
            "stat={:?} cmdline={:?}",
            std::fs::read_to_string(format!("/proc/{pid}/stat")).ok(),
            std::fs::read(format!("/proc/{pid}/cmdline"))
                .ok()
                .map(|c| String::from_utf8_lossy(&c).replace('\0', " "))
        )
    }

    /// The reaper outlives the launch that starts it, so it must not keep a
    /// lock the launching process inherited: a reaper holding a harness's
    /// `LIVE.lock` descriptor once stalled every later `flock` on that file.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_reaper_does_not_keep_a_lock_its_launcher_inherited() {
        use std::os::fd::AsRawFd;
        let _env = mvm_core::util::test_env::TestEnv::new();
        let scratch = tempfile::tempdir().unwrap();
        let entry = scratch.path().join("entry");
        std::fs::create_dir(&entry).unwrap();
        // A stand-in for the helper binary that just stays up.
        let helper = scratch.path().join("helper");
        std::fs::write(&helper, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&helper, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        let lock = scratch.path().join("LIVE.lock");
        let held = std::fs::File::create(&lock).unwrap();
        // SAFETY: descriptor flags and an advisory lock on a file this test owns.
        unsafe {
            assert_eq!(libc::fcntl(held.as_raw_fd(), libc::F_SETFD, 0), 0);
            assert_eq!(libc::flock(held.as_raw_fd(), libc::LOCK_EX), 0);
        }

        spawn_reaper(&helper, &entry).unwrap();
        // Inheritable only while the reaper spawns, so a concurrent test's raw
        // child in this same process cannot pick the lock up afterwards.
        // SAFETY: descriptor flags of a file this test owns.
        let marked = unsafe { libc::fcntl(held.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
        assert_eq!(marked, 0);
        drop(held);
        let next = std::fs::File::open(&lock).unwrap();
        // SAFETY: an advisory lock on a file this test owns.
        let acquired = unsafe { libc::flock(next.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        stop_reaper(&entry, &entry);

        assert_eq!(acquired, 0, "the reaper kept the lock");
    }

    #[cfg(target_os = "linux")]
    fn alive(child: &mut std::process::Child) -> bool {
        match child.try_wait() {
            Ok(status) => status.is_none(),
            // The stop under test already collected its exit.
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => false,
            Err(error) => panic!("try_wait: {error}"),
        }
    }

    /// Assert that `child` exits and is collected within a generous bound:
    /// the suite runs thousands of tests in parallel on a loaded runner.
    #[cfg(target_os = "linux")]
    fn assert_gone(child: &mut std::process::Child, what: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while alive(child) {
            assert!(
                std::time::Instant::now() < deadline,
                "{what}: pid {} still runs after 30 s: {}",
                child.id(),
                proc_state(child.id())
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(target_os = "linux")]
    fn record(child: &std::process::Child) -> EndpointPid {
        EndpointPid::of_child(child.id())
    }

    /// A bare pid, and a live process whose start time is not the recorded
    /// one, are never confirmed; only the exact record is.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_pid_with_its_recorded_start_time_is_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = session_child(dir.path());
        let real = record(&child);
        let file = dir.path().join(REAPER_PID_FILE);

        std::fs::write(&file, child.id().to_string()).unwrap();
        assert_eq!(confirmed_pid(&file), None, "a bare pid proves nothing");

        let recycled = EndpointPid {
            started: real.started.map(|started| started + 1),
            ..real
        };
        std::fs::write(&file, recycled.render()).unwrap();
        assert_eq!(confirmed_pid(&file), None, "another process at that pid");

        std::fs::write(&file, real.render()).unwrap();
        assert_eq!(confirmed_pid(&file), Some(child.id()));
        let _ = child.kill();
        let _ = child.wait();
    }

    /// A reaper is signalled only through a record that confirms it. A bare
    /// pid or a wrong start time leaves the live process alone.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_reaper_is_never_signalled_through_a_bare_or_stale_record() {
        let root = tempfile::tempdir().unwrap();
        let entry = root.path().join("idle-a");
        let claimed = entry_dir_for_claim(root.path());
        let mut child = session_child(&entry);
        let real = record(&child);
        let file = claimed.join(REAPER_PID_FILE);

        std::fs::write(&file, child.id().to_string()).unwrap();
        stop_reaper(&claimed, &entry);
        std::thread::sleep(Duration::from_millis(100));
        assert!(alive(&mut child), "signalled through a bare pid");

        let stale = EndpointPid {
            started: real.started.map(|started| started + 1),
            ..real
        };
        std::fs::write(&file, stale.render()).unwrap();
        stop_reaper(&claimed, &entry);
        std::thread::sleep(Duration::from_millis(100));
        assert!(alive(&mut child), "signalled through a wrong start time");

        std::fs::write(&file, real.render()).unwrap();
        stop_reaper(&claimed, &entry);
        assert_gone(&mut child, "the confirmed reaper is stopped");
    }

    /// Destroying a claim never signals a process its identity record does not
    /// confirm, whatever the pid marker says.
    #[cfg(target_os = "linux")]
    #[test]
    fn destroy_never_signals_a_bare_or_stale_pid() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let mut child = session_child(root.path());
        let real = record(&child);
        for identity in [
            child.id().to_string(),
            EndpointPid {
                started: real.started.map(|started| started + 1),
                ..real
            }
            .render(),
        ] {
            let claimed = entry_dir_for_claim(root.path());
            std::fs::write(claimed.join(PID_FILE), child.id().to_string()).unwrap();
            std::fs::write(claimed.join(FC_IDENTITY_FILE), identity).unwrap();
            destroy(&claimed, root.path(), state.path());
            std::thread::sleep(Duration::from_millis(100));
            assert!(alive(&mut child), "signalled through an unconfirmed record");
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    #[cfg(target_os = "linux")]
    fn entry_dir_for_claim(root: &Path) -> PathBuf {
        let dir = root.join(format!("claimed-idle-a-{}", claim_token()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The claim token never contains the caller's PID as a plain decimal
    /// number, so it cannot be confused with a signalling target.
    #[test]
    fn a_claim_token_is_not_a_bare_pid() {
        let token = claim_token();
        assert!(
            token.parse::<u32>().is_err() || token.len() > 10,
            "the token must not look like a bare PID: {token}"
        );
        // Tokens are non-empty hex strings.
        assert!(!token.is_empty());
        assert!(
            token.chars().all(|c| c.is_ascii_hexdigit()),
            "token must be hex: {token}"
        );
    }

    /// A claim journal round-trips the target state dir.
    #[test]
    fn a_claim_journal_round_trips() {
        let root = tempfile::tempdir().unwrap();
        let claimed = entry(root.path(), "claimed-idle-x-aabbccdd", None);
        let state = Path::new("/srv/state/vms/test-vm");
        write_claim_journal(&claimed, "11223344", state).unwrap();
        assert_eq!(
            read_claim_journal(&claimed),
            None,
            "another claim's journal"
        );
        write_claim_journal(&claimed, "aabbccdd", state).unwrap();
        assert_eq!(read_claim_journal(&claimed), Some(state.to_path_buf()));
    }

    /// The origin dir name is recovered from a claimed entry's name.
    #[test]
    fn infer_origin_dir_reconstructs_the_idle_entry() {
        let root = Path::new("/pool");
        assert_eq!(
            infer_origin_dir(root, "claimed-idle-abc-deadbeef01234567"),
            root.join("idle-abc")
        );
    }

    /// Recovery cleans up a claimed entry with a journal.
    #[test]
    fn recovery_destroys_incomplete_claims_with_journals() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        // Simulate a crash: create a claimed entry with a journal but no
        // completed adoption.
        let claimed = entry(root.path(), "claimed-idle-x-aabbccdd", Some(512));
        write_claim_journal(&claimed, "aabbccdd", state.path()).unwrap();
        assert!(claimed.exists());

        // A claim another launch is adopting right now is left alone.
        recover_incomplete_claims_in(root.path());
        assert!(claimed.exists(), "a live claim must not be recovered");

        let long_ago = std::time::SystemTime::now() - INTERRUPTED_CLAIM_AFTER * 2;
        std::fs::File::open(&claimed)
            .unwrap()
            .set_modified(long_ago)
            .unwrap();
        recover_incomplete_claims_in(root.path());

        assert!(!claimed.exists(), "the incomplete claim must be removed");
    }

    fn age(dir: &Path, by: Duration) {
        std::fs::File::open(dir)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - by)
            .unwrap();
    }

    /// Drain empties the pool of everything nobody else is in the middle of:
    /// abandoned entries and crashed claims go; a refill still starting its
    /// process and a claim another launcher is adopting stay with their owners.
    #[test]
    fn drain_empties_the_pool_except_what_a_live_launcher_owns() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let abandoned = entry(root.path(), "idle-abandoned", Some(512));
        let starting = entry(root.path(), "idle-starting", Some(512));
        let crashed = entry(root.path(), "claimed-idle-crashed-aabbccdd", Some(512));
        write_claim_journal(&crashed, "aabbccdd", state.path()).unwrap();
        let adopting = entry(root.path(), "claimed-idle-adopting-11223344", Some(512));
        write_claim_journal(&adopting, "11223344", state.path()).unwrap();
        age(&abandoned, ABANDONED_AFTER * 2);
        age(&crashed, INTERRUPTED_CLAIM_AFTER * 2);

        drain_in(root.path(), |_| {});

        let mut left: Vec<_> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["claimed-idle-adopting-11223344", "idle-starting"]);
        assert!(starting.is_dir() && adopting.is_dir());
    }

    /// Recovery after a crash takes only what a dead process left: a healthy
    /// young entry is the pool doing its job and is kept.
    #[test]
    fn recovery_takes_abandoned_entries_and_crashed_claims_only() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let abandoned = entry(root.path(), "idle-abandoned", Some(512));
        entry(root.path(), "idle-young", Some(512));
        let crashed = entry(root.path(), "claimed-idle-crashed-aabbccdd", Some(512));
        write_claim_journal(&crashed, "aabbccdd", state.path()).unwrap();
        age(&abandoned, ABANDONED_AFTER * 2);
        age(&crashed, INTERRUPTED_CLAIM_AFTER * 2);

        recover_in(root.path());

        let left: Vec<_> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(left, ["idle-young"]);
    }

    /// An entry whose pid marker names a live process that its identity record
    /// does not confirm is neither signalled nor removed: the drain reports it.
    /// An abandoned entry with no process next to it still goes.
    #[test]
    fn drain_keeps_and_reports_an_entry_whose_identity_does_not_confirm() {
        let root = tempfile::tempdir().unwrap();
        let unconfirmed = entry(root.path(), "idle-unconfirmed", Some(512));
        let abandoned = entry(root.path(), "idle-abandoned", Some(512));
        let mut live = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn a live process");
        std::fs::write(unconfirmed.join(PID_FILE), live.id().to_string()).unwrap();
        // A bare pid is no identity record.
        std::fs::write(unconfirmed.join(FC_IDENTITY_FILE), live.id().to_string()).unwrap();
        age(&unconfirmed, ABANDONED_AFTER * 2);
        age(&abandoned, ABANDONED_AFTER * 2);

        let left = drain_in(root.path(), |_| {});

        let still_running = live.try_wait().unwrap().is_none();
        let _ = live.kill();
        let _ = live.wait();
        assert_eq!(
            left,
            [KeptEntry {
                api_socket: unconfirmed.join(API_SOCKET),
                dir: unconfirmed.clone(),
            }]
        );
        assert!(still_running, "an unconfirmed pid was signalled");
        assert!(
            unconfirmed.join(PID_FILE).is_file(),
            "its files were removed"
        );
        assert!(!abandoned.exists());
    }

    /// An identity record whose start time differs from the live process at
    /// its pid proves the recorded Firecracker is gone and the pid reused: the
    /// entry is retired, its files removed, and that process left alone.
    #[test]
    fn drain_retires_an_entry_whose_recorded_process_is_provably_gone() {
        let root = tempfile::tempdir().unwrap();
        let reused = entry(root.path(), "idle-reused", Some(512));
        let mut live = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn a live process");
        let real = EndpointPid::of_child(live.id());
        assert!(real.started.is_some(), "this host reads start times");
        let gone = EndpointPid {
            started: real.started.map(|started| started + 1),
            ..real
        };
        std::fs::write(reused.join(PID_FILE), live.id().to_string()).unwrap();
        std::fs::write(reused.join(FC_IDENTITY_FILE), gone.render()).unwrap();
        age(&reused, ABANDONED_AFTER * 2);

        let left = drain_in(root.path(), |_| {});

        let still_running = live.try_wait().unwrap().is_none();
        let _ = live.kill();
        let _ = live.wait();
        assert!(left.is_empty(), "{left:?}");
        assert!(still_running, "a reused pid was signalled");
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }

    /// Recovery keeps a journal-less claimed entry (an interrupted retire)
    /// while its pid marker names a live process and no identity record says
    /// whose it is: the files are the only trace of what may be our process.
    #[test]
    fn recovery_keeps_an_interrupted_retire_that_may_hold_our_process() {
        let root = tempfile::tempdir().unwrap();
        let taken = entry(root.path(), "claimed-idle-cut-aabbccdd", Some(512));
        let mut live = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn a live process");
        std::fs::write(taken.join(PID_FILE), live.id().to_string()).unwrap();
        age(&taken, ABANDONED_AFTER * 2);

        recover_in(root.path());

        let still_running = live.try_wait().unwrap().is_none();
        let _ = live.kill();
        let _ = live.wait();
        assert!(still_running, "an unconfirmed pid was signalled");
        assert!(taken.join(PID_FILE).is_file(), "the entry lost its files");
    }

    /// An interrupted retire that recovery keeps is reported by the drain
    /// too, with the socket its process was started with, so `stop --all`
    /// never reports success while it remains.
    #[test]
    fn drain_reports_an_interrupted_retire_it_keeps() {
        let root = tempfile::tempdir().unwrap();
        let taken = entry(root.path(), "claimed-idle-cut-aabbccdd", Some(512));
        let mut live = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn a live process");
        std::fs::write(taken.join(PID_FILE), live.id().to_string()).unwrap();
        age(&taken, ABANDONED_AFTER * 2);

        let left = drain_in(root.path(), |_| {});

        let _ = live.kill();
        let _ = live.wait();
        assert_eq!(
            left,
            [KeptEntry {
                dir: taken,
                api_socket: root.path().join("idle-cut").join(API_SOCKET),
            }]
        );
    }

    /// A claim and a drain both take an entry by renaming it, so exactly one
    /// wins. A claim that renames an entry between the drain choosing it and
    /// taking it keeps it, journal and all; an entry the drain took first is
    /// gone from the path a later claim renames.
    #[test]
    fn a_claim_and_a_drain_never_both_take_one_entry() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let raced = entry(root.path(), "idle-raced", Some(512));
        let drained = entry(root.path(), "idle-drained", Some(512));
        age(&raced, ABANDONED_AFTER * 2);
        age(&drained, ABANDONED_AFTER * 2);
        let claimed = root.path().join("claimed-idle-raced-aabbccdd");

        let left = drain_in(root.path(), |dir| {
            if dir == raced {
                write_claim_journal(dir, "aabbccdd", state.path()).unwrap();
                std::fs::rename(dir, &claimed).unwrap();
            }
        });

        assert!(left.is_empty(), "{left:?}");
        assert_eq!(
            read_claim_journal(&claimed),
            Some(state.path().to_path_buf())
        );
        assert!(
            std::fs::rename(&drained, root.path().join("claimed-idle-drained-11223344")).is_err(),
            "a claim after the drain finds nothing to rename"
        );
        let mut names: Vec<_> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["claimed-idle-raced-aabbccdd"]);
    }

    /// Recovery, which runs before every lifecycle command and in the drain,
    /// never takes an entry a claim has just renamed: the claim's journal is
    /// there from the moment the rename is.
    #[test]
    fn recovery_never_takes_an_entry_a_claim_just_renamed() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let ready = entry(root.path(), "idle-ready", Some(512));
        age(&ready, ABANDONED_AFTER * 2);

        let claimed = take_for_claim(&ready, state.path(), |claimed| {
            recover_incomplete_claims_in(root.path());
            drain_in(root.path(), |_| {});
            assert!(claimed.is_dir(), "recovery took a claim mid-flight");
        })
        .expect("the claim takes the entry");

        assert_eq!(
            read_claim_journal(&claimed),
            Some(state.path().to_path_buf())
        );
    }

    /// Kills every process still running when dropped, so a failed assert
    /// leaves nothing behind.
    #[cfg(target_os = "linux")]
    struct Reaped(Vec<std::process::Child>);

    #[cfg(target_os = "linux")]
    impl Drop for Reaped {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    /// A stand-in Firecracker: a shell copied under the name `firecracker`,
    /// so `/proc/<pid>/comm` reads `firecracker`, whose command line names
    /// `entry`'s API socket the way a pool process's does.
    #[cfg(target_os = "linux")]
    fn fake_firecracker(bin_dir: &Path, entry: &Path) -> std::process::Child {
        named_firecracker(
            bin_dir,
            &["firecracker", "--api-sock"],
            &entry.join(API_SOCKET),
        )
    }

    /// A blocking stand-in Firecracker with `args`, then `socket`, after `-c`.
    #[cfg(target_os = "linux")]
    fn named_firecracker(bin_dir: &Path, args: &[&str], socket: &Path) -> std::process::Child {
        let mut argv: Vec<&std::ffi::OsStr> = args.iter().map(std::ffi::OsStr::new).collect();
        argv.push(socket.as_os_str());
        let child = super::super::stand_in::spawn(bin_dir, &argv);
        wait_until_exec(&child, socket);
        child
    }

    /// Draining retires a healthy idle process: its confirmed Firecracker
    /// and its reaper are both stopped, though the entry is young.
    #[cfg(target_os = "linux")]
    #[test]
    fn drain_stops_a_healthy_idle_firecracker_and_its_reaper() {
        let root = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let dir = entry(root.path(), "idle-healthy", Some(512));
        let mut procs = Reaped(vec![
            fake_firecracker(bin.path(), &dir),
            session_child(&dir),
        ]);
        std::fs::write(dir.join(FC_IDENTITY_FILE), record(&procs.0[0]).render()).unwrap();
        std::fs::write(dir.join(PID_FILE), procs.0[0].id().to_string()).unwrap();
        std::fs::write(dir.join(REAPER_PID_FILE), record(&procs.0[1]).render()).unwrap();
        assert!(confirmed_firecracker(&dir, &dir.join(API_SOCKET)).is_some());

        drain_in(root.path(), |_| {});

        assert_gone(&mut procs.0[0], "the idle Firecracker is stopped");
        assert_gone(&mut procs.0[1], "its reaper is stopped");
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }

    /// The start time in a record is what stands between a drain and a
    /// recycled pid: a process whose command line names the entry, exactly as
    /// its reaper's does, is spared when its start time is not the recorded
    /// one, and stopped when it is.
    #[cfg(target_os = "linux")]
    #[test]
    fn drain_never_signals_a_pid_whose_start_time_differs() {
        let root = tempfile::tempdir().unwrap();
        let spared_dir = entry(root.path(), "idle-recycled", Some(512));
        let stopped_dir = entry(root.path(), "idle-recorded", Some(512));
        let mut procs = Reaped(vec![
            session_child(&spared_dir),
            session_child(&stopped_dir),
        ]);
        let real = record(&procs.0[0]);
        let recycled = EndpointPid {
            started: real.started.map(|started| started + 1),
            ..real
        };
        std::fs::write(spared_dir.join(REAPER_PID_FILE), recycled.render()).unwrap();
        std::fs::write(
            stopped_dir.join(REAPER_PID_FILE),
            record(&procs.0[1]).render(),
        )
        .unwrap();
        age(&spared_dir, ABANDONED_AFTER * 2);
        age(&stopped_dir, ABANDONED_AFTER * 2);

        drain_in(root.path(), |_| {});

        assert_gone(&mut procs.0[1], "the recorded process is stopped");
        assert!(
            alive(&mut procs.0[0]),
            "another start time is never signalled"
        );
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }

    /// A start time that differs does not retire an entry whose pid is a
    /// Firecracker naming the entry's socket: start times are read in the
    /// reader's time namespace, so the mismatch alone proves nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn drain_keeps_a_firecracker_serving_the_entry_whatever_its_start_time_reads() {
        let root = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let dir = entry(root.path(), "idle-skewed", Some(512));
        let mut procs = Reaped(vec![fake_firecracker(bin.path(), &dir)]);
        let real = record(&procs.0[0]);
        let skewed = EndpointPid {
            started: real.started.map(|started| started + 1),
            ..real
        };
        std::fs::write(dir.join(FC_IDENTITY_FILE), skewed.render()).unwrap();
        std::fs::write(dir.join(PID_FILE), procs.0[0].id().to_string()).unwrap();
        age(&dir, ABANDONED_AFTER * 2);

        let left = drain_in(root.path(), |_| {});

        assert_eq!(left.len(), 1, "{left:?}");
        assert!(
            alive(&mut procs.0[0]),
            "a Firecracker serving the entry was signalled"
        );
        assert!(dir.join(PID_FILE).is_file());
    }

    /// A process merely named `firecracker`, with the entry's socket as a
    /// stray argument rather than the value of `--api-sock`, is not the
    /// entry's VMM.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_merely_named_firecracker_with_the_socket_as_a_stray_argument_is_not_the_entrys_vmm()
     {
        let bin = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let dir = entry(root.path(), "idle-decoy", Some(512));
        let mut decoy = Reaped(vec![named_firecracker(
            bin.path(),
            &["decoy"],
            &dir.join(API_SOCKET),
        )]);

        let named = serves_entry(decoy.0[0].id(), &dir.join(API_SOCKET));

        assert!(alive(&mut decoy.0[0]));
        assert!(!named, "a stray argument was taken for --api-sock");
    }

    /// Recovering a retire interrupted after its rename stops the reaper the
    /// retire had not reached yet.
    #[cfg(target_os = "linux")]
    #[test]
    fn recovering_an_interrupted_retire_stops_its_reaper() {
        let root = tempfile::tempdir().unwrap();
        let origin = root.path().join("idle-cut");
        let taken = entry(root.path(), "claimed-idle-cut-aabbccdd", Some(512));
        let mut procs = Reaped(vec![session_child(&origin)]);
        std::fs::write(taken.join(REAPER_PID_FILE), record(&procs.0[0]).render()).unwrap();
        age(&taken, ABANDONED_AFTER * 2);

        recover_in(root.path());

        assert_gone(&mut procs.0[0], "the reaper is stopped");
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }

    /// Pool files are created fresh, owner-only, and never through a symlink.
    #[test]
    fn pool_files_are_private_and_never_written_through_a_symlink() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(SHAPE_FILE);
        write_private(&file, b"memory_mib=512\n").unwrap();
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(write_private(&file, b"again").is_err(), "never overwritten");

        let target = dir.path().join("target");
        std::fs::write(&target, "untouched").unwrap();
        let link = dir.path().join(REAPER_PID_FILE);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_private(&link, b"1").is_err());
        assert_eq!(read_private(&link), None, "not read through a symlink");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");

        let sub = dir.path().join("pool");
        create_private_dir(&sub).unwrap();
        assert_eq!(
            std::fs::metadata(&sub).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    /// A pool entry holding a stand-in Firecracker, and the record the reaper
    /// takes of it when its pid marker appears.
    #[cfg(target_os = "linux")]
    fn watched(root: &Path, bin: &Path) -> (PathBuf, Reaped, EndpointPid) {
        let dir = entry(root, &format!("idle-{}", claim_token()), Some(512));
        let procs = Reaped(vec![fake_firecracker(bin, &dir)]);
        std::fs::write(dir.join(PID_FILE), procs.0[0].id().to_string()).unwrap();
        let vmm = recorded_vmm(&dir, 0, Duration::ZERO).expect("the marker names it");
        (dir, procs, vmm)
    }

    fn names_in(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_unclaimed_process_is_reaped_when_its_time_is_up() {
        let root = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let pool = root.path().join("fc-idle");
        std::fs::create_dir(&pool).unwrap();
        let (dir, mut procs, _) = watched(&pool, bin.path());

        run_reaper([dir.into_os_string(), "0".into()].into_iter()).unwrap();

        assert_gone(&mut procs.0[0], "the unclaimed Firecracker is stopped");
        assert!(names_in(&pool).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_claim_that_beats_the_timer_keeps_its_process() {
        let root = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        let (dir, mut procs, vmm) = watched(root.path(), bin.path());
        let claimed = take_for_claim(&dir, state.path(), |_| {}).expect("the claim wins");

        expire(&dir, Some(vmm));

        std::thread::sleep(Duration::from_millis(100));
        assert!(alive(&mut procs.0[0]), "a claimed process was signalled");
        assert!(claimed.join(PID_FILE).is_file(), "the claim lost its files");
    }

    /// Claim and expiry started together: the rename picks one winner, and the
    /// process dies exactly when the reaper is it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_claim_racing_the_timer_has_exactly_one_winner() {
        let root = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        for _ in 0..20 {
            let (dir, mut procs, vmm) = watched(root.path(), bin.path());
            let start = std::sync::Barrier::new(2);
            let claimed = std::thread::scope(|scope| {
                let claim = scope.spawn(|| {
                    start.wait();
                    take_for_claim(&dir, state.path(), |_| {})
                });
                start.wait();
                expire(&dir, Some(vmm));
                claim.join().expect("the claiming thread")
            });
            match claimed {
                Some(claimed) => {
                    assert!(alive(&mut procs.0[0]), "both sides took the process");
                    assert!(claimed.is_dir());
                    std::fs::remove_dir_all(claimed).unwrap();
                }
                None => assert_gone(&mut procs.0[0], "nobody took the process"),
            }
            assert!(names_in(root.path()).is_empty());
        }
    }

    /// Another start time at the recorded pid, or a Firecracker serving some
    /// other socket, is not the process the reaper was left to watch.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_reaper_never_signals_a_reused_pid() {
        let root = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let (dir, mut procs, vmm) = watched(root.path(), bin.path());
        let reused = EndpointPid {
            started: vmm.started.map(|started| started + 1),
            ..vmm
        };
        expire(&dir, Some(reused));

        let other = entry(root.path(), "idle-other", Some(512));
        expire(&other, Some(vmm));

        std::thread::sleep(Duration::from_millis(100));
        assert!(
            alive(&mut procs.0[0]),
            "a process not its own was signalled"
        );
        assert!(names_in(root.path()).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_deleted_pool_directory_still_releases_the_process() {
        let home = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        let root = home.path().join("fc-idle");
        std::fs::create_dir(&root).unwrap();
        let (dir, mut procs, vmm) = watched(&root, bin.path());
        std::fs::remove_dir_all(&root).unwrap();

        expire(&dir, Some(vmm));

        assert_gone(&mut procs.0[0], "nothing is left that could claim it");
    }

    #[test]
    fn expiry_removes_its_own_entry_and_leaves_a_claimed_one() {
        let root = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        expire(&entry(root.path(), "idle-unclaimed", Some(512)), None);
        assert!(names_in(root.path()).is_empty());

        let taken = entry(root.path(), "idle-taken", Some(512));
        let claimed = take_for_claim(&taken, state.path(), |_| {}).expect("claim");
        expire(&taken, None);
        assert!(claimed.is_dir());
    }

    #[test]
    fn the_reaper_waits_for_the_pid_marker() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join(PID_FILE);
        assert_eq!(recorded_vmm(dir.path(), 1, Duration::ZERO), None);
        for refused in ["", "0", "1", "firecracker"] {
            std::fs::write(&marker, refused).unwrap();
            assert_eq!(
                recorded_vmm(dir.path(), 0, Duration::ZERO),
                None,
                "{refused:?}"
            );
        }
        std::fs::remove_file(&marker).unwrap();
        let me = std::process::id();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                std::fs::write(&marker, format!("{me}\n")).unwrap();
            });
            let vmm = recorded_vmm(dir.path(), 3000, Duration::from_millis(10));
            assert_eq!(vmm, Some(EndpointPid::of_child(me)));
        });
    }

    #[test]
    fn the_reaper_mode_refuses_anything_but_a_pool_entry_and_a_lifetime() {
        let scratch = tempfile::tempdir().unwrap();
        let outside = scratch.path().join("idle-a");
        std::fs::create_dir(&outside).unwrap();
        let outside = outside.to_str().unwrap();
        for args in [
            &[][..],
            &["/h/fc-idle/idle-a"],
            &["/h/fc-idle/idle-a", "soon"],
            &["/h/fc-idle/idle-a", "1", "2"],
            &["fc-idle/idle-a", "0"],
            &["/h/fc-idle/claimed-idle-a", "0"],
            &[outside, "0"],
        ] {
            let args = args.iter().map(std::ffi::OsString::from);
            assert!(run_reaper(args).is_err());
        }
        assert!(
            Path::new(outside).is_dir(),
            "a directory outside the pool was removed"
        );
    }
}

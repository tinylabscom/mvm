//! Markers that say what a Firecracker VMM's current process was last admitted
//! as: paused, or resumed and admitted.
//!
//! A resume restores a sealed snapshot into a fresh VMM and resumes its vCPUs
//! before the guest has confirmed it reseeded. Until it does, the guest is
//! running on random state it has already used, and it must end either
//! admitted or stopped. The process doing the resume normally decides that,
//! but a process killed mid-admission decides nothing, so reconcile needs to
//! tell such a guest apart on its own.
//!
//! Each marker holds the pid of the Firecracker process it describes, next to
//! `fc.pid` in the VM's state directory. A marker counts only while it names
//! the pid `fc.pid` names, so one left behind by an earlier process of the same
//! VM says nothing about the current one.
//!
//! - `fc.paused` is written when a pause has sealed the snapshot.
//! - `fc.admitted` is written only after a resumed guest has confirmed its
//!   reseed, and removed by the next pause.
//!
//! A live Firecracker named by neither marker, under a machine the registry
//! records as paused, is a resume that never admitted its guest. The registry
//! alone cannot say this: a machine that was never paused has no marker either,
//! and a registry write that failed after an admission would make an admitted
//! guest look unadmitted. The admission marker is what protects that guest.
//!
//! A full-VM fork child has the same problem under a new name, and either
//! backend: `fork.unacknowledged` is on disk from before its restore until its
//! guest confirmed, and a launch that reuses the name retires it first.

use std::path::Path;

use anyhow::{Context, Result};

/// The Firecracker pid file in a VM's state directory.
pub const PID_FILE: &str = "fc.pid";
/// Written by a pause, naming the paused process.
pub const PAUSED_MARKER: &str = "fc.paused";
/// Written once a resumed guest confirmed its reseed, naming that process.
pub const ADMITTED_MARKER: &str = "fc.admitted";

fn recorded_pid(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|pid| pid.trim().to_string())
        .filter(|pid| !pid.is_empty())
}

/// Present in a forked child's state dir from before its restore until its
/// guest confirmed a reseed. What survives the forking process, so reconcile
/// can stop a child that process left unrenewed.
pub const UNACKNOWLEDGED_FORK_MARKER: &str = "fork.unacknowledged";

/// Mark the child in `state_dir` as not yet confirmed.
pub fn record_unacknowledged_fork(state_dir: &Path) -> Result<()> {
    mvm_core::config::create_private_dir(state_dir)
        .with_context(|| format!("creating {}", state_dir.display()))?;
    let path = state_dir.join(UNACKNOWLEDGED_FORK_MARKER);
    mvm_core::atomic_io::atomic_write(&path, b"")
        .with_context(|| format!("writing {}", path.display()))
}

/// What a mark holds once the restore it covers has returned to the forking
/// process, which has reaped what it could. An empty mark may still cover a VMM
/// that is starting and has not published its pid.
const RESTORE_RETURNED: &[u8] = b"restore-returned\n";

/// How long a forked child with no published pid is kept before its state is
/// treated as abandoned: the forking process may have died between starting the
/// VMM and the VMM recording itself.
pub(crate) const UNPUBLISHED_VMM_GRACE: std::time::Duration = std::time::Duration::from_secs(600);

/// Record on the child's mark that its failed restore returned.
pub fn record_returned_fork_restore(state_dir: &Path) -> Result<()> {
    let path = state_dir.join(UNACKNOWLEDGED_FORK_MARKER);
    mvm_core::atomic_io::atomic_write(&path, RESTORE_RETURNED)
        .with_context(|| format!("writing {}", path.display()))
}

/// Mark a fork child whose stop could not be confirmed, so reconcile tries
/// again. Returns the stop failure, saying whether that took.
pub fn mark_unstopped_fork(state_dir: &Path, stop: anyhow::Error) -> anyhow::Error {
    match record_unacknowledged_fork(state_dir) {
        Ok(()) => stop.context("the child is marked unconfirmed for reconcile to stop"),
        Err(mark) => stop.context(format!(
            "the child could not be marked for reconcile either ({mark:#})"
        )),
    }
}

/// Whether the mark in `state_dir` may cover a VMM that is still starting.
fn may_still_be_starting(state_dir: &Path) -> bool {
    let mark = state_dir.join(UNACKNOWLEDGED_FORK_MARKER);
    if std::fs::read(&mark).is_ok_and(|held| held == RESTORE_RETURNED) {
        return false;
    }
    std::fs::metadata(&mark)
        .and_then(|mark| mark.modified())
        .ok()
        .and_then(|at| at.elapsed().ok())
        .is_none_or(|age| age < UNPUBLISHED_VMM_GRACE)
}

/// Whether `state_dir` holds a fork mark that may cover a VMM which has not
/// published a pid yet.
pub fn unpublished_fork_may_start(state_dir: &Path) -> bool {
    is_unconfirmed_fork(state_dir) && may_still_be_starting(state_dir)
}

/// Withdraw the mark once the child confirmed, or is known to be stopped.
pub fn clear_unacknowledged_fork(state_dir: &Path) -> Result<()> {
    remove_if_present(&state_dir.join(UNACKNOWLEDGED_FORK_MARKER))
}

/// Refuse to fork onto the machine in `state_dir` while it runs: the fork would
/// write its child over it, and stopping a failed fork would stop it.
pub fn refuse_running_machine(state_dir: &Path) -> Result<()> {
    anyhow::ensure!(
        !mvm_vmm::host::process_liveness::state_dir_has_live_process(state_dir),
        "a machine is running in {}; the fork child needs a name of its own",
        state_dir.display()
    );
    Ok(())
}

/// Refuse to prepare a fork onto the machine in `state_dir` while it runs or
/// a fork's mark there may cover a VMM that is starting. Writes nothing.
pub fn refuse_taken_name(state_dir: &Path) -> Result<()> {
    refuse_running_machine(state_dir)?;
    refuse_live_fork_mark(state_dir)
}

/// Whether `state_dir` still carries a fork child's unconfirmed mark.
pub fn is_unconfirmed_fork(state_dir: &Path) -> bool {
    state_dir.join(UNACKNOWLEDGED_FORK_MARKER).exists()
}

/// Refuse a name whose fork mark cannot be retired: its child still runs,
/// since it never confirmed, or may still be starting.
fn refuse_live_fork_mark(state_dir: &Path) -> Result<()> {
    if !is_unconfirmed_fork(state_dir) {
        return Ok(());
    }
    anyhow::ensure!(
        !mvm_vmm::host::process_liveness::state_dir_has_live_process(state_dir),
        "{} holds an unconfirmed fork child that is still running; `mvmctl reconcile` stops it",
        state_dir.display()
    );
    anyhow::ensure!(
        !may_still_be_starting(state_dir),
        "{} holds an unconfirmed fork child that may still be starting; retry in {} minutes \
         or use another name",
        state_dir.display(),
        UNPUBLISHED_VMM_GRACE.as_secs() / 60
    );
    Ok(())
}

/// Retire the mark a dead fork left in `state_dir`, with the saved memory it
/// covers, for a caller about to take the directory over or remove it while
/// holding the machine's lifecycle lock.
pub fn retire_stale_fork_mark(state_dir: &Path) -> Result<()> {
    if !is_unconfirmed_fork(state_dir) {
        return Ok(());
    }
    refuse_live_fork_mark(state_dir)?;
    crate::checkpoint::remove_saved_machine_state(state_dir);
    clear_unacknowledged_fork(state_dir)
}

/// Refuse to boot over a mark no launch retired: reconcile would later take the
/// new machine for the fork child and stop it.
pub fn refuse_unconfirmed_fork(state_dir: &Path) -> Result<()> {
    anyhow::ensure!(
        !is_unconfirmed_fork(state_dir),
        "{} still carries an unconfirmed fork's mark; refusing to start a machine over it",
        state_dir.display()
    );
    Ok(())
}

/// Copy the current `fc.pid` into `marker`. No pid file means no Firecracker
/// process for the marker to describe, which is an error: the caller is about
/// to rely on the marker.
fn stamp(state_dir: &Path, marker: &str) -> Result<()> {
    let pid_file = state_dir.join(PID_FILE);
    let pid = recorded_pid(&pid_file)
        .with_context(|| format!("no Firecracker pid in {}", pid_file.display()))?;
    let path = state_dir.join(marker);
    // Written to a temporary file and renamed into place, so a reader never
    // sees a half-written pid.
    mvm_core::atomic_io::atomic_write(&path, pid.as_bytes())
        .with_context(|| format!("writing {}", path.display()))
}

/// Record that a pause sealed the VM whose Firecracker `state_dir` holds, and
/// withdraw any earlier admission. Does nothing for a VM with no `fc.pid`,
/// which is not a Firecracker VM.
pub fn record_paused(state_dir: &Path) -> Result<()> {
    if !state_dir.join(PID_FILE).exists() {
        return Ok(());
    }
    stamp(state_dir, PAUSED_MARKER)?;
    remove_if_present(&state_dir.join(ADMITTED_MARKER))
}

/// Record that the guest of the VM whose Firecracker `state_dir` holds has
/// confirmed its reseed. An error means the admission is not recorded.
pub fn record_admitted(state_dir: &Path) -> Result<()> {
    stamp(state_dir, ADMITTED_MARKER)
}

/// Withdraw an admission recorded for a guest that was then refused.
pub fn withdraw_admission(state_dir: &Path) -> Result<()> {
    remove_if_present(&state_dir.join(ADMITTED_MARKER))
}

/// Remove the pause marker once a resume has restored the VM.
pub fn clear_paused(state_dir: &Path) -> Result<()> {
    remove_if_present(&state_dir.join(PAUSED_MARKER))
}

fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

/// Whether `state_dir` holds a live Firecracker that neither a pause nor an
/// admission accounts for. Cheap: two reads and a `kill(pid, 0)`.
pub fn is_unaccounted(state_dir: &Path) -> bool {
    let Some(pid) = recorded_pid(&state_dir.join(PID_FILE)) else {
        return false;
    };
    let names_this_process =
        |marker: &str| recorded_pid(&state_dir.join(marker)).as_deref() == Some(pid.as_str());
    !names_this_process(PAUSED_MARKER)
        && !names_this_process(ADMITTED_MARKER)
        && mvm_vmm::host::process_liveness::pid_file_has_live_process(&state_dir.join(PID_FILE))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A state dir whose `fc.pid` names this test's own process, which stands
    /// in for a live Firecracker.
    fn live_vm() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(PID_FILE), std::process::id().to_string()).unwrap();
        dir
    }

    /// The Firecracker stop resumes a paused guest only when this marker names
    /// it, so the two crates must agree on its name.
    #[cfg(unix)]
    #[test]
    fn the_stop_path_reads_the_marker_a_pause_writes() {
        assert_eq!(PAUSED_MARKER, mvm_vmm::driver::fc::SEALED_PAUSE_MARKER);
    }

    fn age_fork_mark(state_dir: &Path) {
        std::fs::File::options()
            .write(true)
            .open(state_dir.join(UNACKNOWLEDGED_FORK_MARKER))
            .unwrap()
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
            .unwrap();
    }

    /// A fork that died while starting its VMM leaves a young mark and, for a
    /// moment, no pid.
    #[test]
    fn a_young_mark_with_nothing_published_is_not_retired() {
        let dir = tempfile::tempdir().unwrap();
        record_unacknowledged_fork(dir.path()).unwrap();
        let error = retire_stale_fork_mark(dir.path()).expect_err("may still be starting");
        assert!(
            format!("{error:#}").contains("may still be starting"),
            "{error:#}"
        );
        assert!(is_unconfirmed_fork(dir.path()));
    }

    #[test]
    fn retiring_a_stale_mark_removes_the_saved_memory_with_it() {
        let dir = tempfile::tempdir().unwrap();
        record_unacknowledged_fork(dir.path()).unwrap();
        std::fs::write(dir.path().join("mem.bin"), b"parent memory").unwrap();
        age_fork_mark(dir.path());
        retire_stale_fork_mark(dir.path()).unwrap();
        assert!(!is_unconfirmed_fork(dir.path()));
        assert!(!dir.path().join("mem.bin").exists());
    }

    #[test]
    fn a_live_vmm_with_no_marker_is_unaccounted() {
        assert!(is_unaccounted(live_vm().path()));
    }

    #[test]
    fn a_paused_or_admitted_vmm_is_accounted_for() {
        let paused = live_vm();
        record_paused(paused.path()).unwrap();
        assert!(!is_unaccounted(paused.path()));

        let admitted = live_vm();
        record_admitted(admitted.path()).unwrap();
        assert!(!is_unaccounted(admitted.path()));
    }

    /// A marker left by an earlier process of the same VM names a different
    /// pid, and says nothing about the current one.
    #[test]
    fn a_marker_for_another_process_does_not_count() {
        let dir = live_vm();
        std::fs::write(dir.path().join(ADMITTED_MARKER), "1").unwrap();
        std::fs::write(dir.path().join(PAUSED_MARKER), "2").unwrap();
        assert!(is_unaccounted(dir.path()));
    }

    #[test]
    fn no_vmm_is_never_unaccounted() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_unaccounted(dir.path()));
        // A pid no process has: above the kernel's pid limit.
        std::fs::write(dir.path().join(PID_FILE), i32::MAX.to_string()).unwrap();
        assert!(!is_unaccounted(dir.path()));
    }

    /// A pause withdraws the admission, so the next resume starts unaccounted
    /// for until it admits again.
    #[test]
    fn a_pause_withdraws_the_admission() {
        let dir = live_vm();
        record_admitted(dir.path()).unwrap();
        record_paused(dir.path()).unwrap();
        assert!(!dir.path().join(ADMITTED_MARKER).exists());
        clear_paused(dir.path()).unwrap();
        assert!(is_unaccounted(dir.path()));
    }

    #[test]
    fn recording_an_admission_without_a_vmm_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        record_admitted(dir.path()).expect_err("nothing to admit");
        record_paused(dir.path()).expect("a VM with no fc.pid is not Firecracker");
    }

    #[test]
    fn a_marker_that_cannot_be_written_is_an_error() {
        let dir = live_vm();
        std::fs::create_dir(dir.path().join(ADMITTED_MARKER)).unwrap();
        record_admitted(dir.path()).expect_err("a directory is in the way");
    }
}

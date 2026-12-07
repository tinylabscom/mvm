//! RAII resource guards — prevent leaks when VM launch fails partway through.

use tracing::warn;

use crate::host::config::VmSlot;
use crate::host::shell::run_in_vm;

/// RAII guard for a Firecracker process started on the Linux host.
///
/// On drop, kills the Firecracker process using the PID file and cleans up
/// the API socket. Call `defuse()` after a successful launch to prevent
/// cleanup (ownership transfers to the normal stop path).
pub struct FirecrackerGuard {
    /// Absolute path to the VM directory on the Linux host (contains fc.pid; the
    /// API socket is wherever [`super::fc_api_socket_path`] puts it).
    abs_dir: Option<String>,
}

impl FirecrackerGuard {
    /// No process cleanup is armed yet.
    pub(crate) fn pending() -> Self {
        Self { abs_dir: None }
    }

    /// Retire prior markers at commit-to-effects, before cleanup can read them.
    pub(crate) fn arm(&mut self, abs_dir: &str) -> std::io::Result<()> {
        if self.abs_dir.is_some() {
            return Ok(());
        }
        for name in ["fc.pid", ".fc-pid"] {
            match std::fs::remove_file(std::path::Path::new(abs_dir).join(name)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        self.abs_dir = Some(abs_dir.to_string());
        Ok(())
    }

    /// Create a new guard for a Firecracker process in the given directory.
    pub fn new(abs_dir: &str) -> Self {
        Self {
            abs_dir: Some(abs_dir.to_string()),
        }
    }

    /// Defuse the guard — prevents cleanup on drop.
    /// Call this after the VM has been fully started and run-info written.
    pub fn defuse(&mut self) {
        self.abs_dir = None;
    }
}

/// The cleanup script for an orphaned Firecracker in `dir`; every path is
/// quoted, since `dir` derives from the VM name.
fn orphan_cleanup_script(dir: &str) -> String {
    orphan_cleanup_script_at(dir, "/proc")
}

fn orphan_cleanup_script_at(dir: &str, proc_root: &str) -> String {
    use crate::host::shell::shell_quote as q;
    let pid = q(&format!("{dir}/fc.pid"));
    let old_pid = q(&format!("{dir}/.fc-pid"));
    let identity = q(&format!("{dir}/{}", super::idle_pool::FC_IDENTITY_FILE));
    let launcher = q(&format!(
        "{dir}/{}",
        crate::host::process_liveness::SCOPE_LAUNCHER_PID_FILE
    ));
    let launch_script = q(&format!("{dir}/{}", super::daemon::LAUNCH_SCRIPT_FILE));
    let proc_root = q(proc_root);
    let socket = q(&super::fc_api_socket_path(dir));
    // A pid marker is a bare number that may have been recycled, so only the
    // process whose start time the identity record names is signalled. The
    // marker goes only once no process holds its pid; otherwise it keeps
    // saying the machine may still be running.
    format!(
        r#"
                ours() {{
                    start=$(sed 's/^.*) //' {proc_root}/"$1"/stat 2>/dev/null | cut -d' ' -f20)
                    [ -n "$start" ] && [ "$(cat {identity} 2>/dev/null)" = "$1 $start" ]
                }}
                reap() {{
                    kill -0 "$1" 2>/dev/null || return 0
                    ours "$1" || return 1
                    kill "$1" 2>/dev/null
                    tries=0
                    while kill -0 "$1" 2>/dev/null; do
                        tries=$((tries + 1))
                        [ "$tries" -eq 20 ] && ours "$1" && kill -9 "$1" 2>/dev/null
                        [ "$tries" -ge 40 ] && return 1
                        sleep 0.05
                    done
                }}
                # A launcher still running this dir's launch script has yet to
                # exec Firecracker, and may not have written a marker. Stopped
                # first, so the markers read below are final.
                if [ -f {launcher} ]; then
                    l=$(cat {launcher})
                    tr '\0' '\n' <{proc_root}/"$l"/cmdline 2>/dev/null |
                        grep -qxF -- {launch_script} && kill -9 "$l" 2>/dev/null
                fi
                if [ -f {pid} ]; then
                    reap "$(cat {pid})" && rm -f {pid}
                elif [ -f {old_pid} ]; then
                    reap "$(cat {old_pid})" && rm -f {old_pid}
                fi
                rm -f {socket}
                "#
    )
}

impl Drop for FirecrackerGuard {
    fn drop(&mut self) {
        if let Some(ref dir) = self.abs_dir {
            warn!(dir = %dir, "FirecrackerGuard: killing orphaned Firecracker process");
            if let Err(e) = run_in_vm(&orphan_cleanup_script(dir)) {
                warn!("FirecrackerGuard: cleanup failed: {e}");
            }
        }
    }
}

/// Removes a slot reservation if launch fails before real run-info is written.
pub struct SlotReservationGuard {
    slot: Option<VmSlot>,
}

impl SlotReservationGuard {
    pub fn new(slot: &VmSlot) -> Self {
        Self {
            slot: Some(slot.clone()),
        }
    }

    pub fn defuse(&mut self) {
        self.slot = None;
    }
}

impl Drop for SlotReservationGuard {
    fn drop(&mut self) {
        if let Some(ref slot) = self.slot
            && let Err(e) = super::observe::release_slot_reservation(slot)
        {
            warn!(
                vm = %slot.name,
                slot = slot.index,
                "SlotReservationGuard: cleanup failed: {e}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::shell::mock as shell_mock;

    #[test]
    fn failed_marker_retirement_does_not_arm_cleanup_or_retry() {
        let state = tempfile::tempdir().unwrap();
        std::fs::write(state.path().join("fc.pid"), b"11111").unwrap();
        std::fs::create_dir(state.path().join(".fc-pid")).unwrap();
        let _handler = shell_mock::install_handler(|_| {
            panic!("failed retirement must not arm cleanup");
        });
        let mut guard = FirecrackerGuard::pending();
        assert!(guard.arm(state.path().to_str().unwrap()).is_err());
        assert!(
            !state.path().join("fc.pid").exists(),
            "first retirement already occurred"
        );
        assert!(state.path().join(".fc-pid").is_dir());
        drop(guard);
    }

    #[test]
    fn already_armed_guard_keeps_the_new_attempt_marker() {
        let state = tempfile::tempdir().unwrap();
        let mut guard = FirecrackerGuard::pending();
        guard.arm(state.path().to_str().unwrap()).unwrap();
        std::fs::write(state.path().join("fc.pid"), b"33333").unwrap();
        guard.arm(state.path().to_str().unwrap()).unwrap();
        assert_eq!(
            std::fs::read(state.path().join("fc.pid")).unwrap(),
            b"33333"
        );
        guard.defuse();
    }

    #[test]
    fn firecracker_guard_defuse_prevents_cleanup() {
        let call_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = call_count.clone();
        let _handler = shell_mock::install_handler(move |_script: &str| {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            shell_mock::MockResponse {
                exit_code: 0,
                stdout: String::new(),
            }
        });

        {
            let mut guard = FirecrackerGuard::new("/tmp/test-vm");
            guard.defuse();
            // guard drops here — should NOT call shell
        }

        assert_eq!(
            call_count.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "defused FirecrackerGuard must not run cleanup"
        );
    }

    #[test]
    fn firecracker_guard_runs_cleanup_on_drop() {
        let scripts = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let scripts_clone = scripts.clone();
        let _handler = shell_mock::install_handler(move |script: &str| {
            scripts_clone
                .lock()
                .expect("mutex must not be poisoned")
                .push(script.to_string());
            shell_mock::MockResponse {
                exit_code: 0,
                stdout: String::new(),
            }
        });

        {
            let _guard = FirecrackerGuard::new("/tmp/test-vm");
            // guard drops here without defuse — should run cleanup
        }

        let captured = scripts.lock().expect("mutex must not be poisoned");
        assert_eq!(captured.len(), 1, "FirecrackerGuard must call cleanup once");
        assert!(
            captured[0].contains("fc.pid") || captured[0].contains(".fc-pid"),
            "cleanup must reference PID file"
        );
        assert!(
            captured[0].contains("/tmp/test-vm"),
            "cleanup must reference the VM directory"
        );
    }

    #[test]
    fn firecracker_guard_tolerates_cleanup_failure() {
        let _handler = shell_mock::install_handler(|_script: &str| shell_mock::MockResponse {
            exit_code: 1,
            stdout: String::new(),
        });

        // Should not panic even though cleanup shell command fails
        {
            let _guard = FirecrackerGuard::new("/tmp/nonexistent-vm");
        }
    }
}

#[cfg(test)]
mod script_tests {
    use super::{orphan_cleanup_script, orphan_cleanup_script_at};
    use crate::host::shell::shell_quote;
    use std::path::Path;
    use std::process::Child;

    /// A live child that ignores `SIGTERM`, ready to be signalled.
    fn stubborn_child(dir: &Path) -> Child {
        let ready = dir.join("ready");
        let child = mvm_core::env_hygiene::helper_command("sh")
            .args(["-c", "trap '' TERM; : > \"$1\"; exec sleep 30", "sh"])
            .arg(&ready)
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the child never started"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        child
    }

    /// A process table under `dir` saying `pid` started at `start`.
    fn proc_with_start(dir: &Path, pid: u32, start: u64) -> String {
        let entry = dir.join("proc").join(pid.to_string());
        std::fs::create_dir_all(&entry).unwrap();
        let skipped = "0 ".repeat(18);
        std::fs::write(
            entry.join("stat"),
            format!("{pid} (a) b) S {skipped}{start} 0\n"),
        )
        .unwrap();
        dir.join("proc").display().to_string()
    }

    fn clean_up(dir: &Path, proc_root: &str) {
        let status = mvm_core::env_hygiene::helper_command("sh")
            .args([
                "-c",
                &orphan_cleanup_script_at(&dir.display().to_string(), proc_root),
            ])
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn the_orphan_cleanup_signals_only_the_process_its_identity_record_names() {
        for identity in [None, Some("{pid} 100"), Some("1{pid} 200"), Some("{pid}")] {
            let dir = tempfile::tempdir().unwrap();
            let mut child = stubborn_child(dir.path());
            let pid = child.id();
            // The live process started at 200: whatever else was recorded, it
            // is not the one this launch started.
            let proc_root = proc_with_start(dir.path(), pid, 200);
            let marker = dir.path().join("fc.pid");
            std::fs::write(&marker, pid.to_string()).unwrap();
            if let Some(record) = identity {
                let record = record.replace("{pid}", &pid.to_string());
                std::fs::write(dir.path().join("fc.identity"), record).unwrap();
            }

            // `SIGKILL` is what the stubborn child cannot ignore, so surviving
            // the cleanup means it was never escalated against.
            clean_up(dir.path(), &proc_root);
            let exited = child.try_wait().unwrap().is_some();
            let kept = marker.exists();
            let _ = child.kill();
            let _ = child.wait();

            assert!(!exited, "{identity:?}: an unconfirmed process was killed");
            assert!(kept, "{identity:?}: nothing proves the machine is gone");
        }
    }

    /// Between the detached spawn and the pid marker, the launcher pid is the
    /// only trace of a script that will still exec Firecracker.
    #[test]
    fn the_orphan_cleanup_stops_a_launcher_that_has_not_written_its_marker() {
        for (script_dir, stopped) in [(true, true), (false, false)] {
            let dir = tempfile::tempdir().unwrap();
            let mut child = stubborn_child(dir.path());
            let pid = child.id();
            let proc_root = proc_with_start(dir.path(), pid, 200);
            let script = if script_dir {
                dir.path().join("launch.sh")
            } else {
                dir.path().join("other/launch.sh")
            };
            std::fs::write(
                Path::new(&proc_root).join(pid.to_string()).join("cmdline"),
                format!("sh\0{}\0/v/fc.pid\0", script.display()),
            )
            .unwrap();
            std::fs::write(dir.path().join("scope-launcher.pid"), format!("{pid}\n")).unwrap();

            clean_up(dir.path(), &proc_root);
            // `SIGKILL` is delivered asynchronously.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut exited = child.try_wait().unwrap().is_some();
            while stopped && !exited && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
                exited = child.try_wait().unwrap().is_some();
            }
            let _ = child.kill();
            let _ = child.wait();

            assert_eq!(exited, stopped, "launcher of this dir: {script_dir}");
        }
    }

    #[test]
    fn the_orphan_cleanup_removes_the_marker_once_the_confirmed_process_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = stubborn_child(dir.path());
        let pid = child.id();
        let proc_root = proc_with_start(dir.path(), pid, 200);
        let marker = dir.path().join("fc.pid");
        std::fs::write(&marker, pid.to_string()).unwrap();
        std::fs::write(dir.path().join("fc.identity"), format!("{pid} 200\n")).unwrap();
        // Firecracker is reparented and reaped at once; do the same.
        let reaper = std::thread::spawn(move || child.wait().unwrap());

        clean_up(dir.path(), &proc_root);
        let kept = marker.exists();
        let status = reaper.join().unwrap();

        assert!(!status.success(), "the child was escalated against");
        assert!(!kept, "an exited process leaves no marker");
    }

    /// The marker is what says a machine may still be running, so it outlives
    /// any Firecracker the cleanup could not make exit.
    #[test]
    fn the_orphan_cleanup_never_removes_the_marker_of_a_live_process() {
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready");
        let mut child = mvm_core::env_hygiene::helper_command("sh")
            .args(["-c", "trap '' TERM; : > \"$1\"; exec sleep 30", "sh"])
            .arg(&ready)
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the child never started"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let marker = dir.path().join("fc.pid");
        std::fs::write(&marker, child.id().to_string()).unwrap();

        let status = mvm_core::env_hygiene::helper_command("sh")
            .args([
                "-c",
                &orphan_cleanup_script(&dir.path().display().to_string()),
            ])
            .status()
            .unwrap();
        let exited = child.try_wait().unwrap().is_some();
        let kept = marker.exists();
        let _ = child.kill();
        let _ = child.wait();

        assert!(status.success());
        assert!(
            exited || kept,
            "a process that ignored the signal runs on with no marker"
        );
    }

    #[test]
    fn the_orphan_cleanup_script_keeps_a_hostile_directory_one_inert_word() {
        for v in [
            "/v/PWN a b",
            "/v/PWN'; touch /tmp/PWN; '",
            "/v/PWN$(touch /tmp/PWN)",
            "/v/PWN`touch /tmp/PWN`",
            "/v/PWN\ntouch /tmp/PWN",
            "/v/PWN;rm -rf /",
        ] {
            let script = orphan_cleanup_script(v);
            let mut rest = script.clone();
            for part in [
                shell_quote(&format!("{v}/fc.pid")),
                shell_quote(&format!("{v}/.fc-pid")),
                shell_quote(&format!("{v}/fc.identity")),
                shell_quote(&format!("{v}/scope-launcher.pid")),
                shell_quote(&format!("{v}/launch.sh")),
                shell_quote(&crate::fc::fc_api_socket_path(v)),
            ] {
                assert!(rest.contains(&part), "{part} missing from {script}");
                rest = rest.replace(&part, "Q");
            }
            assert!(!rest.contains("PWN"), "leaks: {rest}");
        }
    }
}

//! Operating-environment self-checks for the FIPS profile.
//!
//! The validated module's Security Policy requires an operating environment
//! free of tracing tools: ptrace-based tracing of a process running the
//! module invalidates the module's validation. A process cannot enumerate
//! system-wide eBPF or ftrace activity — that half of the restriction is an
//! operator obligation stated in the deployment documentation — but it can
//! refuse to run while it is itself ptrace-traced, which is what this check
//! provides. The FIPS backend consults it once, at module initialization.

use std::io;

/// Whether this process is currently ptrace-traced, from the kernel's own
/// account (`TracerPid` in `/proc/self/status`).
///
/// # Errors
/// The status file cannot be read or carries no parseable `TracerPid`
/// field. Callers in the FIPS profile must treat an error as "refuse":
/// an environment that cannot report its trace state cannot be admitted.
pub fn ptrace_traced() -> io::Result<bool> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    traced_in(&status).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "/proc/self/status carries no parseable TracerPid field",
        )
    })
}

/// The `TracerPid` verdict in a `/proc/self/status` body: `Some(true)` when
/// a nonzero tracer is attached, `Some(false)` when none is, `None` when the
/// field is absent or unparseable. Pure so every mapping is unit-testable
/// without a tracer.
fn traced_in(status: &str) -> Option<bool> {
    status.lines().find_map(|line| {
        let value = line.strip_prefix("TracerPid:")?;
        value.trim().parse::<u32>().ok().map(|pid| pid != 0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zero_tracer_pid_means_untraced() {
        let status = "Name:\tmvm\nState:\tS (sleeping)\nTracerPid:\t0\nUid:\t1000\t1000\n";
        assert_eq!(traced_in(status), Some(false));
    }

    #[test]
    fn a_nonzero_tracer_pid_means_traced() {
        let status = "Name:\tmvm\nTracerPid:\t4242\nUid:\t1000\t1000\n";
        assert_eq!(traced_in(status), Some(true));
    }

    #[test]
    fn a_missing_or_malformed_field_is_no_verdict() {
        assert_eq!(traced_in("Name:\tmvm\nUid:\t1000\t1000\n"), None);
        assert_eq!(traced_in("TracerPid:\tnot-a-pid\n"), None);
        assert_eq!(traced_in(""), None);
    }

    #[test]
    fn the_test_process_itself_is_untraced() {
        // nextest does not ptrace the tests it runs; a failure here means
        // the suite itself is running under a tracer, which is exactly the
        // environment the FIPS profile refuses. (`.ok()`: io::Error has no
        // PartialEq.)
        assert_eq!(ptrace_traced().ok(), Some(false));
    }
}

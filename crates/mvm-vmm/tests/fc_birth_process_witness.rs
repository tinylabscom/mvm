#![cfg(target_os = "linux")]
//! Opt-in native owner/watchdog feasibility witnesses; no production admission.
//!
//! On a Linux/KVM host with a *writable, invoking-user delegated* cgroup-v2
//! parent (pids controller enabled), run:
//! `MVM_FC_WITNESS_CGROUP_PARENT=/sys/fs/cgroup/<delegation> MVM_FIRECRACKER_BIN=/absolute/firecracker cargo test -p mvm-vmm --test fc_birth_process_witness native_owner_death_kills_only_its_generation -- --ignored --nocapture`
//! Replace the test name with `native_watchdog_loss_before_birth_refuses`,
//! `native_watchdog_loss_after_birth_is_unknown`, or
//! `native_watcher_failed_kill_is_unknown`, or
//! `native_watcher_release_timeout_aborts_leaf`, or
//! `native_owner_control_loss_stops_original_child` for negative cases. Unknown
//! outcomes remain unknown without production audit/retirement. Verified-empty
//! test-owned cgroups are removed without claiming original-child reap;
//! uncertain cgroups retain their exact paths for inspection. The test parent
//! opens a *second* pidfd from the live API socket's SO_PEERCRED PID, checks
//! exact-leaf membership, and retains it across owner death. This is not the
//! clone3-created pidfd held by the owner and is never used to signal FC.
//! These tests do not establish key-holder custody,
//! opaque admission, an audit-failure endpoint threshold, production stop,
//! or cold/warm readiness. The supplied Firecracker binary is trusted by the
//! invoking test operator, not digest-verified here. Never remove unrelated
//! host cgroups.
//! Simultaneous owner/watchdog loss and a watcher dying in the final
//! check-to-clone interval are NOT qualified by this witness.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[path = "fc_birth_process_witness/pid_namespace.rs"]
mod pid_namespace;

const CGROUP2_SUPER_MAGIC: i128 = 0x6367_7270;
const CLONE_INTO_CGROUP: u64 = 1 << 33;
const CLONE_PIDFD: u64 = 0x0000_1000;

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    MissingConfiguration,
    MissingDelegation,
    MissingPidsController,
    MissingClone3,
    MissingNativePermission,
    MissingKvm,
    MissingFirecracker,
    CleanupFailed(PathBuf),
}

fn pids_available(controllers: &str) -> Result<(), Refusal> {
    if controllers
        .split_ascii_whitespace()
        .any(|name| name == "pids")
    {
        Ok(())
    } else {
        Err(Refusal::MissingPidsController)
    }
}

fn pids_enabled(controllers: &str) -> Result<(), Refusal> {
    if controllers
        .split_ascii_whitespace()
        .any(|name| name == "pids")
    {
        Ok(())
    } else {
        Err(Refusal::MissingDelegation)
    }
}

fn classify_clone_error(error: &io::Error) -> Option<Refusal> {
    match error.raw_os_error() {
        Some(libc::ENOSYS) => Some(Refusal::MissingClone3),
        Some(libc::EPERM | libc::EACCES) => Some(Refusal::MissingNativePermission),
        _ => None,
    }
}

fn clone3_probe() -> Result<(), Refusal> {
    // SAFETY: null arguments and size zero cannot create a child. A supported
    // clone3 returns EINVAL; ENOSYS/EPERM also cover seccomp denial.
    let result = unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0) };
    if result != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL) {
        return Err(Refusal::MissingClone3);
    }
    Ok(())
}

fn delegated_parent(path: &Path) -> Result<(), Refusal> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let name = CString::new(path.as_os_str().as_bytes()).map_err(|_| Refusal::MissingDelegation)?;
    // SAFETY: statfs writes its output only on success; the path is NUL terminated.
    let result = unsafe { libc::statfs(name.as_ptr(), stat.as_mut_ptr()) };
    if result != 0 {
        return Err(Refusal::MissingDelegation);
    }
    // SAFETY: statfs succeeded and initialized the whole structure.
    if i128::from(unsafe { stat.assume_init() }.f_type) != CGROUP2_SUPER_MAGIC {
        return Err(Refusal::MissingDelegation);
    }
    let controllers = fs::read_to_string(path.join("cgroup.controllers"))
        .map_err(|_| Refusal::MissingDelegation)?;
    pids_available(&controllers)?;
    let enabled = fs::read_to_string(path.join("cgroup.subtree_control"))
        .map_err(|_| Refusal::MissingDelegation)?;
    pids_enabled(&enabled)
}

struct TestCgroup {
    group: PathBuf,
    leaf: PathBuf,
    fd: File,
}

impl TestCgroup {
    fn create(parent: &Path) -> Result<Self, Refusal> {
        delegated_parent(parent)?;
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Refusal::MissingDelegation)?
            .as_nanos();
        let group = parent.join(format!("mvm-fc-witness-{}-{stamp}", std::process::id()));
        fs::create_dir(&group).map_err(|_| Refusal::MissingDelegation)?;
        let leaf = group.join("fc");
        let setup = (|| {
            fs::write(group.join("cgroup.subtree_control"), "+pids")?;
            fs::create_dir(&leaf)?;
            fs::write(leaf.join("pids.max"), "64")?;
            OpenOptions::new().read(true).open(&leaf)
        })();
        match setup {
            Ok(fd) => Ok(Self { group, leaf, fd }),
            Err(_) => {
                let leaf_cleanup = if leaf.exists() {
                    fs::remove_dir(&leaf)
                } else {
                    Ok(())
                };
                let group_cleanup = fs::remove_dir(&group);
                if leaf_cleanup.is_err() || group_cleanup.is_err() {
                    Err(Refusal::CleanupFailed(group))
                } else {
                    Err(Refusal::MissingDelegation)
                }
            }
        }
    }

    fn cleanup(self) -> io::Result<()> {
        // The kernel owns cgroup control files; only remove our two directories.
        fs::remove_dir(&self.leaf)?;
        fs::remove_dir(&self.group)
    }
}

struct NativeChild {
    pid: libc::pid_t,
    pidfd: OwnedFd,
}

impl NativeChild {
    fn signal(&self, signal: libc::c_int) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            // SAFETY: this descriptor is the pidfd returned by this clone3 call.
            let result = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.pidfd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if result == 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return Err(error);
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "pidfd signal deadline",
                ));
            }
        }
    }

    fn stop_and_reap(&self) -> io::Result<libc::c_int> {
        if let Err(error) = self.signal(libc::SIGKILL)
            && error.raw_os_error() != Some(libc::ESRCH)
        {
            return Err(error);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut status = 0;
            // SAFETY: this is the exact direct child returned by clone3;
            // WNOHANG never waits on an uncertain signal.
            let result = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
            if result == self.pid {
                return Ok(status);
            }
            if result == -1 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EINTR) {
                    return Err(error);
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "pidfd stop/reap deadline",
                ));
            }
            let mut pollfd = libc::pollfd {
                fd: self.pidfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: pollfd contains the original pidfd and a finite timeout.
            let result = unsafe {
                libc::poll(
                    &mut pollfd,
                    1,
                    remaining.min(Duration::from_millis(50)).as_millis() as i32,
                )
            };
            if result == -1 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EINTR) {
                    return Err(error);
                }
            }
        }
    }
}

fn birth(cgroup: &File, binary: &Path, socket: &Path) -> io::Result<(NativeChild, OwnedFd)> {
    let executable = CString::new(binary.as_os_str().as_bytes())?;
    let api_socket = CString::new(socket.as_os_str().as_bytes())?;
    // Firecracker must not inherit the owner's test control stdin or event
    // stdout/stderr. Open this before clone; child uses only async-safe dup2.
    let null_stdio = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    let null_fd = null_stdio.as_raw_fd();
    let flag = c"--api-sock";
    let argv = [
        executable.as_ptr(),
        flag.as_ptr(),
        api_socket.as_ptr(),
        std::ptr::null(),
    ];
    let envp = [std::ptr::null::<libc::c_char>()];
    let mut pipe = [-1; 2];
    // SAFETY: pipe points to two writable integers. CLOEXEC closes the
    // writer atomically on successful exec without a post-fork Rust operation.
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe2 returned two newly owned descriptors.
    let reader = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
    // SAFETY: pipe2 returned two newly owned descriptors.
    let writer = unsafe { OwnedFd::from_raw_fd(pipe[1]) };
    let read_fd = reader.as_raw_fd();
    let write_fd = writer.as_raw_fd();
    let mut pidfd: libc::c_int = -1;
    let args = libc::clone_args {
        flags: CLONE_INTO_CGROUP | CLONE_PIDFD,
        pidfd: (&mut pidfd as *mut libc::c_int).addr() as u64,
        child_tid: 0,
        parent_tid: 0,
        exit_signal: libc::SIGCHLD as u64,
        stack: 0,
        stack_size: 0,
        tls: 0,
        set_tid: 0,
        set_tid_size: 0,
        cgroup: cgroup.as_raw_fd() as u64,
    };
    // SAFETY: fork-like clone3 (no CLONE_VM) duplicates memory. The child
    // executes only async-signal-safe execve/_exit with prebuilt C arguments;
    // it never calls Rust, allocates, drops, or touches test-harness locks.
    let pid = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &args as *const libc::clone_args,
            std::mem::size_of::<libc::clone_args>(),
        )
    };
    if pid == -1 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: only async-signal-safe calls after fork; all pointers were
        // prepared before clone. No Rust allocation, drop, or test-harness lock.
        unsafe {
            libc::close(read_fd);
            if libc::dup2(null_fd, libc::STDIN_FILENO) == -1
                || libc::dup2(null_fd, libc::STDOUT_FILENO) == -1
                || libc::dup2(null_fd, libc::STDERR_FILENO) == -1
            {
                let errno = *libc::__errno_location();
                libc::write(
                    write_fd,
                    (&errno as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>(),
                );
                libc::_exit(127);
            }
            libc::execve(executable.as_ptr(), argv.as_ptr(), envp.as_ptr());
            let errno = *libc::__errno_location();
            libc::write(
                write_fd,
                (&errno as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>(),
            );
            libc::_exit(127);
        }
    }
    drop(writer);
    // SAFETY: CLONE_PIDFD wrote a new owned descriptor into pidfd in parent.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    Ok((
        NativeChild {
            pid: pid as libc::pid_t,
            pidfd,
        },
        reader,
    ))
}

fn exec_result(reader: OwnedFd) -> io::Result<()> {
    let mut reader = File::from(reader);
    let mut pollfd = libc::pollfd {
        fd: reader.as_raw_fd(),
        events: libc::POLLIN | libc::POLLHUP,
        revents: 0,
    };
    // SAFETY: the CLOEXEC pipe reader is owned and the deadline is finite.
    let ready = unsafe { libc::poll(&mut pollfd, 1, 10_000) };
    if ready < 0 {
        return Err(io::Error::last_os_error());
    }
    if ready == 0 {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "exec confirmation deadline",
        ));
    }
    let mut errno = [0_u8; std::mem::size_of::<libc::c_int>()];
    match reader.read(&mut errno)? {
        0 => Ok(()), // CLOEXEC closed the only writer.
        4 => Err(io::Error::from_raw_os_error(i32::from_ne_bytes(errno))),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "partial exec errno",
        )),
    }
}

fn peer_pid(stream: &UnixStream) -> io::Result<libc::pid_t> {
    let mut creds = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: SO_PEERCRED fills the bounded ucred buffer on Linux.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            creds.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short SO_PEERCRED",
        ));
    }
    // SAFETY: getsockopt succeeded and initialized all bytes of ucred.
    Ok(unsafe { creds.assume_init() }.pid)
}

fn original_peer(stream: &UnixStream, expected: libc::pid_t) -> io::Result<()> {
    if peer_pid(stream)? == expected {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "API socket peer is not original child",
        ))
    }
}

fn observe_process(
    child: &NativeChild,
    cgroup: &TestCgroup,
    socket: &Path,
    reader: OwnedFd,
) -> io::Result<()> {
    exec_result(reader)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(stream) = connect_api(socket) {
            original_peer(&stream, child.pid)?;
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "API socket startup deadline",
            ));
        }
        let mut pollfd = libc::pollfd {
            fd: child.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // The socket belongs to another process; bounded readiness fallback,
        // with original pidfd exit notification instead of a numeric PID probe.
        // SAFETY: pollfd contains the owned pidfd and a finite timeout.
        let ready = unsafe {
            libc::poll(
                &mut pollfd,
                1,
                remaining.min(Duration::from_millis(50)).as_millis() as i32,
            )
        };
        if ready == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(error);
        }
        if ready > 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Firecracker exited before API socket startup",
            ));
        }
    }
    let members = fs::read_to_string(cgroup.leaf.join("cgroup.procs"))?;
    if !members.lines().any(|line| line == child.pid.to_string()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "original child absent from birth leaf",
        ));
    }
    Ok(())
}

// This test-only protocol is intentionally not a production generation lease.
// The parent creates each exclusive leaf; a watcher receives only that leaf's
// already-open kill authority, never a path on which to open authority.
fn pidfd_open(pid: libc::pid_t) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open returns a new owned descriptor or -1. The caller
    // opens its own PID, an unreaped direct child (not recyclable until
    // wait), or a live SO_PEERCRED peer whose returned pidfd is independently
    // checked against exclusive leaf membership and never used for signaling.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful syscall returned an owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn signal_pidfd(fd: &OwnedFd, signal: i32) -> io::Result<()> {
    // SAFETY: fd is an original pidfd; no numeric PID lookup or reuse.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn poll_fd(fd: i32, timeout: Duration) -> io::Result<bool> {
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN | libc::POLLHUP,
        revents: 0,
    };
    // SAFETY: pollfd points to a valid structure and timeout is finite.
    let result = unsafe {
        libc::poll(
            &mut pollfd,
            1,
            timeout.as_millis().min(i32::MAX as u128) as i32,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else if pollfd.revents & libc::POLLNVAL != 0 {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid observer descriptor",
        ))
    } else {
        Ok(result > 0)
    }
}

fn connect_api(socket: &Path) -> io::Result<UnixStream> {
    use socket2::{Domain, SockAddr, Socket, Type};

    let address = SockAddr::unix(socket)?;
    let stream = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    stream.connect_timeout(&address, Duration::from_secs(2))?;
    let fd: OwnedFd = stream.into();
    Ok(UnixStream::from(fd))
}

fn await_line(
    reader: &mut (impl Read + AsRawFd),
    wanted: &str,
    timeout: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    let mut received = Vec::new();
    loop {
        if !poll_fd(
            reader.as_raw_fd(),
            deadline.saturating_duration_since(Instant::now()),
        )? {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("subprocess did not report {wanted}"),
            ));
        }
        let mut chunk = [0_u8; 512];
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::other(format!(
                "subprocess exited without {wanted}"
            )));
        }
        received.extend_from_slice(&chunk[..n]);
        if received.len() > 4096 {
            return Err(io::Error::other("subprocess output exceeded 4 KiB"));
        }
        if received
            .split_inclusive(|byte| *byte == b'\n')
            .any(|line| line.strip_suffix(b"\n") == Some(wanted.as_bytes()))
        {
            return Ok(());
        }
    }
}

fn read_command() -> io::Result<String> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut bytes = Vec::new();
    loop {
        if !poll_fd(
            libc::STDIN_FILENO,
            deadline.saturating_duration_since(Instant::now()),
        )? {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "command deadline"));
        }
        let mut one = [0_u8];
        // SAFETY: read writes at most one byte into the initialized array.
        // Avoid Stdin's internal buffering, which would make the next poll
        // miss bytes already fetched by a prior read.
        let n = unsafe { libc::read(libc::STDIN_FILENO, one.as_mut_ptr().cast(), one.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "command EOF"));
        }
        if one[0] == b'\n' {
            return String::from_utf8(bytes).map_err(io::Error::other);
        }
        bytes.push(one[0]);
        if bytes.len() > 32 {
            return Err(io::Error::other("oversized command"));
        }
    }
}

fn wait_original_child(child: &mut Child, pidfd: &OwnedFd) -> io::Result<ExitStatus> {
    if !poll_fd(pidfd.as_raw_fd(), Duration::from_secs(5))? {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "watcher termination deadline",
        ));
    }
    child.wait()
}

fn bounded_child_wait(child: &mut Child) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "child reap deadline",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn inherited_for_spawn(fd: i32) -> io::Result<()> {
    // SAFETY: fcntl operates on an owned descriptor in this single-purpose
    // subprocess, before spawning the watcher.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn close_on_exec(fd: i32) -> io::Result<()> {
    // SAFETY: the watcher has already inherited its copy of this descriptor.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn populated(leaf: &Path) -> io::Result<bool> {
    let events = fs::read_to_string(leaf.join("cgroup.events"))?;
    match events
        .lines()
        .find_map(|line| line.strip_prefix("populated "))
    {
        Some("0") => Ok(false),
        Some("1") => Ok(true),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing cgroup.events populated field",
        )),
    }
}

fn await_empty(leaf: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if !populated(leaf)? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "generation leaf not empty after cgroup.kill",
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn atomic_report(path: &Path, content: &str) -> io::Result<()> {
    let partial = path.with_extension("partial");
    fs::write(&partial, content)?;
    fs::rename(partial, path)
}

fn await_report(path: &Path, expected: &str) -> io::Result<()> {
    await_report_until(path, expected, Duration::from_secs(10))
}

fn await_report_until(path: &Path, expected: &str, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        match fs::read_to_string(path) {
            Ok(value) if value == expected => return Ok(()),
            Ok(_) => return Err(io::Error::other("unexpected witness report")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("missing witness report {}", path.display()),
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn kill_exact_leaf(kill_fd: i32, leaf: &Path) -> io::Result<()> {
    // SAFETY: kill_fd is a pre-opened write FD for this exact test-owned leaf.
    // A negative fault-injection descriptor instead yields EBADF.
    let written = unsafe { libc::write(kill_fd, b"1".as_ptr().cast(), 1) };
    if written != 1 {
        return Err(io::Error::last_os_error());
    }
    await_empty(leaf)
}

// Watcher uses only the inherited owner pidfd and leaf-specific write FD.
// A successful cgroup kill is not a claim that the original child was reaped.
fn watcher_role() -> io::Result<()> {
    let owner_fd: i32 = std::env::var("MVM_TEST_OWNER_FD")
        .map_err(io::Error::other)?
        .parse()
        .map_err(io::Error::other)?;
    let kill_fd: i32 = std::env::var("MVM_TEST_KILL_FD")
        .map_err(io::Error::other)?
        .parse()
        .map_err(io::Error::other)?;
    let leaf = PathBuf::from(
        std::env::var_os("MVM_TEST_LEAF")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing watcher leaf"))?,
    );
    let report =
        PathBuf::from(std::env::var_os("MVM_TEST_REPORT").ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "missing watcher report")
        })?);
    if !matches!(populated(&leaf), Ok(false)) {
        return Err(io::Error::other("leaf not empty before arm"));
    }
    if poll_fd(owner_fd, Duration::ZERO)? {
        return Err(io::Error::other("original owner already exited before arm"));
    }
    println!("\narmed");
    io::stdout().flush()?;
    loop {
        match poll_fd(owner_fd, Duration::from_secs(5)) {
            Ok(true) => break,
            Ok(false) => continue, // An armed watcher lives as long as its owner.
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                // An invalid death observer is unknown, not permission to
                // abandon a possibly live Firecracker in this exact leaf.
                let rescue = kill_exact_leaf(kill_fd, &leaf);
                let _ = atomic_report(
                    &report.with_extension("aborted"),
                    "owner observer failed; cessation unknown\n",
                );
                rescue?;
                return Err(error);
            }
        }
    }
    // Hold the death-to-kill window open for the parent to verify that the
    // original FC is still live after the owner's SIGKILL. No fake completion
    // or kill success is reported before the real kernel write.
    let release_timeout = if std::env::var_os("MVM_TEST_RELEASE_TIMEOUT").is_some() {
        Duration::from_millis(250)
    } else {
        Duration::from_secs(10)
    };
    let paused = atomic_report(
        &report.with_extension("paused"),
        "owner exited; kill pending\n",
    );
    let paused_published = paused.is_ok();
    let release = paused.and_then(|()| {
        await_report_until(
            &report.with_extension("release"),
            "release\n",
            release_timeout,
        )
    });
    if let Err(error) = release {
        // The driver can die or stall while the watcher is paused. Even if
        // reporting failed, this pre-opened FD can still stop only this leaf.
        let rescue = kill_exact_leaf(kill_fd, &leaf);
        let timed_out = paused_published && error.kind() == io::ErrorKind::TimedOut;
        let outcome = match (timed_out, rescue.is_ok()) {
            (true, true) => "release timed out; leaf empty; original reap unknown\n",
            (true, false) => "release timed out; kill failed; cessation unknown\n",
            (false, true) => "release failed; leaf empty; original reap unknown\n",
            (false, false) => "release failed; kill failed; cessation unknown\n",
        };
        let _ = atomic_report(&report.with_extension("aborted"), outcome);
        rescue?;
        return Err(error);
    }
    let selected_fd = if std::env::var_os("MVM_TEST_FAIL_KILL").is_some() {
        -1 // Inject a real EBADF from write(2), never a success-shaped report.
    } else {
        kill_fd
    };
    if let Err(error) = kill_exact_leaf(selected_fd, &leaf) {
        let report_failure = atomic_report(
            &report.with_extension("kill-failed"),
            "kill request failed\n",
        );
        // An injected EBADF must not leave a live FC if the test driver dies.
        // This is still unknown: the initial kill failed, not a success path.
        kill_exact_leaf(kill_fd, &leaf)?;
        report_failure?;
        atomic_report(
            &report.with_extension("rescue-empty"),
            "fallback leaf empty; original reap unknown\n",
        )?;
        return Err(error);
    }
    atomic_report(&report, "cgroup empty; original reap unknown\n")
}

fn watcher_command(owner_fd: i32, kill_fd: i32, leaf: &Path, report: &Path) -> io::Result<Child> {
    Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "native_watcher_subprocess",
            "--ignored",
            "--nocapture",
        ])
        .env("MVM_TEST_ROLE", "watcher")
        .env("MVM_TEST_OWNER_FD", owner_fd.to_string())
        .env("MVM_TEST_KILL_FD", kill_fd.to_string())
        .env("MVM_TEST_LEAF", leaf)
        .env("MVM_TEST_REPORT", report)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
}

fn unknown_stop(fc: &NativeChild, report: &Path, reason: &str) -> io::Result<()> {
    let reported = writeln!(io::stdout(), "unknown:{reason}").and_then(|()| io::stdout().flush());
    let attempted = atomic_report(&report.with_extension("stop-attempt"), "stop attempted\n");
    let stopped = fc.stop_and_reap();
    if stopped.is_ok() {
        atomic_report(
            &report.with_extension("stop-reaped"),
            "original child reaped\n",
        )?;
    }
    reported?;
    attempted?;
    stopped?;
    Err(io::Error::other(format!("{reason}; quarantine")))
}

fn owner_role() -> io::Result<()> {
    let leaf = PathBuf::from(
        std::env::var_os("MVM_TEST_LEAF")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing owner leaf"))?,
    );
    let binary = PathBuf::from(std::env::var_os("MVM_FIRECRACKER_BIN").ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "missing Firecracker binary")
    })?);
    let socket = PathBuf::from(
        std::env::var_os("MVM_TEST_SOCKET")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing API socket"))?,
    );
    let namespace_witness = std::env::var_os("MVM_TEST_ROLE").as_deref()
        == Some(std::ffi::OsStr::new("namespace-owner"));
    let report = PathBuf::from(
        std::env::var_os("MVM_TEST_REPORT")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing report"))?,
    );
    let owner_pidfd = pidfd_open(std::process::id() as libc::pid_t)?;
    let kill = OpenOptions::new()
        .write(true)
        .open(leaf.join("cgroup.kill"))?;
    inherited_for_spawn(owner_pidfd.as_raw_fd())?;
    inherited_for_spawn(kill.as_raw_fd())?;
    let watcher_result = watcher_command(owner_pidfd.as_raw_fd(), kill.as_raw_fd(), &leaf, &report);
    close_on_exec(owner_pidfd.as_raw_fd())?;
    close_on_exec(kill.as_raw_fd())?;
    let mut watcher = watcher_result?;
    let watcher_pidfd = pidfd_open(watcher.id() as libc::pid_t)?;
    let mut watcher_stdout = watcher
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("no arm pipe"))?;
    if let Err(error) = await_line(&mut watcher_stdout, "armed", Duration::from_secs(5)) {
        signal_pidfd(&watcher_pidfd, libc::SIGKILL)?;
        wait_original_child(&mut watcher, &watcher_pidfd)?;
        return Err(error);
    }
    if std::env::var_os("MVM_TEST_WATCHER_LOSS_BEFORE_BIRTH").is_some() {
        signal_pidfd(&watcher_pidfd, libc::SIGKILL)?;
        wait_original_child(&mut watcher, &watcher_pidfd)?;
    }
    if poll_fd(watcher_pidfd.as_raw_fd(), Duration::ZERO)? {
        println!("\nrefused-before-birth");
        io::stdout().flush()?;
        return Err(io::Error::other("watcher died before birth"));
    }
    let inject_birth_gap = std::env::var_os("MVM_TEST_WATCHER_LOSS_IN_BIRTH_GAP").is_some();
    if inject_birth_gap {
        // Test-only scheduling point after the last observation and before
        // clone3. Neither an earlier arm ACK nor the poll can cover this gap.
        signal_pidfd(&watcher_pidfd, libc::SIGKILL)?;
        let status = wait_original_child(&mut watcher, &watcher_pidfd)?;
        if status.signal() != Some(libc::SIGKILL) {
            return Err(io::Error::other("watcher exit in birth gap unconfirmed"));
        }
        atomic_report(
            &report.with_extension("watcher-sigkill"),
            "original watcher SIGKILL confirmed before clone\n",
        )?;
        if std::env::var_os("MVM_TEST_HOLD_BEFORE_CLONE").is_some() {
            println!("\ngap-before-clone");
            io::stdout().flush()?;
            // No caller action should release a faulted pre-birth owner.
            // If the driver stalls or dies, refuse instead of cloning.
            poll_fd(libc::STDIN_FILENO, Duration::from_secs(5))?;
            return Err(io::Error::other("test pre-clone hold ended without birth"));
        }
    }
    drop(kill);
    let cgroup = OpenOptions::new().read(true).open(&leaf)?;
    atomic_report(&report.with_extension("birth-attempt"), "birth attempted\n")?;
    let (fc, reader) = birth(&cgroup, &binary, &socket)?;
    let observation = (|| {
        exec_result(reader)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(stream) = connect_api(&socket) {
                original_peer(&stream, fc.pid)?;
                break;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "FC API deadline"));
            }
            if poll_fd(fc.pidfd.as_raw_fd(), Duration::from_millis(25))? {
                return Err(io::Error::other("FC exited before API socket"));
            }
        }
        let procs = fs::read_to_string(leaf.join("cgroup.procs"))?;
        if !procs.lines().any(|line| line == fc.pid.to_string()) {
            return Err(io::Error::other("FC absent from exact generation leaf"));
        }
        Ok(())
    })();
    if let Err(error) = observation {
        if namespace_witness {
            // When PID 1 exits, the kernel is the only cessation mechanism
            // under test. Do not send Firecracker a userspace stop here.
            return Err(error);
        }
        if inject_birth_gap {
            return match fc.stop_and_reap() {
                Ok(_) => Err(error),
                Err(stop_error) => Err(io::Error::other(format!(
                    "FC observation failed ({error}); original stop/reap unknown ({stop_error}); driver rescue required"
                ))),
            };
        }
        if let Err(stop_error) = fc.stop_and_reap() {
            // The owner must not disarm its only independent containment
            // authority when its original-child stop/reap is uncertain.
            // On this process's exit the watcher will kill this exact leaf.
            return Err(io::Error::other(format!(
                "FC observation failed ({error}); original stop/reap unknown ({stop_error}); watcher left armed"
            )));
        }
        signal_pidfd(&watcher_pidfd, libc::SIGKILL)?;
        wait_original_child(&mut watcher, &watcher_pidfd)?;
        return Err(error);
    }
    if namespace_witness {
        println!("\ngap-child-live");
        io::stdout().flush()?;
        // EOF, input, timeout, or injected SIGKILL all end PID 1 without
        // signaling the VMM in userspace. On normal observation the driver
        // leaves this channel idle and kills through the original init pidfd.
        poll_fd(libc::STDIN_FILENO, Duration::from_secs(30))?;
        return Err(io::Error::other("namespace witness hold ended"));
    }
    if inject_birth_gap {
        // Let the test driver observe a real FC peer before this owner reacts
        // to the injected fault. If the driver stalls or exits, still stop
        // through the original handle. Do not emit the normal ready result.
        let hold = (|| -> io::Result<()> {
            println!("\ngap-child-live");
            io::stdout().flush()?;
            if poll_fd(libc::STDIN_FILENO, Duration::from_secs(5))? {
                read_command()?;
            }
            Ok(())
        })();
        if let Err(error) = hold {
            eprintln!("birth-gap observation closed: {error}");
        }
        if let Err(error) = atomic_report(
            &report.with_extension("gap-recovery"),
            "owner left the fault hold\n",
        ) {
            let stop = fc.stop_and_reap();
            return Err(io::Error::other(format!(
                "birth-gap recovery could not be recorded ({error}); stop/reap: {stop:?}"
            )));
        }
        return unknown_stop(&fc, &report, "watcher-lost-in-birth-gap");
    }
    println!("\nready");
    io::stdout().flush()?;
    loop {
        match poll_fd(watcher_pidfd.as_raw_fd(), Duration::ZERO) {
            Ok(true) => return unknown_stop(&fc, &report, "watcher-lost"),
            Ok(false) => {}
            Err(_) => return unknown_stop(&fc, &report, "watcher-observer-failed"),
        }
        let input_ready = match poll_fd(libc::STDIN_FILENO, Duration::from_millis(25)) {
            Ok(ready) => ready,
            Err(_) => return unknown_stop(&fc, &report, "control-observer-failed"),
        };
        if input_ready {
            let command = match read_command() {
                Ok(command) => command,
                Err(error) => {
                    eprintln!("owner control input lost: {error}");
                    return unknown_stop(&fc, &report, "control-lost");
                }
            };
            if command == "lose-watcher"
                && std::env::var_os("MVM_TEST_WATCHER_LOSS_AFTER_BIRTH").is_some()
            {
                if signal_pidfd(&watcher_pidfd, libc::SIGKILL).is_err() {
                    return unknown_stop(&fc, &report, "watcher-signal-failed");
                }
                let status = match wait_original_child(&mut watcher, &watcher_pidfd) {
                    Ok(status) => status,
                    Err(_) => return unknown_stop(&fc, &report, "watcher-reap-uncertain"),
                };
                if status.signal() != Some(libc::SIGKILL) {
                    return unknown_stop(&fc, &report, "watcher-exit-uncertain");
                }
                if atomic_report(
                    &report.with_extension("watcher-sigkill"),
                    "original watcher SIGKILL confirmed\n",
                )
                .is_err()
                {
                    return unknown_stop(&fc, &report, "watcher-sigkill-report-failed");
                }
                continue;
            }
            if command != "stop" {
                return unknown_stop(&fc, &report, "invalid-command");
            }
            let status = fc.stop_and_reap()?;
            signal_pidfd(&watcher_pidfd, libc::SIGKILL)?;
            wait_original_child(&mut watcher, &watcher_pidfd)?;
            if !libc::WIFSIGNALED(status) || libc::WTERMSIG(status) != libc::SIGKILL {
                return Err(io::Error::other("original FC did not die on pidfd SIGKILL"));
            }
            await_empty(&leaf)?;
            println!("\nreaped-and-empty");
            return Ok(());
        }
    }
}

#[test]
#[ignore = "test-only subprocess entry; not a standalone witness"]
fn native_owner_subprocess() {
    if std::env::var_os("MVM_TEST_ROLE").as_deref() != Some(std::ffi::OsStr::new("owner")) {
        return;
    }
    owner_role().expect("test-only owner role failed");
}

#[test]
#[ignore = "test-only subprocess entry; not a standalone witness"]
fn native_watcher_subprocess() {
    if std::env::var_os("MVM_TEST_ROLE").as_deref() != Some(std::ffi::OsStr::new("watcher")) {
        return;
    }
    watcher_role().expect("test-only watcher role failed");
}

struct NativeOwnerRun {
    process: Child,
    pidfd: OwnedFd,
    output: std::process::ChildStdout,
    leaf: PathBuf,
    socket: PathBuf,
    report: PathBuf,
}

#[derive(Clone, Copy)]
enum WatchdogFault {
    None,
    BeforeBirth,
    BirthGap,
    AfterBirth,
    KillWrite,
    ReleaseTimeout,
}

impl NativeOwnerRun {
    fn start(
        leaf: PathBuf,
        socket: PathBuf,
        report: PathBuf,
        binary: &Path,
        fault: WatchdogFault,
    ) -> io::Result<Self> {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args([
                "--exact",
                "native_owner_subprocess",
                "--ignored",
                "--nocapture",
            ])
            .env("MVM_TEST_ROLE", "owner")
            .env("MVM_TEST_LEAF", &leaf)
            .env("MVM_TEST_SOCKET", &socket)
            .env("MVM_TEST_REPORT", &report)
            .env("MVM_FIRECRACKER_BIN", binary)
            .env_remove("MVM_TEST_WATCHER_LOSS_BEFORE_BIRTH")
            .env_remove("MVM_TEST_WATCHER_LOSS_IN_BIRTH_GAP")
            .env_remove("MVM_TEST_WATCHER_LOSS_AFTER_BIRTH")
            .env_remove("MVM_TEST_FAIL_KILL")
            .env_remove("MVM_TEST_RELEASE_TIMEOUT")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        match fault {
            WatchdogFault::None => {}
            WatchdogFault::BeforeBirth => {
                command.env("MVM_TEST_WATCHER_LOSS_BEFORE_BIRTH", "1");
            }
            WatchdogFault::BirthGap => {
                command
                    .env("MVM_TEST_WATCHER_LOSS_IN_BIRTH_GAP", "1")
                    .stderr(Stdio::inherit());
            }
            WatchdogFault::AfterBirth => {
                command.env("MVM_TEST_WATCHER_LOSS_AFTER_BIRTH", "1");
            }
            WatchdogFault::KillWrite => {
                command.env("MVM_TEST_FAIL_KILL", "1");
            }
            WatchdogFault::ReleaseTimeout => {
                command.env("MVM_TEST_RELEASE_TIMEOUT", "1");
            }
        }
        let mut process = command.spawn()?;
        let pidfd = match pidfd_open(process.id() as libc::pid_t) {
            Ok(pidfd) => pidfd,
            Err(error) => {
                // This is still the unreaped, directly held Child, never a
                // persisted numeric PID marker. Bound the direct-child reap.
                if let Err(kill_error) = process.kill()
                    && kill_error.raw_os_error() != Some(libc::ESRCH)
                {
                    return Err(io::Error::other(format!(
                        "pidfd_open failed ({error}); owner kill unknown ({kill_error})"
                    )));
                }
                bounded_child_wait(&mut process).map_err(|wait_error| {
                    io::Error::other(format!(
                        "pidfd_open failed ({error}); owner reap unknown ({wait_error})"
                    ))
                })?;
                return Err(error);
            }
        };
        let output = process
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("owner subprocess missing output pipe"))?;
        Ok(Self {
            process,
            pidfd,
            output,
            leaf,
            socket,
            report,
        })
    }

    fn line(&mut self, wanted: &str) -> io::Result<()> {
        await_line(&mut self.output, wanted, Duration::from_secs(15))
    }

    fn stop(&mut self) -> io::Result<()> {
        self.process
            .stdin
            .as_mut()
            .ok_or_else(|| io::Error::other("owner stop pipe closed"))?
            .write_all(b"stop\n")?;
        self.line("reaped-and-empty")?;
        self.wait()
    }

    fn wait(&mut self) -> io::Result<()> {
        if !poll_fd(self.pidfd.as_raw_fd(), Duration::from_secs(10))? {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "owner exit deadline",
            ));
        }
        let status = self.process.wait()?;
        if !status.success() {
            return Err(io::Error::other(format!("owner exit: {status}")));
        }
        Ok(())
    }

    fn wait_refusal(&mut self) -> io::Result<()> {
        if !poll_fd(self.pidfd.as_raw_fd(), Duration::from_secs(10))? {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "refusal exit deadline",
            ));
        }
        let status = self.process.wait()?;
        if status.success() {
            return Err(io::Error::other("refusal exited as success"));
        }
        Ok(())
    }

    fn force_death(&mut self) -> io::Result<()> {
        signal_pidfd(&self.pidfd, libc::SIGKILL)?;
        if !poll_fd(self.pidfd.as_raw_fd(), Duration::from_secs(10))? {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "owner death deadline",
            ));
        }
        let status = self.process.wait()?;
        if status.signal() != Some(libc::SIGKILL) {
            return Err(io::Error::other(format!(
                "owner was not terminated by SIGKILL: {status}"
            )));
        }
        Ok(())
    }

    fn death_report(&self) -> io::Result<()> {
        await_report(&self.report, "cgroup empty; original reap unknown\n")?;
        await_empty(&self.leaf)
    }

    // Second observer, not the clone3-created owner pidfd: the API socket
    // peer is live when pidfd_open runs. The owner retains its original FD.
    fn live_fc_pidfd(&self) -> io::Result<(OwnedFd, libc::pid_t)> {
        Self::observe_fc(&self.socket, &self.leaf)
    }

    fn observe_fc(socket: &Path, leaf: &Path) -> io::Result<(OwnedFd, libc::pid_t)> {
        let stream = connect_api(socket)?;
        let pid = peer_pid(&stream)?;
        let pidfd = pidfd_open(pid)?;
        let members = fs::read_to_string(leaf.join("cgroup.procs"))?;
        if !members.lines().any(|line| line == pid.to_string())
            || poll_fd(pidfd.as_raw_fd(), Duration::ZERO)?
        {
            return Err(io::Error::other(
                "original API peer not live in its exclusive leaf",
            ));
        }
        original_peer(&connect_api(socket)?, pid)?;
        Ok((pidfd, pid))
    }

    fn api_roundtrip(&self, expected_pid: libc::pid_t) -> io::Result<()> {
        Self::api_request(&self.socket, expected_pid, "GET /machine-config", None, 200)
    }

    fn api_request(
        socket: &Path,
        expected_pid: libc::pid_t,
        route: &str,
        body: Option<serde_json::Value>,
        expected_status: u16,
    ) -> io::Result<()> {
        let mut stream = connect_api(socket)?;
        original_peer(&stream, expected_pid)?;
        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        let mut request = format!("{route} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
        if let Some(body) = body {
            let body = body.to_string();
            request.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ));
        } else {
            request.push_str("\r\n");
        }
        if stream.write(request.as_bytes())? != request.len() {
            return Err(io::Error::other("partial Firecracker API request"));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut status = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Firecracker API status deadline",
                ));
            }
            stream.set_read_timeout(Some(remaining))?;
            let mut one = [0_u8];
            if stream.read(&mut one)? != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Firecracker API status EOF",
                ));
            }
            status.push(one[0]);
            if status.ends_with(b"\r\n") {
                break;
            }
            if status.len() >= 64 {
                return Err(io::Error::other("Firecracker API status too long"));
            }
        }
        if !status.starts_with(format!("HTTP/1.1 {expected_status} ").as_bytes()) {
            return Err(io::Error::other(format!(
                "{route}: expected HTTP {expected_status}, received {}",
                String::from_utf8_lossy(&status)
            )));
        }
        Ok(())
    }
}

impl Drop for NativeOwnerRun {
    fn drop(&mut self) {
        // If an assertion fails, try to end this original owner through its
        // pidfd. Its already armed watcher owns leaf-only kill authority.
        // Never kill an unrelated cgroup or infer a successful cleanup here.
        if matches!(self.process.try_wait(), Ok(None)) {
            let _ = signal_pidfd(&self.pidfd, libc::SIGKILL);
            if matches!(
                poll_fd(self.pidfd.as_raw_fd(), Duration::from_secs(5)),
                Ok(true)
            ) {
                let _ = self.process.wait();
            }
        }
    }
}

struct NativeGenerations {
    group: PathBuf,
    leaves: [PathBuf; 2],
}

impl NativeGenerations {
    fn create(parent: &Path) -> io::Result<Self> {
        delegated_parent(parent).map_err(|error| io::Error::other(format!("{error:?}")))?;
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let group = parent.join(format!("mvm-owner-witness-{}-{stamp}", std::process::id()));
        fs::create_dir(&group)?;
        let leaves = [group.join("generation-a"), group.join("generation-b")];
        let setup = (|| {
            fs::write(group.join("cgroup.subtree_control"), "+pids")?;
            for leaf in &leaves {
                fs::create_dir(leaf)?;
                fs::write(leaf.join("pids.max"), "64")?;
            }
            Ok::<(), io::Error>(())
        })();
        if let Err(error) = setup {
            eprintln!(
                "setup failed ({error}); only test-owned group {} may remain",
                group.display()
            );
            for leaf in &leaves {
                if leaf.exists() {
                    fs::remove_dir(leaf)?;
                }
            }
            fs::remove_dir(&group)?;
            return Err(error);
        }
        Ok(Self { group, leaves })
    }

    fn cleanup(&self) -> io::Result<()> {
        for leaf in &self.leaves {
            if populated(leaf)? {
                return Err(io::Error::other(format!(
                    "retained uncertain generation {}",
                    leaf.display()
                )));
            }
            fs::remove_dir(leaf)?;
        }
        fs::remove_dir(&self.group)
    }
}

impl Drop for NativeGenerations {
    fn drop(&mut self) {
        if self.group.exists() {
            // Failure-only rescue: an owner and its watcher may both have
            // exited. Attempt kill of precisely these two test-created leaves,
            // but leave the directories intact and report unknown even if the
            // writes succeed. This is not part of the successful witness.
            for leaf in &self.leaves {
                if leaf.exists() {
                    let _ = fs::write(leaf.join("cgroup.kill"), "1");
                }
            }
            eprintln!(
                "unknown: retained test-owned cgroup {} ({} and {}); inspect before manual removal",
                self.group.display(),
                self.leaves[0].display(),
                self.leaves[1].display()
            );
        }
    }
}

fn native_prerequisites() -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let parent = PathBuf::from(
        std::env::var_os("MVM_FC_WITNESS_CGROUP_PARENT")
            .ok_or("missing MVM_FC_WITNESS_CGROUP_PARENT")?,
    );
    let binary = PathBuf::from(
        std::env::var_os("MVM_FIRECRACKER_BIN").ok_or("missing MVM_FIRECRACKER_BIN")?,
    );
    if !binary.is_absolute()
        || !binary.is_file()
        || fs::metadata(&binary)?.permissions().mode() & 0o111 == 0
    {
        return Err("missing executable absolute Firecracker binary".into());
    }
    OpenOptions::new().read(true).write(true).open("/dev/kvm")?;
    clone3_probe().map_err(|error| format!("{error:?}"))?;
    pidfd_open(std::process::id() as libc::pid_t)?;
    delegated_parent(&parent).map_err(|error| format!("{error:?}"))?;
    Ok((parent, binary))
}

struct GuestFixture {
    kernel: PathBuf,
    initramfs: PathBuf,
}

impl GuestFixture {
    fn from_env() -> io::Result<Self> {
        fn path(name: &str) -> io::Result<PathBuf> {
            let path = PathBuf::from(
                std::env::var_os(name)
                    .ok_or_else(|| io::Error::other(format!("missing {name}")))?,
            );
            if !path.is_absolute() || !path.is_file() || path.to_str().is_none() {
                return Err(io::Error::other(format!(
                    "{name} must name an absolute UTF-8 path to a regular file"
                )));
            }
            Ok(path)
        }
        Ok(Self {
            kernel: path("MVM_FC_WITNESS_KERNEL")?,
            initramfs: path("MVM_FC_WITNESS_INITRAMFS")?,
        })
    }

    fn boot(&self, socket: &Path, pid: libc::pid_t) -> io::Result<File> {
        use serde_json::json;

        let disk = socket.with_extension("heartbeat");
        let heartbeat = File::create_new(&disk)?;
        heartbeat.set_len(4096)?;
        NativeOwnerRun::api_request(
            socket,
            pid,
            "PUT /boot-source",
            Some(json!({
                "kernel_image_path": self.kernel,
                "initrd_path": self.initramfs,
                "boot_args": "quiet console=tty0 rdinit=/init reboot=k panic=1 pci=off",
            })),
            204,
        )?;
        NativeOwnerRun::api_request(
            socket,
            pid,
            "PUT /machine-config",
            Some(json!({"vcpu_count": 1, "mem_size_mib": 128})),
            204,
        )?;
        NativeOwnerRun::api_request(
            socket,
            pid,
            "PUT /drives/heartbeat",
            Some(json!({
                "drive_id": "heartbeat",
                "path_on_host": disk,
                "is_root_device": false,
                "is_read_only": false,
                "cache_type": "Writeback",
            })),
            204,
        )?;
        NativeOwnerRun::api_request(
            socket,
            pid,
            "PUT /actions",
            Some(json!({"action_type": "InstanceStart"})),
            204,
        )?;
        File::open(disk)
    }
}

fn heartbeat(disk: &File) -> io::Result<u64> {
    let mut sector = [0_u8; 512];
    disk.read_exact_at(&mut sector, 0)?;
    let Some(record) = sector.strip_prefix(b"mvm-heartbeat:") else {
        return Ok(0);
    };
    let Some(digits) = record[..17].strip_suffix(b"\n") else {
        return Ok(0);
    };
    Ok(std::str::from_utf8(digits)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .unwrap_or(0))
}

fn await_heartbeat(disk: &File, after: u64, deadline: Instant) -> io::Result<u64> {
    loop {
        let count = heartbeat(disk)?;
        if count > after {
            return Ok(count);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("guest heartbeat did not advance past {after}"),
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn guest_progress(disk: &File) -> io::Result<(u64, u64)> {
    let baseline = heartbeat(disk)?;
    // One observed advance could be a write already in flight. PID 1
    // completes each write before issuing the next. Use one deadline, shorter
    // than the watchdog's release window, for both advances.
    let deadline = Instant::now() + Duration::from_secs(3);
    let first = await_heartbeat(disk, baseline, deadline)?;
    let second = await_heartbeat(disk, first, deadline)?;
    Ok((baseline, second))
}

#[test]
#[ignore = "opt-in native owner-death/leaf isolation witness; Linux/KVM with delegated cgroup-v2"]
fn native_owner_death_kills_only_its_generation() -> Result<(), Box<dyn std::error::Error>> {
    owner_death_isolation(None)
}

#[test]
#[ignore = "opt-in running guests; Linux/KVM with delegated cgroup-v2 and heartbeat initramfs"]
fn native_owner_death_stops_only_its_running_guest() -> Result<(), Box<dyn std::error::Error>> {
    owner_death_isolation(Some(&GuestFixture::from_env()?))
}

fn owner_death_isolation(fixture: Option<&GuestFixture>) -> Result<(), Box<dyn std::error::Error>> {
    let (parent, binary) = native_prerequisites()?;
    let generations = NativeGenerations::create(&parent)?;
    let temp = tempfile::Builder::new()
        .prefix("mvm-owner-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let mut a = NativeOwnerRun::start(
        generations.leaves[0].clone(),
        temp.path().join("a.sock"),
        temp.path().join("a.report"),
        &binary,
        WatchdogFault::None,
    )?;
    let mut b = NativeOwnerRun::start(
        generations.leaves[1].clone(),
        temp.path().join("b.sock"),
        temp.path().join("b.report"),
        &binary,
        WatchdogFault::None,
    )?;
    let result = (|| -> io::Result<()> {
        a.line("ready")?;
        b.line("ready")?;
        let (a_pidfd, a_pid) = a.live_fc_pidfd()?;
        let (b_pidfd, b_pid) = b.live_fc_pidfd()?;
        let guest_disks = if let Some(fixture) = fixture {
            let a_disk = fixture.boot(&a.socket, a_pid)?;
            let b_disk = fixture.boot(&b.socket, b_pid)?;
            let deadline = Instant::now() + Duration::from_secs(10);
            println!(
                "guest heartbeats before owner death: A={}, B={}",
                await_heartbeat(&a_disk, 0, deadline)?,
                await_heartbeat(&b_disk, 0, deadline)?
            );
            Some((a_disk, b_disk))
        } else {
            None
        };
        if generations.cleanup().is_ok() {
            return Err(io::Error::other("cleanup succeeded with live FC in leaf"));
        }
        a.force_death()?;
        await_report(
            &a.report.with_extension("paused"),
            "owner exited; kill pending\n",
        )?;
        if poll_fd(a_pidfd.as_raw_fd(), Duration::ZERO)?
            || !fs::read_to_string(a.leaf.join("cgroup.procs"))?
                .lines()
                .any(|line| line == a_pid.to_string())
        {
            return Err(io::Error::other(
                "FC did not remain live in A leaf after owner SIGKILL",
            ));
        }
        if let Some((a_disk, _)) = &guest_disks {
            let (baseline, latest) = guest_progress(a_disk)?;
            println!(
                "A guest advanced after owner death, before watchdog kill: {baseline} -> {latest}"
            );
        }
        atomic_report(&a.report.with_extension("release"), "release\n")?;
        a.death_report()?;
        if !poll_fd(a_pidfd.as_raw_fd(), Duration::from_secs(5))?
            || poll_fd(b_pidfd.as_raw_fd(), Duration::ZERO)?
            || !populated(&b.leaf)?
        {
            return Err(io::Error::other("FC exit or sibling isolation mismatch"));
        }
        b.api_roundtrip(b_pid)?;
        if let Some((_, b_disk)) = &guest_disks {
            let (baseline, latest) = guest_progress(b_disk)?;
            println!("B guest advanced after A exited: {baseline} -> {latest}");
        }
        b.stop()
    })();
    if let Err(error) = result {
        eprintln!(
            "unknown: retain exact test-owned cgroup {} (leaves {}, {})",
            generations.group.display(),
            a.leaf.display(),
            b.leaf.display()
        );
        return Err(error.into());
    }
    // Removing these proven-empty test-owned directories does not establish
    // that A's dead original owner reaped its child.
    generations.cleanup()?;
    println!(
        "native feasibility only: owner death emptied selected generation; original FC reap unknown; sibling stayed alive and its live owner reaped it"
    );
    Ok(())
}

#[test]
#[ignore = "opt-in native watchdog-loss-before-birth refusal; Linux/KVM with delegated cgroup-v2"]
fn native_watchdog_loss_before_birth_refuses() -> Result<(), Box<dyn std::error::Error>> {
    let (parent, binary) = native_prerequisites()?;
    let generations = NativeGenerations::create(&parent)?;
    let temp = tempfile::Builder::new()
        .prefix("mvm-owner-")
        .tempdir_in("/tmp")?;
    let mut owner = NativeOwnerRun::start(
        generations.leaves[0].clone(),
        temp.path().join("prebirth.sock"),
        temp.path().join("prebirth.report"),
        &binary,
        WatchdogFault::BeforeBirth,
    )?;
    let result = (|| -> io::Result<()> {
        owner.line("refused-before-birth")?;
        owner.wait_refusal()?;
        if populated(&owner.leaf)?
            || owner.socket.exists()
            || owner.report.with_extension("birth-attempt").exists()
        {
            return Err(io::Error::other(
                "birth attempted despite pre-birth watcher loss",
            ));
        }
        Ok(())
    })();
    if let Err(error) = result {
        eprintln!(
            "unknown: retain exact test-owned cgroup {}",
            generations.group.display()
        );
        return Err(error.into());
    }
    generations.cleanup()?;
    Ok(())
}

#[test]
#[ignore = "opt-in native watchdog-loss-after-birth unknown/stop attempt; Linux/KVM with delegated cgroup-v2"]
fn native_watchdog_loss_after_birth_is_unknown() -> Result<(), Box<dyn std::error::Error>> {
    let (parent, binary) = native_prerequisites()?;
    let generations = NativeGenerations::create(&parent)?;
    let temp = tempfile::Builder::new()
        .prefix("mvm-owner-")
        .tempdir_in("/tmp")?;
    let mut owner = NativeOwnerRun::start(
        generations.leaves[0].clone(),
        temp.path().join("watcher-loss.sock"),
        temp.path().join("watcher-loss.report"),
        &binary,
        WatchdogFault::AfterBirth,
    )?;
    // This flag is set only for the owner subprocess, not a simulated monitor.
    // Its watcher receives a real pidfd SIGKILL after the FC peer is observed.
    // The owner must report unknown even when it then reaps the child.
    let result = (|| -> io::Result<()> {
        owner.line("ready")?;
        let (fc_pidfd, _) = owner.live_fc_pidfd()?;
        if poll_fd(fc_pidfd.as_raw_fd(), Duration::ZERO)? {
            return Err(io::Error::other("FC not live before watchdog SIGKILL"));
        }
        owner
            .process
            .stdin
            .as_mut()
            .ok_or_else(|| io::Error::other("owner input closed"))?
            .write_all(b"lose-watcher\n")?;
        owner.line("unknown:watcher-lost")?;
        owner.wait_refusal()?;
        await_report(
            &owner.report.with_extension("birth-attempt"),
            "birth attempted\n",
        )?;
        await_report(
            &owner.report.with_extension("watcher-sigkill"),
            "original watcher SIGKILL confirmed\n",
        )?;
        await_report(
            &owner.report.with_extension("stop-attempt"),
            "stop attempted\n",
        )?;
        await_report(
            &owner.report.with_extension("stop-reaped"),
            "original child reaped\n",
        )?;
        if !poll_fd(fc_pidfd.as_raw_fd(), Duration::from_secs(5))? {
            return Err(io::Error::other("FC pidfd not exit-ready after owner reap"));
        }
        await_empty(&owner.leaf)
    })();
    if let Err(error) = result {
        return Err(error.into());
    }
    // Quarantine remains unknown without production audit/retirement, but
    // the original owner proved reap and the test-owned leaf is empty.
    generations.cleanup()?;
    Ok(())
}

#[test]
#[ignore = "opt-in Linux/KVM counterexample; requires an operator able to rescue its exact leaf"]
fn native_watchdog_birth_gap_and_dual_loss_counterexample() -> Result<(), Box<dyn std::error::Error>>
{
    let (parent, binary) = native_prerequisites()?;
    let generations = NativeGenerations::create(&parent)?;
    let temp = tempfile::Builder::new()
        .prefix("mvm-owner-gap-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    // Hold rescue authority outside the two roles before the fault. The
    // driver never signals a discovered FC PID or kills the common parent.
    let rescue = OpenOptions::new()
        .write(true)
        .open(generations.leaves[0].join("cgroup.kill"))?;
    let birth_target = File::open(&generations.leaves[0])?;
    eprintln!(
        "counterexample rescue leaf: {}",
        generations.leaves[0].display()
    );
    let mut sibling = NativeOwnerRun::start(
        generations.leaves[1].clone(),
        temp.path().join("b.sock"),
        temp.path().join("b.report"),
        &binary,
        WatchdogFault::None,
    )?;
    sibling.line("ready")?;
    let (sibling_fd, sibling_pid) = sibling.live_fc_pidfd()?;
    let mut owner = NativeOwnerRun::start(
        generations.leaves[0].clone(),
        temp.path().join("a.sock"),
        temp.path().join("a.report"),
        &binary,
        WatchdogFault::BirthGap,
    )?;
    let counterexample = (|| -> io::Result<OwnedFd> {
        owner.line("gap-child-live")?;
        await_report(
            &owner.report.with_extension("watcher-sigkill"),
            "original watcher SIGKILL confirmed before clone\n",
        )?;
        let (fc_fd, fc_pid) = owner.live_fc_pidfd()?;
        owner.force_death()?;
        if owner.report.with_extension("gap-recovery").try_exists()? {
            return Err(io::Error::other(
                "owner began recovery before injected death",
            ));
        }
        if !populated(&owner.leaf)? || poll_fd(fc_fd.as_raw_fd(), Duration::ZERO)? {
            return Err(io::Error::other("FC did not outlive both original roles"));
        }
        owner.api_roundtrip(fc_pid)?;
        Ok(fc_fd)
    })();
    // Rescue even when the probe above fails, but only after confirming that
    // the original owner can no longer create a process in the leaf.
    let cleanup = (|| -> io::Result<()> {
        if owner.process.try_wait()?.is_none()
            && let Err(error) = owner.force_death()
            && owner.process.try_wait()?.is_none()
        {
            return Err(error);
        }
        kill_exact_leaf(rescue.as_raw_fd(), &owner.leaf)
    })();
    let fc_fd = match (counterexample, cleanup) {
        (Ok(fd), Ok(())) => fd,
        (Err(error), Ok(())) | (Ok(_), Err(error)) => return Err(error.into()),
        (Err(error), Err(cleanup)) => {
            return Err(io::Error::other(format!(
                "birth-gap probe failed ({error}); exact-leaf rescue uncertain ({cleanup})"
            ))
            .into());
        }
    };
    if !poll_fd(fc_fd.as_raw_fd(), Duration::from_secs(5))? {
        return Err(io::Error::other("FC exit unknown after exact-leaf rescue").into());
    }
    if poll_fd(sibling_fd.as_raw_fd(), Duration::ZERO)? || !populated(&sibling.leaf)? {
        return Err(io::Error::other("exact-leaf rescue affected the sibling").into());
    }
    sibling.api_roundtrip(sibling_pid)?;
    sibling.stop()?;
    generations.cleanup()?;
    // Deletion is a candidate fence: even a previously opened FD must refuse
    // once this exact leaf has been removed.
    match birth(&birth_target, &binary, &temp.path().join("retired.sock")) {
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENODEV)) => {
            println!("retired cgroup FD refused clone3: {error}");
        }
        Err(error) => {
            return Err(io::Error::other(format!(
                "unexpected retired-cgroup birth refusal: {error}"
            ))
            .into());
        }
        Ok((unexpected, _)) => {
            unexpected.stop_and_reap()?;
            return Err(io::Error::other("retired leaf unexpectedly accepted birth").into());
        }
    }
    println!(
        "counterexample: FC born after watchdog death, answered after owner death; \
         independent exact-leaf rescue stopped FC, original reap unknown, sibling unaffected"
    );
    Ok(())
}

#[test]
#[ignore = "opt-in native kill-write error is not success; leaves exact test-owned paths for inspection"]
fn native_watcher_failed_kill_is_unknown() -> Result<(), Box<dyn std::error::Error>> {
    let (parent, binary) = native_prerequisites()?;
    let generations = NativeGenerations::create(&parent)?;
    // The parent also retains a pre-opened kill FD for this exact test-owned
    // leaf; it is used only for fallible emergency rescue after the fault.
    let rescue_fd = OpenOptions::new()
        .write(true)
        .open(generations.leaves[0].join("cgroup.kill"))?;
    let temp = tempfile::Builder::new()
        .prefix("mvm-owner-")
        .tempdir_in("/tmp")?;
    let mut owner = NativeOwnerRun::start(
        generations.leaves[0].clone(),
        temp.path().join("failed-kill.sock"),
        temp.path().join("failed-kill.report"),
        &binary,
        WatchdogFault::KillWrite,
    )?;
    let result = (|| -> io::Result<()> {
        owner.line("ready")?;
        let (fc_pidfd, _) = owner.live_fc_pidfd()?;
        owner.force_death()?;
        await_report(
            &owner.report.with_extension("paused"),
            "owner exited; kill pending\n",
        )?;
        if poll_fd(fc_pidfd.as_raw_fd(), Duration::ZERO)? {
            return Err(io::Error::other("FC exited before failed kill"));
        }
        atomic_report(&owner.report.with_extension("release"), "release\n")?;
        await_report(
            &owner.report.with_extension("kill-failed"),
            "kill request failed\n",
        )?;
        if owner.report.exists() {
            return Err(io::Error::other(
                "failed cgroup.kill incorrectly reported success",
            ));
        }
        await_report(
            &owner.report.with_extension("rescue-empty"),
            "fallback leaf empty; original reap unknown\n",
        )?;
        if !poll_fd(fc_pidfd.as_raw_fd(), Duration::from_secs(5))? {
            return Err(io::Error::other(
                "watcher fallback left original FC pidfd live",
            ));
        }
        await_empty(&owner.leaf)?;
        Ok(())
    })();
    // The parent must not supply the kill that makes the watcher test pass.
    // Only after a failed witness may its independently held FD attempt
    // exact-leaf rescue; success there does not change the failed verdict.
    if let Err(error) = result {
        if let Err(rescue_error) = kill_exact_leaf(rescue_fd.as_raw_fd(), &owner.leaf) {
            return Err(format!(
                "watcher witness failed ({error}); parent rescue unknown ({rescue_error}); retain {}",
                generations.group.display()
            )
            .into());
        }
        return Err(error.into());
    }
    drop(rescue_fd);
    generations.cleanup()?;
    Ok(())
}

#[test]
#[ignore = "opt-in native watchdog release-timeout abort; Linux/KVM with delegated cgroup-v2"]
fn native_watcher_release_timeout_aborts_leaf() -> Result<(), Box<dyn std::error::Error>> {
    let (parent, binary) = native_prerequisites()?;
    let generations = NativeGenerations::create(&parent)?;
    let temp = tempfile::Builder::new()
        .prefix("mvm-owner-")
        .tempdir_in("/tmp")?;
    let mut owner = NativeOwnerRun::start(
        generations.leaves[0].clone(),
        temp.path().join("release-timeout.sock"),
        temp.path().join("release-timeout.report"),
        &binary,
        WatchdogFault::ReleaseTimeout,
    )?;
    let result = (|| -> io::Result<()> {
        owner.line("ready")?;
        let (fc_pidfd, _) = owner.live_fc_pidfd()?;
        owner.force_death()?;
        // Deliberately withhold the driver release. The watcher must not
        // strand FC after owner death or produce the normal success report.
        await_report(
            &owner.report.with_extension("aborted"),
            "release timed out; leaf empty; original reap unknown\n",
        )?;
        if owner.report.exists()
            || !poll_fd(fc_pidfd.as_raw_fd(), Duration::from_secs(5))?
            || populated(&owner.leaf)?
        {
            return Err(io::Error::other(
                "watchdog release timeout reported success or left FC alive",
            ));
        }
        Ok(())
    })();
    result?;
    generations.cleanup()?;
    Ok(())
}

#[test]
#[ignore = "opt-in native owner control-loss bounded stop/reap; Linux/KVM with delegated cgroup-v2"]
fn native_owner_control_loss_stops_original_child() -> Result<(), Box<dyn std::error::Error>> {
    let (parent, binary) = native_prerequisites()?;
    let generations = NativeGenerations::create(&parent)?;
    let temp = tempfile::Builder::new()
        .prefix("mvm-owner-")
        .tempdir_in("/tmp")?;
    let mut invalid = NativeOwnerRun::start(
        generations.leaves[0].clone(),
        temp.path().join("invalid.sock"),
        temp.path().join("invalid.report"),
        &binary,
        WatchdogFault::None,
    )?;
    let mut eof = NativeOwnerRun::start(
        generations.leaves[1].clone(),
        temp.path().join("eof.sock"),
        temp.path().join("eof.report"),
        &binary,
        WatchdogFault::None,
    )?;
    let result = (|| -> io::Result<()> {
        for (owner, command, reason) in [
            (
                &mut invalid,
                Some(b"invalid\n".as_slice()),
                "invalid-command",
            ),
            (&mut eof, None, "control-lost"),
        ] {
            owner.line("ready")?;
            let (fc_pidfd, _) = owner.live_fc_pidfd()?;
            match command {
                Some(bytes) => owner
                    .process
                    .stdin
                    .as_mut()
                    .ok_or_else(|| io::Error::other("control pipe missing"))?
                    .write_all(bytes)?,
                None => {
                    drop(owner.process.stdin.take());
                }
            }
            owner.line(&format!("unknown:{reason}"))?;
            owner.wait_refusal()?;
            await_report(
                &owner.report.with_extension("stop-attempt"),
                "stop attempted\n",
            )?;
            await_report(
                &owner.report.with_extension("stop-reaped"),
                "original child reaped\n",
            )?;
            if !poll_fd(fc_pidfd.as_raw_fd(), Duration::from_secs(5))? {
                return Err(io::Error::other("control-loss stop left FC live"));
            }
            await_empty(&owner.leaf)?;
            await_report(
                &owner.report.with_extension("paused"),
                "owner exited; kill pending\n",
            )?;
            atomic_report(&owner.report.with_extension("release"), "release\n")?;
            owner.death_report()?;
        }
        Ok(())
    })();
    result?;
    generations.cleanup()?;
    Ok(())
}

#[test]
fn missing_pids_controller_refuses() {
    assert_eq!(
        pids_available("cpu memory io"),
        Err(Refusal::MissingPidsController)
    );
    assert_eq!(pids_available("cpu pids memory"), Ok(()));
    assert_eq!(pids_enabled("cpu memory"), Err(Refusal::MissingDelegation));
    assert_eq!(pids_enabled("cpu pids"), Ok(()));
    assert_eq!(
        delegated_parent(Path::new("/nonexistent-mvm-cgroup")),
        Err(Refusal::MissingDelegation)
    );
    assert_eq!(
        classify_clone_error(&io::Error::from_raw_os_error(libc::ENOSYS)),
        Some(Refusal::MissingClone3)
    );
    for errno in [libc::EPERM, libc::EACCES] {
        assert_eq!(
            classify_clone_error(&io::Error::from_raw_os_error(errno)),
            Some(Refusal::MissingNativePermission)
        );
    }
    for errno in [libc::EINVAL, libc::EOPNOTSUPP, libc::ENOMEM] {
        assert_eq!(
            classify_clone_error(&io::Error::from_raw_os_error(errno)),
            None,
            "preserve unexpected clone3 errno {errno}"
        );
    }
}

#[test]
fn exec_pipe_reports_exact_failure_and_peer_identity() {
    use std::io::Write;
    use std::os::unix::net::UnixListener;

    let mut pipe = [-1; 2];
    // SAFETY: pipe points to two writable integers.
    let created = unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) };
    assert_eq!(created, 0);
    // SAFETY: pipe2 returned two owned descriptors.
    let mut writer = unsafe { File::from_raw_fd(pipe[1]) };
    // SAFETY: pipe2 returned two owned descriptors.
    let reader = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
    writer.write_all(&libc::EACCES.to_ne_bytes()).unwrap();
    drop(writer);
    assert_eq!(
        exec_result(reader).unwrap_err().raw_os_error(),
        Some(libc::EACCES)
    );

    let temp = tempfile::tempdir().unwrap();
    let socket = temp.path().join("api");
    let _listener = UnixListener::bind(&socket).unwrap();
    let stream = UnixStream::connect(socket).unwrap();
    assert_eq!(
        peer_pid(&stream).unwrap(),
        std::process::id() as libc::pid_t
    );
    assert!(original_peer(&stream, std::process::id() as libc::pid_t + 1).is_err());
}

#[test]
fn invalid_pidfd_refuses_without_pid_signal_or_wait() {
    let child = NativeChild {
        pid: std::process::id() as libc::pid_t,
        pidfd: File::open("/dev/null").unwrap().into(),
    };
    let error = child.stop_and_reap().unwrap_err();
    assert!(
        matches!(error.raw_os_error(), Some(libc::EBADF | libc::EINVAL)),
        "unexpected invalid pidfd error: {error}"
    );
}

#[test]
#[ignore = "opt-in Linux/KVM witness; requires MVM_FC_WITNESS_CGROUP_PARENT and MVM_FIRECRACKER_BIN"]
fn firecracker_birth_pidfd_stop_and_reap_process_witness() -> Result<(), Box<dyn std::error::Error>>
{
    let parent = std::env::var_os("MVM_FC_WITNESS_CGROUP_PARENT")
        .ok_or_else(|| format!("{:?}", Refusal::MissingConfiguration))?;
    let binary = std::env::var_os("MVM_FIRECRACKER_BIN")
        .ok_or_else(|| format!("{:?}", Refusal::MissingFirecracker))?;
    let binary = PathBuf::from(binary);
    if !binary.is_absolute()
        || !binary.is_file()
        || fs::metadata(&binary)?.permissions().mode() & 0o111 == 0
    {
        return Err(format!("{:?}", Refusal::MissingFirecracker).into());
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .map_err(|_| format!("{:?}", Refusal::MissingKvm))?;
    clone3_probe().map_err(|refusal| format!("{refusal:?}"))?;
    let temp = tempfile::Builder::new()
        .prefix("mvm-fc-w-")
        .tempdir_in("/tmp")?;
    let socket = temp.path().join("api.sock");
    let cgroup =
        TestCgroup::create(Path::new(&parent)).map_err(|refusal| format!("{refusal:?}"))?;
    let kill = match OpenOptions::new()
        .write(true)
        .open(cgroup.leaf.join("cgroup.kill"))
    {
        Ok(kill) => kill,
        Err(error) => {
            let group = cgroup.group.clone();
            cgroup.cleanup().map_err(|cleanup| {
                format!(
                    "no child; cgroup.kill open failed ({error}); cleanup failed ({cleanup}); retained {}",
                    group.display()
                )
            })?;
            return Err(error.into());
        }
    };
    let born = birth(&cgroup.fd, &binary, &socket);
    let (child, reader) = match born {
        Ok(born) => born,
        Err(error) => {
            let group = cgroup.group.clone();
            cgroup.cleanup().map_err(|cleanup| {
                format!(
                    "no child; cleanup failed ({cleanup}); retained test-owned group {}",
                    group.display()
                )
            })?;
            return Err(match classify_clone_error(&error) {
                Some(refusal) => format!("{refusal:?}: {error}"),
                None => format!("unexpected clone3/pipe errno: {error}"),
            }
            .into());
        }
    };
    // An API socket connection is process startup, not a guest boot.
    let observation = observe_process(&child, &cgroup, &socket, reader);
    let stopped = child.stop_and_reap();
    let group = cgroup.group.clone();
    let status = match stopped {
        Ok(status) => status,
        Err(error) => {
            // There is no watchdog in this older process-only witness.
            // A failed original-handle stop must still attempt containment
            // through the pre-opened FD before retaining unknown reap.
            let rescue = kill_exact_leaf(kill.as_raw_fd(), &cgroup.leaf);
            let exit = poll_fd(child.pidfd.as_raw_fd(), Duration::from_secs(5));
            return Err(format!(
                "original pidfd stop/reap unknown ({error}); exact-leaf rescue {rescue:?}, child exit {exit:?}; retained test-owned cgroup {}",
                group.display()
            )
            .into());
        }
    };
    drop(kill);
    cgroup.cleanup().map_err(|error| {
        format!(
            "reaped child but cgroup cleanup failed ({error}); retained test-owned cgroup {}",
            group.display()
        )
    })?;
    observation?;
    if !libc::WIFSIGNALED(status) || libc::WTERMSIG(status) != libc::SIGKILL {
        return Err(format!("original child did not exit on pidfd SIGKILL: {status}").into());
    }
    println!(
        "process witness: direct Firecracker child, birth leaf, original pidfd SIGKILL, waitpid reap; no guest boot or owner-death proof"
    );
    Ok(())
}

#![cfg(target_os = "linux")]
//! Opt-in process witness only: no guest boot, admission, owner, or owner-death claim.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

// Only the first fields used here; clone3 accepts this prefix with size 88.
#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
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
    let args = CloneArgs {
        flags: CLONE_INTO_CGROUP | CLONE_PIDFD,
        pidfd: (&mut pidfd as *mut libc::c_int).addr() as u64,
        exit_signal: libc::SIGCHLD as u64,
        cgroup: cgroup.as_raw_fd() as u64,
        ..Default::default()
    };
    // SAFETY: fork-like clone3 (no CLONE_VM) duplicates memory. The child
    // executes only async-signal-safe execve/_exit with prebuilt C arguments;
    // it never calls Rust, allocates, drops, or touches test-harness locks.
    let pid = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &args as *const CloneArgs,
            std::mem::size_of::<CloneArgs>(),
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
        if let Ok(stream) = UnixStream::connect(socket) {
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
    let status = stopped.map_err(|error| {
        format!(
            "original pidfd stop/reap unknown ({error}); retained test-owned cgroup {}",
            group.display()
        )
    })?;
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

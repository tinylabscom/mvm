//! Kernel-backed lifecycle containment prototype. No production launch caller.

use super::*;

const RELEASE: u8 = b'R';

#[derive(Clone, Copy)]
enum FaultPoint {
    BeforeClone,
    RunningGuest,
}

struct RoleLeaf {
    path: PathBuf,
    rescue: File,
}

impl RoleLeaf {
    fn create(path: PathBuf) -> io::Result<Self> {
        fs::create_dir(&path)?;
        let rescue = OpenOptions::new()
            .write(true)
            .open(path.join("cgroup.kill"))?;
        let leaf = Self { path, rescue };
        fs::write(leaf.path.join("pids.max"), "64")?;
        Ok(leaf)
    }

    fn cleanup(&self) -> io::Result<()> {
        await_empty(&self.path)?;
        fs::remove_dir(&self.path)
    }
}

impl Drop for RoleLeaf {
    fn drop(&mut self) {
        if self.path.exists() {
            let result = kill_exact_leaf(self.rescue.as_raw_fd(), &self.path);
            eprintln!(
                "failure-only role rescue {result:?}; retained {}",
                self.path.display()
            );
        }
    }
}

struct NamespaceOwner {
    child: NativeChild,
    control: UnixStream,
    reaped: bool,
}

impl NamespaceOwner {
    fn start(
        roles: &Path,
        leaf: &Path,
        socket: &Path,
        report: &Path,
        binary: &Path,
        fault: FaultPoint,
    ) -> io::Result<Self> {
        // SAFETY: scalar queries of this thread's credentials.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        // SAFETY: scalar queries of this thread's effective credentials.
        if uid == 0 || unsafe { libc::geteuid() != uid || libc::getegid() != gid } {
            return Err(io::Error::other(
                "namespace witness needs an unprivileged invoking identity",
            ));
        }
        // clone3 returns a PID in our namespace. Mapping through an inherited
        // ancestor-mounted procfs could refer to a different process.
        let status = fs::read_to_string("/proc/self/status")?;
        let expected_pid = std::process::id().to_string();
        if !status.lines().any(|line| {
            line.strip_prefix("NSpid:")
                .is_some_and(|pids| pids.split_whitespace().eq([expected_pid.as_str()]))
        }) {
            return Err(io::Error::other(
                "procfs must use the invoking process's PID namespace",
            ));
        }
        let cgroup = File::open(roles)?;
        let (control, child_control) = UnixStream::pair()?;
        let parent_fd = control.as_raw_fd();
        let child_fd = child_control.as_raw_fd();
        if parent_fd <= 2 || child_fd <= 2 {
            return Err(io::Error::other(
                "namespace control requires open standard streams",
            ));
        }

        let executable = CString::new(std::env::current_exe()?.as_os_str().as_bytes())?;
        let argv = [
            executable.as_ptr(),
            c"--exact".as_ptr(),
            c"pid_namespace::namespace_owner_subprocess".as_ptr(),
            c"--ignored".as_ptr(),
            c"--nocapture".as_ptr(),
            std::ptr::null(),
        ];
        let mut env = [
            (b"MVM_TEST_LEAF=".as_slice(), leaf.as_os_str().as_bytes()),
            (b"MVM_TEST_SOCKET=", socket.as_os_str().as_bytes()),
            (b"MVM_TEST_REPORT=", report.as_os_str().as_bytes()),
            (b"MVM_FIRECRACKER_BIN=", binary.as_os_str().as_bytes()),
            (b"MVM_TEST_WATCHER_LOSS_IN_BIRTH_GAP=", b"1"),
            (b"MVM_TEST_ROLE=", b"namespace-owner"),
        ]
        .map(|(name, value)| CString::new([name, value].concat()))
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
        if matches!(fault, FaultPoint::BeforeClone) {
            env.push(c"MVM_TEST_HOLD_BEFORE_CLONE=1".to_owned());
        }
        let mut envp: Vec<_> = env.iter().map(|entry| entry.as_ptr()).collect();
        envp.push(std::ptr::null());

        let mut pidfd = -1;
        let args = libc::clone_args {
            flags: CLONE_INTO_CGROUP
                | CLONE_PIDFD
                | libc::CLONE_NEWUSER as u64
                | libc::CLONE_NEWPID as u64,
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
        // SAFETY: fork-like clone3, with prepared arguments. The child uses
        // only native calls on inherited descriptors until exec or _exit.
        let pid = unsafe {
            libc::syscall(
                libc::SYS_clone3,
                &args,
                std::mem::size_of::<libc::clone_args>(),
            )
        };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            // SAFETY: prepared argv/envp and valid socket descriptors. EOF
            // before the explicit release means no role code executes.
            unsafe {
                libc::close(parent_fd);
                let mut release = 0_u8;
                if libc::read(child_fd, (&mut release as *mut u8).cast(), 1) != 1
                    || release != RELEASE
                    || libc::dup2(child_fd, libc::STDIN_FILENO) < 0
                    || libc::dup2(child_fd, libc::STDOUT_FILENO) < 0
                    || libc::prctl(
                        libc::PR_SET_NO_NEW_PRIVS,
                        1 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                        0 as libc::c_ulong,
                    ) < 0
                {
                    libc::_exit(126);
                }
                libc::execve(executable.as_ptr(), argv.as_ptr(), envp.as_ptr());
                libc::_exit(127);
            }
        }
        drop(child_control);
        let mut owner = Self {
            child: NativeChild {
                pid: pid as libc::pid_t,
                // SAFETY: CLONE_PIDFD supplied an owned FD in this parent.
                pidfd: unsafe { OwnedFd::from_raw_fd(pidfd) },
            },
            control,
            reaped: false,
        };
        // The direct child stays unreaped and blocks until explicit release.
        // There is no pathname lookup for stop authority.
        let proc = PathBuf::from(format!("/proc/{pid}"));
        fs::write(proc.join("setgroups"), "deny\n")?;
        fs::write(proc.join("uid_map"), format!("{uid} {uid} 1\n"))?;
        fs::write(proc.join("gid_map"), format!("{gid} {gid} 1\n"))?;
        owner.control.write_all(&[RELEASE])?;
        Ok(owner)
    }

    fn kill_and_reap(&mut self) -> io::Result<()> {
        let status = self.child.stop_and_reap()?;
        self.reaped = true;
        if !libc::WIFSIGNALED(status) || libc::WTERMSIG(status) != libc::SIGKILL {
            return Err(io::Error::other(
                "original namespace init did not die by SIGKILL",
            ));
        }
        Ok(())
    }
}

impl Drop for NamespaceOwner {
    fn drop(&mut self) {
        if !self.reaped
            && let Err(error) = self.child.stop_and_reap()
        {
            eprintln!("original namespace init stop/reap unknown: {error}");
        }
    }
}

#[test]
#[ignore = "test-only namespace init subprocess"]
fn namespace_owner_subprocess() {
    if std::env::var_os("MVM_TEST_ROLE").as_deref() != Some(std::ffi::OsStr::new("namespace-owner"))
    {
        return;
    }
    // SAFETY: scalar identity query. The role must be the PID namespace init,
    // not a member process which can die without triggering namespace exit.
    assert_eq!(
        unsafe { libc::getpid() },
        1,
        "role must own namespace lifetime"
    );
    owner_role().expect("test-only namespace owner role failed");
}

#[test]
#[ignore = "opt-in running Linux/KVM guests; requires unprivileged user/PID namespaces and delegated cgroup-v2"]
fn native_pid_namespace_stops_guest_on_dual_loss() -> Result<(), Box<dyn std::error::Error>> {
    let (parent, binary) = native_prerequisites()?;
    let fixture = GuestFixture::from_env()?;
    let generations = NativeGenerations::create(&parent)?;
    let roles = RoleLeaf::create(generations.group.join("a-roles"))?;
    let temp = tempfile::Builder::new()
        .prefix("mvm-owner-ns-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let mut sibling = NativeOwnerRun::start(
        generations.leaves[1].clone(),
        temp.path().join("b.sock"),
        temp.path().join("b.report"),
        &binary,
        WatchdogFault::None,
    )?;
    sibling.line("ready")?;
    let (b_fd, b_pid) = sibling.live_fc_pidfd()?;
    let b_disk = fixture.boot(&sibling.socket, b_pid)?;
    await_heartbeat(&b_disk, 0, Instant::now() + Duration::from_secs(10))?;

    let socket = temp.path().join("a.sock");
    let report = temp.path().join("a.report");
    let a_leaf = &generations.leaves[0];
    let mut owner = NamespaceOwner::start(
        &roles.path,
        a_leaf,
        &socket,
        &report,
        &binary,
        FaultPoint::RunningGuest,
    )?;
    await_line(
        &mut owner.control,
        "gap-child-live",
        Duration::from_secs(10),
    )?;
    await_report(
        &report.with_extension("watcher-sigkill"),
        "original watcher SIGKILL confirmed before clone\n",
    )?;
    let (a_fd, a_pid) = NativeOwnerRun::observe_fc(&socket, a_leaf)?;
    let a_disk = fixture.boot(&socket, a_pid)?;
    let (before, after) = guest_progress(&a_disk)?;
    println!("A guest advanced with the watchdog dead: {before} -> {after}");

    // No test-driver cgroup.kill or FC signal participates in a passing run.
    // The original namespace init is the only process the driver signals.
    if poll_fd(a_fd.as_raw_fd(), Duration::ZERO)? {
        return Err(io::Error::other("original A VMM exited before the injected loss").into());
    }
    owner.kill_and_reap()?;
    if !poll_fd(a_fd.as_raw_fd(), Duration::from_secs(5))? {
        return Err(io::Error::other("original A VMM survived namespace init exit").into());
    }
    await_empty(a_leaf)?;
    roles.cleanup()?;
    if poll_fd(b_fd.as_raw_fd(), Duration::ZERO)? {
        return Err(io::Error::other("namespace exit affected sibling VMM").into());
    }
    let (before, after) = guest_progress(&b_disk)?;
    println!("B guest advanced after A namespace exited: {before} -> {after}");
    sibling.stop()?;
    generations.cleanup()?;
    Ok(())
}

#[test]
#[ignore = "opt-in Linux/KVM pre-clone dual loss; requires unprivileged user/PID namespaces and delegated cgroup-v2"]
fn native_pid_namespace_dual_loss_before_clone_has_no_birth()
-> Result<(), Box<dyn std::error::Error>> {
    let (parent, binary) = native_prerequisites()?;
    let generations = NativeGenerations::create(&parent)?;
    let temp = tempfile::Builder::new()
        .prefix("mvm-owner-ns-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let socket = temp.path().join("a.sock");
    let report = temp.path().join("a.report");
    let [leaf, roles] = &generations.leaves;
    let mut owner = NamespaceOwner::start(
        roles,
        leaf,
        &socket,
        &report,
        &binary,
        FaultPoint::BeforeClone,
    )?;
    await_line(
        &mut owner.control,
        "gap-before-clone",
        Duration::from_secs(10),
    )?;
    await_report(
        &report.with_extension("watcher-sigkill"),
        "original watcher SIGKILL confirmed before clone\n",
    )?;
    owner.kill_and_reap()?;
    if socket.try_exists()? || report.with_extension("birth-attempt").try_exists()? {
        return Err(io::Error::other("FC birth was attempted before the fault").into());
    }
    await_empty(leaf)?;
    await_empty(roles)?;
    generations.cleanup()?;
    Ok(())
}

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use mvm_core::checkpoint::ContentBlob;

use crate::host::config::*;
#[cfg(not(target_os = "linux"))]
use crate::host::shell::run_in_vm_stdout;
use crate::host::shell::{run_in_vm, run_in_vm_visible};
use crate::host::ui;
use mvm_core::config::{ARCH, FC_CI_ASSETS_VERSION, fc_version};

/// Check if Firecracker is installed on the Linux host.
pub fn is_installed() -> Result<bool> {
    Ok(super::binary::resolve_for_host().is_ok())
}

/// Whether this host can launch Firecracker: it can open `/dev/kvm`, and the
/// pinned binary either resolves or is simply not fetched yet. A launch fetches
/// an absent binary on first use, so absence alone is not unavailability; a
/// binary that is present and refused is.
pub fn is_launchable() -> Result<bool> {
    Ok(crate::driver::qemu_process::kvm_available()
        && fetchable_or_present(&super::binary::resolve_for_host()))
}

fn fetchable_or_present<T>(resolved: &Result<T, super::binary::ResolveError>) -> bool {
    matches!(
        resolved,
        Ok(_) | Err(super::binary::ResolveError::NotFound { .. })
    )
}

/// Check if the kernel image exists in ~/microvm/.
pub fn has_kernel() -> Result<bool> {
    let output = run_in_vm(&format!(
        "ls {dir}/vmlinux-* >/dev/null 2>&1",
        dir = MICROVM_DIR,
    ))?;
    Ok(output.status.success())
}

/// Check if the upstream squashfs rootfs exists in ~/microvm/.
pub fn has_squashfs() -> Result<bool> {
    let output = run_in_vm(&format!(
        "ls {dir}/ubuntu-*.squashfs.upstream >/dev/null 2>&1",
        dir = MICROVM_DIR,
    ))?;
    Ok(output.status.success())
}

/// Check if both kernel and squashfs assets are present.
pub fn has_base_assets() -> Result<bool> {
    Ok(has_kernel()? && has_squashfs()?)
}

/// Tear down a paused restore after a failed step. The step's own error is the
/// one the caller returns, so a teardown failure is logged, not propagated.
fn warn_teardown_paused(io: &super::io::FirecrackerIO) {
    if let Err(error) = crate::snapshot::SnapshotIO::teardown_paused(io) {
        tracing::warn!(error = %format!("{error:#}"), "tearing down the paused Firecracker restore failed");
    }
}

/// Make the pinned Firecracker available to this user.
///
/// Idempotent: skips when [`super::binary::resolve_for_host`] already finds a
/// binary, whether shipped beside `mvmctl`, fetched earlier or named by
/// `MVM_FIRECRACKER_BIN`. Otherwise it fetches the release `firecracker.lock`
/// pins into the user's own cache, digest-checked, with no elevation.
pub fn install() -> Result<()> {
    if is_installed()? {
        ui::info("Firecracker already available.");
        return Ok(());
    }
    ui::info(&format!("Fetching Firecracker {}...", fc_version()));
    let path = super::fetch::install_locked()?;
    ui::success(&format!("Firecracker installed at {}.", path.display()));
    Ok(())
}

/// Download kernel and rootfs into ~/microvm/ on the Linux host.
///
/// Downloads run in parallel when both are needed.
pub fn download_assets() -> Result<()> {
    let fc_short = FC_CI_ASSETS_VERSION;
    ui::info("Downloading kernel and rootfs...");
    run_in_vm_visible(&format!(
        r#"
        set -euo pipefail
        mkdir -p {dir} && cd {dir}

        need_kernel=0
        need_rootfs=0
        ls vmlinux-* >/dev/null 2>&1 || need_kernel=1
        ls ubuntu-*.squashfs.upstream >/dev/null 2>&1 || need_rootfs=1

        if [ "$need_kernel" -eq 0 ] && [ "$need_rootfs" -eq 0 ]; then
            echo '[mvm] Kernel and rootfs already downloaded.'
            exit 0
        fi

        # Resolve latest versions from S3 index
        if [ "$need_kernel" -eq 1 ]; then
            echo '[mvm] Looking up latest kernel...'
            latest_kernel_key=$(wget "http://spec.ccfc.min.s3.amazonaws.com/?prefix=firecracker-ci/{fc_short}/{arch}/vmlinux-5.10&list-type=2" -O - 2>/dev/null \
                | grep -oP '(?<=<Key>)(firecracker-ci/{fc_short}/{arch}/vmlinux-5\.10\.[0-9]{{3}})(?=</Key>)')
            if [ -z "$latest_kernel_key" ]; then
                echo '[mvm] ERROR: Failed to find kernel.' >&2
                exit 1
            fi
        fi

        if [ "$need_rootfs" -eq 1 ]; then
            echo '[mvm] Looking up latest rootfs...'
            latest_ubuntu_key=$(curl -s "http://spec.ccfc.min.s3.amazonaws.com/?prefix=firecracker-ci/{fc_short}/{arch}/ubuntu-&list-type=2" \
                | grep -oP '(?<=<Key>)(firecracker-ci/{fc_short}/{arch}/ubuntu-[0-9]+\.[0-9]+\.squashfs)(?=</Key>)' \
                | sort -V | tail -1)
            if [ -z "$latest_ubuntu_key" ]; then
                echo '[mvm] ERROR: Failed to find rootfs.' >&2
                exit 1
            fi
            ubuntu_version=$(basename $latest_ubuntu_key .squashfs | grep -oE '[0-9]+\.[0-9]+')
        fi

        # Download in parallel when both are needed
        pids=""
        if [ "$need_kernel" -eq 1 ]; then
            echo '[mvm] Downloading kernel...'
            wget -q --show-progress --progress=bar:force:noscroll \
                "https://s3.amazonaws.com/spec.ccfc.min/$latest_kernel_key" &
            pids="$pids $!"
        else
            echo '[mvm] Kernel already downloaded.'
        fi

        if [ "$need_rootfs" -eq 1 ]; then
            echo '[mvm] Downloading rootfs...'
            wget -q --show-progress --progress=bar:force:noscroll \
                -O "ubuntu-${{ubuntu_version}}.squashfs.upstream" \
                "https://s3.amazonaws.com/spec.ccfc.min/$latest_ubuntu_key" &
            pids="$pids $!"
        else
            echo '[mvm] RootFS already downloaded.'
        fi

        # Wait for all background downloads and fail if any failed
        for pid in $pids; do
            wait "$pid" || {{ echo '[mvm] ERROR: A download failed.' >&2; exit 1; }}
        done

        [ "$need_kernel" -eq 1 ] && echo '[mvm] Kernel downloaded.'
        [ "$need_rootfs" -eq 1 ] && echo "[mvm] RootFS downloaded (Ubuntu ${{ubuntu_version:-unknown}})."
        "#,
        dir = MICROVM_DIR,
        arch = ARCH,
        fc_short = fc_short,
    ))?;

    Ok(())
}

/// Prepare the ext4 root filesystem from the downloaded squashfs.
///
/// No SSH is configured in the rootfs. MicroVMs run headless and
/// communicate via vsock only.
pub fn prepare_rootfs() -> Result<()> {
    ui::info("Preparing root filesystem...");
    run_in_vm_visible(&prepare_rootfs_script())?;

    Ok(())
}

/// The script [`prepare_rootfs`] runs.
fn prepare_rootfs_script() -> String {
    format!(
        r#"
        set -euo pipefail
        cd {dir}

        squashfs_file=$(ls ubuntu-*.squashfs.upstream 2>/dev/null | tail -1)
        if [ -z "$squashfs_file" ]; then
            echo '[mvm] ERROR: No squashfs file found.' >&2
            exit 1
        fi
        ubuntu_version=$(echo $squashfs_file | grep -oE '[0-9]+\.[0-9]+')

        if ls ubuntu-*.ext4 >/dev/null 2>&1; then
            echo '[mvm] ext4 rootfs already exists, skipping.'
        else
{resolve_mkfs}
            echo '[mvm] Extracting squashfs...'
            # Root needs no privilege-escalation helper — and root hosts such
            # as rescue shells and root containers often have no sudo at all.
            SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo"
            $SUDO rm -rf squashfs-root
            $SUDO unsquashfs $squashfs_file

            echo '[mvm] Creating ext4 filesystem (1GB)...'
            truncate -s 1G "ubuntu-${{ubuntu_version}}.ext4"
            $SUDO "$mkfs_ext4" -d squashfs-root -F "ubuntu-${{ubuntu_version}}.ext4"

            $SUDO rm -rf squashfs-root
            echo '[mvm] Root filesystem prepared.'
        fi

        echo ''
        echo 'Setup Summary:'
        KERNEL=$(ls vmlinux-* 2>/dev/null | tail -1)
        [ -f "$KERNEL" ] && echo "  Kernel:  $KERNEL" || echo "  ERROR: Kernel not found"
        ROOTFS=$(ls *.ext4 2>/dev/null | tail -1)
        [ -f "$ROOTFS" ] && echo "  Rootfs:  $ROOTFS" || echo "  ERROR: Rootfs not found"
        "#,
        dir = MICROVM_DIR,
        resolve_mkfs = resolve_mkfs_ext4_script(MKFS_EXT4_FALLBACK_DIRS),
    )
}

/// Where `mkfs.ext4` lives when `PATH` lacks it: e2fsprogs installs it under
/// sbin, which a non-root user's `PATH` often omits.
const MKFS_EXT4_FALLBACK_DIRS: &[&str] = &["/usr/sbin", "/sbin"];

/// Shell that sets `mkfs_ext4` to `mkfs.ext4` from `PATH`, else from the first
/// of `fallback_dirs` that has it, and exits non-zero naming where it looked
/// when none does. The resolved path is what runs, so a `sudo` that keeps the
/// caller's `PATH` finds the same binary.
fn resolve_mkfs_ext4_script(fallback_dirs: &[&str]) -> String {
    let dirs: Vec<String> = fallback_dirs
        .iter()
        .map(|d| crate::host::shell::shell_quote(d))
        .collect();
    let dirs = dirs.join(" ");
    let shown = fallback_dirs.join(" ");
    format!(
        r#"mkfs_ext4=$(command -v mkfs.ext4 || true)
if [ -z "$mkfs_ext4" ]; then
    for d in {dirs}; do
        if [ -x "$d/mkfs.ext4" ]; then mkfs_ext4="$d/mkfs.ext4"; break; fi
    done
fi
if [ -z "$mkfs_ext4" ]; then
    echo '[mvm] ERROR: mkfs.ext4 not found on PATH or in {shown}; install e2fsprogs.' >&2
    exit 1
fi"#
    )
}

/// Write the state file with discovered asset filenames.
pub fn write_state() -> Result<()> {
    run_in_vm(&format!(
        r#"
        cd {dir}
        cat > .mvm-state <<STATEEOF
{{
    "kernel": "$(ls vmlinux-* 2>/dev/null | tail -1)",
    "rootfs": "$(ls *.ext4 2>/dev/null | tail -1)"
}}
STATEEOF
        "#,
        dir = MICROVM_DIR,
    ))?;
    Ok(())
}

/// Check whether the downloaded squashfs file is intact.
pub fn validate_rootfs_squashfs() -> Result<bool> {
    let output = run_in_vm(&format!(
        "unsquashfs -l {dir}/ubuntu-*.squashfs.upstream >/dev/null 2>&1",
        dir = MICROVM_DIR,
    ))?;
    Ok(output.status.success())
}

/// Check if the Firecracker process is running on the Linux host.
pub fn is_running() -> Result<bool> {
    let output = run_in_vm("pgrep -x firecracker >/dev/null 2>&1")?;
    Ok(output.status.success())
}

/// Check if a specific VM's Firecracker process is alive (by PID file path).
/// Uses `/proc/<pid>/comm` instead of kill -0 because firecracker runs as root.
///
/// On Linux this reads the marker and `/proc` directly. It sits on the boot
/// path, polled while the guest comes up, and spawning a shell and two `cat`s
/// for each probe cost about 3 ms apiece. Any read failure answers "not
/// running", as the shell probe's `|| echo no` did.
pub fn is_vm_running(pid_file: &str) -> Result<bool> {
    #[cfg(target_os = "linux")]
    {
        Ok(pid_marker_names_firecracker(
            std::path::Path::new(pid_file),
            std::path::Path::new("/proc"),
        ))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let result = run_in_vm_stdout(&pid_marker_probe_script(pid_file))?;
        Ok(result.trim() == "yes")
    }
}

/// The probe that asks the Linux environment whether the pid recorded in
/// `pid_file` names a live Firecracker. `pid_file` is a path, so it is quoted.
#[cfg(any(not(target_os = "linux"), test))]
fn pid_marker_probe_script(pid_file: &str) -> String {
    let pid = crate::host::shell::shell_quote(pid_file);
    format!(
        r#"[ -f {pid} ] && p=$(cat {pid}) && [ -f "/proc/$p/comm" ] && [ "$(cat /proc/$p/comm)" = "firecracker" ] && echo yes || echo no"#
    )
}

/// Whether the pid recorded in `pid_file` names a live `firecracker` under
/// `proc_root`. Every failure to read either file is "no".
#[cfg(any(target_os = "linux", test))]
fn pid_marker_names_firecracker(pid_file: &std::path::Path, proc_root: &std::path::Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(pid_file) else {
        return false;
    };
    let Ok(pid) = raw.trim().parse::<u32>() else {
        return false;
    };
    std::fs::read_to_string(proc_root.join(pid.to_string()).join("comm"))
        .is_ok_and(|comm| comm.trim() == "firecracker")
}

/// Check whether one already-captured PID still names a Firecracker process.
///
/// Unlike [`is_vm_running`], this probe does not depend on the PID marker still
/// existing. Teardown captures the marker once, then uses this identity until
/// the process is proven gone so a concurrently removed marker cannot turn a
/// live process into a false "stopped" result.
pub fn is_firecracker_pid_running(pid: u32) -> Result<bool> {
    #[cfg(target_os = "linux")]
    {
        comm_path_is_firecracker(&std::path::PathBuf::from(format!("/proc/{pid}/comm")))
    }

    #[cfg(not(target_os = "linux"))]
    let result = run_in_vm_stdout(&format!(
        r#"[ -f "/proc/{pid}/comm" ] && [ "$(cat /proc/{pid}/comm)" = "firecracker" ] && echo yes || echo no"#,
    ))?;
    #[cfg(not(target_os = "linux"))]
    Ok(result.trim() == "yes")
}

/// Whether `pid` is the Firecracker serving the API socket `api_socket`.
///
/// Stronger than [`is_firecracker_pid_running`], which accepts any Firecracker:
/// a pid file left from before a reboot can name a pid that now belongs to
/// another VM's Firecracker. Every Firecracker mvm starts is given its own
/// socket with `--api-sock`, so the socket on its command line identifies
/// which VM it serves. Callers that are about to signal a recorded pid use this.
///
/// `Ok(false)` only when the answer is positively "not ours": the process is
/// gone, is not Firecracker, or is a Firecracker serving a different socket.
/// A live process whose identity cannot be confirmed — its `/proc` entry
/// hidden, its command line unreadable, no `--api-sock` on it — is an error,
/// because a caller treats "not ours" as "already stopped".
///
/// A VMM claimed from the idle pool was started with the pool's socket on its
/// command line; its claim recorded that path beside the VM's socket, and it is
/// accepted too.
pub fn is_firecracker_for_socket(pid: u32, api_socket: &Path) -> Result<bool> {
    let view = observe_process(pid)?;
    let origin = super::idle_pool::claim_origin_for(api_socket);
    identity_from_any(view, api_socket, origin.as_deref())
        .with_context(|| format!("confirming which VM pid {pid} serves"))
}

/// Whether something listens on the Unix socket at `api_socket`. Never waits:
/// a blocking connect to a wedged VMM with a full accept queue would hang its
/// caller. A full queue still means a listener, so it answers `true`; a probe
/// that cannot be made answers `true` too, the direction that keeps state.
pub fn api_socket_answers(api_socket: &Path) -> bool {
    let Ok(address) = socket2::SockAddr::unix(api_socket) else {
        return false;
    };
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)
        .and_then(|socket| socket.set_nonblocking(true).map(|()| socket));
    let socket = match socket {
        Ok(socket) => socket,
        Err(error) => {
            tracing::warn!(%error, socket = %api_socket.display(), "cannot probe a VM's API socket; its state is kept");
            return true;
        }
    };
    match socket.connect(&address) {
        Ok(()) => true,
        Err(error) => {
            error.kind() == std::io::ErrorKind::WouldBlock
                || error.raw_os_error() == Some(libc::EINPROGRESS)
        }
    }
}

/// [`identity_from`] against the VM's socket, or the pool socket its VMM was
/// claimed from.
fn identity_from_any(view: ProcessView, api_socket: &Path, origin: Option<&Path>) -> Result<bool> {
    if identity_from(view.clone(), api_socket)? {
        return Ok(true);
    }
    match origin {
        Some(origin) => identity_from(view, origin),
        None => Ok(false),
    }
}

/// What the process table says about one pid.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ProcessView {
    /// No such process.
    Gone,
    /// The process exists but its `/proc` entry cannot be read.
    Hidden,
    /// A process that is not Firecracker.
    NotFirecracker,
    /// A Firecracker, with its command line (`None` if unreadable) and working
    /// directory (`None` if unreadable), which resolves a relative socket.
    Firecracker {
        args: Option<Vec<String>>,
        cwd: Option<PathBuf>,
    },
}

#[cfg(target_os = "linux")]
fn observe_process(pid: u32) -> Result<ProcessView> {
    observe_process_at(PathBuf::from(format!("/proc/{pid}")), || {
        crate::host::process_liveness::pid_is_alive(pid as i32)
    })
}

/// Read one process view from `proc_dir` (a `/proc/<pid>` entry), consulting
/// `is_alive` only when the entry itself cannot be read — an unreadable entry
/// for a live process is `Hidden`, for a dead one `Gone`. Split out from
/// [`observe_process`] so the classification is witnessable against a fixture
/// directory instead of a live pid.
#[cfg(any(target_os = "linux", test))]
fn observe_process_at(proc_dir: PathBuf, is_alive: impl Fn() -> bool) -> Result<ProcessView> {
    match std::fs::read_to_string(proc_dir.join("comm")) {
        Ok(comm) if comm.trim() != "firecracker" => Ok(ProcessView::NotFirecracker),
        Ok(_) => Ok(ProcessView::Firecracker {
            args: std::fs::read(proc_dir.join("cmdline"))
                .ok()
                .map(|cmdline| split_cmdline(&cmdline)),
            cwd: std::fs::read_link(proc_dir.join("cwd")).ok(),
        }),
        Err(_) if !is_alive() => Ok(ProcessView::Gone),
        // The process exists but its entry is unreadable: `hidepid`, or a
        // permission this user lacks.
        Err(_) => Ok(ProcessView::Hidden),
    }
}

#[cfg(any(target_os = "linux", test))]
fn split_cmdline(cmdline: &[u8]) -> Vec<String> {
    cmdline
        .split(|byte| *byte == 0)
        .filter(|arg| !arg.is_empty())
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect()
}

#[cfg(not(target_os = "linux"))]
fn observe_process(pid: u32) -> Result<ProcessView> {
    let listing = run_in_vm_stdout(&format!(
        r#"if [ ! -e /proc/{pid} ]; then
  if kill -0 {pid} 2>/dev/null; then echo hidden; else echo gone; fi
elif [ ! -r /proc/{pid}/comm ]; then echo hidden
elif [ "$(cat /proc/{pid}/comm)" != firecracker ]; then echo other
else
  echo firecracker
  echo "cwd:$(readlink /proc/{pid}/cwd 2>/dev/null)"
  if [ -r /proc/{pid}/cmdline ]; then tr '\0' '\n' < /proc/{pid}/cmdline; else echo '!unreadable'; fi
fi"#,
    ))?;
    parse_process_listing(&listing)
}

/// Parse the listing the non-Linux probe prints. Anything unexpected is an
/// error, never a "not ours".
#[cfg(any(not(target_os = "linux"), test))]
fn parse_process_listing(listing: &str) -> Result<ProcessView> {
    let mut lines = listing.lines();
    match lines.next().map(str::trim) {
        Some("gone") => Ok(ProcessView::Gone),
        Some("hidden") => Ok(ProcessView::Hidden),
        Some("other") => Ok(ProcessView::NotFirecracker),
        Some("firecracker") => {
            let cwd = lines
                .next()
                .and_then(|line| line.strip_prefix("cwd:"))
                .filter(|cwd| !cwd.is_empty())
                .map(PathBuf::from);
            let rest: Vec<String> = lines
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect();
            let args = (rest.first().map(String::as_str) != Some("!unreadable")).then_some(rest);
            Ok(ProcessView::Firecracker { args, cwd })
        }
        other => anyhow::bail!("unexpected process probe output: {other:?}"),
    }
}

/// Decide from a [`ProcessView`] whether the process serves `api_socket`.
fn identity_from(view: ProcessView, api_socket: &Path) -> Result<bool> {
    match view {
        ProcessView::Gone | ProcessView::NotFirecracker => Ok(false),
        ProcessView::Hidden => {
            anyhow::bail!("the process exists but its /proc entry cannot be read")
        }
        ProcessView::Firecracker { args: None, .. } => {
            anyhow::bail!("it is Firecracker but its command line cannot be read")
        }
        ProcessView::Firecracker {
            args: Some(args),
            cwd,
        } => {
            let socket = api_socket_arg(&args)
                .context("it is Firecracker but its command line names no --api-sock")?;
            let socket = Path::new(socket);
            let resolved = if socket.is_absolute() {
                socket.to_path_buf()
            } else {
                cwd.context("its --api-sock is relative and its working directory is unreadable")?
                    .join(socket)
            };
            Ok(same_file_path(&resolved, api_socket))
        }
    }
}

/// The value a Firecracker command line passes to `--api-sock`, either as the
/// next argument or as `--api-sock=<path>`.
fn api_socket_arg(args: &[String]) -> Option<&str> {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--api-sock" {
            return args.next().map(String::as_str);
        }
        if let Some(value) = arg.strip_prefix("--api-sock=") {
            return Some(value);
        }
    }
    None
}

/// Whether two paths name the same file, comparing their parent directories
/// after resolving symlinks (`/tmp` and `/private/tmp` are one directory) and
/// relative components. A socket file may be gone, so only the directories are
/// resolved; a directory that cannot be resolved is compared as written.
fn same_file_path(a: &Path, b: &Path) -> bool {
    fn resolved(path: &Path) -> PathBuf {
        let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        match (absolute.parent(), absolute.file_name()) {
            (Some(parent), Some(name)) => parent
                .canonicalize()
                .map(|parent| parent.join(name))
                .unwrap_or(absolute.clone()),
            _ => absolute,
        }
    }
    resolved(a) == resolved(b)
}

#[cfg(target_os = "linux")]
fn comm_path_is_firecracker(path: &std::path::Path) -> Result<bool> {
    match std::fs::read_to_string(path) {
        Ok(comm) => Ok(comm.trim() == "firecracker"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("read {}", path.display())),
    }
}

/// Name of the Firecracker VM-state file produced by `PUT /snapshot/create`.
pub const FC_VMSTATE_FILENAME: &str = "vmstate.bin";

/// Read the rootfs path from a running Firecracker VM's live configuration.
///
/// Queries `GET /vm/config` through the VM's API socket and returns the
/// `path_on_host` of the drive whose `drive_id` is `"rootfs"`. This is the
/// path Firecracker actually has open, which may differ from the one
/// `mode.json` recorded at start time when the image was since evicted and
/// re-pulled at a different content-addressed path.
fn rootfs_from_vm_config(vm_name: &str) -> Result<PathBuf> {
    let vm_dir = super::resolve_running_vm_dir(vm_name)?;
    let socket = PathBuf::from(super::fc_api_socket_path(&vm_dir));
    let body = super::call(&socket, "GET", "/vm/config", None)
        .with_context(|| format!("GET /vm/config for VM '{vm_name}'"))?;
    #[derive(serde::Deserialize)]
    struct Drives {
        #[serde(default)]
        drives: Vec<Drive>,
    }
    #[derive(serde::Deserialize)]
    struct Drive {
        drive_id: String,
        #[serde(default)]
        path_on_host: Option<String>,
    }
    let drives: Drives = serde_json::from_str(&body)
        .with_context(|| format!("parsing GET /vm/config for VM '{vm_name}'"))?;
    for drive in &drives.drives {
        if drive.drive_id == "rootfs"
            && let Some(path) = &drive.path_on_host
        {
            return Ok(PathBuf::from(path));
        }
    }
    anyhow::bail!("GET /vm/config for VM '{}' has no rootfs drive", vm_name)
}

/// Bridges the checkpoint `VmFullControl` trait to a running Firecracker VM.
///
/// `save_memory(memory_path)` pauses the VM (via `PATCH /vm`), creates a full
/// snapshot (`PUT /snapshot/create`) that writes:
///   - `vmstate.bin` alongside `memory_path` (i.e. `parent(memory_path)/vmstate.bin`)
///   - `memory_path` itself (the guest memory image)
///
/// `extra_content(content_dir)` returns a [`ContentBlob`] for `vmstate.bin` so
/// the checkpoint manifest captures it.
///
/// The machine-id sidecar (`<memory_path>.machine-id`) is NOT written — FC has
/// no notion of a persistent machine identifier; `capture_vm_full` skips the
/// blob when the sidecar file is absent.
///
/// `rootfs_path()` is read from the `mode.json` sidecar that `record_from_rootfs`
/// writes at FC start time; if that path no longer exists on disk, falls back
/// to `GET /vm/config` for the live rootfs Firecracker has open.
pub struct FcVmFullControl {
    vm_name: String,
}

impl FcVmFullControl {
    pub fn new(vm_name: impl Into<String>) -> Self {
        Self {
            vm_name: vm_name.into(),
        }
    }

    fn runtime_meta(&self) -> Result<crate::host::runtime_meta::VmRuntimeMeta> {
        crate::host::runtime_meta::read(&self.vm_name)
            .with_context(|| {
                format!(
                    "reading mode.json for Firecracker VM '{}' to resolve rootfs path",
                    self.vm_name
                )
            })?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no mode.json found for VM '{}'; was it started with `mvmctl machine run`?",
                    self.vm_name
                )
            })
    }
}

impl crate::checkpoint::VmFullControl for FcVmFullControl {
    fn runtime_artifacts(&self) -> Result<crate::runtime_artifacts::RuntimeArtifacts> {
        let dir = super::resolve_running_vm_dir(&self.vm_name)?;
        super::runtime_artifacts::query(Path::new(&super::fc_api_socket_path(&dir)))
    }

    fn pause(&self) -> Result<()> {
        super::pause_vm(&self.vm_name)
            .with_context(|| format!("pausing Firecracker VM '{}'", self.vm_name))
    }

    fn resume(&self) -> Result<()> {
        super::resume_vm(&self.vm_name)
            .with_context(|| format!("resuming Firecracker VM '{}'", self.vm_name))
    }

    fn save_memory(&self, memory_path: &Path) -> Result<()> {
        anyhow::ensure!(
            memory_path.is_absolute(),
            "save_memory requires an absolute path, got {}",
            memory_path.display()
        );
        let vmstate_path = memory_path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("memory_path has no parent dir"))?
            .join(FC_VMSTATE_FILENAME);
        super::create_snapshot_files(&self.vm_name, &vmstate_path, memory_path).with_context(|| {
            format!(
                "creating Firecracker snapshot for VM '{}' (vmstate={}, mem={})",
                self.vm_name,
                vmstate_path.display(),
                memory_path.display(),
            )
        })
    }

    fn rootfs_path(&self) -> Result<PathBuf> {
        let rootfs_str = self.runtime_meta()?.rootfs_path.ok_or_else(|| {
            anyhow::anyhow!(
                "mode.json for VM '{}' has no rootfs_path field (started before rootfs tracking?)",
                self.vm_name
            )
        })?;
        let recorded = PathBuf::from(&rootfs_str);
        if recorded.is_file() {
            return Ok(recorded);
        }
        // The rootfs path recorded at start time can become stale when the
        // image is evicted and re-pulled at a different content-addressed
        // path. Fall back to the actual rootfs Firecracker has open, read
        // from its API so the device anchors a fork builds from point at a
        // path that exists.
        tracing::info!(
            vm = %self.vm_name,
            recorded = %rootfs_str,
            "recorded rootfs path missing; querying Firecracker for the live rootfs"
        );
        rootfs_from_vm_config(&self.vm_name).with_context(|| {
            format!(
                "recorded rootfs {} is gone and Firecracker's live config did not \
             name an alternative for VM '{}'",
                rootfs_str, self.vm_name
            )
        })
    }

    /// The paths this VM's Firecracker names. A restored VM's Firecracker still
    /// names the paths its snapshot embedded, which its restore made resolve to
    /// this VM's own copies; a snapshot of it embeds them again.
    fn device_anchors(&self) -> anyhow::Result<mvm_core::checkpoint::DeviceAnchors> {
        let files = self.device_anchor_files()?;
        Ok(self
            .runtime_meta()?
            .restored_device_anchors
            .unwrap_or(files))
    }

    fn device_anchor_files(&self) -> anyhow::Result<mvm_core::checkpoint::DeviceAnchors> {
        let vm_dir = super::resolve_running_vm_dir(&self.vm_name)
            .with_context(|| format!("resolving VM dir for '{}'", self.vm_name))?;
        // A fork finds the parent's state dir as the vsock socket's
        // grandparent, which only holds while the sockets live there.
        super::ensure_fc_sockets_in_state_dir(&vm_dir, "a Firecracker full-VM snapshot")?;
        let rootfs = self.rootfs_path()?;
        let rootfs_dir = rootfs
            .parent()
            .ok_or_else(|| anyhow::anyhow!("rootfs path has no parent directory"))?;

        let mut anchors = mvm_core::checkpoint::DeviceAnchors {
            rootfs: rootfs.clone(),
            rootfs_verity: None,
            config: None,
            secrets: None,
            identity: None,
            vsock: PathBuf::from(crate::fc::firecracker_vsock_uds_path(&vm_dir)),
        };

        let verity = rootfs_dir.join("rootfs.verity");
        if verity.exists() {
            anchors.rootfs_verity = Some(verity);
        }
        let config = PathBuf::from(&vm_dir).join("config.ext4");
        if config.exists() {
            anchors.config = Some(config);
        }
        let secrets = PathBuf::from(&vm_dir).join("secrets.ext4");
        if secrets.exists() {
            anchors.secrets = Some(secrets);
        }
        let identity =
            PathBuf::from(&vm_dir).join(crate::host::flowmux_identity::IDENTITY_DRIVE_FILE);
        if identity.exists() {
            anchors.identity = Some(identity);
        }

        Ok(anchors)
    }

    fn extra_content(&self, content_dir: &Path) -> Result<Vec<ContentBlob>> {
        let vmstate = content_dir.join(FC_VMSTATE_FILENAME);
        if !vmstate.exists() {
            // save_memory was not yet called or failed; return empty so capture
            // fails on the missing memory.bin rather than here.
            return Ok(vec![]);
        }
        let sha256 = mvm_core::crypto::image_verify::sha256_file(&vmstate)
            .with_context(|| format!("hashing {}", vmstate.display()))?;
        Ok(vec![ContentBlob {
            name: FC_VMSTATE_FILENAME.into(),
            sha256,
        }])
    }
}

/// Boots a forked child from a Firecracker checkpoint triple cloned into
/// `child_dir`. Supplies the fork-restore callback for the
/// FC path.
///
/// On `restore_fork`:
/// 1. Renames `memory.bin` → `mem.bin` inside `child_dir` so the snapshot
///    loader finds Firecracker's canonical memory filename.
/// 2. Reads the parent's device anchors and points the load at the child's own
///    devices: the vsock socket through the load's override, every drive the
///    parent owned through `PATCH /drives` while the vCPUs are still paused
///    ([`super::ForkDevices`]). Nothing needs a mount namespace or privilege.
/// 3. The fork caller delivers the real generation token and optional grant
///    over vsock after `restore_fork` returns.
pub struct FcForkRestorer;

impl FcForkRestorer {
    /// The API handle a forked child's load runs through, pointed at the
    /// child's own devices.
    fn prepare_fork_load(
        &self,
        child_vm_name: &str,
        child_dir: &std::path::Path,
        cpu_grant: Option<mvm_contract::grants::CpuGrant>,
    ) -> anyhow::Result<super::io::FirecrackerIO> {
        use anyhow::Context as _;
        // FC saves memory as `memory.bin`; the snapshot loader expects
        // `mem.bin`, Firecracker's canonical load filename.
        let memory_bin = child_dir.join("memory.bin");
        let mem_bin = child_dir.join("mem.bin");
        if memory_bin.exists() && !mem_bin.exists() {
            std::fs::rename(&memory_bin, &mem_bin).with_context(|| {
                format!(
                    "renaming memory.bin → mem.bin for FC fork of '{}'",
                    child_vm_name
                )
            })?;
        }

        let devices = fork_devices_for(child_vm_name, child_dir)?;
        std::fs::create_dir_all(child_dir.join("runtime")).ok();

        // The load leaves vCPUs paused, so the no-NIC device-model guard runs
        // before the child executes anything. The claim resumes it only after
        // fresh host channels have been wired.
        Ok(child_io(child_vm_name, child_dir, cpu_grant).forking_onto(devices))
    }

    /// Load and guard a forked child without resuming it. Pool refill uses this
    /// to keep Firecracker and the restored device model outside the claim
    /// latency window.
    ///
    /// Unbounded by construction: a preload runs before any claim, so there is
    /// no admitted plan yet and no grant to bind. What that costs is recorded on
    /// `resume_preloaded_child`, which inherits this VMM rather than starting
    /// one of its own.
    pub(crate) fn restore_fork_paused(
        &self,
        child_vm_name: &str,
        child_dir: &std::path::Path,
        runtime_evidence: &super::ForkRuntimeEvidence<'_>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            runtime_evidence.reseeded_identity_sha256.is_none(),
            "prepared children must inherit their authenticated identity"
        );
        let expected =
            super::runtime_artifacts::authenticated_fork_capture(child_dir, runtime_evidence)?;
        let io = self.prepare_fork_load(child_vm_name, child_dir, None)?;
        crate::snapshot::guarded_fork_load_paused(&io, child_dir).with_context(|| {
            format!("FC warm-restore for forked child '{child_vm_name}' failed")
        })?;
        match super::runtime_artifacts::verify_restored_layout(&io, expected) {
            Ok(accepted) => super::runtime_artifacts::seal_accepted_digests(&accepted),
            Err(error) => {
                warn_teardown_paused(&io);
                return Err(error);
            }
        }
        Ok(())
    }
}

/// The child's own devices, from the parent anchors its checkpoint carries.
pub(crate) fn fork_devices_for(
    child_vm_name: &str,
    child_dir: &std::path::Path,
) -> anyhow::Result<super::ForkDevices> {
    use anyhow::Context as _;
    let anchors_path = child_dir.join("device-anchors.json");
    let anchors: mvm_core::checkpoint::DeviceAnchors =
        serde_json::from_slice(&std::fs::read(&anchors_path).with_context(|| {
            format!(
                "reading required FC fork device anchors {}",
                anchors_path.display()
            )
        })?)
        .with_context(|| {
            format!(
                "parsing required FC fork device anchors {}",
                anchors_path.display()
            )
        })?;
    let child_vm_dir = super::resolve_running_vm_dir(child_vm_name)
        .with_context(|| format!("resolving VM dir for child '{child_vm_name}'"))?;
    super::ensure_fc_sockets_in_state_dir(&child_vm_dir, "a Firecracker fork")?;
    super::ForkDevices::from_anchors(&anchors, child_dir, std::path::Path::new(&child_vm_dir))
}

/// The API handle a forked child's snapshot load runs through, carrying the
/// child's name and the CPU bound its admitted plan grants so the Firecracker
/// the load starts is born inside the child's own scope.
///
/// A free function so the composition under test is the same one the restore
/// performs: drop the grant here, or drop the bound from the launch, and
/// `a_firecracker_restored_child_is_cpu_bounded_by_its_admitted_grant` goes red.
fn child_io(
    child_vm_name: &str,
    child_dir: &std::path::Path,
    cpu_grant: Option<mvm_contract::grants::CpuGrant>,
) -> super::io::FirecrackerIO {
    super::io::FirecrackerIO::new(child_dir.join("fc.socket")).bounded_by(super::io::RestoreBound {
        machine_id: child_vm_name.to_string(),
        cpu_grant,
    })
}

/// Point every late-volume slot a claim uses at its image on a paused child,
/// tearing the child down if any of them cannot be.
pub(crate) fn attach_late_volumes(
    io: &super::io::FirecrackerIO,
    late_volumes: &[crate::driver::traits::LateVolumeAttach],
) -> anyhow::Result<()> {
    for volume in late_volumes {
        if let Err(error) = io.repoint_drive(&format!("blk{}", volume.slot), &volume.source) {
            warn_teardown_paused(io);
            return Err(error.context("attaching a late volume to the restored child"));
        }
    }
    Ok(())
}

/// The resume half of a preloaded fork: re-verify the paused child's restored
/// layout against the claim's authenticated evidence, point its late-volume
/// slots at the claim's images, and only then resume it. The preload verified
/// this layout when it loaded, but the VMM has been paused and waiting on a
/// claim since, so the resume re-authenticates the same manifest rather than
/// trusting a VMM nobody has looked at. The layout check runs before the
/// repoint because the capture records the parent's own paths, which attaching
/// a late volume deliberately replaces; any failure tears the child down
/// instead of letting an unverified or half-attached guest run.
pub(crate) fn resume_preloaded_fork_child(
    io: &super::io::FirecrackerIO,
    child_dir: &std::path::Path,
    runtime_artifacts_sha256: Option<&str>,
    device_anchors_sha256: Option<&str>,
    late_volumes: &[crate::driver::traits::LateVolumeAttach],
) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let started = std::time::Instant::now();
    let verified = (|| -> anyhow::Result<()> {
        let expected = super::runtime_artifacts::authenticated_fork_capture(
            child_dir,
            &super::ForkRuntimeEvidence {
                observation_sha256: runtime_artifacts_sha256.context(
                    "Firecracker prepared claim requires authenticated runtime evidence",
                )?,
                anchors_sha256: device_anchors_sha256
                    .context("prepared claim requires authenticated device anchors")?,
                reseeded_identity_sha256: None,
            },
        )?;
        crate::agent_debug::phase("fc-resume-verify", started, "phase=capture_authenticated");
        super::runtime_artifacts::verify_restored_layout(io, expected).map(|_| ())
    })();
    if let Err(error) = verified {
        warn_teardown_paused(io);
        return Err(error.context("prepared runtime verification"));
    }
    crate::agent_debug::phase("fc-resume-verify", started, "phase=layout_verified");
    attach_late_volumes(io, late_volumes)?;
    crate::agent_debug::phase("fc-resume-verify", started, "phase=volumes_attached");
    let resumed = crate::snapshot::resume_verified_or_teardown(io);
    crate::agent_debug::phase("fc-resume-verify", started, "phase=resumed");
    resumed
}

impl FcForkRestorer {
    /// Stage the child's snapshot, verify the paused device layout against the
    /// authenticated capture, point its late-volume slots at the claim's images
    /// while it is still paused, and only then resume it. The layout check runs
    /// before the repoint: the capture records the parent's own paths, which
    /// attaching a late volume deliberately replaces.
    pub fn restore_fork_attaching(
        &self,
        child_vm_name: &str,
        child_dir: &std::path::Path,
        cpu_grant: Option<mvm_contract::grants::CpuGrant>,
        late_volumes: &[crate::driver::traits::LateVolumeAttach],
        runtime_evidence: &super::ForkRuntimeEvidence<'_>,
    ) -> anyhow::Result<()> {
        use anyhow::Context as _;
        if late_volumes.is_empty() {
            return self.restore_fork(child_vm_name, child_dir, cpu_grant, runtime_evidence);
        }
        let expected =
            super::runtime_artifacts::authenticated_fork_capture(child_dir, runtime_evidence)?;
        let io = self.prepare_fork_load(child_vm_name, child_dir, cpu_grant)?;
        crate::snapshot::guarded_fork_load_paused(&io, child_dir).with_context(|| {
            format!("FC warm-restore for forked child '{child_vm_name}' failed")
        })?;
        if let Err(error) = super::runtime_artifacts::verify_restored_layout(&io, expected) {
            warn_teardown_paused(&io);
            return Err(error);
        }
        attach_late_volumes(&io, late_volumes)?;
        if let Err(error) = <super::io::FirecrackerIO as crate::snapshot::SnapshotIO>::resume(&io) {
            warn_teardown_paused(&io);
            return Err(error.context("resume after attaching late volumes"));
        }
        Ok(())
    }

    /// Stage the child's snapshot and resume it. The fork-restore callback
    /// `fork_vm_full_fc` takes.
    pub fn restore_fork(
        &self,
        child_vm_name: &str,
        child_dir: &std::path::Path,
        cpu_grant: Option<mvm_contract::grants::CpuGrant>,
        runtime_evidence: &super::ForkRuntimeEvidence<'_>,
    ) -> anyhow::Result<()> {
        let expected =
            super::runtime_artifacts::authenticated_fork_capture(child_dir, runtime_evidence)?;
        let io = self.prepare_fork_load(child_vm_name, child_dir, cpu_grant)?;
        crate::snapshot::guarded_fork_load_paused(&io, child_dir).with_context(|| {
            format!("FC warm-restore for forked child '{child_vm_name}' failed")
        })?;
        let resumed = super::runtime_artifacts::verify_restored_layout(&io, expected)
            .and_then(|_| crate::snapshot::SnapshotIO::resume(&io));
        if resumed.is_err() {
            warn_teardown_paused(&io);
        }
        resumed
    }
}

#[cfg(test)]
mod tests {
    /// The socket probe answers for a listener, not for a stale socket file,
    /// and returns at once even when the listener's accept queue is full.
    #[test]
    fn the_socket_probe_never_waits_on_a_full_accept_queue() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fc.socket");
        assert!(!api_socket_answers(&path), "no socket");
        let listener =
            socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
        listener
            .bind(&socket2::SockAddr::unix(&path).unwrap())
            .unwrap();
        assert!(!api_socket_answers(&path), "bound, not listening");
        listener.listen(0).unwrap();
        assert!(api_socket_answers(&path), "a listener answers");
        let mut queued = Vec::new();
        for _ in 0..1024 {
            let client =
                socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None).unwrap();
            client.set_nonblocking(true).unwrap();
            if client
                .connect(&socket2::SockAddr::unix(&path).unwrap())
                .is_err()
            {
                break;
            }
            queued.push(client);
        }

        let started = std::time::Instant::now();
        let answers = api_socket_answers(&path);

        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        if cfg!(target_os = "linux") {
            assert!(answers, "a full queue is still a listener");
        }
    }

    /// Run the mkfs.ext4 resolution under `path`, with `fallbacks` standing in
    /// for /usr/sbin and /sbin, and return (exit code, stdout).
    fn resolve_mkfs(path: &std::path::Path, fallbacks: &[&std::path::Path]) -> (i32, String) {
        let dirs: Vec<String> = fallbacks.iter().map(|d| d.display().to_string()).collect();
        let dirs: Vec<&str> = dirs.iter().map(String::as_str).collect();
        let script = format!(
            "{}\nprintf '%s' \"$mkfs_ext4\"",
            super::resolve_mkfs_ext4_script(&dirs)
        );
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .env_clear()
            .env("PATH", path)
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    fn fake_mkfs(dir: &std::path::Path) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("mkfs.ext4");
        std::fs::write(&bin, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    #[test]
    fn the_rootfs_script_parses_and_runs_the_resolved_mkfs_ext4() {
        let script = super::prepare_rootfs_script();
        let out = std::process::Command::new("bash")
            .args(["-n", "-c", &script])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            script.contains(r#"$SUDO "$mkfs_ext4" -d squashfs-root"#),
            "{script}"
        );
        assert!(!script.contains("$SUDO mkfs.ext4"), "{script}");
        let resolve = script.find("mkfs_ext4=$(command -v mkfs.ext4").unwrap();
        let extract = script.find("unsquashfs").unwrap();
        assert!(
            resolve < extract,
            "resolve mkfs.ext4 before any privileged step"
        );
    }

    #[test]
    fn mkfs_ext4_is_found_in_sbin_when_path_lacks_it() {
        let root = tempfile::tempdir().unwrap();
        let (path_dir, sbin) = (root.path().join("bin"), root.path().join("sbin"));
        std::fs::create_dir_all(&path_dir).unwrap();
        std::fs::create_dir_all(&sbin).unwrap();
        let bin = fake_mkfs(&sbin);
        let (code, found) = resolve_mkfs(&path_dir, &[&root.path().join("none"), &sbin]);
        assert_eq!((code, found), (0, bin.display().to_string()));
    }

    #[test]
    fn mkfs_ext4_on_path_wins_over_the_fallbacks() {
        let root = tempfile::tempdir().unwrap();
        let (path_dir, sbin) = (root.path().join("bin"), root.path().join("sbin"));
        std::fs::create_dir_all(&path_dir).unwrap();
        std::fs::create_dir_all(&sbin).unwrap();
        let on_path = fake_mkfs(&path_dir);
        fake_mkfs(&sbin);
        let (code, found) = resolve_mkfs(&path_dir, &[&sbin]);
        assert_eq!((code, found), (0, on_path.display().to_string()));
    }

    #[test]
    fn a_missing_mkfs_ext4_fails_naming_where_it_looked() {
        let root = tempfile::tempdir().unwrap();
        let script = super::resolve_mkfs_ext4_script(&["/nonexistent-sbin"]);
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .env_clear()
            .env("PATH", root.path())
            .output()
            .unwrap();
        assert_ne!(out.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("mkfs.ext4") && stderr.contains("/nonexistent-sbin"),
            "{stderr}"
        );
        assert!(stderr.contains("e2fsprogs"), "{stderr}");
    }

    #[test]
    fn the_pid_marker_probe_keeps_a_hostile_path_one_inert_word() {
        for v in [
            "/v/PWN a b/fc.pid",
            "/v/PWN'; touch /tmp/PWN; '/fc.pid",
            "/v/PWN$(touch /tmp/PWN)/fc.pid",
            "/v/PWN`touch /tmp/PWN`/fc.pid",
            "/v/PWN\ntouch /tmp/PWN/fc.pid",
        ] {
            let script = pid_marker_probe_script(v);
            let quoted = crate::host::shell::shell_quote(v);
            assert!(script.contains(&quoted), "{script}");
            assert!(!script.replace(&quoted, "Q").contains("PWN"), "{script}");
        }
    }

    #[test]
    fn preloaded_authentication_refusals_clean_up_before_resume_or_attachment() {
        let digest = "a".repeat(64);
        for (runtime, anchors) in [
            (None, None),
            (Some(digest.as_str()), None),
            (Some(digest.as_str()), Some(digest.as_str())),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let socket = dir.path().join("fc.socket");
            // No VMM was started: only a marker to observe teardown's cleanup.
            std::fs::write(&socket, b"not a live API socket").unwrap();
            let io = crate::fc::io::FirecrackerIO::new(socket.clone());
            let error = super::resume_preloaded_fork_child(&io, dir.path(), runtime, anchors, &[])
                .unwrap_err();
            assert!(
                format!("{error:#}").contains("prepared runtime verification"),
                "{error:#}"
            );
            assert!(!socket.exists(), "an authentication refusal must tear down");
        }
    }

    use crate::host::shell::mock as shell_mock;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// Install a shell double that records every script and answers each with the
    /// exit code of the first `(needle, code)` whose needle the script contains
    /// (0 when none does).
    fn shell_double(
        answers: Vec<(&'static str, i32)>,
    ) -> (shell_mock::MockGuard, Rc<RefCell<Vec<String>>>) {
        let seen = Rc::new(RefCell::new(Vec::new()));
        let recorded = Rc::clone(&seen);
        let guard = shell_mock::install_handler(move |script| {
            recorded.borrow_mut().push(script.to_string());
            let exit_code = answers
                .iter()
                .find(|(needle, _)| script.contains(needle))
                .map_or(0, |(_, code)| *code);
            shell_mock::MockResponse {
                exit_code,
                stdout: String::new(),
            }
        });
        (guard, seen)
    }

    #[test]
    fn each_host_probe_reports_exactly_what_its_shell_probe_answered() {
        type Probe = fn() -> anyhow::Result<bool>;
        let probes: [(&str, Probe); 4] = [
            ("vmlinux-", super::has_kernel),
            ("ubuntu-*.squashfs.upstream >/dev/null", super::has_squashfs),
            ("unsquashfs -l", super::validate_rootfs_squashfs),
            ("pgrep -x firecracker", super::is_running),
        ];
        for (needle, probe) in probes {
            let (_guard, seen) = shell_double(vec![(needle, 1)]);
            assert!(!probe().unwrap(), "{needle}: a failing probe is false");
            assert!(seen.borrow()[0].contains(needle));
            drop(_guard);
            let (_guard, _) = shell_double(vec![]);
            assert!(probe().unwrap(), "{needle}: a passing probe is true");
        }
    }

    #[test]
    fn base_assets_need_both_the_kernel_and_the_squashfs() {
        for (kernel, squashfs, expected) in
            [(0, 0, true), (0, 1, false), (1, 0, false), (1, 1, false)]
        {
            let (_guard, _) = shell_double(vec![
                ("vmlinux-", kernel),
                ("ubuntu-*.squashfs.upstream", squashfs),
            ]);
            assert_eq!(super::has_base_assets().unwrap(), expected);
        }
    }

    #[test]
    fn a_firecracker_not_fetched_yet_does_not_make_the_host_unavailable() {
        use crate::fc::binary::ResolveError;
        assert!(super::fetchable_or_present(&Ok(())));
        assert!(super::fetchable_or_present::<()>(&Err(
            ResolveError::NotFound { searched: vec![] }
        )));
        assert!(!super::fetchable_or_present::<()>(&Err(
            ResolveError::Refused {
                path: "/x/firecracker".into(),
                reason: "not executable".into(),
            }
        )));
    }

    #[test]
    fn a_host_that_cannot_open_kvm_cannot_launch_even_with_a_firecracker() {
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.set(crate::fc::binary::OVERRIDE_ENV, "/bin/sh");
        assert!(super::is_installed().unwrap());
        assert_eq!(
            super::is_launchable().unwrap(),
            crate::driver::qemu_process::kvm_available()
        );
    }

    #[test]
    fn install_does_nothing_when_a_firecracker_already_resolves() {
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.set(crate::fc::binary::OVERRIDE_ENV, "/bin/sh");
        let (_guard, seen) = shell_double(vec![]);
        assert!(super::is_installed().unwrap());
        super::install().unwrap();
        assert!(seen.borrow().is_empty(), "no shell, no download: {seen:?}");
    }

    #[test]
    fn preparing_the_rootfs_and_writing_state_run_their_scripts() {
        let (_guard, seen) = shell_double(vec![]);
        super::prepare_rootfs().unwrap();
        super::write_state().unwrap();
        let scripts = seen.borrow();
        assert!(scripts[0].contains("mkfs.ext4"));
        assert!(scripts[1].contains(".mvm-state"));
    }

    #[test]
    fn a_fork_pause_and_resume_report_a_missing_vm_instead_of_succeeding() {
        use crate::checkpoint::VmFullControl;
        let _g = crate::host::runtime_meta::HOME_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let home = tempfile::tempdir().unwrap();
        let mut env = mvm_core::util::test_env::TestEnv::new();
        env.isolate_mvm_home(home.path());
        let control = super::FcVmFullControl::new("no-such-vm");
        assert!(format!("{:#}", control.pause().unwrap_err()).contains("pausing Firecracker VM"));
        assert!(format!("{:#}", control.resume().unwrap_err()).contains("resuming Firecracker VM"));
    }

    /// Firecracker saves `memory.bin`; the loader reads `mem.bin`. The rename
    /// happens only when the loader's name is free, and never when there is
    /// nothing to rename.
    #[test]
    fn a_fork_load_renames_the_saved_memory_only_when_the_loader_name_is_free() {
        let load = |child_dir: &std::path::Path| {
            format!(
                "{:#}",
                FcForkRestorer
                    .prepare_fork_load("child", child_dir, None)
                    .err()
                    .expect("the fixture has no device anchors, so the load stops there")
            )
        };

        let free = tempfile::tempdir().unwrap();
        std::fs::write(free.path().join("memory.bin"), b"saved").unwrap();
        let message = load(free.path());
        assert!(!message.contains("renaming"), "{message}");
        assert_eq!(
            std::fs::read(free.path().join("mem.bin")).unwrap(),
            b"saved"
        );
        assert!(!free.path().join("memory.bin").exists());

        let taken = tempfile::tempdir().unwrap();
        std::fs::write(taken.path().join("memory.bin"), b"saved").unwrap();
        std::fs::write(taken.path().join("mem.bin"), b"existing").unwrap();
        load(taken.path());
        assert_eq!(
            std::fs::read(taken.path().join("mem.bin")).unwrap(),
            b"existing"
        );
        assert!(taken.path().join("memory.bin").exists());

        let neither = tempfile::tempdir().unwrap();
        let message = load(neither.path());
        assert!(!message.contains("renaming"), "{message}");
        assert!(!neither.path().join("mem.bin").exists());
    }

    /// The direct probe answers exactly what the shell probe it replaced did:
    /// yes only for a readable marker naming a pid whose `comm` is
    /// `firecracker`, and no for every failure along the way.
    #[test]
    fn the_pid_marker_probe_matches_the_shell_probe_it_replaced() {
        let root = tempfile::tempdir().unwrap();
        let proc_root = root.path().join("proc");
        std::fs::create_dir_all(proc_root.join("41")).unwrap();
        std::fs::create_dir_all(proc_root.join("42")).unwrap();
        std::fs::write(proc_root.join("41").join("comm"), b"firecracker\n").unwrap();
        std::fs::write(proc_root.join("42").join("comm"), b"sh\n").unwrap();
        let marker = root.path().join("fc.pid");
        let probe = || super::pid_marker_names_firecracker(&marker, &proc_root);

        assert!(!probe(), "no marker");
        std::fs::write(&marker, b"41\n").unwrap();
        assert!(probe(), "marker naming a live firecracker");
        std::fs::write(&marker, b"42\n").unwrap();
        assert!(!probe(), "marker naming another program");
        std::fs::write(&marker, b"43\n").unwrap();
        assert!(!probe(), "marker naming a pid that is gone");
        std::fs::write(&marker, b"not a pid\n").unwrap();
        assert!(!probe(), "marker that is not a pid");
        std::fs::write(&marker, b"").unwrap();
        assert!(!probe(), "empty marker");
    }

    fn proc_entry(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, body) in files {
            std::fs::write(dir.path().join(name), body).unwrap();
        }
        dir
    }

    #[test]
    fn observe_process_classifies_a_fixture_proc_entry() {
        let firecracker = proc_entry(&[
            ("comm", b"firecracker\n"),
            ("cmdline", b"firecracker\0--api-sock\0/state/a.sock\0"),
        ]);
        let view = observe_process_at(firecracker.path().to_path_buf(), || true).unwrap();
        match view {
            ProcessView::Firecracker { args, cwd } => {
                assert_eq!(
                    args.unwrap(),
                    vec!["firecracker", "--api-sock", "/state/a.sock"]
                );
                assert!(cwd.is_none(), "a fixture carries no cwd symlink");
            }
            other => panic!("expected Firecracker, got {other:?}"),
        }

        let systemd = proc_entry(&[("comm", b"systemd\n")]);
        assert_eq!(
            observe_process_at(systemd.path().to_path_buf(), || true).unwrap(),
            ProcessView::NotFirecracker,
            "a live non-Firecracker comm is positively not ours"
        );

        let empty = tempfile::tempdir().unwrap();
        assert_eq!(
            observe_process_at(empty.path().to_path_buf(), || false).unwrap(),
            ProcessView::Gone,
            "an unreadable entry for a dead pid is Gone"
        );
        assert_eq!(
            observe_process_at(empty.path().to_path_buf(), || true).unwrap(),
            ProcessView::Hidden,
            "an unreadable entry for a live pid is Hidden, never silently Gone"
        );
    }

    #[test]
    fn split_cmdline_splits_on_nul_and_drops_empty_arguments() {
        assert_eq!(
            split_cmdline(b"firecracker\0--api-sock\0/state/a.sock\0"),
            vec!["firecracker", "--api-sock", "/state/a.sock"]
        );
        assert!(split_cmdline(b"").is_empty());
        assert_eq!(split_cmdline(b"only\0\0"), vec!["only"]);
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| arg.to_string()).collect()
    }

    fn firecracker(list: &[&str]) -> ProcessView {
        ProcessView::Firecracker {
            args: Some(args(list)),
            cwd: None,
        }
    }

    #[test]
    fn the_api_socket_on_the_command_line_identifies_the_vm() {
        let mine = std::path::Path::new("/state/vms/vm-a/fc.socket");
        let spawned = firecracker(&[
            "firecracker",
            "--api-sock",
            "/state/vms/vm-a/fc.socket",
            "--level",
            "Debug",
        ]);
        assert!(identity_from(spawned, mine).unwrap());
        let equals = firecracker(&["firecracker", "--api-sock=/state/vms/vm-a/fc.socket"]);
        assert!(identity_from(equals, mine).unwrap());
    }

    /// A VMM claimed from the idle pool still names the pool socket it was
    /// started with. The claim's record makes it this VM's; without one, or
    /// for another pool socket, it is not.
    #[test]
    fn a_claimed_vmm_is_identified_by_the_pool_socket_its_claim_recorded() {
        let mine = std::path::Path::new("/state/vms/vm-a/fc.socket");
        let origin = std::path::Path::new("/state/fc-idle/idle-1f/fc.socket");
        let claimed = || {
            firecracker(&[
                "firecracker",
                "--api-sock",
                "/state/fc-idle/idle-1f/fc.socket",
            ])
        };
        assert!(identity_from_any(claimed(), mine, Some(origin)).unwrap());
        assert!(!identity_from_any(claimed(), mine, None).unwrap());
        let other = std::path::Path::new("/state/fc-idle/idle-2a/fc.socket");
        assert!(!identity_from_any(claimed(), mine, Some(other)).unwrap());
        let own = firecracker(&["firecracker", "--api-sock", "/state/vms/vm-a/fc.socket"]);
        assert!(identity_from_any(own, mine, Some(origin)).unwrap());
    }

    /// Only a positively different answer is "not ours": a process that is
    /// gone, is not Firecracker, or serves another VM's socket.
    #[test]
    fn another_vms_firecracker_is_not_this_vms() {
        let mine = std::path::Path::new("/state/vms/vm-a/fc.socket");
        let other = firecracker(&["firecracker", "--api-sock", "/state/vms/vm-b/fc.socket"]);
        assert!(!identity_from(other, mine).unwrap());
        assert!(!identity_from(ProcessView::Gone, mine).unwrap());
        assert!(!identity_from(ProcessView::NotFirecracker, mine).unwrap());
    }

    /// A live process whose identity cannot be confirmed is an error, never
    /// "not ours": a caller would report it stopped while it runs.
    #[test]
    fn an_unconfirmable_identity_is_an_error() {
        let mine = std::path::Path::new("/state/vms/vm-a/fc.socket");
        // `hidepid`: the process exists, its /proc entry is not readable.
        identity_from(ProcessView::Hidden, mine).expect_err("hidden");
        // Firecracker whose command line cannot be read.
        let unreadable = ProcessView::Firecracker {
            args: None,
            cwd: None,
        };
        identity_from(unreadable, mine).expect_err("unreadable cmdline");
        // Firecracker with no --api-sock on its command line.
        identity_from(firecracker(&["firecracker"]), mine).expect_err("no socket");
        identity_from(firecracker(&["firecracker", "--api-sock"]), mine).expect_err("no value");
        // A relative socket and no readable working directory to resolve it.
        let relative = firecracker(&["firecracker", "--api-sock", "vms/vm-a/fc.socket"]);
        identity_from(relative, mine).expect_err("unresolvable relative socket");
    }

    /// Paths are compared after resolving symlinks and relative components,
    /// so `/tmp` against `/private/tmp`, or a relative `MVM_HOME`, is not a
    /// false "not ours".
    #[test]
    fn a_socket_path_through_a_symlink_or_relative_to_cwd_is_the_same_socket() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir_all(real.join("vm-a")).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let mine = real.join("vm-a/fc.socket");

        let through_link = firecracker(&[
            "firecracker",
            "--api-sock",
            link.join("vm-a/fc.socket").to_str().unwrap(),
        ]);
        assert!(identity_from(through_link, &mine).unwrap());

        let relative = ProcessView::Firecracker {
            args: Some(args(&["firecracker", "--api-sock", "vm-a/fc.socket"])),
            cwd: Some(link.clone()),
        };
        assert!(identity_from(relative, &mine).unwrap());
    }

    #[test]
    fn the_remote_probe_listing_parses_and_never_guesses() {
        assert_eq!(parse_process_listing("gone\n").unwrap(), ProcessView::Gone);
        assert_eq!(
            parse_process_listing("hidden\n").unwrap(),
            ProcessView::Hidden
        );
        assert_eq!(
            parse_process_listing("other\n").unwrap(),
            ProcessView::NotFirecracker
        );
        assert_eq!(
            parse_process_listing("firecracker\ncwd:/w\nfirecracker\n--api-sock\n/s\n").unwrap(),
            ProcessView::Firecracker {
                args: Some(args(&["firecracker", "--api-sock", "/s"])),
                cwd: Some(PathBuf::from("/w")),
            }
        );
        assert_eq!(
            parse_process_listing("firecracker\ncwd:\n!unreadable\n").unwrap(),
            ProcessView::Firecracker {
                args: None,
                cwd: None
            }
        );
        parse_process_listing("").expect_err("empty output is not an answer");
        parse_process_listing("yes\n").expect_err("unknown output is not an answer");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_process_that_is_not_firecracker_serves_no_socket() {
        let socket = std::path::Path::new("/nonexistent/fc.socket");
        assert!(!super::is_firecracker_for_socket(std::process::id(), socket).unwrap());
    }

    use super::*;
    use crate::checkpoint::VmFullControl as _;
    use mvm_core::util::test_env::TestEnv;

    #[test]
    fn rootfs_from_vm_config_selects_only_the_rootfs_drive() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixListener;
        use std::time::Duration;

        let _lock = crate::host::runtime_meta::HOME_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut env = TestEnv::new();
        let home = socket_short_home();
        env.set("MVM_HOME", home.path());
        let vm_name = "config-rootfs";
        let vm_dir = super::super::resolve_running_vm_dir(vm_name).unwrap();
        let socket = PathBuf::from(super::super::fc_api_socket_path(&vm_dir));
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = UnixListener::bind(socket).unwrap();
        let responses = [
            r#"{"drives":[{"drive_id":"config","path_on_host":"/config.ext4"},{"drive_id":"rootfs","path_on_host":"/rootfs.ext4"},{"drive_id":"data","path_on_host":"/data.ext4"}]}"#,
            r#"{"drives":[{"drive_id":"config","path_on_host":"/config.ext4"}]}"#,
            r#"{"drives":[{"drive_id":"rootfs"},{"drive_id":"data","path_on_host":"/data.ext4"}]}"#,
        ];
        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                for body in responses {
                    let mut ready = libc::pollfd {
                        fd: listener.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: the live listener owns the descriptor and `ready`
                    // is one initialized pollfd for the duration of the call.
                    assert_eq!(unsafe { libc::poll(&mut ready, 1, 5_000) }, 1);
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut reader = BufReader::new(&stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    assert_eq!(line, "GET /vm/config HTTP/1.1\r\n");
                    loop {
                        line.clear();
                        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .unwrap();
                }
            });
            let results: Vec<_> = (0..responses.len())
                .map(|_| rootfs_from_vm_config(vm_name))
                .collect();
            server.join().unwrap();
            let mut results = results.into_iter();
            assert_eq!(
                results.next().unwrap().unwrap(),
                PathBuf::from("/rootfs.ext4")
            );
            for result in results {
                let error = result.unwrap_err();
                assert_eq!(
                    error.to_string(),
                    "GET /vm/config for VM 'config-rootfs' has no rootfs drive"
                );
            }
        });
    }

    /// Firecracker's restore launches through a shell rather than a `Command`,
    /// so its bound reaches the launch *line* as a prefix. This asserts the
    /// prefix the snapshot load will actually use — the same value
    /// `load_snapshot_inner` passes to the launcher — carries the quota.
    #[test]
    fn a_firecracker_restored_child_is_cpu_bounded_by_its_admitted_grant() {
        let scratch = tempfile::tempdir().expect("scratch");
        let mut env = mvm_core::util::test_env::TestEnv::new();
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path())
            .expect("fake mechanism");
        let child_dir = scratch.path().join("child-state");
        std::fs::create_dir_all(&child_dir).unwrap();

        let io = child_io(
            "restored-child",
            &child_dir,
            Some(mvm_contract::grants::CpuGrant::Share { millicores: 1500 }),
        );

        // Shell-quoted, because Firecracker's launch is a script: the prefix is
        // spliced ahead of the launch line rather than exec'd as argv.
        let prefix = io
            .restore_scope_prefix(&child_dir, 512)
            .expect("required scope");
        let launcher = scratch
            .path()
            .join("bin/systemd-run")
            .canonicalize()
            .expect("fake launcher has an absolute path");
        assert!(
            prefix.starts_with(&format!("'{}'", launcher.display())),
            "{prefix}"
        );
        assert!(prefix.contains("'CPUQuota=150%'"), "{prefix}");
        assert!(prefix.contains("'MemoryMax=768M'"), "{prefix}");
        assert!(prefix.contains("'TasksMax=1024'"), "{prefix}");
        assert!(prefix.trim_end().ends_with("'--'"), "{prefix}");
    }

    /// A plan granting no share adds no CPU quota, but the fresh VMM is still
    /// born inside its memory and task ceilings.
    #[test]
    fn a_restored_child_without_a_grant_is_still_memory_and_task_bounded() {
        let scratch = tempfile::tempdir().expect("scratch");
        let mut env = mvm_core::util::test_env::TestEnv::new();
        mvm_core::spawn_scope::pretend_mechanism_present(&mut env, scratch.path())
            .expect("fake mechanism");
        let child_dir = scratch.path().join("child-state");
        std::fs::create_dir_all(&child_dir).unwrap();

        let io = child_io("restored-child", &child_dir, None);

        let prefix = io
            .restore_scope_prefix(&child_dir, 1024)
            .expect("required scope");
        assert!(!prefix.contains("CPUQuota"), "{prefix}");
        assert!(prefix.contains("'MemoryMax=1280M'"), "{prefix}");
        assert!(prefix.contains("restored-child-"), "{prefix}");
    }

    /// The snapshot's memory file is the guest's RAM, so its length sizes the
    /// restored VMM's ceiling — rounded up, never down.
    #[test]
    fn a_snapshot_sizes_its_guest_from_the_memory_file() {
        let dir = tempfile::tempdir().expect("snapshot dir");
        assert!(crate::fc::io::snapshot_guest_memory_mib(dir.path()).is_err());
        let mem = std::fs::File::create(
            dir.path()
                .join(mvm_core::crypto::snapshot_hmac::MEM_FILENAME),
        )
        .expect("memory file");
        mem.set_len(512 * 1024 * 1024 + 1).expect("sparse length");
        assert_eq!(
            crate::fc::io::snapshot_guest_memory_mib(dir.path()).expect("memory size"),
            513
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn firecracker_comm_probe_accepts_only_the_exact_process_name() {
        let tmp = tempfile::tempdir().unwrap();
        let comm = tmp.path().join("comm");

        std::fs::write(&comm, "firecracker\n").unwrap();
        assert!(comm_path_is_firecracker(&comm).unwrap());

        std::fs::write(&comm, "firecracker-helper\n").unwrap();
        assert!(!comm_path_is_firecracker(&comm).unwrap());

        std::fs::remove_file(&comm).unwrap();
        assert!(!comm_path_is_firecracker(&comm).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn firecracker_comm_probe_surfaces_non_missing_read_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let error = comm_path_is_firecracker(tmp.path()).unwrap_err();
        assert!(error.to_string().contains("read"), "got: {error}");
    }

    /// `save_memory` requires an absolute path — a relative path would be
    /// misinterpreted by the Firecracker API.
    #[test]
    fn fc_vm_full_control_save_memory_requires_absolute_path() {
        let ctl = FcVmFullControl::new("any");
        let err = ctl
            .save_memory(std::path::Path::new("relative/mem.bin"))
            .unwrap_err();
        assert!(
            err.to_string().contains("absolute"),
            "error must mention absolute path requirement: {err}"
        );
    }

    /// `extra_content` returns an empty vec when `vmstate.bin` is absent
    /// (before `save_memory` is called, or after a failed capture).
    #[test]
    fn fc_vm_full_control_extra_content_empty_when_no_vmstate() {
        let tmp = tempfile::tempdir().unwrap();
        let ctl = FcVmFullControl::new("any");
        let blobs = ctl.extra_content(tmp.path()).unwrap();
        assert!(
            blobs.is_empty(),
            "extra_content must return empty vec when vmstate.bin is absent"
        );
    }

    /// `extra_content` returns a single blob for `vmstate.bin` when the file
    /// exists, with a non-empty sha256.
    #[test]
    fn fc_vm_full_control_extra_content_returns_vmstate_blob_when_present() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(FC_VMSTATE_FILENAME), b"fake-vmstate").unwrap();
        let ctl = FcVmFullControl::new("any");
        let blobs = ctl.extra_content(tmp.path()).unwrap();
        assert_eq!(blobs.len(), 1, "exactly one blob expected for vmstate.bin");
        assert_eq!(blobs[0].name, FC_VMSTATE_FILENAME);
        assert!(!blobs[0].sha256.is_empty(), "sha256 must be non-empty");
    }

    /// `device_anchors` gathers the absolute paths Firecracker has open for
    /// a VM, including optional verity/config/secrets/identity sidecars when
    /// they exist.
    #[test]
    fn fc_vm_full_control_device_anchors_collects_present_sidecars() {
        let _g = crate::host::runtime_meta::HOME_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut env = TestEnv::new();
        let tmp = socket_short_home();
        env.set("MVM_HOME", tmp.path());

        let vm_name = "anchor-test";
        let vm_dir = mvm_core::config::vm_state_dir(vm_name);
        let rootfs_parent = vm_dir.join("rootfs");
        std::fs::create_dir_all(&rootfs_parent).unwrap();
        let rootfs = rootfs_parent.join("rootfs.ext4");
        std::fs::File::create(&rootfs).unwrap();
        std::fs::File::create(rootfs_parent.join("rootfs.verity")).unwrap();
        std::fs::File::create(vm_dir.join("config.ext4")).unwrap();
        std::fs::File::create(vm_dir.join(crate::host::flowmux_identity::IDENTITY_DRIVE_FILE))
            .unwrap();
        // secrets.ext4 intentionally absent.

        let meta = serde_json::json!({
            "mode": "attached",
            "rootfs_path": rootfs.to_string_lossy(),
        });
        std::fs::write(vm_dir.join("mode.json"), meta.to_string()).unwrap();

        let ctl = FcVmFullControl::new(vm_name);
        let anchors = ctl.device_anchors().unwrap();
        assert_eq!(anchors.rootfs, rootfs);
        assert_eq!(
            anchors.rootfs_verity,
            Some(rootfs_parent.join("rootfs.verity"))
        );
        assert_eq!(anchors.config, Some(vm_dir.join("config.ext4")));
        assert_eq!(anchors.secrets, None);
        assert_eq!(
            anchors.identity,
            Some(vm_dir.join(crate::host::flowmux_identity::IDENTITY_DRIVE_FILE))
        );
        assert_eq!(
            anchors.vsock,
            std::path::PathBuf::from(crate::fc::firecracker_vsock_uds_path(
                &vm_dir.to_string_lossy()
            ))
        );
    }

    /// A VM restored from a snapshot reports, as the paths its snapshot embeds,
    /// the ones its restore inherited, because its Firecracker still names
    /// them; the files a capture copies are still its own.
    #[test]
    fn a_restored_vm_embeds_its_inherited_anchors_and_copies_its_own_files() {
        let _g = crate::host::runtime_meta::HOME_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut env = TestEnv::new();
        let tmp = socket_short_home();
        env.set("MVM_HOME", tmp.path());

        let vm_name = "restored-anchor-test";
        let vm_dir = mvm_core::config::vm_state_dir(vm_name);
        std::fs::create_dir_all(&vm_dir).unwrap();
        let rootfs = vm_dir.join("rootfs.ext4");
        std::fs::File::create(&rootfs).unwrap();
        std::fs::File::create(vm_dir.join("config.ext4")).unwrap();
        let inherited = mvm_core::checkpoint::DeviceAnchors {
            rootfs: "/parent/rootfs.ext4".into(),
            rootfs_verity: None,
            config: Some("/parent/vm/config.ext4".into()),
            secrets: None,
            identity: None,
            vsock: "/parent/vm/runtime/v.sock".into(),
        };
        let mut meta =
            crate::host::runtime_meta::dev_attached(mvm_core::vm_backend::StartMode::Detached);
        meta.rootfs_path = Some(rootfs.to_string_lossy().into_owned());
        meta.restored_device_anchors = Some(inherited.clone());
        crate::host::runtime_meta::write(vm_name, &meta).unwrap();

        let ctl = FcVmFullControl::new(vm_name);
        assert_eq!(ctl.device_anchors().unwrap(), inherited);
        let files = ctl.device_anchor_files().unwrap();
        assert_eq!(files.rootfs, rootfs);
        assert_eq!(files.config, Some(vm_dir.join("config.ext4")));
    }

    /// `device_anchors` fails with a clear message when the VM has no persisted
    /// mode.json (e.g. it was never started with runtime metadata tracking).
    #[test]
    fn fc_vm_full_control_device_anchors_errors_when_mode_json_missing() {
        let _g = crate::host::runtime_meta::HOME_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut env = TestEnv::new();
        let tmp = socket_short_home();
        env.set("MVM_HOME", tmp.path());

        let ctl = FcVmFullControl::new("no-mode-vm");
        let err = ctl.device_anchors().unwrap_err();
        assert!(
            err.to_string().contains("mode.json"),
            "error must mention missing mode.json: {err}"
        );
    }

    /// A home deep enough to move the sockets out of the state dir cannot be
    /// snapshotted for a fork, and says so rather than recording anchors a
    /// fork would remap wrongly.
    #[test]
    fn fc_vm_full_control_device_anchors_refuses_relocated_sockets() {
        let _g = crate::host::runtime_meta::HOME_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut env = TestEnv::new();
        let tmp = socket_short_home();
        let deep = tmp.path().join("d".repeat(90));
        env.set("MVM_HOME", &deep);

        let err = FcVmFullControl::new("deep-vm")
            .device_anchors()
            .expect_err("relocated sockets must refuse");
        assert!(err.to_string().contains("MVM_HOME"), "{err}");
    }

    /// Answer one `GET /vm/config` on `socket` with `body`, standing in for a
    /// running Firecracker, then close the connection.
    fn serve_vm_config(socket: &Path, body: &'static str) -> std::thread::JoinHandle<()> {
        use std::io::{Read, Write};
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(socket).unwrap();
        std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut request = [0u8; 1024];
            let _ = conn.read(&mut request);
            let response = format!(
                "HTTP/1.1 200 OK\r\nServer: Firecracker API\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            conn.write_all(response.as_bytes()).unwrap();
            conn.flush().unwrap();
        })
    }

    /// `rootfs_from_vm_config` for a VM whose Firecracker answers `GET
    /// /vm/config` with `body`.
    fn live_rootfs_for(vm_name: &str, body: &'static str) -> Result<PathBuf> {
        let _g = crate::host::runtime_meta::HOME_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut env = TestEnv::new();
        let home = socket_short_home();
        env.isolate_mvm_home(home.path());
        let vm_dir = super::super::resolve_running_vm_dir(vm_name).unwrap();
        std::fs::create_dir_all(&vm_dir).unwrap();
        let socket = PathBuf::from(super::super::fc_api_socket_path(&vm_dir));
        let server = serve_vm_config(&socket, body);
        let rootfs = rootfs_from_vm_config(vm_name);
        // If the call never dialed the socket, the server is still waiting in
        // accept. Dial it once so the thread always returns; fed a connection
        // that asks nothing, its write fails and the join reports it.
        let _ = std::os::unix::net::UnixStream::connect(&socket);
        server.join().unwrap();
        rootfs
    }

    /// The live rootfs is the drive Firecracker calls `rootfs`, whichever
    /// position it holds in the drive list. A fork that anchored on another
    /// drive's file would restore that disk as the child's root, so the
    /// drive id is the only thing that may pick it. The `==` flipped to `!=`
    /// survived because nothing served a config listing a drive before the
    /// rootfs: under that mutant the scratch drive wins.
    #[test]
    fn the_live_rootfs_is_the_drive_named_rootfs_not_the_first_drive_listed() {
        let rootfs = live_rootfs_for(
            "live-rootfs-vm",
            r#"{"drives":[{"drive_id":"scratch","path_on_host":"/images/scratch.ext4"},{"drive_id":"rootfs","path_on_host":"/images/root.ext4"}]}"#,
        )
        .unwrap();
        assert_eq!(rootfs, Path::new("/images/root.ext4"));
    }

    /// A config naming no `rootfs` drive is an error that says so, never
    /// another drive's path and never an empty one.
    #[test]
    fn a_live_config_without_a_rootfs_drive_is_refused_by_name() {
        let err = live_rootfs_for(
            "no-rootfs-vm",
            r#"{"drives":[{"drive_id":"scratch","path_on_host":"/images/scratch.ext4"}]}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("no rootfs drive"), "{err:#}");
    }

    /// A temporary `MVM_HOME` short enough that Firecracker's sockets stay in
    /// the state dir. The platform temp dir is not: on macOS it is deep enough
    /// that they move to the fallback namespace.
    fn socket_short_home() -> tempfile::TempDir {
        tempfile::Builder::new().tempdir_in("/tmp").unwrap()
    }
}

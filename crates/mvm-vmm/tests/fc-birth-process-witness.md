# Opt-in Linux Firecracker process witnesses

The original `firecracker_birth_pidfd_stop_and_reap_process_witness` is **not**
a guest/workload boot, persistent owner, owner-death, admission, or
security-containment proof. It checks only a directly created Firecracker
process at API-socket startup, its birth-time membership in a test-owned cgroup
leaf, original pidfd signaling, and direct-child reaping. Normal test runs
execute the negative tests but skip the native witness.

On an x86_64 Linux/KVM machine, provide an absolute executable Firecracker
path in `MVM_FIRECRACKER_BIN` and an existing, writable, invoking-user-delegated
cgroup-v2 directory in `MVM_FC_WITNESS_CGROUP_PARENT`. That directory must
advertise `pids` in `cgroup.controllers` **and already enable it** in
`cgroup.subtree_control`; the test creates only two directories
inside it, enables `pids` in the test-owned group, and sets `pids.max=64` in
the test-owned leaf. It never changes a parent controller, moves a process
after spawn, uses sudo, or installs software. A missing prerequisite is a test
failure with a typed refusal name, not a skip. `/dev/kvm` must be readable and
writable by the invoking user.
The test uses `/tmp` for a short private API-socket path.

From the repository root (with both variables already exported):

```sh
cargo test -p mvm-vmm --test fc_birth_process_witness -- --skip firecracker_birth_pidfd_stop_and_reap_process_witness
cargo test -p mvm-vmm --test fc_birth_process_witness -- --ignored --exact firecracker_birth_pidfd_stop_and_reap_process_witness --nocapture
```

Run that **process-only** ignored test only on a disposable host with an
operator able to rescue its exact leaf. It has no independent watchdog: if
the test runner is killed after native birth, its pidfd and cgroup-kill
descriptors close without stopping Firecracker. Returned stop errors attempt
exact-leaf rescue, but abrupt driver death does not. Do not run a broad
`--ignored` filter on a shared host; use an explicit owner/watchdog test name
for the separate native feasibility witness instead.

The no-birth `clone3(NULL, 0)` probe rejects an unavailable syscall; it
does **not** establish support for the requested flags or delegation. The
real `CLONE_INTO_CGROUP|CLONE_PIDFD` call against a pre-opened leaf is the
capability check: unsupported flags or denied permission return without a
child. A CLOEXEC pipe distinguishes child `execve` failure from Firecracker
startup failure. The API socket must accept a connection whose Linux
`SO_PEERCRED` PID is the original live child. This assumes the supplied
Firecracker binary and the invoking-user host are trusted; it does not
authenticate an arbitrary same-UID binary or prove guest boot.

After reading the original child's membership, the test sends `SIGKILL` through
its original pidfd and uses bounded `waitpid(WNOHANG)` to confirm direct-child
reaping. Every post-birth failure still attempts the same bounded stop/reap.
Only after confirmed reaping does it remove the two test-owned cgroup
directories. If stop/reap or cleanup cannot be confirmed, the test fails
with the retained test-owned cgroup path for operator inspection; it never
falls back to a numeric-PID signal or removes an uncertain cgroup.
This does not test limits under load, descendants, watchdog behavior, or
owner death.

On 2026-12-05, the source at `31fe1c3f7a` plus a witness revision
(`sha256:78a6ca781d07ee85941bdb44766c086c4bc85835e1072d13e265de9103bc7e0a`)
was copied into a disposable, non-Git Cargo package on the supplied `amd64` host.
As root with Firecracker v1.17.0, the three non-ignored tests and one ignored
native test passed: the original child served the API socket, occupied the
birth leaf, exited on its pidfd signal and was reaped. Both the package
directory and test-owned cgroup were absent afterward. This used a minimal
Cargo manifest with the repository's pinned `libc` and `tempfile` versions,
**not** the project command above. Root's cgroup delegation is not evidence
that the production invoking user can establish the same boundary; no guest
boot, watchdog, owner-death or production stop was tested.

## Owner/watchdog native feasibility (2026-12-06)

The separate ignored `native_*` tests in the same Rust test target use a real
owner subprocess and a separately armed watcher subprocess on Linux. The
watcher inherits the original owner's pidfd and a pre-opened `cgroup.kill` FD
for **one** test-owned generation. Its arm acknowledgement precedes direct
Firecracker birth into that leaf. The test parent observes the live FC API
peer with a second pidfd; that is not the clone3-created pidfd retained by
the owner and is never used as signaling authority.

On the supplied `intel` host, the operator temporarily created a unique
delegated cgroup-v2 parent with `pids` enabled. The recorded launch command
placed only a dedicated test launcher in its `owner/` child **before** using
`setpriv` to select `gha-runner` (UID 1001, KVM group); the retained test
logs do not print the invoking UID independently. This is host test
provisioning, not a production `systemd-run`, privilege escalation by MVM,
or post-birth movement of FC. Before provisioning, an unconfigured test
failed with OS error 13 (`PermissionDenied`); its log does not identify the
specific denied operation. The operator observed no test generation or
Firecracker birth for that attempt.

The exact source test file (SHA-256
`2cfe25e52eb6f2bda9141e4e310276d9b89e95a3d45f5c1cfdedb1897a91c0fb`)
was copied and cross-built from a disposable, **non-Git minimal Cargo package** with
`libc 0.2.186`, `socket2 0.6.5` and `tempfile 3.27.0`. Its Linux executable
(SHA-256 `7bb8ebb164cf41d2d9bd232a7f58cda0aaee7409ef670ff7249792b9cecc4b21`)
ran these explicit `--ignored --exact` test names with `--test-threads=1`:

- `native_owner_death_kills_only_its_generation`: passed; A's original owner
  died by SIGKILL, the watcher killed and emptied A's leaf, B's distinct FC
  answered an HTTP 200 API roundtrip afterward, then B's live owner stopped
  and reaped it. A's original-child reap remains **unknown**.
- `native_watchdog_loss_before_birth_refuses`: passed without FC birth.
- `native_watchdog_loss_after_birth_is_unknown`: passed with bounded
  original-handle stop/reap attempt; the outcome remains unknown for
  production audit closure.
- `native_watcher_failed_kill_is_unknown`: passed; the failed kill was not
  reported as success, watcher fallback emptied the leaf and the observer
  saw FC exit.
- `native_watcher_release_timeout_aborts_leaf`: passed; withheld driver
  release caused exact-leaf abort rather than a normal completion.
- `native_owner_control_loss_stops_original_child`: passed for bounded
  control EOF/invalid-command handling.

Logs and the executable are retained under `/tmp/mvm-6234-native.T5rAj1`
on `intel`. The test oracles require their generated leaves to be empty
before cleanup. The operator's run-end checks found no test-generation
directory, member of the delegated parent or launcher child, or
Firecracker process, then removed **only** those verified-empty test-owned
cgroups. The retained logs do not themselves record that final process
listing or removal. The repository's exact Cargo test
command was **not** run on that host; the minimal cross-built executable
is a different check. The source and executable hashes were independently
recomputed, but no build manifest binds them and the operator-supplied
Firecracker executable was not digest-pinned at launch. The SSH connection
used the supplied
`StrictHostKeyChecking=no` option, so host-key identity was not independently
authenticated.

This is native process-containment feasibility under a provisioned invoking
user, **not** a production detached owner. It does not exercise a guest boot,
key-holder admission, an authenticated third-audit-failure notification,
effect-holder closure, simultaneous owner/watchdog death, the final
watcher-check-to-clone interval, or admission-inclusive cold/warm latency.
#6234 and #5538 remain open pending those separate implementation and
qualification gates.

## Running-guest isolation witness

`native_owner_death_stops_only_its_running_guest` uses the same owner, watcher,
and leaf-isolation checks, but starts two Linux microVMs before killing A's
owner. The test attaches one new scratch drive to each guest. The fixture's
PID 1 writes an increasing counter to that guest's own drive, so success
requires activity inside both guests before owner death, two separate writes
from A **after** its owner dies but **before** the watchdog is released, and
two separate writes from B **after** A's VMM has exited and its leaf is empty.
Two advances rule out observing just a single write already in flight.
B's original, still-live owner must then stop and reap B. A's original reap
remains unknown after owner death.

Use a trusted Firecracker-compatible x86_64 Linux `vmlinux` with built-in
initramfs, devtmpfs, virtio-mmio and virtio-blk support. Build the small fixture
with a trusted statically linked x86_64 BusyBox (`sh`, `mount`, `dd`, `sleep`):

```sh
fixture=$(mktemp -d)
mkdir -p "$fixture/root/bin" "$fixture/root/dev"
install -m 0755 /absolute/static-busybox "$fixture/root/bin/busybox"
install -m 0755 crates/mvm-vmm/tests/fc-witness-guest-init.sh "$fixture/root/init"
(cd "$fixture/root" && find . -print0 | cpio --null -o -H newc --quiet) |
    gzip -n > "$fixture/heartbeat.cpio.gz"

export MVM_FC_WITNESS_KERNEL=/absolute/vmlinux
export MVM_FC_WITNESS_INITRAMFS="$fixture/heartbeat.cpio.gz"
# Also export MVM_FIRECRACKER_BIN and MVM_FC_WITNESS_CGROUP_PARENT as above.
cargo test --locked -p mvm-vmm --test fc_birth_process_witness -- \
    --ignored --exact native_owner_death_stops_only_its_running_guest --nocapture
```

This is a kernel/mechanism test with no admitted workload, external guest
effects, or production watchdog binary. It does not qualify simultaneous
owner/watchdog loss or the final watcher-check-to-clone race.

On 2026-12-07 the locked workspace command above passed on AMD KVM
with Linux `6.1.0-54-amd64` and Firecracker `v1.17.0`. A Cargo target runner
entered a dedicated test launcher cgroup under the existing delegation
before dropping to `mvmbench` (UID 30033, KVM group). This set up the test host
only; neither Firecracker process was moved after birth. Both guests reported
heartbeat `1` before the fault. A advanced from `1` to `3` after its owner
died and before the watcher was released. The watcher then emptied A's leaf,
the original A API peer's observer pidfd reported exit, and B advanced from
`4` to `6`. B's owner then stopped and reaped B.
The API-process-only control test passed separately with the same runner.
Post-run checks found neither witness Firecracker processes nor witness cgroups.

## Last-check and dual-loss counterexample

Run only on a disposable test host with an operator able to rescue the
printed exact leaf if the test driver itself dies. With the Firecracker and
cgroup environment described above (no boot fixture required):

```sh
cargo test --locked -p mvm-vmm --test fc_birth_process_witness -- \
    --ignored --exact native_watchdog_birth_gap_and_dual_loss_counterexample --nocapture
```

This test schedules actual watchdog death after the final liveness
observation but before `clone3`. Firecracker is
nevertheless born into A. The driver kills A's owner before its bounded
recovery begins and verifies that the **same** A API peer still responds.
Only then does the driver use its independently pre-opened rescue FD. It
requires A's leaf to be empty and the original peer's observer pidfd to
report exit, while the sibling still responds and its live owner reaps it.
No A original reap or automatic recovery is claimed.

After cleanup, an attempt to launch through the still-open, retired A
cgroup FD must fail. Removal is a candidate kernel fence after
cessation, not an authority that runs automatically or a proof of the
concurrent remove-versus-birth protocol.

On 2026-12-07 this counterexample passed on the same AMD KVM host, Firecracker
`v1.17.0`, delegated subtree and UID 30033 as the running-guest witness.
The retired directory FD refused `clone3` with `ENOENT`. The existing
before-birth refusal and after-birth unknown/stop tests also passed. Post-run
checks found no witness VMMs or cgroups. This case observes API-level VMM
liveness, not guest execution or a fixed production containment path.

## Kernel lifetime prototype

The prototype makes the owner PID 1 of a per-generation PID namespace.
Linux ends the other processes in that namespace when PID 1 dies,
independently of whether the watchdog can act. The driver creates PID 1
with an original pidfd and birth-time cgroup placement. The child blocks
until the driver has mapped only its invoking UID and GID (to themselves)
and disabled `setgroups`; it sets `no_new_privs` before executing the test
role. There is no privileged helper, shell or post-spawn migration inside
the prototype. It does not fall back to the uncontained launch if namespace
creation or mapping fails.

With the delegated cgroup and guest fixture configured above, and
unprivileged user namespaces enabled, run:

```sh
cargo test --locked -p mvm-vmm --test fc_birth_process_witness -- \
    --ignored --exact pid_namespace::native_pid_namespace_dual_loss_before_clone_has_no_birth --nocapture
cargo test --locked -p mvm-vmm --test fc_birth_process_witness -- \
    --ignored --exact pid_namespace::native_pid_namespace_stops_guest_on_dual_loss --nocapture
```

Both commands passed on AMD KVM with Firecracker `v1.17.0`, Linux
`6.1.0-54-amd64` and invoking UID 30033. With the watchdog already dead,
killing PID 1 before `clone3` left no birth attempt or API socket. In the
running case, A's guest advanced from `0` to `2` after watchdog death. The
driver killed only the original PID 1 via its pidfd, without signaling
Firecracker or writing `cgroup.kill`. The original VMM exited, both A leaves
emptied, and B advanced from `4` to `6` after A's namespace exited. B's owner
then stopped and reaped B. No witness VMMs or cgroups remained.

This qualifies a native containment candidate on that host, not a production
launcher. In this prototype the watcher is also in the private PID namespace;
it cannot perform post-owner-death cleanup outside that namespace. It also
does not prevent a still-live owner from entering the birth syscall after
watchdog loss. The running test deliberately does that to exercise kernel
cessation. A production design must preserve watchdog-loss refusal and
withdrawal of effect authority, place and bind the watchdog for independent
closure, and retain quarantine until effect-holder and audit evidence exist.

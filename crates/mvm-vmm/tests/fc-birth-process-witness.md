# Opt-in Linux Firecracker process witness

This is **not** a guest/workload boot, persistent owner, owner-death, admission,
or security-containment proof. It checks only a directly created Firecracker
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

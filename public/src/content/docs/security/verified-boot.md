---
title: Verified boot
description: Rootfs integrity posture and backend-specific verification limits.
---

Verified boot is the claim that a guest boots the artifact that admission
approved. In `mvm`, that evidence is backend-specific and must be described
with its limits.

## What is verified

- The build path records artifact identity.
- Launch admission binds the selected artifact into the execution plan.
- Supported rootfs formats can carry integrity metadata.
- Audit records connect build, admission, launch, snapshot, and restore events.

## Universal initramfs activation

Workloads that attach the universal initramfs boot a static `mvm-guest-agent`
as `/init`. The kernel cmdline carries no roothash tokens. The guest PID 1
waits fail-closed for a signed `ActivateEnvironment` over vsock, mounts the
dm-verity rootfs and runtime overlay from fixed block slots, pivots into the
verified root, and drops to the workload UID before serving operational RPCs.
See [Boot flow](/architecture/boot-flow/) for the full sequence.

On HVF, the supervisor reads the initramfs of a checked (caller-registered)
startup and of a warm-pool standby parent once, checks those bytes against the
digest the verified guest runtime declares, and loads that same buffer, so a
file swapped after the check never reaches the guest. It also records the
digest of the bytes it loaded. A warm claim compares that record, authenticated
in the parent's checkpoint, with the parent's verified runtime generation, and
refuses a parent whose loaded initramfs differs. For a release runtime that
generation must also be the one the admitted plan names; a source runtime has
no plan identity, so the comparison stops at its checked source declaration.

Intended exceptions: the builder VM, which is trusted-tier and runs no admitted
workload, and restore and resident handoff, which resume saved or live memory
and never execute the initramfs again. A restore keeps the form its captured
launch configuration recorded, so restoring a checked capture re-reads the
initramfs under the same checks and fails if the file is no longer a private
read-only file owned by the host user. Ordinary HVF workload launches outside
checked startup still hand the supervisor the path without a digest. A standby
parent's kernel is read by path: kernel descriptor custody is cold-only.

## What varies by backend

| Backend | Posture |
| --- | --- |
| Firecracker on Linux/KVM | Strongest target for dm-verity/root hash enforcement. |
| HVF / libkrun | Useful microVM isolation, but verified-boot evidence differs by backend support. |
| QEMU (Linux, dev/test) | Partial verified-boot support; Tier 2 dev/test, not a production target. |

Use [Matryoshka model](/security/matryoshka/) for the tier matrix before making
a user-facing claim.

## Snapshots and restore

Snapshots are separate from first boot. Firecracker sealed pause/resume has its
own integrity evidence. Full-VM machine-state save/restore is advertised by HVF
— the macOS 26+ auto-detect default — and by `apple-container`, which boots
through the same supervisor; libkrun, QEMU, and Firecracker report it
unsupported. The incremental live-memory tier is advertised only by the
test-support mock. `mvmctl doctor` is the authoritative capability check, and a
request a backend does not advertise fails closed. A restore is a lifecycle
transition, not a new security boundary.

## Documentation rule

Say exactly which backend and artifact path you mean. Avoid writing "verified
boot is always on" unless the referenced backend, artifact type, and test
evidence prove that exact statement.

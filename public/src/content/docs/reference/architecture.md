---
title: Architecture
description: Workspace structure, backend layering, dependency graph, and canonical trait seams.
---

## Overview

`mvmctl` has two distinct execution layers:

- **Build layer**: Nix evaluation/builds and Linux-only host operations run through the
  shared builder VM.
- **Runtime layer**: a selected VM backend boots the finished guest artifacts.

The key design choice is that these layers are separated by traits. Build code depends on
build/environment traits; runtime code depends on `VmBackend`; host policy/audit code depends
on launcher and service traits.

## Multi-Backend Runtime Design

Concrete runtime backends implement `mvm_core::vm_backend::VmBackend` — the one runtime
behavior contract. Backend _discovery_ (which backends exist and their metadata) lives in the
compile-time descriptor registry described below; the closed enum
`mvm_runtime::backend::AnyBackend` is the dispatch layer for the operations that are still
genuinely backend-specific:

- applies platform auto-selection policy,
- preserves explicit backend selection (`--hypervisor ...`),
- routes already-started VMs back to the backend that owns their state.

### Runtime backend matrix

| Backend         | Selection mode                                                  | Notes                                                              |
| --------------- | --------------------------------------------------------------- | ------------------------------------------------------------------ |
| Firecracker     | Auto on Linux with native KVM                                   | Production Tier 1 backend                                          |
| HVF             | Auto on supported macOS 26+ hosts (alias `hypervisor`)          | Preferred macOS local backend (Hypervisor.framework, vsock-only)   |
| libkrun         | Explicit in a source build (`libkrun` or `krun`)                | Opt-in on macOS 26+ and Linux with KVM; not in a release install    |
| QEMU            | Explicit opt-in (`--hypervisor qemu`)                           | Linux dev/test backend                                             |
| apple-container | Explicit opt-in (`--hypervisor apple-container`, alias `container`) | The HVF runner with Apple's prebuilt container kernel substituted |
| wasm            | Explicit opt-in (`--hypervisor wasm`)                           | Host `wasmtime` tier — no guest kernel, no guest network           |
| web-linux       | Explicit opt-in (`--hypervisor web-linux`)                      | Browser tier: a Nix-built Linux kernel under QEMU-Wasm             |
| Mock            | Explicit opt-in (`--hypervisor mock`)                           | Test-only in-memory backend                                        |

Those eight selectors (plus the `krun`, `hypervisor`, and `container` aliases)
are the complete set. There is no `browser-wasm` selector and no `BrowserWasi`
backend.

The backend descriptor registry in `crates/mvm-runtime/src/catalog.rs` is the single source of
truth for backend discovery: each `BackendDescriptor` carries the selector, aliases, isolation
tier, per-VM marker file, started-VM probe order, and the listing/support sets that `mvmctl
doctor` and `mvmctl machine ps` read. Both enum (`AnyBackend`) and trait-object (`Arc<dyn VmBackend>`)
consumers construct from the same descriptors via `instantiate` / `instantiate_dyn`.

## What runs where: the trust gradient

mvm runs long-lived processes in three layers, one per trust tier. Authority decreases as
you move away from the host, and each layer is trusted accordingly (see ADR-001 and ADR-020).

| Layer            | Process                                                                             | Owns                                                                               | Authority  | Trust                      |
| ---------------- | ----------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- | ---------- | -------------------------- |
| Host             | the `mvmctl` control plane (plus, under the fleet, per-tenant signer/audit daemons) | host signing keys, plan admission, the chain-signed audit log, VM + pool lifecycle | full       | trusted (TCB)              |
| Builder VM       | the Linux builder environment (Nix + the builder store)                             | building guest/workload images                                                     | build-only | trusted to build; dev-tier |
| Workload microVM | the guest agent                                                                     | answering vsock RPCs for its one workload                                          | none       | untrusted                  |

The governing rule: **a process never holds authority above its trust tier, and authority
only ever decreases host → builder → workload.** Host signing keys, plan admission, and the
audit chain never cross the host→builder boundary. The workload guest agent is the deliberate
runt — a sealed production build links no `do_exec` and no console (claims 4 and 15) and holds
no signing key or admission code. The `xtask check-trust-gradient` lint machine-checks this
ledger on every PR. The ledger is not a standalone file — it lives between the
`<!-- trust-gradient:begin -->` / `<!-- trust-gradient:end -->` markers inside
`specs/adrs/020-host-services-broker.md` (there is no `specs/claims/` directory, and
`check-trust-gradient` is an xtask gate, not an `mvmctl` verb). The ledger carries the host and
workload rows today, and the builder row is added once a resident builder daemon exists.

### Browser and Wasm tiers

Two backends run outside a hypervisor boundary, and neither is ever auto-selected:

- **`wasm`** runs the workload as a module in a host `wasmtime` engine. No guest kernel,
  no guest network.
- **`web-linux`** is the browser tier. It boots a real Nix-built Linux kernel under
  QEMU-Wasm inside the browser's own WebAssembly engine; on a native host the backend is
  a stub that fails closed with a typed "browser-only" error.

Both are claim-free tiers: with no hardware isolation they cannot assert the numbered
security claims. They are for demos, playgrounds, and browser-local development.

What is installed where:

- The **host** has `mvmctl` (and, under the fleet, the per-tenant `mvm-host-agent` +
  `mvm-signer-helper` daemons). Host Nix is optional.
- The **builder VM** owns Nix and the build toolchain. Making the builder a _resident_ typed
  vsock service is a direction, not a shipped component: today builder work is controlled job
  execution, not a resident daemon.
- **Workload microVM images** contain neither `mvmctl` nor builder tooling — only the minimal
  guest agent baked by `mkGuest`.

### Residency: how warm the standby pool is kept

The standby pool is governed by a single residency policy, surfaced on `mvmctl
doctor`'s `residency` line as `<policy> — <source> — warm_target=N[, idle=Nm] —
standbys_per_run_image=N, released after Nm idle`.

- `MVM_RESIDENCY=warm|always-warm|parked|cold` overrides the policy. Unset, it resolves
  by host tier: **`always-warm` on the HVF default tier (macOS 26+ Apple Silicon)**, where
  one authority-free paused standby parent is kept so unnamed transient runs can take the
  live-handoff path, and `parked` (no warm target) everywhere else. An explicit `warm`
  request is accepted only when the selected backend advertises that capability.
- Independently of that target, every policy but `cold` keeps one standby per run image:
  an unnamed run that boots an image leaves one standby of it prepared afterwards, so the
  next matching run claims it instead of cold-booting. Implicit standbys are held within
  the `standby_memory_mib` cap and released after 20 idle minutes. A run that finds no
  standby boots cold; a standby that exists but cannot be claimed fails the run with the
  refusal rather than falling back to a cold boot.
- The trade-off is resource cost vs. first-command latency: `warm` keeps a standby ready
  ahead of the first run, `cold` holds none.
- Standby and snapshot capabilities are separate axes. The authoritative per-backend
  matrix is exposed by `mvmctl doctor`; unsupported recovery requests fail with a typed
  error instead of silently changing to another tier. `mvmctl pool status` reports `idle`,
  `claimed`, and `parked` counts when the selected backend provides that pool.

### Idle Firecracker processes

On Firecracker, a cold launch takes an idle VMM process instead of starting one when the
pool holds one of its shape. After a workload boots, `mvmctl` starts a replacement in the
background: the same launch line and privilege posture, already inside a systemd scope
carrying the memory and task ceilings a launch of that guest size gets, with no kernel,
drive, vsock, guest memory or plan. A launch with the same guest memory and no CPU grant
claims it, moves it into its state directory, and configures it over the API exactly as it
would a process it had just started; the scope's limits read back into
`plan.grants_enforced` the same way. A claimed process is stopped with its VM, never
returned. Each idle process is stopped after 20 minutes unclaimed. The pool keeps one
process per guest size and two in all, under `$MVM_HOME/fc-idle`; it is off under
`MVM_RESIDENCY=cold` and when `MVM_FC_IDLE_POOL=0`.

So a launch can leave two processes behind after `mvmctl` exits: the idle `firecracker`
(its socket under `$MVM_HOME/fc-idle/idle-*`), and its reaper, a detached
`mvm-policy-coordinator fc-idle-reap` process (a mode of that helper that holds no key and
serves no socket). They are not a machine: they hold no guest, `machine ps` does not list
them, and the admission budget does not count them. A host without that helper beside
`mvmctl` (or in the directory a library embedder declared) keeps no idle processes, and the
first refill that finds it missing or stale logs a warning.
When the sleep ends the reaper stops the idle process unless a launch claimed it first (a
claim kills the reaper), then removes its directory; a reaper whose `$MVM_HOME/fc-idle`
has been deleted stops its process at that point regardless.

`machine stop --all` and `machine rm --all` drain the pool together with every unclaimed
standby: each idle process and its reaper are stopped through the identity checks a claim
uses, and each standby VM goes through the same teardown as a machine. The drain leaves
two things to their owners: a standby another launch has claimed, and an idle process a
refill is still starting. `machine stop --all` then stops every running VM, as it always
has, and a claimed standby's VM is a running VM by then: a launch that claimed one a moment
before fails, saying another command stopped its machine. An idle entry that may still
hold a live Firecracker its identity record does not confirm (the record is missing or
names no start time, or confirms the pid while another process serves the socket), or
whose process did not stop, keeps its files and is reported with how to find that process.
An entry whose record names a different start time than the live process at that pid is
retired without a signal: the pid has been reused. A preloaded child is released through
the same teardown expiry and eviction use. No teardown, stop or sweep removes a VM's state
dir while something its `fc.pid` does not name still answers on its API socket: the dir
is kept and reported, `stop --all` leaves that VM alone and exits non-zero, and every
report says how to find the listening process (`ss -xlp`, `lsof`, or `ps -C firecracker`),
to stop it, and then to run the same command again, which removes the state, deregisters
the name and releases volume leases (it does not seal the session of a VM whose process
exited outside a stop); removing the dir by hand skips that cleanup too. The registry reconcile pass that runs before lifecycle commands, and
`mvmctl cache prune`, take only what a crashed process left: an entry whose process never
came up and a claim whose launcher died mid-adoption. The tenant host agent and its
signer are shared, not per-launch, and exit on their own 300 s after their last
registration.

## Workspace Structure

The workspace is organized by responsibility rather than by platform:

| Area                       | Crates                              | Role                                                                            |
| -------------------------- | ----------------------------------- | ------------------------------------------------------------------------------- |
| Core types and contracts   | `mvm-core`                          | Shared types, protocols, config helpers, canonical lightweight traits           |
| Runtime backends           | `mvm-runtime`                       | VM lifecycle, backend adapters, storage/volume backends                         |
| Build pipeline             | `mvm-build`                         | Builder VM flow, artifact production, builder backend seams                     |
| Host policy / supervision  | `mvm-hostd`                         | Admission, audit, policy enforcement, launch preparation, per-VM host processes |
| Guest / protocol surfaces  | `mvm-agentd`                        | Guest agent and in-guest protocol tooling                                       |
| Domain-specific subsystems | `mvm-fs`, `mvm-contract`            | OCI/filesystem handling, audit-log verification                                 |
| CLI / SDK surface          | `mvm-cli`, `mvm-sdk`                | User interface and workload authoring APIs                                      |

The root crate (`mvmctl`) is the facade/runtime integration crate. `mvm-cli` is the binary-facing
command surface.

## Dependency Graph

At a high level:

```text
mvm-core
├── mvm-build
├── mvm-runtime
├── mvm-hostd
├── mvm-agentd
└── mvm-cli
```

Interpretation:

- `mvm-core` is the dependency root and should stay runtime-light.
- `mvm-runtime`, `mvm-build`, and `mvm-hostd` are peer owning crates for their
  respective execution domains.
- `mvm-cli` sits at the top of the stack and composes the lower layers.

## Canonical Trait Seams

These are the main behavior seams in the current codebase:

| Trait                 | Owning crate  | Purpose                                        |
| --------------------- | ------------- | ---------------------------------------------- |
| `VmBackend`           | `mvm-core`    | Runtime VM lifecycle and capability contract   |
| `ShellEnvironment`    | `mvm-core`    | Minimal shell/logging seam for build flows     |
| `LinuxEnv`            | `mvm-core`    | Linux execution boundary abstraction           |
| `KeyProvider`         | `mvm-core`    | Snapshot/secret key loading                    |
| `SecretStore`         | `mvm-core`    | Secret retrieval/storage seam                  |
| `ServiceHandler`      | `mvm-core`    | Protocol service dispatch                      |
| `BuilderVm`           | `mvm-build`   | High-level builder VM driver                   |
| `VmBackendForBuilder` | `mvm-build`   | Low-level builder backend seam                 |
| `NetworkProvider`     | `mvm-core`    | Network provisioning / policy seam             |
| `VolumeBackend`       | `mvm-contract` | Storage backend seam (re-exported by `mvm-runtime`) |

### Ownership rule

Reusable, runtime-light seams live in `mvm-core`.

That means traits like `VmBackend`, `KeyProvider`, `SecretStore`, `NetworkProvider`, and the build-shell
abstractions belong in `mvm-core` because many crates depend on them and they do not require
runtime-heavy backend code.

Backend- or subsystem-specific seams stay in the owning crate:

- `VmBackendForBuilder` belongs in `mvm-build`.
- `VolumeBackend` is defined in `mvm-contract` (the `no_std` foundation) and re-exported
  through `mvm_runtime::storage::volume`, which is where its `LocalBackend` impl lives.

This keeps `mvm-core` small while still giving the rest of the workspace stable contracts.

## Runtime Flow

Runtime launch is layered:

1. `mvm-cli` parses intent and assembles launch configuration.
2. `mvm-hostd` handles admission, audit, and launch-time host policy.
3. `mvm-runtime` selects a concrete `VmBackend` implementation.
4. The selected backend boots the Nix-built artifacts.

The ownership split is deliberate: `VmBackend` owns runtime behavior, the compile-time backend
descriptor registry owns backend discovery metadata and constructor wiring, and `AnyBackend`
remains a closed enum for the operations that are genuinely backend-specific (auto-selection
policy, explicit-variant handling). The registry is static, not a runtime plugin system — there
is no dynamic registration or dylib discovery. Generic consumers that only need behavior
construct an `Arc<dyn VmBackend>` straight from a descriptor instead of matching the enum.

## Build Pipeline

`mvmctl machine build` and related build flows do not boot workload backends directly.

Instead:

1. the host prepares a build request,
2. the builder VM performs the Linux/Nix work,
3. the produced artifacts are handed to the runtime layer,
4. a runtime backend boots those artifacts later.

The builder VM is the Linux execution boundary for Nix evals and builds. `mvmctl` itself runs on
the host, and the builder VM is not the same thing as the selected workload runtime backend.

## Platform Support

| Host platform                         | Default runtime path |
| ------------------------------------- | -------------------- |
| Linux with native KVM                 | Firecracker          |
| macOS 26+ Apple Silicon               | HVF                  |

Other backends such as QEMU exist, but they are selected explicitly rather than by
default policy.

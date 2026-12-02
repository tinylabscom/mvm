---
title: FIPS deployment profile
description: What the opt-in FIPS profile is, what it claims, and what the operating environment must provide.
---

Deployments that require FIPS 140-3 can build mvm with the opt-in, Linux-only
`fips` feature. On that profile, mvm uses an embedded FIPS 140-3 validated cryptographic module (AWS-LC-FIPS 3.1.0, CMVP certs 5298/5314) operated in approved mode.

Only cryptographic modules are validated; applications are not. The claim
above is the entire claim: mvm itself holds no validation, certification, or
compliance status of its own, and the
[claims gate](https://github.com/tinylabscom/mvm/blob/main/xtask/src/check_fips_claims.rs)
fails the build if prose anywhere grants one.

## What the profile changes

With `fips` enabled, every host-side cryptographic operation the profile
covers — audit-chain hashing, envelope sealing, Ed25519 signing and
verification, at-rest authenticated encryption, HMAC and HKDF — routes
through the embedded validated module, and the non-module implementations of
those operations are compiled out of the binary rather than merely bypassed.
A build-time check asserts the non-module crypto crates are absent from the
module backend's dependency closure.

The feature is refused at compile time on any non-Linux target, and it is
mutually exclusive with eBPF telemetry: tracing tools in the operating
environment invalidate the module's validation, so the profile refuses to
build with a tracing facility compiled in.

## Building

The module compiles from source as part of the build and needs `cmake3` and
a Go toolchain on the build host in addition to the normal Rust toolchain.
The default build needs neither and contains no module code. Data sealed by
the FIPS profile carries a format marker and is readable only by the FIPS
profile: there is no migration path from data sealed by other builds,
because reading it would require the non-approved code path.

## Operating environment

The module's validation is bound to its operating environment. The validated
OE for this module line is **Amazon Linux 2023 on x86_64 or aarch64**; the
profile is a Linux/Firecracker deployment and macOS development hosts are
unaffected (development is not a deployment).

The module's Security Policy requires an OE free of tracing tools. Two
different obligations follow, and they are enforced differently:

- **ptrace tracing of an mvm process.** The profile enforces this itself: at
  module initialization every process checks whether it is ptrace-traced
  (or whether its trace state is unreadable) and refuses all cryptographic
  service if so. Running the profile under `strace`, `gdb`, or any other
  ptrace-based tool fails closed.
- **System-wide tracing (eBPF programs, ftrace, perf).** A process cannot
  enumerate what the kernel is tracing elsewhere. Keeping the OE free of
  these is an **operator obligation**: do not attach eBPF programs, kprobes,
  or ftrace hooks on a host running the profile. This is a condition of the
  module's validation, not a preference.

## Process model and startup cost

Each statically linked mvm binary is its own module instance: the integrity
check and cryptographic algorithm self-tests run at every process start, and
a failed self-test refuses all cryptographic service in that process. The
profile's binaries are `mvmctl`, the host daemons, and the per-VM helpers
(network endpoint, mailbox, signer helper, host agent, supervisors).

That cost is measured, not assumed: on the validated OE the module adds
**about 1.3 ms at the median (2.5 ms at p95) per process start**
([evidence](https://github.com/tinylabscom/mvm/blob/main/xtask/data/evidence/performance/6125-fips-cast-al2023-2026-12-02.json),
raw samples included). The launch budgets on the
[performance reference](/reference/performance/) are unchanged by the
profile — they are hard budgets, and the measured module cost fits inside
them with the margin the evidence shows.

## Keys and plaintext

Keys the module uses may be loaded from files (the host key hierarchy under
`~/.mvm` — see [encryption guarantees](/security/encryption-guarantees/)).
File-loaded keys are permitted by the module's Security Policy, but key
establishment outside the module is outside the module's boundary: the
strength of those keys depends on mvm's own generation and custody, which
the threat model documents. The host remains inside the
[trusted computing base](/security/threat-model/); the profile changes which
code performs cryptography, not who can observe plaintext on a compromised
host.

## Disk encryption layering

LUKS2 volumes are encrypted by the kernel's dm-crypt, which is outside the
embedded module. On the validated OE, disk encryption is provided by the
Amazon Linux 2023 kernel's own FIPS-validated cryptographic module, so a
deployment that requires validated cryptography at both layers runs the
module in process and the validated kernel module at rest. mvm does not
claim the kernel layer; the OE provides it.

## What is not claimed

- No ML-DSA or post-quantum signatures: the embedded module line does not
  carry them (they arrive with the next certified module line).
- No macOS or HVF FIPS deployment: the validated OE is Linux only.
- No Level 2+ (hardware) requirements are met or claimed.
- No protection from a compromised active host; see the
  [threat model](/security/threat-model/).

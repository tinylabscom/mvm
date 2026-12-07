# Build dependency decisions

Backing: preview
Validation: none — this records decisions taken on measurements; it is not a claim of enforcement.

Several issues asked for a smaller or faster release build. Each was measured and
declined; the reasons are recorded so they are not re-derived.

> Superseded in part: the TPM2 attestation provider, its `attestation-tpm2`
> feature and the `tss-esapi` dependency were removed by
> [#6071](https://github.com/tinylabscom/mvm/pull/6071). The dated
> measurements below that list them are kept as recorded. Likewise `gix` and
> `gix-object` were removed with the in-tree Git object reader (see the
> #4538 row); later dated measurements that list them are kept as recorded.
>
> Superseded in part: the `keyring` dependency and the `mvm-core/os-keyring`
> feature were removed (the crate was built with no platform backend, so it
> only ever resolved to its in-process mock store). The #4663 `keyring` row and
> the dated inventory rows that list it are kept as recorded.

## Decisions

| Issue | Decision | Evidence | What would reopen it |
|---|---|---|---|
| [#5951](https://github.com/tinylabscom/mvm/issues/5951) — remove `aws-lc` from the dependency graph | The S3 template registry selects `object_store`'s `aws-base`, `reqwest` and `ring` features instead of `aws`, takes reqwest with `rustls-no-provider` and installs the rustls ring provider before it builds the client; the unused `mvm-core` feature that only kept `sigstore-tuf` in the lock is deleted | Against `693c6d988f`: `Cargo.lock` 694 → 681 packages (`aws-lc-rs`, `aws-lc-sys`, `cmake`, `fs_extra`, `jobserver`, `glob`, `getrandom` 0.3.4, `quinn`, `quinn-proto`, `quinn-udp`, `lru-slab`, `rand_pcg`, `sigstore-tuf`); workspace all-features Linux closure 546 → 540; `mvm-runtime` with `template-registry-s3` 290 → 283 on macOS. Every shipped closure is unchanged (`mvmctl` default 324 Linux / 319 macOS, release 323 macOS / 329 x86_64 Linux): no shipped binary carried aws-lc, so this is not a build-time or size win for releases. Request signing and TLS in the S3 registry move from aws-lc to ring; unit tests build the client and check a SigV4-signed PUT against a loopback endpoint, and no live HTTPS round trip to S3 was run. | A FIPS-validated module selected under #5951, which adds its own crate (`aws-lc-fips-sys` or another) deliberately. |
| [#5391](https://github.com/tinylabscom/mvm/issues/5391) — share authored policy between client and host admission | Originally extracted into unpublished `mvm-policy` rather than duplicate composition or link the client into the host owner. The reopen trigger fired: `mvm-core` behind `host-state` is a direction both consumers already take, so the rules now live in `mvm_core::policy::authored` and the crate is gone (#4839) | Extraction, against base `d772741916`: exact `(name, version)` sets from `cargo tree -e no-dev --prefix none --locked --target TARGET` added only `mvm-policy` (default Linux 350 → 351, macOS 345 → 346; workspace all-features Linux 578 → 579). Fold, against `4ddd259108`, exact sets from `cargo tree -e normal,build --prefix none --locked --target TARGET`: `mvmctl` default Linux 327 → 326, default macOS 322 → 321; release features `host,user,release-artifact-bootstrap,release-channel,embed-host-bins` macOS 326 → 325, x86_64 Linux 332 → 331, aarch64 Linux 331 → 330; `mvm-hostlib` macOS 303 → 302, Linux 311 → 310; workspace all-features Linux 547 → 546; `Cargo.lock` 695 → 694 packages. Every dependency of the moved code was already in `mvm-core` or behind `host-state`, so nothing third-party moved and `mvm-core` stays tokio-free. The aarch64-musl guest closures are unchanged both times: builder 88, agent 84, host services 85, because guests build `mvm-core` without `host-state`. | A consumer that needs the policy rules without `mvm-core`'s `host-state` closure, such as a guest or `no_std` target. |
| [#4538](https://github.com/tinylabscom/mvm/issues/4538), [#4543](https://github.com/tinylabscom/mvm/issues/4543) — narrow or remove `gix` | Removed. The checkout identity (version 3) reads HEAD, refs, loose objects and packs with an in-tree reader that checks every object's SHA-1 with collision detection, and compares the staged files with HEAD's tree; it needs no index, ignore, attribute or config semantics. `gix`, `gix-object` and their vendored copies are gone | `Cargo.lock` went from 680 to 620 packages; the `mvmctl` default closure on x86_64 Linux from 324 to 256 crates and the all-features closure from 542 to 485. The one crate kept is `sha1-checked`, so object IDs keep Git's SHA-1 collision detection. The reader was proven equal to `gix` 0.87.1 on a committed corpus and on real mvm and mvm-images checkouts before removal | A repository format the reader refuses (SHA-256, reftable, alternates) becoming a supported checkout layout |
| [#4541](https://github.com/tinylabscom/mvm/issues/4541) — build every shipped binary under one profile | Keep `mvmctl` on `release-min` and the daemons and SDK library on `--release` | `mvm-hostd`, the GPU shim core and `mvm-hostlib` rely on `catch_unwind`, which needs panic=unwind. Under `release-min` (panic=abort) a panic inside the SDK library kills the host Python or Node process. Moving `mvmctl` to `--release` loses the size profile (opt-level z, fat LTO, abort) that its size budget and `tests/release_assets.rs` pin. Panic strategy is profile-wide, so the shared dependencies compile twice. | A decision that the daemons and SDK library may abort on panic, with tests for the new crash behaviour. |
| [#4560](https://github.com/tinylabscom/mvm/issues/4560) — narrow features in the `mvm-builder-guest` closure | Drop `url` from `mvm-core`; refuse non-ASCII hosts in application locators | The musl guest closure (`cargo tree -p mvm-builder-guest --target aarch64-unknown-linux-musl -e normal,build --prefix none`, repeat-marker `(*)` stripped before `sort -u`) went from 134 to 106 unique crates (`idna`, the `icu_*` family, `zerovec`, `yoke`, `form_urlencoded`, `percent-encoding` and their proc-macros). The `mvmctl` closure stays at 375 because `mvm-http` and `mvm-hostd` keep `url`. `registry_pack/application.rs` now validates locators with a hand-written grammar: lowercase ASCII DNS, canonical IPv4 or shortest-form bracketed IPv6 hosts, an optional port in 1..=65535 that is neither zero-padded nor the default 443, and a path with no query, fragment, dot segment or character a URL parser would percent-encode. A 700,000-locator differential run against the previous `url`-based validator agreed everywhere except the intentional refusals: any host that needs IDNA, meaning non-ASCII hosts and every `xn--` label, is refused for HTTPS and OCI alike. `chrono` without `clock` and `regex` without `perf` stay out: one crate each. | A requirement to accept internationalized application hosts. |
| [#4561](https://github.com/tinylabscom/mvm/issues/4561) — unify the workspace on one `rand` | Nothing to unify in this tree; the remaining duplicate is third-party | Every workspace crate, `mvm-agentd` and `hickory-proto` included, is already on `rand` 0.10.2 / `rand_core` 0.10.1; the issue's premise of a 0.8 pin is out of date. `cargo tree -d -i rand` shows one other copy, `rand` 0.9.4 with `rand_core` 0.9.5, reached only through `sigstore-tsa` 0.11.0 (`sigstore-verify`, behind `manifest-verify`). Collapsing it means forking or downgrading a signature-verification dependency, which is not done. `deny.toml` already lists `rand` and `rand_core` in the audited skip baseline with that reason. | `sigstore-verify` releasing on the `rand` 0.10 generation. |
| [#4670](https://github.com/tinylabscom/mvm/issues/4670) — match `[profile.release.build-override]` to the target profile | Keep the build-override (`strip = false` only); do not dedupe the 26 packages compiled twice | Unifying host and target settings so the 26 crates that are both build and normal dependencies compile once drops the release unit count from 488 to 473 only. The override cannot adopt the target profile's `strip = true`: host build scripts and proc-macros must stay loadable by the compiler, and older LLVM stripping misaligns Mach-O LINKEDIT entries that macOS dyld rejects. Matching in the other direction — leaving shipped target binaries unstripped — is rejected by the release size budget. | A macOS toolchain floor new enough that LLVM's Mach-O stripping no longer corrupts LINKEDIT, letting the override be deleted and the host units merge with the target units. |
| [#4663](https://github.com/tinylabscom/mvm/issues/4663) — remove unused direct dependencies | Remove nine unused declarations from four workspace manifests and one detached fuzz manifest | `cargo machete` findings were confirmed by source search, then by scoped compilation. `anyhow` and `tracing` left `mvm-capture`; `serde` and `serde_json` left `mvm-gpu-shim-core`; `etherparse` left `mvm-hostd`; `serde`, `serde_json` and `thiserror` left `mvm-gpu`; and `tempfile` left `mvm-runtime/fuzz-backend`. Only `etherparse` was the graph's final edge to a package: the exact target-specific `mvmctl` package/version budgets fell from 378 to 377 on Linux and 375 to 374 on macOS. The requested host-line measurement fell from 546 to 545; `mvm-builder-guest` stayed at 158. The individual host-line closures changed `mvm-capture` 152 to 151, `mvm-gpu-shim-core` 44 to 43, `mvm-hostd` 422 to 421 and `mvm-gpu` 248 to 248. | A new source consumer of one of these APIs; add the dependency back only to that crate. |
| [#4663](https://github.com/tinylabscom/mvm/issues/4663) — keep fleet-only S3 support out of general releases | Remove `template-registry-s3` from the release and reproducibility feature sets; retain it as an explicit fleet feature | The feature is documented in the manifests and the root feature allowlist as optional and fleet-only, but the general release workflow enabled it. Removing it drops the exact release package/version closure from 405 to 396 on `aarch64-apple-darwin` and from 403 to 393 on `x86_64-unknown-linux-gnu`. Both targets lose `object_store` and eight shared transitive packages; Linux also loses `quick-xml`. The independently built `mvm-builder-guest` closure is unchanged. A release-workflow contract test prevents the feature from returning accidentally. | A standalone release workflow that requires S3 template-registry access; measure and document that product requirement before restoring it. |
| [#4663](https://github.com/tinylabscom/mvm/issues/4663) — remove `mvm-hostd`'s authoring-SDK edge | Import runtime IR directly from its existing `mvm-contract` dependency | Every `mvm-sdk` use in `mvm-hostd` named an IR type which `mvm-sdk::ir` re-exports unchanged from `mvm-contract::ir`; `mvm-hostd` already depended directly on `mvm-contract`. The host-line closure falls from 421 to 417 and loses `mvm-sdk`, `tree-sitter-nix`, and `mvm-host-services` as unique package/version entries. The overall `mvmctl` closure remains 545 and `mvm-builder-guest` remains 158 because other product paths legitimately retain those crates. A manifest contract test prevents the broad edge from returning. | Hostd begins authoring workloads rather than consuming admitted contract IR; put authoring in a higher-level crate instead of restoring the edge if possible. |
| [#4542](https://github.com/tinylabscom/mvm/issues/4542) — fold `mvm-observability` into `mvm-cli` | Merged; the subscriber assembly is now `mvm-cli`'s `observability` module and the crate is gone | `mvm-cli` was the crate's only consumer — the `mvm-hostd` role binaries install `tracing_subscriber::fmt()` directly and never linked it. Every dependency it carried (`mvm-core`, `mvm-http`, `percent-encoding`, `rand`, `serde`, `serde_json`, `tracing`, `tracing-subscriber`) was already in `mvm-cli`'s closure, so a `cargo tree -p mvmctl -e no-dev --prefix none --locked --target <triple>` set diff shows the folded crate as the only removed node: 377 → 376 on `x86_64-unknown-linux-gnu` and 374 → 373 on `aarch64-apple-darwin`, with the all-features workspace tree at 548 → 547. The sealed trees are untouched: `mvm-agentd`, `mvm-builder-guest` and `mvm-host-services` measure identical crate sets before and after (105, 106 and 106 on `aarch64-unknown-linux-musl`, `-e normal,build`). The original split reason — keep `tracing-subscriber` out of `mvm-core`, the sealed agent and the musl bins — still holds because the assembly lives in the host-only CLI. | A second crate needing the subscriber assembly — for example the `mvm-hostd` role binaries moving onto the shared init — which would justify re-extracting a leaf crate. |
| [#4663](https://github.com/tinylabscom/mvm/issues/4663) — keep OS-native key storage out of guest binaries | Make `keyring` optional behind `mvm-core/os-keyring`; enable it explicitly for `mvm-client` and `mvm-runtime` | The `x86_64-unknown-linux-musl` `mvm-builder-guest` package/version closure falls from 140 to 138 unique entries by losing `keyring` and its otherwise-unused `log` edge. The Linux `mvmctl` closure remains 544 because host clients retain the feature. The encrypted file and environment key providers remain available without the feature. A private file-store keyring path was deleted because its sole constructor always disabled it. | A guest requirement to read an OS-native host keyring, which would require a new cross-boundary protocol rather than linking a host credential backend into the guest. |
| [#4663](https://github.com/tinylabscom/mvm/issues/4663) — Sigstore network clients in the verifier closure | Patch `sigstore-rekor` and `sigstore-tsa` locally so their `reqwest` clients are optional, stop enabling `sigstore-verify`'s TLS feature, and add an off-by-default `mvm-core` feature `sigstore-network` to bring the clients back | The release feature set (`host,user,release-artifact-bootstrap,release-channel`) closure goes from 395 to 378 unique crates (`cargo tree -p mvmctl --features ... -e normal,build --prefix none \| sed 's/ (\*)//' \| sort -u \| wc -l`): `reqwest`, `hyper`, `hyper-util`, `hyper-rustls`, `tower`, `tower-http`, `tower-layer`, `tower-service`, `http-body`, `http-body-util`, `sync_wrapper`, `atomic-waker`, `try-lock`, `want`, `serde_urlencoded`, `ryu` and `sigstore-tuf`. The default-feature closure budgets ratchet from 376 to 354 (Linux) and 373 to 351 (macOS). `mvm` only calls `TrustedRoot::from_json` on an embedded root and verifies bundles offline; nothing in the verifier, bundle or trust-root code uses the clients. The patch changes four files and no verification logic. `mvm-core` passes 2695 tests with `manifest-verify` and compiles with `sigstore-network`; `check-forbidden-deps` now bans the client stack from the `host,user` closure. `mvm-builder-guest` stays at 106. The `rand` 0.9 duplicate stays, because `sigstore-tsa` also uses it for timestamp nonces (the #4561 decision stands). Owner decision 2026-10-24: keep the patch local to `mvm`, configurable. Superseded 2026-11-30: the 0.15 Sigstore crates make the clients optional upstream, the local patch is gone, and nothing enabled `sigstore-network`, so it was deleted; it only kept `sigstore-tuf`, `quinn` and `aws-lc` in `Cargo.lock`. | The upstream crates making the client optional (then delete the patch), or a requirement to fetch Sigstore trust material or transparency-log entries online from `mvmctl`. |
| [#4713](https://github.com/tinylabscom/mvm/issues/4713) phase 1 — gate host-only `mvm-core` modules out of guest binaries | Add an off-by-default `mvm-core/host-state` feature owning `bs58`, `unicode-normalization`, `aho-corasick` and `tar` as optional deps; gate `did_key`, `workload_address`, `crypto::{command_gate, threat_classifier, secret_store}` (all of `keystore` except the pure `validate_shell_id`), `pii`, `receipt`/`receipt_archive`, `stream_client`, the `registry_pack*` family, `policy::toml_loader`, `image_set::train_lock` and the tar half of `plan::bundle` behind it; host crates opt in | The musl guest closure (`cargo tree -p mvm-builder-guest --target aarch64-unknown-linux-musl -e normal,build --prefix none`, repeat-marker `(*)` stripped before `sort -u`) goes from 104 to 100 unique crates: `bs58`, `unicode-normalization`, `tinyvec` and `tinyvec_macros` leave, and the direct `mvm-core` edges to `aho-corasick` and `tar` are gone. The issue's 96 target is not reachable by gating alone on this base: `aho-corasick` still enters through `regex`'s `perf-literal` feature (`regex` stays because guest-referenced `config` uses it), and `tar`/`filetime`/`xattr` stay because `mvm-builder-guest` declares its own `tar` edge for `builder_disk_transport`, used by the `stage0-init` guest binary — neither is an `mvm-core` edge, so no `mvm-core` feature can remove them. `keyring` and `log` were already out via `os-keyring`. The `mvmctl` host closure is byte-identical at 351 crates; `toml` and `regex` stay (guest-referenced `domain::manifest`/`user_config`/`config`). `xtask check-guest-agent-runtime-free` now scans all three guest packages, bans `bs58`/`unicode-normalization`/`keyring` by name, and fails if any non-dev feature edge enables `mvm-core/host-state` in a guest package's graph. | A guest-side replacement for `builder_disk_transport`'s tar use, or a decision to narrow `regex`'s `perf-literal` feature workspace-wide; either removes the last four crates the issue counted. |
| [#4713](https://github.com/tinylabscom/mvm/issues/4713) phase 2 — gate `toml` and `regex` out of the guest closure | Make `toml` and `regex` optional `mvm-core` deps owned by `host-state`; gate `domain::manifest`, `user_config` and `config::{normalize_fc_version, fc_version}` behind it (`FC_VERSION_DEFAULT`, `FC_CI_ASSETS_VERSION` and `ARCH` stay ungated; the version normalizer is not rewritten) | No guest crate names the gated modules, and `regex` enters every guest closure only through `mvm-core`. The musl guest closure (same command as phase 1) goes from 100 to 91 with the `toml` gate — `toml`, `toml_edit`, `toml_datetime`, `toml_write`, `serde_spanned`, `winnow` and their now-exclusive `equivalent`/`hashbrown`/`indexmap` edges leave — and from 91 to 87 with the `regex` gate: `regex`, `regex-automata`, `regex-syntax` and `aho-corasick` leave, the last because its only remaining guest edge was `regex`'s `perf-literal`. Phase 1 kept `regex` because the guest-referenced `config` module used it; gating just the two host-only functions leaves the guest-referenced path helpers in place. The `mvmctl` host closure is byte-identical at 351: all twelve host crates enable `host-state`. The `manifest_fixtures` integration test gains a `required-features` entry. `check-guest-agent-runtime-free` name-bans the `toml` and `regex` stacks and its module inventory names `domain::manifest`, `user_config` and `config::fc_version`; `tar` and `aho-corasick` stay unbanned because a direct guest edge to either remains legitimate. | A guest-side consumer of the workload manifest, the operator config or Firecracker version normalization — each would be a new host↔guest protocol surface, not a linked module. |
| [#4839](https://github.com/tinylabscom/mvm/issues/4839) — consumerless `mvm-hostlib` workspace-dependency row | Delete the `mvm-hostlib` entry from `[workspace.dependencies]`; the crate stays a workspace member | No manifest in the workspace names `mvm-hostlib` as a dependency (`rg 'mvm-hostlib' --glob Cargo.toml` finds only the member list, the unused row and the crate's own manifest), and `mvm-hostlib` is a leaf that nothing links. `cargo tree -p mvmctl -e normal,build --prefix none --locked \| sed 's/ (\*)//' \| sort -u \| wc -l` is 350 before and after, and the same for `-p mvm-hostlib` is 337 before and after; `Cargo.lock` is unchanged. It removes no package: it deletes a declaration that could only mislead a reader into thinking the library has a Rust consumer. | A Rust crate that links `libmvm_hostlib` in-process; add the dependency to that crate then. |

## Native coordinator observation

The manager-only observation decision below is superseded by direct socket
observation. `policy coordinator` requires no service manager. The production
and development `zbus` dependencies and native manager observation modules
have been removed; legacy service-mode wire types retain their original
meaning, and the legacy manager observation API explicitly refuses.
The measurements below record the earlier addition, not the current closure.

Measured against `b9c67d557a1228b81e4efea3b570aa9a9a5ac9d8`, direct
observation reduces the default Linux `mvmctl` normal/build closure from
362 to 351 unique package rows. The aarch64 macOS closure remains 346,
and the x86_64 Linux `mvm-builder-guest` closure remains 89. These use
`cargo tree --locked -p PACKAGE --target TARGET -e normal,build --prefix none`,
removing repeat markers before deduplication. No replacement dependency is
added. The `syn` 2/3 and `winnow` 0.7/1 compatibility exceptions are removed
from both dependency gates, with regressions requiring those pairs to fail.
Compatible versions of retained packages are not downgraded.
The Linux release closures measure 371 on x86_64 and 370 on aarch64;
the all-features Linux workspace measures 579 using the selections below.
The corresponding budgets ratchet down to these measured values.

### Superseded manager-only measurements

For [#5255](https://github.com/tinylabscom/mvm/issues/5255), the existing
`policy coordinator` observation replaces `systemctl` subprocess output with
`zbus` 6.4.0 over the fixed native user-manager socket. Authentication and
D-Bus decoding stay in the library rather than a new hand-written protocol
implementation. The application adds pre-allocation frame/authentication
limits, one IPC deadline, descriptor refusal and owned shutdown.

Production enables only `tokio` and `p2p`, with default features disabled,
under the Linux dependency table. The `service` feature is Unix dev-only for
socket-pair fixtures; no handover or production service API is enabled.
The compatibility exceptions are exactly `syn` 2/3 and `winnow` 0.7/1:
version-qualified older-line skips in cargo-deny plus exact-pair checks in
the full-metadata duplicate-major gate. They waive no advisory, license or
source check.

Against `20b9da624f6922dbb5bcee184c1e443734143033`, measured with
`cargo tree --locked -p PACKAGE -e normal,build --prefix none --target TARGET`
and distinct `(name, version)` pairs:

| Closure | Before | After |
|---|---:|---:|
| Default `mvmctl`, x86_64 Linux | 351 | 362 |
| Default `mvmctl`, aarch64 macOS | 346 | 346 |
| Release `mvmctl`, aarch64 macOS | 372 | 372 |
| Release `mvmctl`, x86_64 Linux | 371 | 381 |
| Release `mvmctl`, aarch64 Linux | 370 | 380 |
| `mvm-builder-guest`, aarch64 musl | 88 | 88 |
| `mvm-agentd`, aarch64 musl | 84 | 84 |
| `mvm-host-services`, aarch64 musl | 85 | 85 |
| Workspace all-features, x86_64 Linux | 579 | 589 |

Release uses `host,user,release-artifact-bootstrap,release-channel,embed-host-bins`.
The all-features measurement instead uses `--workspace -e no-dev --all-features`.
The exact host-line command `cargo tree -p mvmctl -e normal,build --prefix none |
sort -u | wc -l` remains 505; `-p mvm-builder-guest` remains 138. Repeat markers
make these line counts different from package counts.

The new Linux package names are `endi`, `ordered-stream`, `serde_repr`,
`zbus`, `zbus_macros`, `zbus_utils`, `zcheapstr`, and `zruntime`, plus the new
`syn` and `winnow` versions. Default Linux also gains `futures-core`, already
present in release/all-features graphs. Required compatible minimums update
`bitflags` 2.13.0 → 2.13.2, `socket2` 0.6.4 → 0.6.5 and
`futures-core`/`futures-io` 0.3.32 → 0.3.34. Unchanged macOS and guest counts
therefore do not mean byte-identical dependency sets. Budgets increase only by
these measured Linux additions. Revisit the exceptions when the native
library and existing consumers can use the same compatibility versions.

## Development compile-time boundary

The development profile no longer optimizes all of `mvm-core` to make
AES-GCM fast. `mvm-crypto` is an unpublished shared crypto crate whose `aead`
module contains the same two concrete `aes-gcm` calls; only that crate gets
`opt-level = 2`. Crypto operations are organized as modules in this one crate,
not separate crates per algorithm.
`mvm-core` keeps keys, nonces, framing, associated data, signature/replay
checks, and error mapping. Release profiles are unchanged. This adds one
first-party package, not a new third-party crypto dependency or implementation.

`bin/dev` builds the contributor CLI and native host helpers in one Cargo
invocation, without enabling embedded host binaries or building the Linux
builder payload up front. The earlier CLI-only wrapper experiment was rejected
by a live smoke: launch commands intentionally cannot compile missing host
helpers. That capability restriction remains unchanged. The full guest-runtime
archive is separate, pre-existing first-use work that `just build embed` never prepared.

Build timings on an Apple Silicon host (16 CPUs, 128 GiB, Rust 1.97.1,
the repository's two-job default), starting from
`f7a9759af1161c4f7182f8af9ac1b951fd3f7eab`:

| Measurement | Before | AES/Foundation changes | Shared 256-codegen stage |
|---|---:|---:|---:|
| Clean-target `cargo build -p mvmctl --features dev`, wall seconds | 976.60 | 575.95 | 678.60 |
| Same build, user + system CPU seconds | 894.90 | 608.36 | 655.93 |
| `mvm-core` compilation unit, seconds | 503.07 | 91.78 | 79.00 |
| Optimized crypto compilation unit, seconds | absent | 1.25 | 1.40 |
| `objc2-foundation` compilation unit, seconds | 34.60 | 1.66 | 1.50 |
| Unchanged build, wall seconds | 31.66 / 57.85 | 2.81 | 2.35 |

The optimized crate was named `mvm-aead` during these measurements; it is now
`mvm-crypto`, with the same cipher calls in `aead::Aes256Gcm` implementing
`aead::Aead`. These timings predate that organizational rename and trait API.
The protocol callers still select the concrete AES-256-GCM implementation,
so its non-generic method bodies retain the optimized compilation boundary.

The intermediate command was `/usr/bin/time -p ./scripts/cargo.sh build --locked
-p mvmctl --features dev --timings --target-dir "$PWD/.mvm-test/target-cold"`,
after sourcing `scripts/dev-env.sh`; repeating it measured the unchanged
build. The shared-256 command used `.mvm-test/target-aligned` instead. The before
command used `.mvm-test/target`, without `--locked`;
the lockfile's resolved versions did not change. All three target directories
started empty. The before run included about 24 seconds downloading crates;
the later runs reused the downloaded registry sources. Cargo's HTML timing
reports supplied the unit times, which overlap and must not be summed as
wall time. Other builds were running on the host, including workspace
validation during the shared-256 run. Its observed 31% wall-time reduction
is not a quiet-host benchmark or a promise for another machine. These are
historical stages; the follow-up below keeps profiles aligned using Cargo's
defaults instead of forcing 256 units for every dependency.

A one-line diagnostic-string edit in `mvm-core/src/cold_build.rs`, followed by
the intermediate CLI build in the warm target directory, took 140.36 seconds
(the incremental `mvm-core` unit took 20.52 seconds). This deliberately exercises
the high-fan-out core edit, not just relinking the binary. The diagnostic change
was reverted before validation; there is no before measurement of that edit,
so it is not a claimed before/after speedup.

The test-only `codegen-units = 256` setting also forced duplicate compilation
when switching between tests and live development. Cargo unit graphs for
`build -p mvmctl --features dev` and `test --workspace --no-run` contained
289 units with identical package, target, mode, platform, and features that
differed only in codegen units. Initially, moving the setting to `profile.dev`
made `profile.test` inherit the same value: those 289 mismatches disappeared,
and 390 common units had matching profile settings instead of 101.
All 1,013 test units retained their exact previous profile settings.
The six test-specific optimization differences remain intentional.
This is a graph measurement, not a claim that every unit will be reused:
feature-unification and dependency-fingerprint differences can still rebuild
their dependents.

The real transition after workspace validation with shared 256 units was measured too:
`./scripts/cargo.sh build --locked -p mvmctl --features dev --timings --message-format=json`
in the same target directory took 375.76 seconds, reusing 253 compiler
artifacts and rebuilding 188. Its immediate unchanged repeat took 1.19
seconds. Thus the 289 eliminated profile mismatches are not 289 proven
artifact reuses, and switching between the workspace-test and contributor
feature selections still has a substantial cost. Keep the live-build target
separate from workspace validation when their feature selections differ;
`bin/dev` already has its pair-specific target directory.

Lowering the caller to level 1 without extracting it was rejected: four
interleaved rounds of four 1 MiB seal/open/wrong-AAD operations took
0.239–0.451 seconds at level 2 and 2.464–3.961 seconds at level 1.
Optimizing `aes`, `aes-gcm`, `ghash`, `polyval`, and `ctr` separately did not
fix the generic caller cost: a 16-operation probe took 15.808 seconds with
caller level 0, 4.478 seconds at level 1, and 0.107 seconds at level 2.
Those dependency-wide overrides were not retained.

With the leaf, a single executable linking both old and new `mvm-core`
artifacts ran four interleaved rounds of sixteen 1 MiB operations
(seal, open, wrong-AAD refusal, and decryption by the other implementation).
The old core-level-2 path took 1.312–2.247 seconds per round; the new
core-level-0/leaf-level-2 path took 1.241–1.700 seconds. Every cross-decryption
and refusal assertion passed. These are shared-host observations, not a
stable throughput benchmark or a new security guarantee.

The shared-256 dev artifacts were checked again with four alternating
16 × 1 MiB seal/open/wrong-AAD runs: the original implementation took
1.004–1.253 seconds and the aligned leaf implementation took 0.979–1.370
seconds. All assertions passed; the level-1 caller's multi-fold slowdown
did not return.

The macOS root dependency now disables `objc2-foundation`'s broad default
API set. It enables `std` (required for allocation) and the five API features
used by the main-thread run loop: `NSAutoreleasePool`, `NSDate`,
`NSObjCRuntime`, `NSRunLoop`, and `NSString`. `block2` and
`objc2-core-foundation` leave the macOS binary closure; those two and
`dispatch2` leave the lockfile. No platform behavior is replaced.

Measured with `cargo tree --locked -p PACKAGE -e normal,build --prefix none
--target TARGET`, counting unique package/version pairs:

| Closure | Before | After |
|---|---:|---:|
| `mvmctl`, `aarch64-apple-darwin` | 347 | 346 |
| `mvm-builder-guest`, `aarch64-unknown-linux-musl` | 87 | 88 |

The net macOS change is two external packages removed and the internal leaf
added. The guest grows only by the internal leaf. The unnormalized host
`mvmctl` tree-line count (`sort -u | wc -l`) is 507 → 505; that is not a
package count because repeat markers remain. The corresponding host-target
`mvm-builder-guest` count is 137 → 138. At this stage the Linux default and
all-features package/version counts were 351 and 535, respectively.

The CLI build script also stops watching the deleted root `build.rs`.
Cargo fingerprint diagnostics identified that missing path as permanently
dirty, causing unchanged builds to recompile `mvm-cli` and relink `mvmctl`.
Source identity and invalidation now share the same list of existing source
roots, with a regression test rejecting missing watch paths. The actual
crate build scripts remain covered under `crates`; source identity checks
and payload validation are not disabled.

### Shared defaults and explicit BDD dependencies

Dev and test now both omit `codegen-units`: on the pinned compiler, incremental
workspace crates use 256 and non-incremental dependencies use 16. This keeps
the profiles aligned without forcing all dependencies to use the incremental
crate setting. The optimized AEAD leaf and release profiles are unchanged.

Fresh-target comparisons used the same locked `build -p mvmctl --features dev
--timings` command, with `--config profile.dev.codegen-units=256` for the
baseline and no override for the candidate:

| Measurement, seconds | Explicit 256 | Cargo defaults |
|---|---:|---:|
| User + system CPU | 630.34 | 593.47 |
| Cargo elapsed timer | 497.59 | 525.13 |
| `/usr/bin/time` elapsed | 1165.17 | 1021.65 |

Defaults used about 6% less CPU work. The elapsed clocks diverged and host
load changed substantially, so this comparison does not establish a reliable
wall-time improvement. The unchanged default build took 2.22 seconds.
Running plain Cargo immediately after the wrapper, with identical inputs and
fingerprint diagnostics, took 1.52 seconds and rebuilt nothing: the wrapper's
explicit compiler path was not a source of churn in that controlled case.
Four alternating 16 × 1 MiB AEAD runs took 0.629–0.749 seconds with explicit
256 and 0.621–0.690 seconds with defaults; all round-trip and refusal checks passed.

The BDD runner was feature-gated, but its unconditional Cucumber dev-dependency
still compiled during ordinary workspace tests. Cucumber is now an optional
dependency enabled by the existing `bdd` feature. Its zero-test `world.rs`
support module moved below `tests/support/` so Cargo no longer discovers it
as an independent integration target. Shared test-support dependencies,
documentation examples, and all actual tests remain.

Cargo unit graphs on the host, before/after Cucumber gating with shared defaults:

| Build selection | Units before → after | Package/version IDs before → after |
|---|---:|---:|
| `test --workspace --no-run` | 996 → 936 | 481 → 433 |
| `test -p mvm-conformance --test conformance --features bdd --no-run` | 522 → 522 | 407 → 407 |
| `build -p mvmctl --features dev` | 474 → 474 | 372 → 372 |

The live graph, including recursive dependency edges, is unchanged by BDD
gating. Test and live Clap features now agree; regex defaults remain required
by `predicates`, and Tokio's test-util remains explicitly used by tests.
With BDD gated, forcing 256 again produces 948 test units versus 936 with
defaults, so defaults also avoid 12 duplicate units in that graph.

After validation, the warm-cache transition from
`./scripts/cargo.sh test --locked --workspace --no-run` to
`./scripts/cargo.sh build --locked -p mvmctl --features dev --timings --message-format=json`
took 37.18 seconds: 413 compiler artifacts were reused and 19 were rebuilt,
all first-party. The immediate unchanged repeat took 0.77 seconds.
This is a useful current workflow observation, not a controlled speedup
against the earlier 375.76-second transition: cache history and host load
differed. The feature selections still differ and can rebuild first-party code.

The Linux all-features normal/build budget becomes 578 rather than 535:
43 existing BDD packages are now counted when `bdd` is explicitly enabled,
instead of being unconditional dev-dependencies excluded by that inventory.
This is dependency reclassification, not 43 newly introduced packages.
The shipped default budgets remain 351 on Linux and 346 on macOS.

## Unused test dependencies

Remove `wait-timeout` from `mvm-vmm` and `assert_cmd` from
`mvm-conformance`. Source inspection confirms neither crate uses those APIs.
Keep conformance's `mvmctl` dependency: generated documentation examples use
the library facade, so the dependency scanner's finding is not sufficient
evidence for removal.

On `aarch64-apple-darwin`, the normal/build closures are unchanged before
and after: `mvmctl` has 509 distinct `cargo tree --prefix none` lines
(351 entries after stripping repeat markers), and `mvm-builder-guest` has
137 lines (105 entries). Commands:

```sh
cargo tree --locked -p mvmctl -e normal,build --prefix none | sort -u | wc -l
cargo tree --locked -p mvm-builder-guest -e normal,build --prefix none | sort -u | wc -l
```

This removes two unused direct test edges, not two packages from the shipped
binary. Both packages remain in the workspace lockfile for other consumers.
No release-build speed or binary-size reduction is attributed to this change.

## MCP package consolidation

For #4839 and #4542, fold the unpublished `mvm-mcp` package into a private
`mvm-cli::mcp` module. The CLI is its only production consumer and already
requires its third-party closure. Retain the adapter, its protocol/error/gate
tests, and the byte-identical tool-contract fixture; remove the separate manifest,
redundant standalone example, and public package boundary. No machine operation,
policy gate, drive grant, or protocol contract is removed.

`cargo tree --locked -p mvmctl --target TRIPLE -e normal,build --prefix none`,
counting unique package/version pairs, measures 351 → 350 on
`aarch64-apple-darwin` and 354 → 353 on `x86_64-unknown-linux-gnu`.
The only removed node is `mvm-mcp`; there are no added nodes. The separately
measured `mvm-agentd` musl closure is identical before/after at 83 nodes.

The post-change `mvm-builder-guest` and `mvm-host-services` closures on
`aarch64-unknown-linux-musl` contain 87 and 84 nodes respectively. Their
pre-change measurements were interrupted, so these are not before/after claims.
The all-features Linux workspace closure measures 534 nodes; ratchet its
previous 547-node ceiling to that measurement, without attributing the entire
13-node difference to this one-package consolidation.

No cold-build, release-size, or runtime speed improvement is claimed from these
graph measurements. Re-extract a package only if a real non-CLI consumer needs
this adapter without the CLI dependency closure.

## Firecracker lifecycle prototype retirement

For #4839, remove the unpublished `mvm-fc-lifecycle` manual-registration
prototype rather than transplanting its privileged code. It had no workspace
reverse dependency, default launch/cleanup integration, installer, service unit,
embedded-helper entry or release-package entry. Source, tests, scripts, dynamic
names and the attached ecosystem repositories supplied no consumer. The PS-06
owner confirmed no consumer, reservation or funded use case in its
client/runtime/backend work; its current-UID birth-in-owner proposal is not
this root-operated preexisting-process registration design. Read-only comparison
with public `main` at `330abfa19ee30c33d444f14918669362f0d51f93` found no
consumer in its 35 changed files relative to the inherited base
`592c0b8280d5b4d343269708ed70d237353fa4f9`.

The removal deletes one first-party package, its library and executable,
prototype-only tests and README, and its telemetry inventory entry. Cargo
metadata workspace members fall from 33 to 32 (including the root package);
explicit member paths fall from 32 to 31. Physical Rust lines fall by 2,123
across 14 files: 1,983 in `src/` including inline tests, plus 140 in dedicated
tests. Counting every repository `*.rs` outside `.git`, `.mvm-test`, `target`
and `node_modules`, including vendored/generated code and tests, the isolated
source snapshot falls from 2,807 files / 1,227,574 lines to 2,793 files /
1,225,451 lines. These are physical lines (`bytes.splitlines()`), not executable
SLOC or a release baseline; unrelated inherited cleanup is excluded from the
delta.

The lockfile loses only this package (729 → 728 entries). Its six normal
third-party edges (`hex`, `libc`, `serde`, `serde_json`, `socket2`, `thiserror`),
Linux-only `mvm-vmm` edge and test-only `tempfile` edge disappear with it;
every dependency remains required by other packages. No third-party package,
version, feature setting or dependency budget is removed or changed.
`cargo metadata --offline --locked --no-deps --format-version 1` supplies the
membership and declared-edge evidence. A feature-resolved
`cargo tree --offline --locked -p mvm-fc-lifecycle -e normal,build --prefix none`
measurement was unavailable because the isolated Cargo registry lacked
`anyhow`; no parent cache was borrowed. Standalone prototype closure size is
not a shipped-artifact saving. No clean/no-change build time, release size,
compilation-unit count or runtime-speed improvement is claimed.

The prototype emitted only two stderr diagnostics (disabled invocation and
startup/termination refusal), with no tracing subscriber or tracing events.
Those diagnostics and their uncertified runtime-gap inventory entry disappear
with the executable, not through tracing suppression in retained code. Normal
Firecracker and other backends, held-process identity checks, signed audit,
host-held secrets, no-NIC/vsock enforcement and active lifecycle-owner work
remain unchanged. The original plan stays as explicitly historical design.
Any future privileged service needs its own demonstrated consumer and reviewed
authority/deployment contract, not restoration of this unused prototype.

## Duplicate hashing and hex helpers (#4839 section 2)

`mvm_contract::hash::sha256_hex` is the shared sha256-to-lowercase-hex helper, and
the `hex` crate is the shared byte encoder. The premise that `mvm-fs`, `mvm-client`,
`mvm-runtime` and `mvm-vmm` do not depend on `mvm-contract` does not hold:
`cargo metadata --offline --no-deps` shows a direct `mvm-contract` edge from
`mvm-build`, `mvm-cli`, `mvm-client`, `mvm-compiler`, `mvm-core`, `mvm-fs`,
`mvm-hostd`, `mvm-runtime` and `mvm-vmm`, and a dev-dependency edge from
`mvm-conformance` and the root `mvmctl` package. The workspace packages with none
are `mvm-builder-guest`, `mvm-bundler`, `mvm-host-services`, `mvm-http`,
`mvm-macho-sign`, `mvm-setpriv`, `runmvm-client`, `libkrun-sys` and `xtask`.

Deleted onto `mvm_contract::hash::sha256_hex` (test-module copies, each crate
already depends on it): `mvm-fs` `sdk_sidecar`, `mvm-client` `launch::runtime_source`
(two), `mvm-runtime` `sdk_sidecar`, `mvm-vmm` `host::restore_image`, `mvm-build` `sdk_sidecar`, `initramfs` (which
already imported it in production code) and `runtime_overlay`, `mvm-cli`
`published_fetch_tests`, `mvm-conformance` `steps/{sdk_sidecar,initramfs}` and the root
`tests/install_sh.rs`.

Deleted onto `hex::encode` (the crate already depends on `hex`): `mvm-core`
`snapshot_hmac` (with its `hex_nibble`), `snapshot_sign`, `signed_config`,
`attestation::header` and `trace_context`; `mvm-hostd` `binary_integrity`; `mvm-cli`
`commands::pool`. All emit lowercase hex, which is what `hex::encode` emits.

Kept, with the reason:

| Copy | Why it stays |
|---|---|
| `mvm-builder-guest` `builder_boot::payload::sha256_hex` | Cannot without adding a dependency edge: the crate has no `mvm-contract` edge, and `mvm-core` does not re-export the helper. The edge would add a crate to the musl guest closure's direct dependencies for a three-line function. |
| `mvm-fs` `ext4::verity::to_hex` | Takes a fixed-size verity digest and is public API of the ext4 writer; `mvm-build`, `mvm-client` tests and `mvm-conformance` call it. Not a sha256 helper. |
| `mvm-runtime` `vm::template::lifecycle::artifacts::sha256_hex(path)` and `mvm-vmm` `restore_image::sha256_of` | Hash a file by streaming it, not a byte slice, and return typed errors. A different contract. |
| `mvm-cli/build.rs` `sha256_hex(path)` | A build script; it cannot use the crate's own dependencies. |
| `mvm-compiler` `pack::python::sha256_hex(&str)` and `mvm-cli` `image::cache::sha256_hex(&str)` | Parse a `sha256:` reference, not hash bytes; the name is a coincidence. |
| `mvm-hostd` `reversible_replacement::digest_hex` | An HMAC, not a plain digest. |
| About 170 inline `hex::encode(Sha256::digest(..))` expressions in 80 files (`grep -rnE 'hex::encode\((sha2::)?Sha256::digest' crates src tests xtask`) | Not a helper but the idiom itself, one expression each, with streaming and domain-prefixed variants mixed in. Folding them onto `sha256_hex` is a mechanical sweep with no closure effect and is not done here. |
| `mvm-build/examples/mvm-app-deps-fixture-tool.rs` | An example binary with its own minimal dependency set. |

## Dependency usage map (#4839 section 3)

Measured at `8201aee9` on `aarch64-apple-darwin`, `--offline --locked`, unique
`name version` entries with `(*)` and `(proc-macro)` markers stripped
(`cargo tree -p <pkg> -e normal,build --prefix none | sed ... | sort -u | wc -l`).

| Artifact | Closure |
|---|---|
| `mvmctl` | 350 |
| `mvm-hostlib` (SDK library) | 337 |
| `mvm-hostd` | 282 |
| `mvm-host-services` (guest cdylib) | 102 |
| `mvm-agentd` (guest agent) | 101 |
| `mvm-builder-guest` (`aarch64-unknown-linux-musl`) | 87 |

Workspace shape: 32 packages and 91 distinct non-`mvm` direct normal/build
dependencies. The most widely declared are `serde` and `serde_json` (22
packages each), `libc` (19), `anyhow`, `sha2` and `thiserror` (15 each), `hex`
(14), `base64`, `ed25519-dalek`, `tempfile` and `tracing` (12 each). Those are
the trust-boundary dependencies (serialization, hashing, signatures); they are
kept on purpose and are not candidates for replacement.

Duplicate versions inside the `mvmctl` closure (`cargo tree -p mvmctl -d`):
`bitflags`, `block-buffer`, `const-oid`, `cpufeatures`, `crypto-common`,
`digest`, `getrandom`, `rand`, `rand_core`, `ryu-js`, `sha2`, `signature` and
`untrusted`. They come from the RustCrypto 0.10/0.11 generation split between
`sigstore-verify` (behind `manifest-verify`) and the workspace's own
primitives, plus `rand` 0.9 (see the #4561 decision); none is unifiable without
forking or downgrading a signature dependency.

Unused-declaration scan: `cargo machete` over the whole tree reports no unused
dependency in any first-party crate except `mvm-conformance`'s `mvmctl`, which
is kept (generated doc examples link the library facade). Its remaining
findings are all in vendored `third_party/` crates (`gix`: `async-std`;
`gix-object`: `gix-hashtable`; `sigstore-tsa`: `cmpv2`, `rustls-webpki`,
`x509-tsp`; `sigstore-rekor`: `hex`, `sigstore-crypto`, `url`; `am-fs-ext4`:
`am-fs-core`). Those are feature-gated optional dependencies the scanner cannot
resolve, and editing vendored manifests would widen the patch against upstream
for no closure change, so none is removed. The `mvm-hostlib` entry in
`[workspace.dependencies]` had no consumer and has since been deleted, which
removed no package.

### Per-dependency detail: native code, features, API use

Same commands and `8201aee9`-era lock as the closure table (`cargo tree ... -f
'{p}|{f}'`, host target; the `mvm-builder-guest` row uses
`--target aarch64-unknown-linux-musl`). "Files" counts source files that name
the crate path, not call sites.

Native code (a C or assembly build step) reaches only the host closures:

| Crate | Pulled in by | Features on | API used in this tree |
|---|---|---|---|
| `ring` 0.17 | `rustls` (`ring` provider), `rcgen` | `alloc`, `dev_urandom_fallback` | none directly; via `rustls` (`mvm-hostd`, `mvm-http`, `mvm-cli`, `mvm-core`) and `rcgen` (`mvm-core`, `mvm-http`) |
| `aws-lc-sys` 0.45 | `aws-lc-rs`, from `rustls-webpki` and `sigstore-crypto`/`sigstore-verify` | `prebuilt-nasm` | none directly; `sigstore_verify` is named in one `mvm-core` file (behind `manifest-verify`) |
| `tree-sitter` 0.26 and the JavaScript, Python, TypeScript and Nix grammars | `mvm-compiler`, `mvm-sdk` | `std` | `tree_sitter` in 5 `mvm-compiler` files and 1 `mvm-sdk` file: the source analysis behind decorator compilation |
| `blake3` 1.8 | `mvm-cli`, `mvm-runtime`, `mvm-sdk` | `default`, `std` | one file in each of those crates |

The two guest closures that ship inside every VM, `mvm-host-services` (102) and
`mvm-agentd` (101), contain none of these: their only crate with a build-time C
interaction is `libc`. `mvm-builder-guest` (87) reaches `libc` and
`mvm-core` and no C-compiling crate. `cc` and `cmake` appear only in the
`mvmctl` closure, as build tools of the crates above.

Feature sets worth a later look, recorded here rather than changed because no
measurement shows a closure or time win yet:

- `chrono` is declared with its default features, so `mvmctl` enables `oldtime`,
  `wasmbind`, `winapi` and `iana-time-zone` alongside `serde` and `clock`. It is
  the most widely used time type (about 215 `Utc`, 108 `Duration` and 64
  `DateTime` uses across 10 crates), so any feature trim must keep `clock` and
  `serde`; the `mvm-contract` entry already trims to `serde` and `alloc`.
- `serde_json` gains `preserve_order` (and `indexmap`) in the `mvmctl` build
  because the `tree-sitter` build script depends on it; that is why two
  `serde_json` feature lines appear in the tree.
- `tokio` in `mvmctl` carries `fs`, `process` and `signal` beyond the
  workspace's `io-util`, `macros`, `net`, `rt`, `rt-multi-thread`, `sync` and
  `time`: `process` and `signal` come from the `mvm-hostd` manifest, `fs` from
  `mvm-runtime` and `mvm-contract`.

Result: no first-party dependency is provably unused after the #4663 sweep, so
this slice removes nothing and the closures above are unchanged. Remaining
reduction is in the retained-by-decision rows above, not in unused
declarations.

## Dependency closure map: build scripts, proc-macros, native code, direct dependencies (#4839 section 3)

Measured at `c77e696350` (origin/main, 2026-10-31), `--offline --locked`, default
features, `-e normal,build`; target `aarch64-apple-darwin` for every artifact
except `mvm-builder-guest`, which is `aarch64-unknown-linux-musl`. Counts are
unique `name version` entries. This section supersedes the earlier "91 distinct
direct dependencies" figure: under the definition below the workspace has 90
(the old figure was not reproducible).

Rerun (a `cargo tree` per artifact, joined to `cargo metadata`; no tool beyond cargo):

```sh
cargo metadata --offline --locked --format-version 1        # targets[].kind, dependencies[].kind, workspace_members
cargo tree --offline --locked -p <pkg> --target <triple> -e normal,build --prefix depth -f '{p}|{f}'
cargo tree --offline --locked -p <pkg> --target <triple> -e normal,build -d --prefix depth   # depth-0 lines = duplicates
```

Definitions. **Build-script package**: has a `custom-build` target (first-party
included). **Proc-macro package**: has a `proc-macro` target. **Native-code
package**: in the closure and has a build-dependency on `cc`, `cmake`, `bindgen`
or `nasm-rs` that is itself in the closure. **Duplicate**: one package name at
more than one version. **Direct dependency**: a normal or build dependency of a
workspace member, excluding workspace members and vendored `third_party/` crates.

| Artifact | Target | Closure | Build-script pkgs | Proc-macro pkgs | Native-code pkgs | Duplicate names |
|---|---|---:|---:|---:|---:|---:|
| `mvmctl` | `aarch64-apple-darwin` | 350 | 38 | 15 | 8 | 13 |
| `mvm-hostlib` | `aarch64-apple-darwin` | 337 | 35 | 14 | 8 | 13 |
| `mvm-hostd` | `aarch64-apple-darwin` | 282 | 26 | 12 | 2 | 6 |
| `mvm-host-services` | `aarch64-apple-darwin` | 102 | 14 | 4 | 0 | 4 |
| `mvm-agentd` | `aarch64-apple-darwin` | 101 | 14 | 4 | 0 | 4 |
| `mvm-builder-guest` | `aarch64-unknown-linux-musl` | 87 | 15 | 4 | 0 | 0 |

`mvm-hostlib` has the same 13 duplicates as `mvmctl`.

| Artifact | Native-code packages | Proc-macro packages | Duplicate names |
|---|---|---|---|
| `mvmctl` | aws-lc-sys, blake3, ring, tree-sitter, tree-sitter-javascript, tree-sitter-nix, tree-sitter-python, tree-sitter-typescript | async-trait, clap_derive, der_derive, displaydoc, gix-macros, rustversion, serde_derive, thiserror-impl, tls_codec_derive, tokio-macros, tracing-attributes, yoke-derive, zerofrom-derive, zeroize_derive, zerovec-derive | bitflags, block-buffer, const-oid, cpufeatures, crypto-common, digest, getrandom, rand, rand_core, ryu-js, sha2, signature, untrusted |
| `mvm-hostlib` | aws-lc-sys, blake3, ring, tree-sitter, tree-sitter-javascript, tree-sitter-nix, tree-sitter-python, tree-sitter-typescript | async-trait, der_derive, displaydoc, gix-macros, rustversion, serde_derive, thiserror-impl, tls_codec_derive, tokio-macros, tracing-attributes, yoke-derive, zerofrom-derive, zeroize_derive, zerovec-derive | as `mvmctl` |
| `mvm-hostd` | blake3, ring | async-trait, displaydoc, gix-macros, rustversion, serde_derive, thiserror-impl, tokio-macros, tracing-attributes, yoke-derive, zerofrom-derive, zeroize_derive, zerovec-derive | bitflags, block-buffer, cpufeatures, crypto-common, digest, getrandom |
| `mvm-host-services` | none | serde_derive, thiserror-impl, tracing-attributes, zeroize_derive | block-buffer, cpufeatures, crypto-common, digest |
| `mvm-agentd` | none | serde_derive, thiserror-impl, tracing-attributes, zeroize_derive | block-buffer, cpufeatures, crypto-common, digest |
| `mvm-builder-guest` | none | serde_derive, thiserror-impl, tracing-attributes, zeroize_derive | none |

Build-script packages, by artifact:

- `mvmctl`: anyhow, aws-lc-rs, aws-lc-sys, blake3, crc32fast, curve25519-dalek, faster-hex, generic-array, getrandom, heapless, httparse, icu_normalizer_data, icu_properties_data, libc, libkrun-sys, mvm-cli, mvmctl, num-traits, objc2, parking_lot_core, proc-macro2, quote, ring, rustix, rustls, rustversion, serde, serde_core, serde_json, thiserror, tree-sitter, tree-sitter-javascript, tree-sitter-language, tree-sitter-nix, tree-sitter-python, tree-sitter-typescript, zerocopy, zmij
- `mvm-hostlib`: anyhow, aws-lc-rs, aws-lc-sys, blake3, crc32fast, curve25519-dalek, faster-hex, generic-array, getrandom, heapless, httparse, icu_normalizer_data, icu_properties_data, libc, libkrun-sys, num-traits, parking_lot_core, proc-macro2, quote, ring, rustix, rustls, rustversion, serde, serde_core, serde_json, thiserror, tree-sitter, tree-sitter-javascript, tree-sitter-language, tree-sitter-nix, tree-sitter-python, tree-sitter-typescript, zerocopy, zmij
- `mvm-hostd`: anyhow, blake3, crc32fast, curve25519-dalek, faster-hex, generic-array, getrandom, heapless, httparse, icu_normalizer_data, icu_properties_data, libc, libkrun-sys, num-traits, parking_lot_core, proc-macro2, quote, ring, rustix, rustls, rustversion, serde, serde_core, serde_json, thiserror, zmij
- `mvm-host-services`: anyhow, curve25519-dalek, generic-array, getrandom, libc, num-traits, proc-macro2, quote, rustix, serde, serde_core, serde_json, thiserror, zmij
- `mvm-agentd`: anyhow, curve25519-dalek, generic-array, getrandom, libc, num-traits, proc-macro2, quote, rustix, serde, serde_core, serde_json, thiserror, zmij
- `mvm-builder-guest`: anyhow, curve25519-dalek, getrandom, libc, memoffset, nix, num-traits, proc-macro2, quote, rustix, serde, serde_core, serde_json, thiserror, zmij

All 90 direct dependencies. Artifact letters: C `mvmctl`, L `mvm-hostlib`, D
`mvm-hostd`, S `mvm-host-services`, A `mvm-agentd`, G `mvm-builder-guest`;
"none" means no workspace crate in those six closures at these targets and
flags uses it (target-specific, feature-gated or tooling-only). Features are the
cargo-resolved set as enabled on the dependency node, unioned over the artifacts
in that row; `default` is shown only when it is the sole feature.

| Direct dependency | In closure of | Enabled features |
|---|---|---|
| `aes-gcm` | CLDSAG | aes, alloc, getrandom |
| `aho-corasick` | CLD | perf-literal, std |
| `anyhow` | CLDSAG | std |
| `async-trait` | CLD | - |
| `aya` | none | - |
| `base64` | CLDSAG | alloc, std |
| `blake3` | CLD | std |
| `bs58` | CLD | alloc, std |
| `bytes` | CLDSAG | std |
| `chrono` | CLDSAG | alloc, clock, iana-time-zone, js-sys, now, oldtime, serde, std, wasm-bindgen, wasmbind, winapi, windows-link |
| `clap` | C | derive, error-context, help, std, usage |
| `clap_mangen` | none | - |
| `core-foundation` | CLDSA | link |
| `ed25519-dalek` | CLDSAG | fast, rand_core, signature, zeroize |
| `ext4-view` | CLD | std |
| `flate2` | CLD | any_impl, miniz_oxide, rust_backend |
| `gix` | CLD | attributes, command, excludes, index, sha1 |
| `globset` | CL | log |
| `hex` | CLDSAG | alloc, std |
| `hickory-proto` | none | - |
| `hickory-resolver` | none | - |
| `hmac` | CLDSAG | - |
| `http` | CLD | std |
| `httparse` | CLD | std |
| `ipnet` | CLDSAG | serde, std |
| `keyring` | CLD | - |
| `landlock` | none | - |
| `leakguard` | CLD | - |
| `libc` | CLDSAG | extra_traits, std |
| `libloading` | none | - |
| `lzma-rs` | CLD | - |
| `mio` | CLD | log, net, os-ext, os-poll |
| `nextest-metadata` | none | - |
| `nix` | G | fs, ioctl, memoffset, mount, process, reboot, signal, socket, uio |
| `notify` | none | - |
| `notify-debouncer-mini` | none | - |
| `objc2-foundation` | C | FoundationErrors, FoundationLegacySwiftCompatibility, NSAffineTransform, NSAppleEventDescriptor, NSAppleEventManager, NSAppleScript, NSArchiver, NSArray, NSAttributedString, NSAutoreleasePool, NSBackgroundActivityScheduler, NSBundle, NSByteCountFormatter, NSByteOrder, NSCache, NSCalendar, NSCalendarDate, NSCharacterSet, NSClassDescription, NSCoder, NSComparisonPredicate, NSCompoundPredicate, NSConnection, NSData, NSDate, NSDateComponentsFormatter, NSDateFormatter, NSDateInterval, NSDateIntervalFormatter, NSDebug, NSDecimal, NSDecimalNumber, NSDictionary, NSDistantObject, NSDistributedLock, NSDistributedNotificationCenter, NSEnergyFormatter, NSEnumerator, NSError, NSException, NSExpression, NSExtensionContext, NSExtensionItem, NSExtensionRequestHandling, NSFileCoordinator, NSFileHandle, NSFileManager, NSFilePresenter, NSFileVersion, NSFileWrapper, NSFormatter, NSGarbageCollector, NSGeometry, NSHFSFileTypes, NSHTTPCookie, NSHTTPCookieStorage, NSHashTable, NSHost, NSISO8601DateFormatter, NSIndexPath, NSIndexSet, NSInflectionRule, NSInvocation, NSItemProvider, NSJSONSerialization, NSKeyValueCoding, NSKeyValueObserving, NSKeyValueSharedObservers, NSKeyedArchiver, NSLengthFormatter, NSLinguisticTagger, NSListFormatter, NSLocale, NSLocalizedNumberFormatRule, NSLock, NSMapTable, NSMassFormatter, NSMeasurement, NSMeasurementFormatter, NSMetadata, NSMetadataAttributes, NSMethodSignature, NSMorphology, NSNetServices, NSNotification, NSNotificationQueue, NSNull, NSNumberFormatter, NSObjCRuntime, NSObject, NSObjectScripting, NSOperation, NSOrderedCollectionChange, NSOrderedCollectionDifference, NSOrderedSet, NSOrthography, NSPathUtilities, NSPersonNameComponents, NSPersonNameComponentsFormatter, NSPointerArray, NSPointerFunctions, NSPort, NSPortCoder, NSPortMessage, NSPortNameServer, NSPredicate, NSProcessInfo, NSProgress, NSPropertyList, NSProtocolChecker, NSProxy, NSRange, NSRegularExpression, NSRelativeDateTimeFormatter, NSRunLoop, NSScanner, NSScriptClassDescription, NSScriptCoercionHandler, NSScriptCommand, NSScriptCommandDescription, NSScriptExecutionContext, NSScriptKeyValueCoding, NSScriptObjectSpecifiers, NSScriptStandardSuiteCommands, NSScriptSuiteRegistry, NSScriptWhoseTests, NSSet, NSSortDescriptor, NSSpellServer, NSStream, NSString, NSTask, NSTermOfAddress, NSTextCheckingResult, NSThread, NSTimeZone, NSTimer, NSURL, NSURLAuthenticationChallenge, NSURLCache, NSURLConnection, NSURLCredential, NSURLCredentialStorage, NSURLDownload, NSURLError, NSURLHandle, NSURLProtectionSpace, NSURLProtocol, NSURLRequest, NSURLResponse, NSURLSession, NSUUID, NSUbiquitousKeyValueStore, NSUndoManager, NSUnit, NSUserActivity, NSUserDefaults, NSUserNotification, NSUserScriptTask, NSValue, NSValueTransformer, NSXMLDTD, NSXMLDTDNode, NSXMLDocument, NSXMLElement, NSXMLNode, NSXMLNodeOptions, NSXMLParser, NSXPCConnection, NSZone, alloc, bitflags, block2, libc, objc2-core-foundation, std |
| `object_store` | none | - |
| `percent-encoding` | C | alloc, std |
| `plist` | CLDSA | serde |
| `rand` | CLDSAG | alloc, std, std_rng, sys_rng, thread_rng |
| `rcgen` | CLD | crypto, pem, ring |
| `regex` | CLD | perf, perf-backtrack, perf-cache, perf-dfa, perf-inline, perf-literal, perf-onepass, std, unicode, unicode-age, unicode-bool, unicode-case, unicode-gencat, unicode-perl, unicode-script, unicode-segment |
| `rustix` | CLDSAG | alloc, event, fs, process, std |
| `rustls` | CLD | ring, std, tls12 |
| `rustls-pki-types` | CLD | alloc, std |
| `rustls-platform-verifier` | CLD | - |
| `schemars` | none | - |
| `seccompiler` | G | - |
| `secrecy` | CLDSAG | serde |
| `security-framework` | CLDSA | OSX_10_14, alpn, session-tickets |
| `serde` | CLDSAG | alloc, derive, serde_derive, std |
| `serde_jcs` | CLDSAG | - |
| `serde_json` | CLDSAG | alloc, float_roundtrip, std |
| `sha1` | CLDSA | compress, std |
| `sha2` | CLDSAG | alloc, oid |
| `sigstore-trust-root` | CL | - |
| `sigstore-types` | CL | - |
| `sigstore-verify` | CL | - |
| `socket2` | CLDSAG | all |
| `syn` | none | - |
| `sysinfo` | CLD | - |
| `tar` | CLDG | xattr |
| `tempfile` | CLDSAG | getrandom |
| `thiserror` | CLDSAG | std |
| `tokio` | CLD | bytes, fs, io-util, libc, macros, mio, net, process, rt, rt-multi-thread, signal, signal-hook-registry, socket2, sync, time, tokio-macros |
| `tokio-rustls` | CLD | ring |
| `tokio-vsock` | none | - |
| `toml` | CLD | display, parse |
| `toml_edit` | C | display, parse, serde |
| `tracing` | CLDSAG | attributes, std, tracing-attributes |
| `tracing-subscriber` | CLD | alloc, ansi, env-filter, fmt, json, matchers, nu-ansi-term, once_cell, registry, serde, serde_json, sharded-slab, smallvec, std, thread_local, tracing, tracing-log, tracing-serde |
| `tree-sitter` | CL | std |
| `tree-sitter-javascript` | CL | - |
| `tree-sitter-nix` | CL | - |
| `tree-sitter-python` | CL | - |
| `tree-sitter-typescript` | CL | - |
| `tss-esapi` | none | - |
| `unicode-normalization` | CLD | std |
| `url` | CLD | std |
| `uuid` | CLDSAG | rng, serde, sha1, std, v4, v5 |
| `virtio-queue` | CLD | - |
| `virtio-vsock` | CLD | - |
| `vm-memory` | CLD | backend-mmap, rawfd |
| `wasmtime` | none | - |
| `wasmtime-wasi` | none | - |
| `which` | CLD | - |
| `x25519-dalek` | CLDSAG | precomputed-tables, static_secrets, zeroize |
| `xattr` | CLD | unsupported |
| `zeroize` | CLDSAG | alloc, zeroize_derive |

## Dependency reduction ranking (#4839 section 3)

Measured at `152ed1cebf` (origin/main, 2026-10-31), `--offline`, default features,
unique `name version` entries. Every candidate below is judged with the same
commands; a candidate with no measured change is recorded as such and not applied.

```sh
cargo tree --offline -p <pkg> --target <triple> -e normal,build --prefix none \
  | sed 's/ (\*)//;s/ (proc-macro)//;s/ (\/.*//' | sort -u | wc -l
grep -c '^name = ' Cargo.lock
```

Baseline: `mvmctl` 350 (`aarch64-apple-darwin`) and 353 (`x86_64-unknown-linux-gnu`);
`mvm-hostlib` 337; `mvm-hostd` 282; `mvm-agentd` 83, `mvm-host-services` 84 and
`mvm-builder-guest` 87 on `aarch64-unknown-linux-musl`; `Cargo.lock` 728 packages.

| Rank | Candidate | Measured | Risk | Effort | Status |
|---|---|---|---|---|---|
| 1 | `tracing-subscriber` without its default `tracing-log` feature | -1 on every host closure: `mvmctl` 350 to 349 and 353 to 352, `mvm-hostlib` 337 to 336, `mvm-hostd` 282 to 281; guests unchanged; lock 728 to 727 (`tracing-log` leaves) | Low. Records emitted through the `log` crate by third-party code (rustls, mio) are no longer forwarded to the tracing subscriber; no first-party crate uses `log::` macros | One line in `[workspace.dependencies]` plus the two closure budgets | Applied |
| 2 | `chrono` without default features (`serde`, `clock`, `std` kept; `oldtime`, `wasmbind` dropped) | 0. Every closure above is identical. The only lock change is that `chrono` stops listing `js-sys` and `wasm-bindgen`, which stay for other packages. Needs the `mvm-contract` dev-dependency's own `chrono` row trimmed too, or the defaults return | Low | Two lines | Not applied: removes no package |
| 3 | `serde_jcs` replaced by `serde_json_canonicalizer` | Host closures -2 (`serde_jcs`, `ryu-js` 0.2.2); guest closures swap two crates for two, so 0, because `serde_json_canonicalizer` is reached today only through `sigstore-verify`, which guests do not link | High: it produces signed canonical bytes for plans, audit entries and bundles; floating-point and escape handling must agree byte for byte | Four crates plus a differential test | Not applied: a signing-format change for 2 host crates |
| 4 | `tokio` `signal` dropped from `mvm-hostd` | 0. No `mvm-hostd` source names `tokio::signal`, but its `process` feature already depends on `signal-hook-registry`, so the package stays | None | One word | Not applied: removes no package |
| 5 | `serde_json` `preserve_order` | Not removable: enabled by the `tree-sitter` build script, and `indexmap` stays through `plist` and `toml_edit` | n/a | n/a | Retained |
| 6 | `tempfile` out of the guest agent and host-services closures | Would remove `tempfile` and its otherwise unused `fastrand`/`getrandom` 0.4 edges from `mvm-agentd` and `mvm-host-services`, but `mvm-core::canonical_linux` (production, host-side) uses it and `protocol::vm_backend` and `plan::bundle` name that module ungated | Medium: gating a module reached from two ungated ones | A `host-state` gate plus the two callers | Not applied: not measured, the gate is a separate change |

The 16 direct dependencies the closure map lists under "none" are not unused. Each
is outside the six default closures for a stated reason, and `cargo machete` finds
none of them unused:

| Reason | Dependencies |
|---|---|
| Off-by-default feature | `aya` (`mvm-hostd`), `hickory-resolver` (`mvm-hostd`), `object_store` (`mvm-runtime`, `template-registry-s3`), `schemars` (six crates), `tokio-vsock` (`mvm-agentd`), `tss-esapi` (`mvm-core`, `attestation-tpm2`), `wasmtime` and `wasmtime-wasi` (`mvm-runtime`, `wasm-backend`), `notify` and `notify-debouncer-mini` (`mvm-cli`, `dev-watch`) |
| Linux target only, present in the Linux `mvmctl` closure | `landlock`, `hickory-proto` (`mvm-hostd`) |
| Tooling, not shipped | `clap_mangen`, `nextest-metadata`, `syn` (`xtask`) |
| Separately installed client | `libloading` (`runmvm-client`, which `mvmctl` does not link) |

No removal follows from them. The "CLDSA" letters the map gives `plist`,
`security-framework` and `core-foundation` for the guest artifacts come from the
`aarch64-apple-darwin` tree, which is not a guest target: on the musl guest targets
all three are absent, because `mvm-core` declares them under
`cfg(target_os = "macos")`.

### Duplicate version pairs in the `mvmctl` closure

Commands: `cargo tree --offline -p mvmctl --target aarch64-apple-darwin -e normal,build -d --prefix depth`
for the names, then `cargo tree ... -i <name>@<version> --depth 1` for the parents of
the older version. `hashbrown`, `memchr`, `serde`, `serde_core`, `serde_json` and
`toml_edit` also print under `-d`; they differ in features, not version, so they are not pairs.

| Name | Older version, pinned by | Newer version, used by | Compatible bump? |
|---|---|---|---|
| `bitflags` | 1.3.2: `vmm-sys-util` 0.15.0, from `virtio-queue` 0.18.0 (`mvm-vmm`) | 2.13.0: everything else | Not offline-verifiable; needs a rust-vmm release of `vmm-sys-util` on `bitflags` 2 |
| `digest`, `block-buffer`, `crypto-common`, `cpufeatures` | 0.10.7, 0.10.4, 0.1.7, 0.2.17: `sha1` 0.10.6 (workspace pin `=0.10.6`, used by `mvm-build`, `mvm-macho-sign`, `gix`, `x509-cert`), `sha1-checked` (`gix`), `sha2` 0.10.9 and `sigstore-crypto` | 0.11.3, 0.12.1, 0.2.2, 0.3.0: `sha2` 0.11, `hmac` 0.13, `curve25519-dalek` 5, `ed25519-dalek` 3 | No. Dropping the generation needs `gix`, `x509-cert` and `sigstore-crypto` to move together; the workspace's own crates are already on the new one |
| `sha2` | 0.10.9: `sigstore-crypto` only | 0.11.0: 14 workspace crates | No (signature-verification dependency) |
| `signature` | 2.2.0: `sigstore-crypto`, `x509-cert` 0.2.5 | 3.0.0: `ed25519` 3, `ed25519-dalek` 3 | No |
| `const-oid` | 0.9.6: `der` 0.7.10, `x509-cert`, `cms`, `sigstore-*` | 0.10.2: `digest` 0.11 | No (same RustCrypto formats generation) |
| `rand`, `rand_core`, `getrandom` | `rand` 0.9.4 and `rand_core` 0.9.5: `sigstore-tsa`; `rand_core` 0.6.4: `signature` 2.2.0; `getrandom` 0.2.17: `ring` 0.17.14; 0.3.4: `rand_core` 0.9.5 | `rand` 0.10.2, `rand_core` 0.10.1, `getrandom` 0.4.1: workspace, `tempfile`, `uuid`, `gix-utils` | No; see the #4561 decision |
| `ryu-js` | 0.2.2: `serde_jcs` 0.1.0 (direct: `mvm-build`, `mvm-client`, `mvm-core`, `mvm-hostd`) | 1.0.2: `serde_json_canonicalizer` 0.3.2 (`sigstore-verify`) | Only by swapping the canonicalizer; ranked 3 above |
| `untrusted` | 0.7.1: `aws-lc-rs` 1.18.1 | 0.9.0: `ring` 0.17.14, `rustls-webpki` | No (native crypto crates) |

Only two pins are first-party choices: `serde_jcs` (`ryu-js`) and the `sha1 =0.10.6`
workspace pin, and the latter shares its generation with `gix` and `x509-cert`, so
moving it alone removes nothing. The rest are held by `sigstore-*`, `x509-cert`,
`gix`, `ring`/`aws-lc-rs` or `vmm-sys-util`.

## Dependency evidence matrix (#4839 section 3)

Measured at `80a11312e3` (origin/main, 2026-11-01), `--offline`, on a host with a load average of about 58 (`uptime`),
which is why nothing below is a timing. Section 3 asks for the candidates to be ranked on
supply-chain exposure, trust boundary, API usage, maintenance, advisory and licence
evidence, closure, build cost and binary contribution. The ranking above covers closure,
risk and effort; this section supplies the rest, for the six ranked candidates and for
all 90 direct dependencies (definition in the closure map).

### What each column is, and how it was produced

| Column | Source | Limits |
|---|---|---|
| Exposure, trust boundary | Read from each crate's role and the closure map's artifact letters; groups A to F below | A classification by role, not an audit. `cargo geiger` is not installed, so unsafe-block counts were not measured |
| API usage | `rg -l '\bname(::|\s*;)|use name\b|extern crate name' crates src xtask tests` over `*.rs`, excluding `third_party/` and `target/`: files / distinct top-level directories | Counts files that mention the crate, tests and benches included, not call expressions. A re-export or a macro-only use can be undercounted |
| Latest release, releases in 12 months | `https://crates.io/api/v1/crates/<name>` (public, no credentials), `max_stable_version`, the newest `created_at` over all versions, and the number with `created_at >= 2025-10-31` | Publish cadence only. It says nothing about whether the maintainer answers security reports |
| Advisories | `cargo audit --no-fetch --db ~/.cargo/advisory-dbs/advisory-db-3157b0e258782691` (cargo-audit 0.22.2; RustSec database commit `2295466c`, 2026-10-30, 1,395 advisories, 727 lock entries) and `cargo deny --offline check advisories` (cargo-deny 0.19.4, `deny.toml` `db-path` database commit `a78282a1`, 2026-10-26) | Both scan `Cargo.lock`, so the 10 off-by-default dependencies that are not in the lock (`aya`, `clap_mangen`, `hickory-resolver`, `notify`, `notify-debouncer-mini`, `object_store`, `schemars`, `tss-esapi`, `wasmtime`, `wasmtime-wasi`) are unscanned. The two databases are four days apart |
| Licence | `cargo deny --offline check licenses` and the `license` field of `cargo metadata --offline` | SPDX expression as published, not a legal review |
| Units | Cargo's unit graph for the `mvmctl` release command in the section below (`--profile release-min --target aarch64-apple-darwin`): 497 units at this commit (498 at `4270e14d`; the difference is `tracing-log`, ranked 1). `own` is units of that package; `excl` is units that disappear from the graph when every unit of the package is removed, so it counts the dependency's private subtree | One host target and one feature set. Guests and `mvm-hostd` have their own graphs. `own` and `excl` are unit counts, not seconds |
| Binary contribution | `cargo bloat --crates -n 400` on an unstripped `release-min` build of `mvmctl` (`CARGO_PROFILE_RELEASE_MIN_STRIP=none`, otherwise the release command in "Release-build timings" below, `x86_64-unknown-linux-gnu`, commit `56b56666f2`): the crate's `.text` bytes. The stripped binary is 33,574,640 bytes and the unstripped one 44,107,304, with a 15.9 MiB `.text` | `cargo-bloat` attributes a symbol by name, so generic code a dependency instantiates for first-party types is charged to the first-party crate: a dependency's number is a lower bound. Measured on Linux gnu, not on the macOS target the earlier whole-binary baseline used |
| Build cost in seconds | Sum of the `duration` of every unit of the package (library, build script compile and run) in the `cargo build --timings` report of the quiet-host `mvmctl` cold build (run `r3`, load 0.33 at start, 513 s wall) | Unit seconds, not wall seconds: units overlap on 12 cores, so the sum exceeds the wall time. The three repeats of the same build agree to about 10 percent |

### Advisory and licence results (exact)

- `cargo deny --offline check advisories` printed `advisories ok`. `cargo deny --offline check licenses` printed
  `licenses ok` with one warning, `Unicode-DFS-2016` allowed but unmatched (an unused allowance in `deny.toml`).
  `cargo deny --offline check bans sources` printed `bans ok, sources ok`.
- `cargo audit` (newer database) reported no vulnerability and one allowed warning:
  `proc-macro-error2` 2.0.1, RUSTSEC-2026-0173, unmaintained (2026-06-07). It is a `Cargo.lock` entry reached only
  through `defmt-macros` (optional `defmt` feature of `jiff`); `cargo tree --offline -i proc-macro-error2 --target all -e all`
  prints nothing, so no build in any closure compiles it. `deny` did not flag it; why was not investigated (the entry is in no resolved graph). It is the one unresolved evidence item: the lock entry is
  inert but not removed.
- Last green CI run of the gating jobs (`deny`, `audit`) was not looked up; the results above are local runs.

### Groups

| Group | Members | Exposure | Trust boundary | Units when the whole group is removed (of 497) | Closure artifacts |
|---|---:|---|---|---:|---|
| A: Signing, verification, crypto | 17 | Parses signatures, certificates and trust roots; holds key material; sigstore-verify, rcgen and keyring touch certificates and the OS keychain. No network in the verify path (Rekor and TSA clients are off for `mvm`, 2026-10-24 decision). Native code: blake3. | Signing and verification path: the host key, plan, audit chain, bundle and release-artifact checks (claims 8, 9, 20), plus guest-side envelope crypto | 95 | ACDGLS |
| B: Network, TLS, async runtime | 17 | Opens sockets or parses wire input (httparse, http, url, hickory-proto). rustls pulls ring and aws-lc-sys (native). tokio and mio carry unsafe OS polling. | Host-only; the guest closures carry only socket2, bytes, ipnet and tokio-free subsets. Egress policy is enforced by the host endpoint (claim 10) | 74 | ACDGLS |
| C: Parsers and formatters for external input | 26 | Parse untrusted bytes: tar, flate2, lzma-rs and ext4-view (image and layer content), gix (repository content), toml/serde_json/plist (config and wire), tree-sitter (source, native C grammars), wasmtime (guest code, off by default). | Host-side for archives, images, source; serde, serde_json, chrono, uuid, base64, hex are in every closure including the guests (wire and plan DTOs) | 156 | ACDGLS |
| D: OS, FFI and unsafe-heavy | 17 | Direct syscalls and FFI: libc, rustix, nix, objc2-foundation, core-foundation, security-framework, landlock, seccompiler, xattr, libloading, aya (eBPF), tss-esapi (TPM, native). Mostly unsafe by construction. | Host and guest. nix and seccompiler are guest-only (`mvm-builder-guest`); landlock and seccompiler are confinement controls, so a defect weakens a claim-1 mechanism | 27 | ACDGLS |
| E: VMM device model | 3 | Parse guest-controlled virtqueue and vsock descriptors from guest memory (the untrusted side of the device boundary); vm-memory is unsafe mmap access. | Host-only; the guest-to-host device boundary (`mvm-vmm`) | 6 | CDL |
| F: Error handling, logging, CLI, tooling | 10 | No network or untrusted parsing. proc-macro and build-time code (async-trait, thiserror, clap derive, syn). tracing-subscriber formats log output only. | Host and guest (logging and errors); clap/clap_mangen/syn/nextest-metadata/schemars are CLI or tooling | 25 | ACDGLS |

Units removed counts packages in the `mvmctl` graph that vanish with the whole group, so a group
that other groups depend on (tokio under rustls users, `serde` under everything) is
understated or overlaps another. Binary contribution per group is not tabulated; the per-crate numbers are in "Where the binary and the build seconds go" below.

### Ranked candidates against the same columns

| Rank | Candidate | Exposure and boundary | API usage (files / dirs) | Maintenance | Advisory, licence | Closure delta | Units own / excl | Binary `.text` / build s |
|---|---|---|---|---|---|---|---|---|
| 1 | `tracing-subscriber` | Formats logs only; host and `mvm-hostd`, not in guest closures; `tracing-log` forwards third-party `log` records, no parsing of untrusted input | 20 / 5 | 0.3.23, 2026-03-13, 3 releases in 12 months | No advisory in either run; MIT | -1 (applied) | 1 / 7 | 49.1 KiB / 1.4 s |
| 2 | `chrono` | Parses and formats timestamps, including audit and plan validity windows (claims 8, 9); all six closures | 192 / 11 | 0.4.45, 2026-06-04, 3 | No advisory; MIT/Apache-2.0 | 0 | 1 / 2 | 40.3 KiB / 1.4 s |
| 3 | `serde_jcs` | Produces the canonical bytes that are signed (plans, audit entries, bundles); signing path; all six closures | 15 / 4 | Locked 0.1.0; crates.io latest 0.2.0 on 2026-03-25, 1 release in 12 months | No advisory; MIT/Apache-2.0 | -2 host, 0 guest | 1 / 2 | 1.5 KiB + 1.4 KiB (`ryu_js`) / 0.1 s + 0.3 s |
| 4 | `tokio` `signal` | Async runtime, signal handling; host only | 222 / 13 | 1.54.1, 2026-10-21, 24 (locked 1.53.3) | No advisory; MIT | 0 | 1 / 3 | 51.5 KiB (the whole crate) / 4.2 s |
| 5 | `serde_json` `preserve_order` | Parses every wire and config document, untrusted input in the guest agent and host; all six closures | 940 / 25 | 1.0.154, 2026-10-11, 9 (locked 1.0.151) | No advisory; MIT/Apache-2.0 | n/a, retained | 6 / 13 | 86.3 KiB / 1.8 s |
| 6 | `tempfile` | Creates files under `/tmp`, unsafe-free API over `rustix`; host and guest | 942 / 22 | 3.27.0, 2026-03-11, 4 | No advisory; MIT/Apache-2.0 | Not measured | 1 / 1 | 4.9 KiB / 0.3 s |

The evidence changes nothing in the ranking: no candidate has an advisory, a licence concern or a stale
maintainer, so the order stays decided by closure delta and risk. Two observations the earlier
columns could not show. `serde_jcs` is the only ranked candidate with a signing-path role and a
newer release (0.2.0) than the one locked, which supports leaving it alone until a
differential test exists rather than replacing it. `tempfile` and `serde_json` are used in
more than 900 files, so a removal there is a workspace-wide change whatever the closure says.

### All 90 direct dependencies

Group letters are those above. Column "Latest, 12 mo" is the newest crates.io release, its date, and the
number of releases since 2025-10-31. "Files / dirs" is the API-usage count. "Units" is own/excl.
Advisory result for every row in the lock: none in either database run; the 10 rows marked `not in Cargo.lock` were not scanned.

| Dependency | Grp | Closure of | Locked | Licence | Latest, 12 mo | Files / dirs | Units |
|---|---|---|---|---|---|---|---|
| `aes-gcm` | A | CLDSAG | 0.11.1 | Apache/MIT | 0.11.1 on 2026-08-21, 5 | 2 / 1 | 1/10 |
| `aho-corasick` | C | CLD | 1.1.4 | Unlicense/MIT | 1.1.5 on 2026-08-03, 1 | 2 / 1 | 1/1 |
| `anyhow` | F | CLDSAG | 1.0.103 | MIT/Apache | 1.0.104 on 2026-07-18, 4 | 910 / 17 | 3/3 |
| `async-trait` | F | CLD | 0.1.89 | MIT/Apache | 0.1.92 on 2026-08-08, 3 | 52 / 6 | 1/1 |
| `aya` | D | none | - | not in Cargo.lock | 0.16.0 on 2026-10-28, 4 | 1 / 1 | not in graph |
| `base64` | C | CLDSAG | 0.22.1 | MIT/Apache | 0.23.1 on 2026-08-04, 2 | 91 / 13 | 1/1 |
| `blake3` | A | CLD | 1.8.5 | CC0-1.0/Apache/Apache+LLVM | 1.8.7 on 2026-08-20, 5 | 4 / 4 | 3/6 |
| `bs58` | C | CLD | 0.5.1 | MIT/Apache | 0.5.1 on 2024-03-19, 0 | 1 / 1 | 1/1 |
| `bytes` | B | CLDSAG | 1.12.0 | MIT | 1.12.1 on 2026-07-08, 4 | 109 / 19 | 1/1 |
| `chrono` | C | CLDSAG | 0.4.45 | MIT/Apache | 0.4.45 on 2026-06-04, 3 | 192 / 11 | 1/2 |
| `clap` | F | C | 4.6.1 | MIT/Apache | 4.6.7 on 2026-09-14, 18 | 153 / 5 | 1/6 |
| `clap_mangen` | F | none | - | not in Cargo.lock | 0.3.3 on 2026-08-12, 6 | 1 / 1 | not in graph |
| `core-foundation` | D | CLDSA | 0.10.1 | MIT/Apache | 0.10.1 on 2025-05-26, 0 | 4 / 3 | 2/2 |
| `ed25519-dalek` | A | CLDSAG | 3.0.0 | BSD-3-Clause | 3.0.0 on 2026-07-06, 9 | 252 / 14 | 1/3 |
| `ext4-view` | C | CLD | 0.9.3 | MIT/Apache | 1.0.0 on 2026-09-14, 2 | 15 / 5 | 1/1 |
| `flate2` | C | CLD | 1.1.9 | MIT/Apache | 1.1.10 on 2026-08-28, 5 | 27 / 10 | 1/4 |
| `gix` | C | CLD | 0.87.1 | MIT/Apache | 0.90.0 on 2026-10-22, 17 | 3 / 1 | 1/66 |
| `globset` | C | CL | 0.4.18 | Unlicense/MIT | 0.4.21 on 2026-10-27, 3 | 2 / 2 | 1/1 |
| `hex` | C | CLDSAG | 0.4.3 | MIT/Apache | 0.4.3 on 2021-03-03, 0 | 203 / 16 | 2/2 |
| `hickory-proto` | B | none | 0.26.1 | MIT/Apache | 0.26.3 on 2026-09-10, 8 | 2 / 2 | 1/2 |
| `hickory-resolver` | B | none | - | not in Cargo.lock | 0.26.3 on 2026-09-10, 8 | 1 / 1 | 1/27 |
| `hmac` | A | CLDSAG | 0.13.0 | MIT/Apache | 0.13.0 on 2026-03-29, 5 | 6 / 3 | 1/1 |
| `http` | B | CLD | 1.4.2 | MIT/Apache | 1.5.0 on 2026-07-29, 4 | 9 / 2 | 1/1 |
| `httparse` | B | CLD | 1.10.1 | MIT/Apache | 1.10.1 on 2025-03-03, 0 | 2 / 2 | 3/3 |
| `ipnet` | B | CLDSAG | 2.12.0 | MIT/Apache | 2.12.2 on 2026-09-06, 3 | 9 / 4 | 1/1 |
| `keyring` | A | CLD | 3.6.3 | MIT/Apache | 4.2.0 on 2026-08-29, 17 | 3 / 2 | 1/1 |
| `landlock` | D | none | 0.4.5 | MIT/Apache | 0.4.7 on 2026-07-27, 4 | 3 / 1 | not in graph |
| `leakguard` | A | CLD | 0.8.0 | MIT/Apache | 1.0.0 on 2026-10-06, 15 | 1 / 1 | 1/1 |
| `libc` | D | CLDSAG | 0.2.186 | MIT/Apache | 0.2.191 on 2026-10-16, 18 | 218 / 21 | 5/5 |
| `libloading` | D | none | 0.8.9 | ISC | 0.9.0 on 2025-11-05, 1 | 2 / 1 | not in graph |
| `lzma-rs` | C | CLD | 0.3.0 | MIT | 0.3.0 on 2023-01-04, 0 | 1 / 1 | 1/1 |
| `mio` | B | CLD | 1.2.1 | MIT | 1.2.4 on 2026-10-03, 6 | 4 / 2 | 1/1 |
| `nextest-metadata` | F | none | 0.14.1 | MIT/Apache | 0.15.0 on 2026-08-04, 7 | 1 / 1 | not in graph |
| `nix` | D | G | 0.29.0 | MIT | 0.31.3 on 2026-05-11, 4 | 21 / 9 | not in graph |
| `notify` | D | none | - | not in Cargo.lock | 8.2.1 on 2026-10-27, 8 | 2 / 1 | 1/2 |
| `notify-debouncer-mini` | D | none | - | not in Cargo.lock | 0.7.0 on 2025-08-03, 0 | 2 / 1 | 1/1 |
| `objc2-foundation` | D | C | 0.3.2 | MIT | 0.3.2 on 2025-10-04, 0 | 1 / 1 | 1/7 |
| `object_store` | B | none | - | not in Cargo.lock | 0.14.2 on 2026-09-15, 7 | 1 / 1 | not in graph |
| `percent-encoding` | B | C | 2.3.2 | MIT/Apache | 2.3.2 on 2025-08-21, 0 | 1 / 1 | 1/1 |
| `plist` | C | CLDSA | 1.10.0 | MIT | 1.10.3 on 2026-10-21, 5 | 7 / 3 | 1/2 |
| `rand` | A | CLDSAG | 0.9.4/0.10.2 | MIT/Apache | 0.10.3 on 2026-09-20, 16 | 93 / 8 | 2/8 |
| `rcgen` | A | CLD | 0.14.7 | MIT/Apache | 0.14.10 on 2026-08-28, 5 | 2 / 2 | 1/2 |
| `regex` | C | CLD | 1.12.4 | MIT/Apache | 1.13.1 on 2026-07-15, 4 | 24 / 3 | 1/1 |
| `rustix` | D | CLDSAG | 1.1.4 | Apache+LLVM/Apache/MIT | 1.1.6 on 2026-10-27, 4 | 21 / 4 | 3/3 |
| `rustls` | B | CLD | 0.23.46 | Apache/ISC/MIT | 0.23.46 on 2026-10-14, 15 | 17 / 4 | 3/3 |
| `rustls-pki-types` | B | CLD | 1.15.0 | MIT/Apache | 1.15.1 on 2026-07-23, 7 | 2 / 1 | 1/1 |
| `rustls-platform-verifier` | B | CLD | 0.7.0 | MIT/Apache | 0.7.1 on 2026-09-24, 2 | 1 / 1 | 1/1 |
| `schemars` | F | none | - | not in Cargo.lock | 1.2.3 on 2026-10-12, 6 | 87 / 6 | not in graph |
| `seccompiler` | D | G | 0.5.0 | Apache/BSD-3-Clause | 0.5.0 on 2025-03-07, 0 | 3 / 2 | not in graph |
| `secrecy` | A | CLDSAG | 0.10.3 | Apache/MIT | 0.10.3 on 2024-10-09, 0 | 41 / 8 | 1/1 |
| `security-framework` | D | CLDSA | 3.7.0 | MIT/Apache | 3.7.0 on 2026-02-20, 2 | 3 / 3 | 1/1 |
| `serde` | C | CLDSAG | 1.0.228 | MIT/Apache | 1.0.229 on 2026-07-18, 1 | 528 / 23 | 6/7 |
| `serde_jcs` | A | CLDSAG | 0.1.0 | MIT/Apache | 0.2.0 on 2026-03-25, 1 | 15 / 4 | 1/2 |
| `serde_json` | C | CLDSAG | 1.0.151 | MIT/Apache | 1.0.154 on 2026-10-11, 9 | 940 / 25 | 6/13 |
| `sha1` | A | CLDSA | 0.10.6 | MIT/Apache | 0.11.0 on 2026-07-10, 5 | 5 / 2 | 1/1 |
| `sha2` | A | CLDSAG | 0.10.9/0.11.0 | MIT/Apache | 0.11.1 on 2026-10-12, 5 | 193 / 16 | 3/11 |
| `sigstore-trust-root` | A | CL | 0.11.0 | Apache | 0.15.1 on 2026-10-23, 23 | 1 / 1 | 1/1 |
| `sigstore-types` | A | CL | 0.11.0 | Apache | 0.15.1 on 2026-10-23, 23 | 1 / 1 | 1/1 |
| `sigstore-verify` | A | CL | 0.11.0 | Apache | 0.15.1 on 2026-10-23, 22 | 1 / 1 | 1/17 |
| `socket2` | B | CLDSAG | 0.6.4 | MIT/Apache | 0.6.5 on 2026-07-13, 4 | 2 / 2 | 1/1 |
| `syn` | F | none | 2.0.118 | MIT/Apache | 3.0.9 on 2026-10-12, 21 | 3 / 1 | 1/1 |
| `sysinfo` | D | CLD | 0.30.13 | MIT | 0.40.1 on 2026-10-30, 14 | 3 / 1 | 1/1 |
| `tar` | C | CLDG | 0.4.46 | MIT/Apache | 0.4.46 on 2026-05-18, 2 | 48 / 12 | 1/1 |
| `tempfile` | D | CLDSAG | 3.27.0 | MIT/Apache | 3.27.0 on 2026-03-11, 4 | 942 / 22 | 1/1 |
| `thiserror` | F | CLDSAG | 2.0.18 | MIT/Apache | 2.0.21 on 2026-09-23, 4 | 284 / 15 | 3/4 |
| `tokio` | B | CLD | 1.53.3 | MIT | 1.54.1 on 2026-10-21, 24 | 222 / 13 | 1/3 |
| `tokio-rustls` | B | CLD | 0.26.4 | MIT/Apache | 0.26.6 on 2026-09-28, 2 | 3 / 1 | 1/1 |
| `tokio-vsock` | B | none | 0.7.2 | Apache | 0.7.2 on 2025-08-16, 0 | 1 / 1 | not in graph |
| `toml` | C | CLD | 0.8.23 | MIT/Apache | 1.1.8+spec-1.1.0 on 2026-10-09, 21 | 52 / 11 | 2/10 |
| `toml_edit` | C | C | 0.22.27 | MIT/Apache | 0.25.17+spec-1.1.0 on 2026-10-09, 23 | 1 / 1 | 2/6 |
| `tracing` | F | CLDSAG | 0.1.44 | MIT | 0.1.44 on 2025-12-18, 3 | 282 / 14 | 1/2 |
| `tracing-subscriber` | F | CLD | 0.3.23 | MIT | 0.3.23 on 2026-03-13, 3 | 20 / 5 | 1/7 |
| `tree-sitter` | C | CL | 0.26.10 | MIT | 0.27.1 on 2026-10-08, 13 | 6 / 2 | 3/11 |
| `tree-sitter-javascript` | C | CL | 0.25.0 | MIT | 0.25.0 on 2025-09-01, 0 | 2 / 1 | 3/3 |
| `tree-sitter-nix` | C | CL | 0.0.2 | MIT | 0.3.0 on 2025-07-18, 0 | 1 / 1 | 3/3 |
| `tree-sitter-python` | C | CL | 0.25.0 | MIT | 0.25.0 on 2025-09-11, 0 | 4 / 1 | 3/3 |
| `tree-sitter-typescript` | C | CL | 0.23.2 | MIT | 0.23.2 on 2024-11-11, 0 | 4 / 1 | 3/3 |
| `tss-esapi` | D | none | - | not in Cargo.lock | 7.7.0 on 2026-10-09, 4 | 1 / 1 | not in graph |
| `unicode-normalization` | C | CLD | 0.1.25 | MIT/Apache | 0.1.26 on 2026-10-16, 1 | 1 / 1 | 1/1 |
| `url` | B | CLD | 2.5.8 | MIT/Apache | 2.5.8 on 2026-01-05, 1 | 15 / 4 | 1/2 |
| `uuid` | C | CLDSAG | 1.21.0 | Apache/MIT | 1.29.0 on 2026-10-23, 18 | 35 / 8 | 1/2 |
| `virtio-queue` | E | CLD | 0.18.0 | Apache AND BSD-3-Clause | 0.18.0 on 2026-07-07, 2 | 5 / 1 | 1/3 |
| `virtio-vsock` | E | CLD | 0.12.0 | Apache/BSD-3-Clause | 0.12.0 on 2026-07-09, 2 | 1 / 1 | 1/1 |
| `vm-memory` | E | CLD | 0.18.0 | Apache/BSD-3-Clause | 0.18.0 on 2025-12-11, 2 | 1 / 1 | 1/1 |
| `wasmtime` | C | none | - | not in Cargo.lock | 50.0.1 on 2026-10-29, 84 | 1 / 1 | not in graph |
| `wasmtime-wasi` | C | none | - | not in Cargo.lock | 50.0.1 on 2026-10-29, 84 | 1 / 1 | not in graph |
| `which` | D | CLD | 7.0.3 | MIT | 8.0.6 on 2026-08-26, 6 | 23 / 5 | 1/2 |
| `x25519-dalek` | A | CLDSAG | 3.0.0 | BSD-3-Clause | 3.0.0 on 2026-07-06, 8 | 2 / 2 | 1/1 |
| `xattr` | D | CLD | 1.6.1 | MIT/Apache | 1.7.0 on 2026-10-28, 1 | 7 / 2 | 1/1 |
| `zeroize` | A | CLDSAG | 1.9.0 | Apache/MIT | 1.9.1 on 2026-10-06, 2 | 49 / 6 | 1/2 |

### Does this meet the section 3 box?

Met: exposure, trust boundary, API usage, maintenance (publish cadence), advisory, licence, closure delta,
build cost (unit counts and, for the six ranked candidates, measured unit seconds) and binary contribution (`.text`
bytes from `cargo bloat --crates`), each with its source and limits. The measurements changed no order: the
largest of the six, `serde_json` at 86 KiB and `tokio` at 52 KiB, are the two that cannot be removed, and the
only applied candidate (`tracing-subscriber` without `tracing-log`) was a one-line feature change. Not done:
unsafe-block counts (`cargo geiger` is not installed or run).

## Release-build compilation count (#4839 section 4)

Measured at `4270e14d` on `aarch64-apple-darwin`, Rust 1.97.1, `--offline
--locked`. Counts come from Cargo's unit graph, which is what a build would
compile, so they do not depend on machine load:

```sh
RUSTC_BOOTSTRAP=1 cargo build --offline --locked --unit-graph -Z unstable-options <args> > graph.json
```

with `<args>` the arguments of each `cargo` invocation in `release.yml` for
`aarch64-apple-darwin` (the three guest rows are the nested `cargo zigbuild`
runs in `crates/mvm-cli/build.rs`, which share one nested target directory):

| Graph | Arguments | Units | Unique packages |
|---|---|---|---|
| `mvmctl` | `--profile release-min --target aarch64-apple-darwin --features host,user,release-artifact-bootstrap,release-channel,embed-host-bins` | 498 | 377 |
| daemons | `--release --target aarch64-apple-darwin -p mvm-hostd -p mvm-gpu` | 344 | 283 |
| `mvm-hostlib` | `--release --target aarch64-apple-darwin -p mvm-hostlib --features mvm-client/release-channel` | 424 | 337 |
| guest `mvm-host-vm-init` | `--release --target aarch64-unknown-linux-musl -p mvm-builder-guest --bin mvm-host-vm-init` | 118 | 87 |
| guest `mvm-builderd` | same, `--bin mvm-builderd` | 118 | 87 |
| guest `mvm-setpriv` | `-p mvm-setpriv --bin mvm-setpriv` | 5 | 2 |

What the "~1,017 entries" are: units, not packages. Summing every graph gives
1,507. Cargo shares a unit between invocations that hash identically, so the
distinct count is 942 on the host side (1,266 listed) plus 123 on the guest
side (241 listed), 1,065 together, over 384 unique packages (82 appear on both
sides because the musl and Darwin targets are separate builds). The 1,017
figure was not reproduced exactly; it falls inside the 942 to 1,065 range, and
the earlier note's 545 + 374 crates counted something other than units.

Where the repeated work is:

- `mvm-hostd` and `mvm-hostlib` share 324 identical units, so they are built
  once. Ten packages differ in resolved features (`mvm-client/release-channel`
  pulls in more of `mvm-core`, `regex` and `jiff`).
- `mvmctl` (`release-min`: opt-level `z`, `panic = "abort"`, fat LTO,
  one codegen unit) and the two `--release` builds (opt-level 3, unwind, thin
  LTO) share only 3 and 6 units (with the daemons and `mvm-hostlib`), so the target-side closure compiles twice. That is
  the documented panic-strategy split in `release.yml`, not an accident.
- Build scripts and proc-macros (host platform) are 110 distinct units, but 185
  as hashed: 75 are compiled again only because they inherit `lto` from the
  parent profile (`true` under `release-min`, `"thin"` under `release`).
  Cargo rejects the obvious fix, `lto = false` under
  `[profile.release.build-override]` (`lto` may not be specified in a
  `build-override` profile), and aligning the two parent profiles' `lto` would
  change the shipped binary size. No cheap fix exists, so none is made.
- The nested guest builds do not repeat each other: three invocations list 241
  units, 123 distinct.

No-change rebuilds: `cargo build --release -v` prints `Fresh <pkg>` for each
unit it reuses and `Dirty`/`Compiling` for each it rebuilds; on
`-p mvm-setpriv` the second run printed only `Fresh` lines (2 units). The
whole-tree no-change run, cold wall-clock times and final binary sizes were not
taken: the host's load average was about 390 on 16 cores, which makes timings
meaningless, and a full embedded cross build was not run. The embedded guest
payload is restored from the content store at `~/.cache/mvm/embed` when its
key matches, so a warm local build does not show the nested compile.

## Release-build timings and diagnosis (#4839 section 4)

Everything here was measured on one Linux host at `56b56666f2` (origin/main, 2026-11-02). The macOS
`aarch64-apple-darwin` release lane was **not** timed: the Mac available for this work ran at a load
average near 200 and has no quiet period to measure in. The unit counts above are the only
macOS evidence.

### Host and method

| | |
|---|---|
| Host | Hetzner `mvm-kvm`, x86_64, 12 cores, 62 GiB RAM, Linux 6.1.0-53, rotational disk (`ROTA=1`) |
| Sharing | The host also runs a self-hosted CI runner (`/opt/actions-runner`). Nothing here was taken on an exclusive host, so the load average at the start of every command is recorded and a run that overlapped CI work says so |
| Toolchain | rustc 1.97.1 (`8bab26f4f`), `cargo-zigbuild` 0.23.0, zig 0.13.0 (the pinned versions `build.rs` prints), `OPENSSL_STATIC=1 OPENSSL_VENDORED=1` as in `release.yml` |
| Directories | A fresh clone, a fresh `CARGO_TARGET_DIR` per run, a fresh embed content store per run (`MVM_EMBED_CACHE_DIR`), and a `CARGO_HOME` whose registry was already fetched (`cargo fetch` took 0.4 to 4.7 s). Every directory was under `/tmp/ari4839` and was removed afterwards |
| Real workflow | Runs `r5` and `r6` execute the Linux musl steps of `release.yml` with its arguments unchanged: `cargo zigbuild --profile release-min --target x86_64-unknown-linux-musl --features host,user,release-artifact-bootstrap,release-channel,embed-host-bins`, then the `--release` daemons build with the six `--bin` names, then `cargo zigbuild --release --target x86_64-unknown-linux-gnu -p mvm-hostlib --features mvm-client/release-channel`, each with `--timings` added |
| Plain cargo | Runs `r1` to `r4` use `cargo build` on `x86_64-unknown-linux-gnu` with the same `mvmctl` features minus the explicit `embed-host-bins` (a release-profile build embeds anyway: its build script cross-built the five guest binaries with `cargo zigbuild` for musl) |

### Clean builds, no-change rebuilds, one-file rebuild

Seconds of wall time for the command. "Load" is `/proc/loadavg` 1-minute value when the command started.

Real workflow, musl, zigbuild (`r5`, `r6`):

| Step | `r5` | `r6` | Load at start (`r5` / `r6`) |
|---|---:|---:|---|
| `mvmctl` `release-min`, clean target, empty store | 541.3 | 499.6 | 1.11 / 6.68 (tail of `r5`) |
| daemons `--release`, six bins | 348.4 | 334.7 | 1.14 / 1.07 |
| `mvm-hostlib` `--release`, gnu | 588.9 | 457.1 | 4.05 / 2.17 (`r5` saw a CI test job start, load 19) |
| all three again, nothing changed | 64.3 | 1.6 | 18.98 / 2.00 |
| `touch crates/mvm-cli/src/lib.rs`, `mvmctl` again | 219.6 | 159.9 | 17.95 / 1.92 |
| Sum of the three clean steps | 1,478.6 | 1,291.4 | |

`r6` is the better estimate of a quiet host (21.5 minutes for the three clean steps); `r5` is labelled by its load.
The `r5` no-change run is an outlier: it relinked `mvmctl` (44 s) and the daemons (18 s) while `r6`, and the four
plain-cargo no-change runs (0.7 to 3.5 s), did not. `cargo-zigbuild`, zig and the toolchain on the host had not been
modified (mtimes in September and October), touching the embed store root does not dirty the build, and no `-v` log was
taken, so **why `r5` rebuilt is not established**.

Plain cargo, gnu (`r1` to `r4`; `mvmctl` is `release-min`, the others `--release`):

| Run | Store | `mvmctl` clean | `mvmctl` no-change | daemons, all bins of `mvm-hostd` | `mvm-hostlib` | all no-change | one-file `mvmctl` |
|---|---|---:|---:|---:|---:|---:|---:|
| `r1` | empty | 582.0 (load 4.2, CI test job running) | 2.9 | 467.9 | 510.6 | 3.5 | 175.0 |
| `r2` | empty | not a clean build: the target directory held units of a build I had killed, so the 423.3 s is a partial build and is **discarded** | 0.7 | 458.8 | 473.2 | 1.1 | 159.4 |
| `r3` | empty | 512.9 (load 0.33) | | | | | |
| `r4` | `r3`'s store | 372.2 (load 1.09) | | | | | |

The daemons rows of `r1` and `r2` name `-p mvm-hostd -p mvm-gpu` without `--bin`, so they also built
`mvm-extension-provider` (one 188.7 s unit, a 23 MB binary) and two other bins that the workflow does not build.
The workflow's six-`--bin` form took 335 to 348 s, which is the number to use. (The two runs are not a clean A/B: they also differ in target and linker.)

### Sizes and reproducibility

All sizes are bytes of the unpacked, uncompressed ELF; no archive or compression was applied or measured.
`release-min` is `opt-level = "z"`, `panic = "abort"`, fat LTO, one codegen unit and `strip = true`; `release` is
`opt-level = 3`, thin LTO, 16 codegen units and `strip = true`.

| Artifact | Profile, target | Bytes |
|---|---|---:|
| `mvmctl` | `release-min`, `x86_64-unknown-linux-musl`, static, stripped | 32,549,880 |
| `mvmctl` | `release-min`, `x86_64-unknown-linux-gnu`, dynamic, stripped | 33,574,640 |
| `mvmctl` unstripped, for `cargo bloat` | `release-min`, gnu, `strip = none` | 44,107,304 (`.text` 15.9 MiB) |
| `libmvm_hostlib.so` | `release`, gnu | 38,185,208 |
| `mvm-network-endpoint`, `mvm-host-agent`, `mvm-signer-helper` | `release`, musl | 10,327,560 / 5,701,216 / 3,777,616 |
| `mvm-broker`, `mvm-audit-signer`, `mvm-gpu-endpoint` | `release`, musl | 3,376,264 / 2,881,984 / 993,008 |
| Embedded guest payload (`mvm-egress-client`, `mvm-host-vm-init`, `stage0-init`, `mvm-builderd`, `mvm-setpriv`) | musl, static, cross-built by `build.rs` | 3,012,016 / 942,232 / 841,896 / 783,656 / 415,976 (5.99 MB together) |

Reproducibility: `r5` and `r6` produced byte-identical `mvmctl` (`925cd767…c796`), `mvm-host-agent`
(`ed8af074…956b`) and `libmvm_hostlib.so` (`690d42d7…f409`); the gnu `mvmctl` was identical across `r1` to `r4`
(`7f3389a6…4ac5`) and the gnu `libmvm_hostlib.so` across `r1` and `r2` (`47142dfb…b388`). The guest-runtime archive
(`mvm-guest-bins`) is not part of these steps and was not built.

### Where the binary and the build seconds go

`cargo bloat --crates` on the unstripped `release-min` gnu build (`.text` 15.9 MiB; first-party `mvm_*` crates are
about 70 percent of it):

| Crate | `.text` | Crate | `.text` |
|---|---:|---|---:|
| `mvm_cli` | 3.3 MiB | `rustls` | 226.6 KiB |
| `mvm_core` | 2.2 MiB | `mvm_agentd` | 222.4 KiB |
| `mvm_client` | 1.2 MiB | `ring` | 185.7 KiB |
| `mvm_build` | 946.9 KiB | `sigstore_tsa` | 164.0 KiB |
| `std` | 925.3 KiB | `aho_corasick` | 129.4 KiB |
| `mvm_runtime` | 922.6 KiB | `mvm_http` | 126.3 KiB |
| `mvm_hostd` | 607.3 KiB | `clap_builder` | 111.6 KiB |
| `mvm_fs` | 410.4 KiB | `regex_syntax` | 103.6 KiB |
| `mvm_vmm` | 352.3 KiB | `toml_edit` | 87.4 KiB |
| `aws_lc_sys` | 350.8 KiB | `serde_json` | 86.3 KiB |
| `regex_automata` | 325.1 KiB | `gix` | 82.6 KiB |
| `mvm_compiler` | 297.3 KiB | `jiff` | 56.6 KiB |

By cost to build, the 495-unit `mvmctl` graph is 690 to 816 unit-seconds of which the `mvm-cli` build script (the
nested guest cross-build) is 151 to 179, `mvm-cli`'s own library 37, `mvmctl`'s final fat-LTO link and codegen
121 to 132, and `aws-lc-sys`'s C build 43 to 94. No third-party Rust crate other than those costs more than about
7 s to compile.

### Diagnosis

| Suspect | Finding |
|---|---|
| Cache or target-directory mismatch | None found in the workflow: one `CARGO_TARGET_DIR` serves the three builds and the repeated units are different profiles or targets, below. The one mismatch seen was mine: `-p mvm-hostd` without the workflow's `--bin` names builds three extra binaries |
| Changing environment inputs | None identified. `build.rs` declares `MVM_EMBED`, `MVM_EMBED_CARGO`, `MVM_EMBED_RUSTC`, `MVM_EMBED_ZIG`, `MVM_EMBED_NO_CACHE` and the source-commit variables as `rerun-if-env-changed`, and the no-change runs of `r1` to `r4` and `r6` did not rebuild. The `r5` no-change rebuild above is the one unexplained case |
| Over-broad build-script rerun | **Found, not fixed.** The `mvm-cli` build script emits `rerun-if-changed` on the directories `crates` and `src` (to stamp the source commit and dirty flag), so touching any file under them, including a test or a README, marks `mvm-cli` dirty. Measured in `r4`: creating `crates/mvm-core/ARI-TOUCH.txt` printed `Dirty mvm-cli v0.26.0: the file 'crates' has changed` and started recompiling `mvm-cli`. With a warm store the rerun itself costs 0.9 s, but `mvm-cli` (37 s) and the `mvmctl` link (about 120 s) follow. The directory watch is how the dirty flag stays honest, so narrowing it is a behaviour change, not a cleanup |
| Repeated hashing or generation | The payload cross-build is the one repeated generation. It takes 151 to 179 s with an empty store and 0.9 s with the store, for byte-identical output (below) |
| Redundant packaging or build invocations | 343 library packages are compiled in two or three of the three builds (622 to 657 unit-seconds in the extra copies, of 2,200 to 2,600 in total). They are different profiles (`release-min` against `release`: `panic = abort` against unwind, opt-level `z` against 3) or different targets (musl against gnu), so each copy is a different object, as the earlier section records. `aws-lc-sys` is built twice for the same reason |

### The accepted fix, shown in the same workflow

The embed content store at `~/.cache/mvm/embed` is the accepted fix for the repeated payload build. Same command,
same clean target directory, same host, only the store differs (`r3` against `r4`, `cargo build --profile release-min
--target x86_64-unknown-linux-gnu --features host,user,release-artifact-bootstrap,release-channel --timings`):

| | Empty store (`r3`) | Warm store (`r4`) |
|---|---:|---:|
| Wall seconds | 512.9 | 372.2 (27 percent less) |
| `mvm-cli` build script, seconds | 150.9 | 0.9 |
| Unit-seconds | 718 | 578 |
| `mvmctl` SHA-256 | `7f3389a6…4ac5` | `7f3389a6…4ac5` |

The zigbuild form of the same two states is `r5`/`r6`, whose stores were both empty (541.3 and 499.6 s); a warm-store
zigbuild run was not taken. The earlier dependency reductions (`tracing-log`, the Sigstore client stack, the S3
registry feature) remove between 1 and 17 packages each, which is below the 13 percent spread between `r1` (582.0 s, loaded) and
`r3` (512.9 s, quiet), so no time saving is claimed for them.

### Repeated work that remains necessary

- Any edit under `crates/mvm-cli` costs about 160 s (`r2` 159.4, `r6` 159.9, `r1` 175.0): one codegen unit and fat LTO make `mvmctl` link as a single piece.
- Any file change under `crates` or `src` reruns the `mvm-cli` build script (above).
- 343 packages build up to three times because `mvmctl` aborts on panic, the daemons and the SDK library must unwind, and the SDK library is a gnu `cdylib`; the earlier section records why each split stays.
- The first build after the store is lost spends 150 to 180 s cross-compiling five guest binaries.

## Unused-dependency and duplicate-version re-scan (#4839 section 3)

Measured at `2d226a3b91` (origin/main, 2026-11-01). This pass removes nothing; the
evidence is recorded so the next sweep does not repeat it.

- `cargo machete` (workspace root): findings only in vendored `third_party/` crates
  (`gix`: `async-std`; `gix-object`: `gix-hashtable`; `sigstore-tsa`: `cmpv2`,
  `rustls-webpki`, `x509-tsp`; `sigstore-rekor`: `hex`, `sigstore-crypto`, `url`;
  `am-fs-ext4`: `am-fs-core`). No first-party crate has a finding. These are the same
  feature-gated optional declarations as above, so they stay. `cargo-udeps` is not
  installed. `--with-metadata` cannot run here: it fails on the detached fixture and
  `web/*` manifests and rewrites their `Cargo.lock` files, so it was not used.
- Distinct versions of one name in `Cargo.lock`
  (`awk '/^name = /{n=$3} /^version = /{print n,$3}' Cargo.lock`): 34 names. Thirteen are the
  `mvmctl`-closure pairs already decided above. The rest are reached only through
  optional or dev dependencies, each held by a third party:
  `base64` 0.21 and `target-lexicon` 0.12 (`tss-esapi`), `core-foundation` 0.9
  (`system-configuration`, `hickory-resolver`), `thiserror` 1, `object` 0.36,
  `hashbrown` 0.15 and `foldhash` 0.1 (`aya`, `aya-obj`), `nom` 7 (`asn1-rs`,
  `x509-parser`), `windows-sys` 0.52 and `io-lifetimes` 2 (`cap-primitives`,
  `ring`), `itertools` 0.14 (`cucumber`, `wasmtime`), the `wasm*`/`wit-*`/`wast`
  generations (`wasmtime`), `defmt`, `embedded-io`, `windows-core`
  (`cargo tree --workspace --all-features --target all -e normal,build,dev -i <name>@<version> --depth 2`).
- The one first-party choice among them is `criterion` 0.5.1 in `mvm-fs` (dev-dependency,
  benches) which brings `itertools` 0.10.5. Tried `criterion = "0.8"` with
  `cargo update -p criterion`: `itertools` moves 0.10.5 to 0.13.0, still a distinct
  third version beside 0.14 and 0.15, so no duplicate is removed; it also drops
  `hermit-abi` and `is-terminal` but adds `alloca` and `page_size` and needs Rust 1.86.
  Not applied.

## Section 3 applied state (#4839 section 3)

Verified 2026-11-02 at `3d17ff9fdd` (origin/main), `--offline --locked`,
`aarch64-apple-darwin`, rustc 1.97.1. Every candidate the ranking above judged
actionable is already on main, so this pass changes no manifest or lockfile.

- Rank 1 (`tracing-subscriber` without `tracing-log`) is applied: the
  `[workspace.dependencies]` row carries `default-features = false` without
  `tracing-log`, and `tracing-log` is absent from `Cargo.lock`.
- Ranks 2–6 stand as recorded: not applied (`chrono` defaults, `tokio` `signal`,
  `tempfile` — the `host-state` gate is a separate change) or retained
  (`serde_jcs` until a differential test exists; `serde_json` `preserve_order`).
- Duplicates: nothing newly unifiable. `vmm-sys-util` on crates.io is still
  0.15.0 (2025-08-07, `bitflags` 1), so the `bitflags` pair's reopen condition
  is unmet. Since the pair table above was measured, main moved the `sigstore-*`
  crates to 0.15.1, which removed the `sha2`, `signature` and `rand`/`rand_core`
  0.9 pairs by itself. The pairs now in the `mvmctl` closure — `bitflags`,
  `block-buffer`, `const-oid`, `cpufeatures`, `crypto-common`, `der`, `digest`,
  `getrandom`, `pem-rfc7468`, `ryu-js`, `spki` — are the RustCrypto generation
  split (`sha1` `=0.10.6` with `gix` and `x509-cert` 0.2.5), `ring`/`aws-lc-rs`
  and `serde_jcs`'s `ryu-js`, all held by the retentions above.
- `cargo machete`: no first-party finding; vendored findings reduced to `gix`
  (`async-std`), `gix-object` (`gix-hashtable`), `am-fs-ext4` (`am-fs-core`),
  which stay for the reasons already recorded.
- The stale remote branches `chore/4839-unused-deps`, `chore/deps-sweep-4839`,
  `chore/dependency-reduction`, `chore/4670-unused-deps`, `dep-reduction-4839-a`
  and `dep-reduction-4839-b` were each diffed against this commit: every one is
  doc text already merged or code superseded by the merged #4663/#4839 changes
  (`mvm-hostd` has no `mvm-sdk` edge; `tests/security_lane_dependencies.rs`
  exists; the xtask budgets match). None holds an unapplied candidate.

Numbers at this commit, same commands as the ranking (`cargo tree --offline
--locked -p mvmctl --target aarch64-apple-darwin -e normal,build --prefix none`
piped through the same `sed | sort -u | wc -l`; `grep -c '^name = ' Cargo.lock`;
unit count from `cargo +nightly build --unit-graph -Z unstable-options --offline
--locked -p mvmctl --profile release-min --target aarch64-apple-darwin
--features host,user,release-artifact-bootstrap,release-channel`, units
unchanged with `embed-host-bins` added):

| Measure | Ranking baseline (`152ed1cebf`) | Now (`3d17ff9fdd`) |
|---|---:|---:|
| `mvmctl` closure, `aarch64-apple-darwin` | 350 (349 after rank 1) | 347 |
| `Cargo.lock` packages | 728 (727 after rank 1) | 735 |
| Distinct duplicate names in `Cargo.lock` | 34 | 34 |
| `mvmctl` `release-min` unit graph | 497 (at `80a11312e3`) | 487 |

The closure and unit counts fell and the lock grew for reasons outside this
section (the sigstore 0.15.1 move and other merged work); no delta here is
claimed as a reduction from this pass. No timing was taken.

## Dependency cuts that touch no trust boundary (#4839 section 3)

Measured 2026-11-24 from `0afb44f16d` (origin/main), `aarch64-apple-darwin` host,
rustc 1.100.0. Six candidates were judged; two were applied. No parser, signature
or cryptography crate was replaced. Counts are distinct `name version` entries:

```sh
cargo tree --offline --locked -p <pkg> [--target <triple>] -e normal,build --prefix none \
  | sed 's/ (\*)//;s/ (proc-macro)//;s/ (\/.*//' | sort -u | wc -l
grep -c '^\[\[package\]\]' Cargo.lock
```

The raw `sort -u | wc -l` line count AGENTS.md names is given in brackets for the
host target; repeat markers inflate it.

| Closure | Before | After the `mvm-gpu` move | After `which` |
|---|---:|---:|---:|
| `mvmctl`, host (`aarch64-apple-darwin`) | 346 [505] | 346 [505] | 343 [501] |
| `mvmctl`, `x86_64-unknown-linux-gnu` | 351 | 351 | 348 |
| `mvmctl` release features, macOS / x86_64 Linux / aarch64 Linux | 372 / 371 / 370 | unchanged | 370 / 369 / 368 |
| Workspace all features, `x86_64-unknown-linux-gnu`, no dev | 579 | 579 | 577 |
| `mvm-gpu`, host | 191 [254] | 100 [125] | 100 [125] |
| `mvm-gpu`, `x86_64-unknown-linux-gnu` | 184 | 79 | 79 |
| `mvm-gpu`, `aarch64-unknown-linux-musl` | 183 | 78 | 78 |
| `mvm-builder-guest`, host / musl | 106 [138] / 88 | unchanged | unchanged |
| `mvm-agentd`, host / musl | 102 [131] / 84 | unchanged | unchanged |
| `mvm-host-services`, host / musl | 103 [133] / 85 | unchanged | unchanged |
| `Cargo.lock` packages | 732 | 732 | 729 |

The guest closures gain nothing and stay free of `tokio`. The closure budgets in
`xtask` are lowered to the new values.

| Candidate | Decision | Measured | Reason, and what would reopen it |
|---|---|---|---|
| `mvm-gpu` → `mvm-vmm`, for one call into the host-helper contract | Applied. The contract (version, probe flag, probe answer and parser) moved to `mvm_core::helper_contract`; `mvm-gpu` depends on `mvm-core` and no longer on `mvm-vmm`. Every caller names the new path; there is no re-export. `mvm-vmm` keeps only the test-only shape pin of the config type it owns | `mvm-gpu` 191 → 100 on the host, 183 → 78 on musl; `tokio`, `rustls`, `url` and the `icu_*` crates leave the package that builds the guest GPU shims. `mvmctl` and the lock are unchanged | The contract has no dependency of its own, but it reads the process arguments and exits, so it needs `std` and cannot live in `mvm-contract` (35 packages). Reaching that size would take a `std` feature on `mvm-contract` or a second copy of the exit helper in the endpoint binary; neither is done |
| `which` 7.0.3 (22 call sites, every one `which::which(name)`) | Applied. Replaced by `mvm_core::util::which`, a `std`-only lookup: each `PATH` entry in order, a leading `~` expanded to `$HOME`, an empty or relative entry taken from the working directory, a name with a separator treated as a path and never searched for, and on Windows each `PATHEXT` extension tried. The existing private lookup in `mvm_core::spawn_scope` now calls it | `mvmctl` 346 → 343 on the host and 351 → 348 on Linux (`which`, `env_home`, and `either` where nothing else holds it); lock 732 → 729; the detached fuzz locks of `mvm-agentd` and `mvm-runtime` lose the same entries | One difference from the crate: a candidate must be a regular file with any execute bit set, where the crate asked the kernel whether this user may execute it (`access(2)`). `mvm-core` denies `unsafe`, and a file this user cannot execute fails at spawn with the kernel's own error. The `systemd-run` and `systemctl` lookups now also require the execute bit. `cargo machete` also found `flate2` declared and unused in `mvm-cli` since before this pass; the edge is removed, with no closure effect because other crates hold `flate2` |
| `url`: pin `idna_adapter` to 1.1.0 (unicode-rs) in place of 1.2.1 (ICU4X) | Not applied in this pass, as a change to host-name handling that needed an owner decision. Applied on 2026-11-25 after the owner accepted the refusal: see the next section | `mvmctl` 343 → 326 on the host and lock 729 → 714 | The differential run that found the 4,803 code points is described in the next section |
| `sysinfo` 0.30.13 | Not applied: no small exact replacement | Would give `mvmctl` −1 on each host target and lock −4 (`sysinfo`, `ntapi`, `windows`, one `windows-core`) | One use. The balloon controller's fallback pressure source needs used and total memory: `/proc/meminfo` on Linux, but on macOS `hw.memsize` plus `host_statistics64` with the crate's page arithmetic, which is hand-written Mach FFI. About a hundred lines and new `unsafe` blocks for one package. Reopens if the owner drops the macOS used/total fallback (it runs only when the pressure-level sysctl fails); the remainder is a `/proc/meminfo` reader |
| `objc2-foundation` 0.3.2 (four lines in `src/main.rs`) | Not applied here | Would give `mvmctl` 343 → 340 on macOS and lock −3 (`objc2`, `objc2-encode`, `objc2-foundation`) | The lines pump the main run loop inside an autorelease pool. `CFRunLoopRunInMode` from `core-foundation` would replace the pump, but keeping the pool needs hand-declared `objc_autoreleasePoolPush`/`Pop`, which trades typed bindings for raw externs and adds a direct edge to the root package: not clearly safer. The comment says the pump exists for Virtualization.framework, which this repository no longer links, and no first-party code uses the main queue or a run loop; deleting the pump and running the CLI on the main thread is the smaller change. That changes which thread the CLI runs on, so it needs a live launch witness on HVF and its own change |
| `http` 1.4.2 | Not applied: the premise does not hold | Would give `mvmctl` −1; lock unchanged, because other packages keep `http` | `mvm-http` does not use it only for header-name constants. Its `HeaderMap`, `HeaderName`, `HeaderValue`, `Method` and `StatusCode` are the types of the client, the response parser and the error, and `mvm-http` re-exports them as its public API. Replacing them means writing a header map and header-value validation on the egress path |

## The table-driven IDNA backend for `url` (#4839)

Applied 2026-11-25 from `4be3c88a83` (origin/main), `aarch64-apple-darwin` host,
by owner decision. `url` 2.5.9 reaches its host-name tables through `idna` 1.1.0,
which accepts any `idna_adapter` 1.x: 1.2.1 selects ICU4X and 1.1.0 selects the
unicode-rs crates. `crates/mvm-http/Cargo.toml` now carries
`idna_adapter = "=1.1.0"` as a direct dependency it never names in code.
`mvm-http` is the lowest `url` consumer and `mvm-hostd` depends on it, so the
requirement is in every graph that parses a URL, the detached fuzz workspaces
included. An exact requirement is something the resolver must satisfy:
`cargo update -w --dry-run` locks 0 packages, and a full `cargo update --dry-run`
leaves `idna_adapter` where it is.

Counts are distinct `name version` entries, measured as in the previous section,
with the raw line count in brackets for the host target.

| Closure | Before | After |
|---|---:|---:|
| `mvmctl`, host (`aarch64-apple-darwin`) | 343 [501] | 326 [476] |
| `mvmctl`, `x86_64-unknown-linux-gnu` | 348 | 331 |
| `mvmctl`, `aarch64-unknown-linux-musl` | 347 | 330 |
| `mvmctl` release features, macOS / x86_64 Linux / aarch64 Linux | 370 / 369 / 368 | 353 / 352 / 351 |
| Workspace all features, `x86_64-unknown-linux-gnu`, no dev | 577 | 560 |
| `mvm-builder-guest`, host / musl | 106 [138] / 88 | unchanged |
| `mvm-agentd`, host / musl | 102 [131] / 84 | unchanged |
| `mvm-host-services`, host / musl | 103 [133] / 85 | unchanged |
| `Cargo.lock` packages | 729 | 714 |

Eighteen packages leave the lock: `icu_collections`, `icu_locale_core`,
`icu_normalizer`, `icu_normalizer_data`, `icu_properties`, `icu_properties_data`,
`icu_provider`, `litemap`, `potential_utf`, `tinystr`, `writeable`, `yoke`,
`yoke-derive`, `zerofrom`, `zerofrom-derive`, `zerotrie`, `zerovec` and
`zerovec-derive`. Three enter: `idna_mapping` 1.1.0, `unicode-bidi` 0.3.18 and
`unicode-joining-type` 1.0.0. `displaydoc` and `synstructure` also leave the
`mvmctl` closure and stay in the lock for other packages, which is why the
closure falls by seventeen and the lock by fifteen. The guest closures never
held `url`; they are unchanged and stay free of `tokio`. The closure budgets in
`xtask` are lowered to the new values, and the five detached fuzz locks that
named the ICU packages are re-resolved.

The behaviour change is a narrowing. The ICU4X data that left
(`icu_properties_data` 2.1.2, `icu_normalizer_data` 2.1.1) is Unicode 17.0; the
tables that replace it are Unicode 16.0. Both back ends were built against
`idna` 1.1.0 and `url` 2.5.9 and run over every scalar value in twenty label
contexts, ten of them in the ASCII `xn--` form. They disagree on 4,803 code
points, all assigned in Unicode 17.0, in 47,663 results, and in every one the
ICU4X build accepts the host name and the pinned build refuses it. No name is
accepted only by the pinned build and none maps to a different ASCII name. The
egress endpoint derives the host it matches policy on from `Url::parse`, so a
request to such a name is now refused as an unparseable destination before any
policy match, where it used to reach the default-deny decision. Both outcomes
refuse an unadmitted name; a name an operator had admitted that uses one of
those code points stops being reachable. Tests at the endpoint's
`destination_host` and at `mvm_http::Proxy::parse` hold the established forms
(`bücher.example` → `xn--bcher-kva.example`, for one), the labels that were
already refused, and the refusal of U+088F, U+0C5C and U+323B0 in both the
Unicode and the `xn--` form.

Reopens when `idna_mapping`, `unicode-bidi` and `unicode-joining-type` publish
Unicode 17 tables (move the requirement, repeat the differential run and require
zero differences against ICU4X), or when a host name using a code point assigned
after Unicode 16.0 has to be accepted.

## Network performance harness removal (2026-11-25)

Measured from `d2b6833a66` (origin/main), `aarch64-apple-darwin` host, with the
raw commands AGENTS.md names. Deleting `xtask network-perf`, the
`network_perf_probe` example and the `network-perf` feature of `mvm-hostd`
removed no package: the example was `sysinfo`'s second user, and the balloon
controller still needs it.

| Measure | Before | After |
|---|---:|---:|
| `cargo tree -p mvmctl -e normal,build --prefix none \| sort -u \| wc -l` | 501 | 501 |
| `grep -c '^\[\[package\]\]' Cargo.lock` | 729 | 729 |

`mvm-hostd` lost two development-only edges, neither of which is a package:
its dependency on `xtask`, whose library target existed only to share the
report schema with the example, and the `addons` feature of `mvm-agentd`.

## `hickory-resolver` removal with the dead egress datapath (2026-11-26)

Measured from `10b7050593` (origin/main), `aarch64-apple-darwin` host, rustc
1.100.0, with the commands of the two previous sections. The `custom-dns`
feature of `mvm-hostd` (forwarded by `mvm-cli` and enabled by the root `host`
feature, so part of every release build) compiled one module: a
`hickory-resolver` adapter for the supervisor's L7 proxy. Neither the adapter
nor the proxy had a production constructor, and both are deleted. The live
endpoint resolves through `datapath::dns_resolver`; `hickory-proto` stays for
the DNS codec and the guest addon resolver.

| Closure | Before | After |
|---|---:|---:|
| `mvmctl`, host (`aarch64-apple-darwin`) | 325 [474] | 325 [474] |
| `mvmctl`, `x86_64-unknown-linux-gnu` | 330 | 330 |
| `mvmctl` release features, macOS / x86_64 Linux / aarch64 Linux | 352 / 351 / 350 | 329 / 335 / 334 |
| Workspace all features, `x86_64-unknown-linux-gnu`, no dev | 560 | 553 |
| `Cargo.lock` packages | 713 | 700 |

Thirteen packages leave the lock: `core-foundation` 0.9.4 (0.10 stays),
`hickory-net` 0.26.3, `hickory-resolver` 0.26.3, `ipconfig` 0.3.4, `moka`
0.12.15, `ndk-context` 0.1.1, `prefix-trie` 0.8.4, `resolv-conf` 0.7.6,
`system-configuration` 0.7.0, `system-configuration-sys` 0.6.0, `tagptr` 0.2.0,
`widestring` 1.2.1 and `windows-registry` 0.6.1. The default closures never
held the resolver and are unchanged, as are the guest closures. The release
closure budgets in `xtask` are lowered to the new values.

## Runtime consumers without the authoring SDK

The runtime client no longer re-exports `mvm_client::authoring` or depends on
`mvm-sdk` in production. Authoring callers depend on `mvm-sdk` directly.
Deployment-record DTOs live in `mvm-contract::deploy_record`; host-side
record I/O and exact-byte artifact verification live in
`mvm-core::deploy_record`, under `host-state`. The SDK delegates to that
implementation while preserving its existing public error variants.
The record schema, field order, serialization, and digest algorithms are
unchanged. BLAKE3 is an optional core dependency enabled only for host state.

Measured against `54eb7a05a8`, using `cargo tree --locked --offline -p PACKAGE
--target TARGET -e normal,build --prefix none` and deduplicating by package name
and version, rather than whole display lines:

| Package | Target | Before | After |
|---|---|---:|---:|
| `mvm-client` | `aarch64-apple-darwin` | 334 | 324 |
| `mvm-hostlib` | `aarch64-apple-darwin` | 335 | 325 |
| `mvmctl` | `aarch64-apple-darwin` | 346 | 346 |
| `mvmctl` | `x86_64-unknown-linux-gnu` | 351 | 351 |
| `mvm-builder-guest` | `aarch64-unknown-linux-musl` | 88 | 88 |
| `mvm-agentd` | `aarch64-unknown-linux-musl` | 84 | 84 |

The client, runtime, and host-library normal/build graphs exclude `mvm-sdk`,
`mvm-compiler`, and the Tree-sitter family on both host targets, with default
features and with all package features enabled. The explicit SDK dependency
in the client's embedder integration test is dev-only. The CLI retains its
authoring commands, so this change does not shrink its graph.

Static graph checks and formatting checks passed. Executable validation on
Linux ARM64 with Rust 1.97.1 passed all 34 scoped tests, workspace compilation,
and workspace clippy with warnings denied:

```sh
cargo test --locked --offline -p mvm-core --features host-state --test deploy_record
cargo test --locked --offline -p mvm-sdk --features deploy --test deploy_record_contract
cargo test --locked --offline -p mvm-sdk --features deploy --lib deploy::tests
cargo test --locked --offline -p mvm-client --test embedder_surface --test no_authoring_dep
cargo test --locked --offline -p mvmctl --test security_lane_dependencies
cargo check --workspace --locked --offline
cargo clippy --workspace --locked --offline -- -D warnings
```

Validation used a disposable, unprivileged container with no network or
credentials, read-only source/toolchain mounts, all capabilities dropped,
no-new-privileges, four CPUs, 24 GiB memory without swap, 256 processes,
16 GiB temporary build storage, a 1 GiB per-file limit, and a 40-minute
deadline. All 696 registry archives came from the local cache and were
checked against `Cargo.lock` checksums. Tool preparation used the official
Rust image at
`sha256:6e957ef098dcc77d33e310261e4ed5843bb108d5c3b5dc2b476cbc8b6caf53fa`
plus Rust 1.97.1 clippy/rustfmt, producing local image
`sha256:10f7e8d963e4e594675023665cd4073a97a907ed7a68d4daabb75991fa410076`.
No repository source was available during network-enabled tool preparation.

The runner used its system linker instead of the repository's Linux `lld`
setting (`RUSTFLAGS` cleared), debug info disabled, and incremental compilation
disabled. This is portable Linux validation, not a release-toolchain witness.
The full workspace test suite, native macOS checks, and live admission checks
remain unrun. The counts above are dependency-resolution evidence, not a
measurement of linked binary contents.

## Crate folds (#4839, ADR-061)

Accepted. Folding a crate removes a package and its lockfile entry; it adds
no third-party dependency, because each folded crate already depended only on
its new owner and what that owner carries.

| Fold | Workspace members | `Cargo.lock` packages | `mvmctl` closure (macOS default / Linux default / release macOS, Linux x86_64, Linux aarch64) | `mvm-core` `-e no-dev` | Guest closures (`mvm-builder-guest` / `mvm-agentd` / `mvm-host-services`, musl) |
|---|---|---|---|---|---|
| `mvm-net` into `mvm_core::net` | 30 → 29 | 714 → 713 | 326 → 325 / 331 → 330 / 353 → 352, 352 → 351, 351 → 350; all-features 560 → 559 | 99 → 99 | 88 / 84 / 85, unchanged |
| `mvm-bundler` into `mvm_core::plan::bundle::export` | 28 → 27 | 698 → 697 | 325 → 324 / 330 → 329 / 329 → 328, 335 → 334, 334 → 333; all-features measured 550 → 549 (budget 559 → 549) | 99 → 99 | 88 / 84 / 85, unchanged |
| `mvm-backends` into `mvm-vmm`, behind its `fc`, `hvf`, `libkrun` and `qemu` features | 26 → 25 | 696 → 695 | 323 → 322 / 328 → 327 / 327 → 326, 333 → 332, 332 → 331; all-features 548 → 547 | 123 → 123 | 88 / 84 / 85, unchanged |

Measured with `cargo tree -e normal,build --prefix none --target <target>` as
`xtask check-closure-budget` does, and `cargo metadata --no-deps` for the
member count; the budgets were ratcheted to the new counts in the same change.

## `runmvm-client` deleted (#4839, ADR-061)

Accepted (owner, 2026-11-26). The crate was a 315-line JSON client that loaded
`libmvm_hostlib` with `libloading`. It was never on crates.io, nothing in the
workspace or the sibling repositories depended on it, and `mvmctl` did not link
it. It was one of two publish roots; `mvm-contract` is now the only one, and
the registry smoke test that consumed it (script, its test, the reusable
workflow and the post-publish gate in `publish-crates.yml`) is deleted with it.
`libloading` was used by nothing else and leaves the lockfile.

| Delete | Workspace members | `Cargo.lock` packages | `mvmctl` closure (`cargo tree -p mvmctl -e normal,build --prefix none`, sorted unique lines / distinct `name version`) |
|---|---|---|---|
| `runmvm-client` | 29 → 28 | 713 → 711 (`runmvm-client`, `libloading`) | 474 → 474 / 325 → 325, unchanged |

The dated tables above (usage map, evidence matrix, line counts) still list
`libloading` and `crates/runmvm-client` as measured on their own dates.

## Guest manifest trim (#4839)

Accepted 2026-12-03, measured from `f2ba399da1` on an `aarch64-apple-darwin`
host. Four feature selections, no replaced code:

- `tar` without default features. Nothing calls `set_unpack_xattrs(true)`, so
  the guest never restored extended attributes through it; `mvm-fs` keeps its
  own `xattr` dependency. Drops `xattr` from the builder guest.
- `uuid/v5` only with `mvm-core/provenance`, the one user. Drops `sha1_smol`.
- `zeroize` without `zeroize_derive`; no first-party type derives it.
- `tracing` without `attributes` at the workspace. Crates that use
  `#[instrument]` ask for it; `mvm-core` asks only under `host-state`, so its
  four instrumented functions emit no span in guest builds. Drops
  `tracing-attributes` from the guests.

Counts are distinct `name version` entries, raw `sort -u | wc -l` lines in
brackets, for `-e normal,build`. No build time is claimed: the host was heavily
loaded.

| Surface | Before | After |
|---|---:|---:|
| `Cargo.lock` packages | 613 | 613 |
| `mvmctl`, `aarch64-apple-darwin` / `x86_64-unknown-linux-gnu` | 251[357] / 256[359] | 251[356] / 256[358] |
| `mvmctl` release features, aarch64 macOS / x86_64 Linux / aarch64 Linux | 257[365] / 263[368] / 262[368] | 257[364] / 263[367] / 262[367] |
| `mvm-builder-guest`, host / `aarch64-unknown-linux-musl` | 102[135] / 85[116] | 98[130] / 81[111] |
| `mvm-agentd`, host / `aarch64-unknown-linux-musl` | 98[128] / 81[108] | 95[124] / 78[104] |
| `mvm-host-services`, `aarch64-unknown-linux-musl` | 82[110] | 79[106] |
| `mvm-sdk` / `mvm-hostlib` / `mvm-hostd`, host | 139[182] / 232[331] / 228[326] | 136[178] / 231[329] / 227[324] |

The three guest closure budgets are lowered to 81, 78 and 79. Seven detached
fuzz lockfiles lose entries and gain none.

## Owner decisions

- 2026-10-24, #4663: patch the Sigstore Rekor and timestamp crates locally so
  the network clients are optional and off for `mvm`, with a `sigstore-network`
  feature to turn them back on. Not a fork of the verification logic.
  Superseded 2026-11-30: upstream 0.15 made the clients optional, and the
  unused feature was deleted with aws-lc.
- 2026-10-20, #4561: leave the `rand` 0.9 copy in place. It is pulled in by
  the signature-verification dependency and is already in the audited skip
  baseline in `deny.toml`; unifying it would mean forking or downgrading a
  signature dependency.

## Limits

- The 12-crate figure comes from the package metadata closure, not a
  feature-resolved build.
- The #4560 figures are for the musl target; the host-target closure is 149 unique crates.
- No wall-clock measurement of the double compile was taken.


## Rust line-count record

[#4839](https://github.com/tinylabscom/mvm/issues/4839) asks for the Rust footprint under 1,000,000 lines on a declared, reproducible measurement. This section declares it and records the count at `f8aa6b12fa`. Nothing is excluded: every tracked `*.rs` file (`git ls-files '*.rs'`) is counted once, in the first category that matches.

- **Physical lines** are `wc -l` style line counts of the file.
- **SLOC** is physical lines minus blank lines and lines whose first token starts `//`. Block comments are not stripped, so it overstates executable code slightly; it is not a parser-grade figure.
- **vendored**: under `third_party/`. **generated**: one of `@generated`, `do not edit`, `automatically generated`, `auto-generated` (any case) in the first 10 lines. **tests-benches**: under a `tests/` or `benches/` directory. **first-party**: everything else, and it *includes inline `#[cfg(test)]` modules*, which are not separable by path.

| Category | Files | Physical lines | SLOC |
|---|---:|---:|---:|
| first-party | 2,247 | 1,066,996 | 833,993 |
| tests-benches | 281 | 93,230 | 77,031 |
| generated | 1 | 378 | 377 |
| vendored | 285 | 76,259 | 55,629 |
| total | 2,814 | 1,236,863 | 967,030 |

Run from a clean checkout; the numbers move with every merge, so re-run rather than trust this table.

```sh
git ls-files '*.rs' | while IFS= read -r f; do
  case "$f" in third_party/*) c=vendored;;
    *) if head -n 10 "$f" | grep -qiE '@generated|do not edit|automatically generated|auto-generated'; then c=generated
       elif printf '%s' "$f" | grep -qE '(^|/)(tests|benches)/'; then c=tests-benches
       else c=first-party; fi;; esac
  awk -v c="$c" -v f="$f" '{n++} NF && $1 !~ /^\/\//{s++} END{printf "%s\t%d\t%d\t%s\n", c, n, s, f}' "$f"
done | awk -F'\t' '{k[$1]; files[$1]++; p[$1]+=$2; s[$1]+=$3; P+=$2; S+=$3; F++}
  END{for(c in k) printf "%-14s files=%-5d physical=%-8d sloc=%d\n", c, files[c], p[c], s[c]; printf "%-14s files=%-5d physical=%-8d sloc=%d\n","total",F,P,S}' | sort
```

By area (same method, grouped by `crates/<name>`, `crates/deps/<name>`, `third_party/<name>` or top-level directory):

| Area | Physical lines | SLOC |
|---|---:|---:|
| `crates/mvm-cli` | 164,384 | 132,527 |
| `crates/mvm-hostd` | 163,938 | 127,841 |
| `crates/mvm-core` | 132,150 | 103,644 |
| `crates/mvm-runtime` | 91,060 | 70,707 |
| `crates/mvm-client` | 86,341 | 71,130 |
| `crates/mvm-build` | 85,571 | 66,535 |
| `crates/mvm-agentd` | 79,352 | 59,796 |
| `crates/mvm-contract` | 58,149 | 42,794 |
| `crates/mvm-vmm` | 53,860 | 41,562 |
| `xtask` | 46,941 | 37,606 |
| `crates/mvm-fs` | 38,430 | 29,782 |
| `third_party/gix-0.87.1` | 33,391 | 24,973 |
| `tests` | 29,061 | 24,158 |
| `crates/mvm-conformance` | 24,910 | 19,866 |
| `third_party/am-fs-ext4` | 24,723 | 17,385 |
| `crates/mvm-backends` | 23,114 | 17,807 |
| `crates/mvm-builder-guest` | 19,299 | 13,571 |
| `crates/mvm-compiler` | 13,978 | 11,685 |
| `crates/mvm-hostlib` | 10,161 | 8,525 |
| `crates/mvm-sdk` | 10,000 | 7,812 |
| `third_party/gix-object-0.64.1` | 6,410 | 4,843 |
| `crates/mvm-http` | 5,046 | 4,034 |
| `crates/deps/libkrun-sys` | 4,146 | 2,815 |
| `third_party/notify-8.2.0` | 4,125 | 2,943 |
| `third_party/io-extras-0.19.0` | 4,079 | 3,070 |
| `crates/mvm-gpu` | 4,042 | 3,433 |
| `crates/mvm-bundler` | 3,386 | 2,926 |
| `crates/mvm-capture` | 3,074 | 2,631 |
| `crates/deps/mvm-macho-sign` | 1,594 | 1,525 |
| `third_party/sigstore-tsa-0.11.0` | 1,535 | 1,045 |
| `crates/mvm-gpu-shim-core` | 1,504 | 1,234 |
| `third_party/sigstore-rekor-0.11.0` | 1,492 | 1,043 |
| `web` | 1,451 | 1,196 |
| `crates/mvm-gpu-cuda-shim` | 1,444 | 1,110 |
| `crates/mvm-gpu-cudart-shim` | 854 | 676 |
| `crates/mvm-host-services` | 780 | 566 |
| `crates/mvm-setpriv` | 755 | 611 |
| `crates/runmvm-client` | 617 | 562 |
| `crates/mvm-net` | 575 | 347 |
| `third_party/arrayref` | 504 | 327 |
| `crates/mvm-gpu-nvml-shim` | 448 | 324 |
| `src` | 169 | 54 |
| `build.rs` | 17 | 6 |
| `examples` | 3 | 3 |

```sh
git ls-files '*.rs' | while IFS= read -r f; do
  a=$(printf '%s' "$f" | awk -F/ '$1=="crates"&&$2=="deps"{print $1"/"$2"/"$3;next} $1=="crates"||$1=="third_party"{print $1"/"$2;next} {print $1}')
  awk -v a="$a" '{n++} NF && $1 !~ /^\/\//{s++} END{printf "%s\t%d\t%d\n", a, n, s}' "$f"
done | awk -F'\t' '{p[$1]+=$2; s[$1]+=$3} END{for(a in p) printf "%-40s physical=%-8d sloc=%d\n", a, p[a], s[a]}' | sort -t= -k2 -rn
```

The total is 1,236,863 physical lines, so the strict under-1,000,000 target is still open; this record measures it and does not meet it.

## Optional addon Nix syntax validation

Accepted: gate `mvm-sdk::addon::validator` and `tree-sitter-nix` behind the
explicit, off-by-default `addon-nix-validation` SDK feature. Exhaustive source
searches for the module, `NixSyntaxError`, grammar use, wildcard addon imports,
and addon publishing found no production caller: only the validator's three
unit tests called `validate`. Publishing references in schema descriptions and
comments do not constitute a wired publishing path. No required check is
replaced with a successful stub: without the feature the module is unavailable
at compile time. Existing external Rust callers must enable the feature;
with it, the parse-only API and error behavior are unchanged. This does not
change runtime admission or backend security claims.

Core `tree-sitter` is retained: `mvm-compiler` still uses it for decorator
parsing, reachability, framework stripping, and function description. No
parser replacement, new crate, SDK/client dependency, or `stdx` was introduced.

Static measurements used `cargo tree --locked --offline -p PACKAGE -e
normal,build --prefix none --target TARGET`, counting distinct `(package,
version)` pairs (not distinct tree-output lines). Both explicit targets were
measured before and after against the existing lockfile:

| Default closure | Before | After |
|---|---:|---:|
| `mvmctl`, `x86_64-unknown-linux-gnu` | 351 | 350 |
| `mvmctl`, `aarch64-apple-darwin` | 346 | 345 |
| `mvm-sdk`, `x86_64-unknown-linux-gnu` | 130 | 129 |
| `mvm-sdk`, `aarch64-apple-darwin` | 144 | 143 |

Each default closure loses exactly `tree-sitter-nix v0.0.2`, with no added
package/version pairs. Explicit SDK `--features addon-nix-validation` restores
exactly the baseline closure on each target (130 Linux, 144 macOS).
The default CLI budgets are ratcheted to 350 Linux and 345 macOS accordingly.

The existing positive and malformed-input unit tests inherit the module's
feature gate; a public-API doctest also exercises acceptance and rejection
when enabled. The disposable Linux ARM64 runner passed
`cargo test --locked --offline -p mvm-sdk --features deploy,addon-nix-validation`
(191 unit/integration tests and four doctests), the migrated client and
deployment-record tests, and the executable closure-budget gate. Workspace
test targets compiled with `cargo test --workspace --locked --offline --no-run`,
and workspace clippy passed with warnings denied. This is not full workspace
test execution or native macOS/live-backend validation.

## Release dependency checks and signing authority

`supply-chain.yml` is an input-free reusable workflow. `ci.yml` calls it for
changes to Cargo manifests/locks, vendored sources, dependency policy, or CI
definitions, with classification failures falling back to running the checks.
The PR and release calls and the nightly `security.yml` jobs use
one checker action: Rust 1.97.1, cargo-deny 0.20.2, and cargo-audit 0.23.0,
with exact, locked tool installations. Checkout is pinned to an immutable
upstream commit and does not persist credentials. The checker jobs have only
repository-read authority; they cannot publish or request an OIDC signature.
Advisory data remains refreshed by CI rather than frozen with the tool binary.

The release workflow calls this gate for its own source revision. Both the
runtime candidate signer and the final publisher require successful completion;
failure, cancellation, or skipping cannot authorize signing. The CI `Test`
aggregate also requires success when the dependency scope is active, while
allowing a skipped scan for documentation-only changes. The repository's
existing protection requires `Test`; no external protection setting was
changed. An independent path-filtered workflow is deliberately avoided so
unrelated PRs do not wait forever for a required check that never starts.

Release workflow permissions now default to `contents: read`. Signing,
attestation, promotion, and pin-proposal jobs declare their existing required
privileges explicitly instead of granting them to compilation and tests.
Direct external action references in `release.yml` are pinned to commit SHAs;
Cosign is explicitly v2.5.2, verified using the pinned installer's embedded
bootstrap checksums. This does not claim that every nested reusable workflow
or composite action in the repository has been hardened.

SBOM generation uses pinned cargo-cyclonedx 0.5.10 in a separate read-only-
permission job. The signer does not install Rust, compile this tool, or run
SBOM generation. It retrieves only `sbom.cdx.json`, checking the artifact ID,
repository, run, source SHA, producer-attempt range, archive digest, exact
member set, bounded size, and independent content digest before signing.
The release's signing identity and published SBOM filename stay unchanged.
These checks preserve the producer's exact bytes; they do not prove that a
compromised SBOM producer described the build honestly.

The closure-budget gate also covers the actual release feature set, with a
test binding that set to the workflow, and the three guest packages:

| Package and surface | Target | Budget |
|---|---|---:|
| Release `mvmctl` | `aarch64-apple-darwin` | 371 |
| Release `mvmctl` | `x86_64-unknown-linux-gnu` | 370 |
| Release `mvmctl` | `aarch64-unknown-linux-gnu` | 369 |
| `mvm-builder-guest` | `aarch64-unknown-linux-musl` | 88 |
| `mvm-agentd` | `aarch64-unknown-linux-musl` | 84 |
| `mvm-host-services` | `aarch64-unknown-linux-musl` | 85 |

Pinned checker binaries were exercised offline in a credential-free,
network-disabled container against RustSec database revision
`02e2517f457a359fc6d3440ea4560c8ea188fee8`. cargo-deny passed advisories,
bans, licenses, and sources, with existing unnecessary-skip/license-allowance
warnings. cargo-audit exited successfully with an unmaintained-package warning
for `proc-macro-error2` 2.0.1 (`RUSTSEC-2026-0173`). No suppression was added.
The package is present in the lockfile but is not reached by the current
workspace `--all-features --target all` tree. Offline validation used a
pre-fetched database and cached index; it is not evidence that a hosted CI
run or the registry publication paths have executed successfully.

Offline validation also passed 50 runtime/SBOM transport tests and ten
supply-chain workflow/classification/required-result tests, the 53 release
asset contract tests, the workflow-path and closure-budget xtask tests, and
actionlint on the four changed workflows. The Linux runner retained the
read-only, credential-free, network-disabled controls recorded above and
used the system linker rather than `lld`. Native macOS/full workspace test
execution, live admission, trusted instruction re-signing, and hosted
workflow execution remain separate validation requirements.

### Repository-wide action revision enforcement

The follow-up extends action-code pinning to all repository-owned workflows
and recursively discovered composite actions: 301 external references across
20 action names use full commit SHAs. The workflow-path checker rejects
mutable tags, branches, shortened hashes, missing revisions, and aliases,
and enforces one revision per action across both kinds of file. Composite
action symlinks are refused rather than followed outside the scan or into
cycles. Pinning the shared actions repository-wide keeps the existing
single-revision rule intact instead of exempting release callers.

Release workflow descendants explicitly select Rust 1.97.1, Node 22.23.5,
Just 1.59.0, and Cosign 2.5.2 where installed. Hosted setup-python uses
Python 3.12.16; the existing uv 0.12.5 composite uses Python 3.12.14,
which is available in that pinned uv release's embedded download catalogue.
Stable/nightly compiler selections outside the release call graph retain
their existing purpose. This is not a claim of hermetic operating-system
packages or immutable transitive downloads inside every external action.

Authority boundaries identified for separate changes (implemented below):

- The pinned upstream PyPI publishing action selects its publishing container through
  a commit-named image tag, not an image digest. Pinning its action source
  alone does not bind the container bytes.
- SDK macOS host-library compilation and Developer ID signing shared
  a job. Moving secrets to a later step did not isolate them from a
  compromised build process that persists within that job.
- The instruction-signing composite's combined build/sign mode required a
  separate public API migration, described below; action pins alone did not
  provide build/sign isolation.

No registry publication, instruction re-signing, or hosted release run was
performed to validate these changes. Static workflow linting passed; the
expanded workflow-path tests and executable gate passed in the isolated
Linux runner, alongside the toolchain script, Python transport and supply-chain
tests, and the release-assets, workspace-shard-isolation, extended-E2E-workflow,
and instruction-signing contract test targets. Workspace Clippy passed with
`--locked --offline -- -D warnings`. The runner additionally supplied a
bounded, disposable `/tmp` because the workspace-isolation contract exercises
the workflow's absolute `/tmp` paths; source and toolchain remained read-only,
without network or credentials. These are workflow contract checks, not live
E2E runs or evidence of the remaining signing boundaries being isolated.

### Instruction signing: separate preparation, authority, and verification

The combined action invocation is removed. Callers must use mandatory
`phase: prepare`, `phase: sign`, and `phase: verify` invocations in separate
fresh jobs. Only sign receives `id-token: write`; prepare and verify refuse
an exposed OIDC request token. The repository workflow independently checks
out `github.sha` without persisted credentials in each job. Signing stays
in the caller's workflow, preserving the certificate identity and the
prohibition on a public `workflow_call` signer.

Preparation uses the existing MVM instruction discovery policy and uploads
a bounded request binding paths and SHA-256 hashes to the source revision,
repository, workflow, ref, run, and attempt. The signer treats it as untrusted:
it validates the complete request before signing, refuses traversal and
non-regular Git objects, and reads the original blobs from its own source
commit. Producer binaries, modified source files, Rust installation, Cargo
builds, and Rust caches do not enter the sign phase. The signer still trusts
the fresh host, checked-in signing helper, Git, Python, and pinned Cosign
and GitHub artifact actions; this is not a malicious-host guarantee.

The separate verification job checks the complete canonical file selection,
exact candidate bundle set, and unchanged instruction bytes, then invokes
MVM's in-process verifier with the caller identity policy. Only successful
verification stages the final `instruction-signatures` artifact. Intermediate
request/candidate artifacts are explicitly not that verified publication.
Attempt binding deliberately requires **Re-run all jobs** after failure;
partial retries do not reuse earlier requests or signatures.

The migration guide covers the changed public action API. Static review
found no source-byte authorization bypass and identified the partial-retry
limitation above. Offline transfer tests exercise original-byte signing,
wrong source/run metadata, malformed paths, symlinks, missing/extra bundles,
modified verifier checkouts, and verification failure before publication.
Cosign and MVM calls are mocked in those transfer tests; no actual keyless
signature or hosted workflow run has been performed.

Validation passed in the same credential-free, network-disabled Linux
container: 23 Python supply-chain tests, 8 instruction-signing workflow
contracts, 53 release-asset contracts, 22 instruction-policy tests (including
the documented caller's include set), 43 workflow-path tests and the actual
workflow-path gate. Workspace Clippy passed with `--locked --offline --
-D warnings`; actionlint, scoped rustfmt checks, and `git diff --check` also
passed. The first policy-test invocation selected zero tests because its
filter used the source filename; the corrected
`instruction_trust::policy::tests` invocation ran all 22. These checks do not
replace a hosted three-job signing witness, full native workspace execution,
or live VM validation.

### SDK macOS signing and immutable PyPI publisher bytes

Both SDK distribution workflows now call `sdk-macos-hostlib.yml` for the
Darwin library. Its unprivileged build and signing steps run in different,
fresh `macos-15` jobs. The build retains mandatory ad-hoc producer signing;
only the signer receives Apple credentials, scoped to the existing signing
script invocation. The signer installs no Rust, package builder, or dependency
cache and never loads the producer library. Its trusted execution inputs
remain the checked-out helper, pinned Python setup action, GitHub runner,
and Apple's signing/notarization tools.

The two macOS helper jobs pin Python 3.13.17, which has a Darwin ARM64
artifact in `actions/python-versions`. The initial 3.12.16 pin was rejected
by both macOS jobs in SDK rehearsal run 43800053469 before compilation:
that version is available for Linux but not Darwin ARM64. Interpreter pins
must be checked against the actual OS/architecture, not just a release number.
The SDK package-test interpreter choices are unchanged.

The producer exports the immutable artifact ID, archive digest, raw library
digest, and producing attempt. Before the Apple credential step, the signer
checks its checkout revision and fetches the exact same-run artifact through
the existing bounded transport. Repository IDs, run ID, source SHA, artifact
name, ZIP digest, flat one-member inventory, and raw dylib digest must match.
The flat internal transfer is restored to
`darwin-arm64/libmvm_hostlib.dylib` for the existing SDK package layouts.
No producer scripts or checkout files cross that boundary. The transport's
new repository argument defaults to the existing runtime repository, leaving
runtime callers' validation unchanged.

npm packaging waits for the Linux producers and separate Darwin signer.
PyPI's Darwin package job downloads the finished library by artifact ID;
Linux builds retain their existing compilation and wheel-repair paths.
Existing producer/notarization report names, package inspection, installed
package smoke checks, and dry-run behavior are preserved. In particular,
`--skip-unconfigured` still reports an unsigned/unconfigured result when no
Apple credentials are configured; this change does not elevate that result
to notarized release evidence.

The PyPI publisher now uses the repository-owned Docker action wrapper
`.github/actions/publish-pypi`, with image
`ghcr.io/pypa/gh-action-pypi-publish@sha256:411241df99067c98b6d08fd8e26d14e86740a22460599c2af571e6dc26e27ffc`.
The manifest bytes fetched for upstream commit
`7245906fb61fa33a13554f9d5fb856fe61758086` matched that digest and the registry's
content-digest header; its config identified Linux/amd64 and
`/app/twine-upload.sh`. This pins registry content, not signed source-to-build
provenance. All nine canonical upstream inputs retain their effective defaults,
including Trusted Publishing and attestations. The container reads canonical
hyphenated `INPUT_*` names; the wrapper does not override its entrypoint.

The upload-only publishing job runs directly in the top-level
`publish-sdk.yml`, on Linux/amd64 with the existing `pypi` environment and
job-scoped OIDC permission. It waits for SDK preflight, BDD, and the reusable
Python distribution builder. The builder no longer uploads or holds OIDC
authority; registry evidence waits for the actual top-level upload. The
top-level workflow no longer accepts `workflow_call`, since PyPI does not
support a reusable workflow as the Trusted Publisher.

The publisher checks out the exact workflow revision without persisted
credentials to load the local action. The PyPI project owner must register
`tinylabscom/mvm`, workflow filename `publish-sdk.yml`, environment `pypi`,
and retire the old `publish-pypi.yml` registration after migration. The
maintainer procedure is documented in
`public/src/content/docs/contributing/sdk-publishing.md`. No account settings
were changed and no live upload, token exchange, notarization, signing, or
container-publisher execution was performed to validate this identity change.

Offline validation passed 39 supply-chain tests, 50 runtime-artifact tests,
9 SDK preflight tests, and 94 release-helper tests (the native macOS codesign
check was skipped). The release-helper runner used checksum-verified jq 1.8.1;
no host installation was changed. Cargo workflow-path tests and the executable
gate, release-asset, instruction-signing, and security-lane tests passed, as
did workspace Clippy with warnings denied and actionlint. These are local
contract/fixture results, not a hosted SDK rehearsal or publication witness.

## Two unused `wasmtime` features (#4839)

Accepted 2026-12-03, measured from `146b382932` on an `aarch64-apple-darwin`
host. `mvm-runtime` no longer enables `wasmtime/profiling` or
`wasmtime/compile-time-builtins`. No source, workflow, script or sibling
repository named a profiling strategy, a guest profiler or a compile-time
builtin; `wat` stays, because tests load `.wat` files.

Seven packages leave `Cargo.lock`: `ittapi`, `ittapi-sys`,
`fxprof-processed-profile`, `debugid`, `wasm-compose`, `petgraph` and
`fixedbitset`. `ittapi-sys` compiled C with `cc` on x86_64 targets. Counts are
distinct `name version` entries, raw `sort -u | wc -l` lines in brackets, for
`-e normal,build`. No build time is claimed: the host was heavily loaded.

| Surface | Before | After |
|---|---:|---:|
| `Cargo.lock` packages | 620 | 613 |
| `mvmctl`, `aarch64-apple-darwin` / `x86_64-unknown-linux-gnu` | 251[357] / 256[359] | unchanged |
| `mvmctl` release features, aarch64 macOS / x86_64 Linux / aarch64 Linux | 257[365] / 263[368] / 262[368] | unchanged |
| `mvm-builder-guest`, host / `aarch64-unknown-linux-musl` | 102[135] / 85[116] | unchanged |
| `mvm-runtime --features wasm-backend`, host / x86_64 Linux | 273[373] / 276[371] | 268[367] / 269[363] |
| Workspace all features, `x86_64-unknown-linux-gnu` | 485[658] | 478[650] |

The shipped default and release closures never held `wasmtime`, so only the
all-features budget in `xtask` is lowered, from 485 to 478.

## `wasmtime` 51.0.1 and the `io-extras` patch (#4839)

Accepted 2026-12-04, measured from `5f70fbee4a` on an `aarch64-apple-darwin`
host. The 2026-12-04 RustSec advisories against `wasmtime` 49.0.7 are fixed in
48.0.11, 50.0.4 and 51.0.1. Resolving each gave 615 `Cargo.lock` packages for
48.0.11 (a downgrade) and 608 for 50.0.4 and 51.0.1, against 613 before, so the
newest line was taken. It raises the workspace `rust-version` from 1.96 to 1.97
and `libc` from 0.2.186 to 0.2.191, both required by `wasmtime` itself.

`wasmtime-wasi` no longer depends on the `cap-std` family: `ambient-authority`,
`cap-primitives`, `fs-set-times`, `io-lifetimes`, `maybe-owned` and `winx` leave
the lockfile, and the vendored `third_party/io-extras-0.19.0` patch, which
nothing resolves any more, is removed. The `wasmtime` proc macros add `syn` 3
beside `syn` 2, in the optional Wasm tier only.

| Surface (`-e normal,build`, distinct `name version`) | Before | After |
|---|---:|---:|
| `Cargo.lock` packages | 613 | 608 |
| `mvmctl`, aarch64 macOS / x86_64 Linux | 251 / 256 | unchanged |
| `mvm-builder-guest`, host / `aarch64-unknown-linux-musl` | 98 / 81 | unchanged |
| `mvm-runtime --features wasm-backend`, aarch64 macOS / x86_64 Linux | 266 / 267 | 261 / 262 |

The all-features budget in `xtask` is lowered from 478 to 473. No further
feature was trimmed: `wasmtime-wasi`'s `p1` already requires `p2` and the
component model, and dropping the remaining unused features removes no package
from the lockfile.

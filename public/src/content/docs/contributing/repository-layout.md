---
title: Repository Layout
description: What each top-level entry of the mvm repository is for, who consumes it, and which paths are load-bearing.
---

This is a map, not a status ledger. Work status lives in GitHub issues. The
tracked top level is held to an allow-list by `cargo run -p xtask --
check-root-layout`; adding a root entry means editing that list in the same
change.

## Root entries

| Entry | Purpose | Consumed by |
| --- | --- | --- |
| `src/`, `Cargo.toml`, `Cargo.lock` | The `mvmctl` root package: a thin entry over `mvm-cli` plus the facade re-exports. | cargo, release builds |
| `crates/` | The Rust workspace (see [Architecture](/reference/architecture/)). | everything |
| `xtask/` | Maintenance and claim-gate commands (`cargo run -p xtask -- check-*`). | `Justfile`, CI workflows |
| `third_party/` | Vendored, patched upstream crates. See below. | root `[patch.crates-io]` |
| `specs/` | PRD, ADRs (`specs/adrs/`) and stable contracts; plans and design notes live in the issue. | `check-adr-coverage`, `check-spec-hygiene`, `check-claim-catalog` |
| `schema/` | Versioned machine-readable interfaces (Workload IR, host ABI, protocol, policy profiles, SDK surface). | `xtask` generators (`gen_sdk_surface`, `gen_stubs`), SDK codegen |
| `model/` | The conformance register: `claims.toml`, `authorities.toml`, `ledger.toml`. `CONFORMANCE.md` is generated from them. | `check-conformance`, `features/` |
| `features/`, `tests/` | BDD scenarios (`features/suites/`) and root integration tests. | `mvm-conformance`, `cargo nextest` |
| `assets/` | macOS code-signing entitlement profiles (`mvmctl`, `mvm-supervisor`). | `release.yml` (copied into the release archive), `install.sh`, `scripts/installer-compat/`, `tests/install_sh.rs` |
| `install.sh` | The published installer and uninstaller (`install.sh uninstall`). Paths and hashes are pinned by tests and the release workflow; do not move it. | `tests/install_sh.rs`, `release.yml` |
| `AGENTS.md`, `CLAUDE.md`, `*.sigstore.json` | Contributor and agent instructions with detached signatures. | contributors, CI |
| `GEMINI.md`, `.gemini/`, `.kiro/`, `.windsurf/` | Per-tool pointers that configure repository context discovery for other coding agents. | those tools, `sign-instructions.yml` (`GEMINI.md`) |
| `.agents/` | A shared agent skill (secure-execution review). | coding agents |
| `.trail/` | Only `.trail/learnings/` is tracked: session findings contributors share. The rest is ignored. | Trail, contributors |
| `Justfile` | Every recipe, one per job (`build`, `check`, `test`, `lint`, `release`, ...); a variant is the first argument. | contributors, CI |
| `scripts/`, `bin/` | Shell and Python helpers used by recipes and workflows; `bin/dev` runs this checkout's `mvmctl`. | `Justfile`, workflows, tests |
| `.envrc.example` | Optional worktree-local direnv template; sources `scripts/dev-env.sh` when present. | contributors using direnv |
| `.gitignore` | Keeps local caches, generated outputs, secrets and editor state out of tracked source. | git, contributors |
| `nix/` | Nix library, packages, packaging and host operations. See below. | `flake.nix`, workflows, `mvm-build` |
| `flake.nix`, `flake.lock` | The contributor dev shells and the `prebuilt` release package. The library flake that workload flakes import is `nix/flake.nix`. | `nix develop`, `nix build` |
| `public/` | The documentation site. | `website.yml` |
| `web/` | Browser-side demos and the WASM audit verifier. | `public/`, `website.yml`, `workers.yml` |
| `examples/` | Runnable example workloads referenced by the docs. | docs coverage suite |
| `.cargo/`, `.config/`, `.githooks/`, `.github/` | Cargo config and guest target specs, nextest config, pre-commit hook, CI. | cargo, nextest, git, GitHub |
| `deny.toml`, `rust-toolchain.toml`, `treefmt.toml`, `cliff.toml` | Dependency policy, pinned toolchain, formatting, changelog generation. | cargo-deny, rustup, treefmt, git-cliff |
| `README.md`, `CHANGELOG.md`, `SECURITY.md`, `LICENSE` | Project front matter. | GitHub, release workflow |

## Verified root cleanup

The root allow-list guards the remaining entries; it is not a reason to move
live inputs merely to make the root shorter. [#5010](https://github.com/tinylabscom/mvm/pull/5010)
reduced `specs/` from 372 tracked files to 87, moved the live conformance
document to `model/`, and retired `docs/` (one obsolete guide removed, one
document moved). [#5059](https://github.com/tinylabscom/mvm/pull/5059) removed
three tracked agent-episode notes and one editor setting;
[#5366](https://github.com/tinylabscom/mvm/pull/5366) later chose to track
`.trail/learnings/` again, and `.zed/` stays ignored.

## `third_party/` versus `crates/deps/`

- `third_party/` holds **upstream source we did not write**, vendored only
  because the registry copy cannot be used as is (a one-line portability fix, a
  yanked release, a patched dependency). Each entry carries its license and
  provenance (`ORIGIN.toml`, `MVM-PROVENANCE.md`, or a `*-patches.md` note) and
  is wired in through `[patch.crates-io]` in the root `Cargo.toml`. Removing an
  entry means adopting the fixed upstream release and deleting its patch line.
- `crates/deps/` holds **workspace members that wrap or adapt something
  external**: `libkrun-sys` (the libkrun C FFI plus its safe wrapper) and
  `mvm-macho-sign` (byte-only Mach-O signing adapted from upstream code, with
  its own license and `PROVENANCE.md`). They are ordinary workspace crates for
  build and release purposes, are referenced by path from security and release
  workflows, and are not patch overrides.

The test is whether cargo resolves the crate through `[patch.crates-io]`
(`third_party/`) or as a workspace member (`crates/deps/`). Do not move either
without checking the workflows that name those paths.

Every entry, with what it keeps and why it exists:

| Entry | Obligations retained | Reason / exit |
| --- | --- | --- |
| `arrayref` | `LICENSE`, `ORIGIN.toml` (revision and file digests) | Registry releases yanked; pins reviewed 0.3.9 for BLAKE3. Exit: registry package restored. |
| `notify-8.2.0`, `io-extras-0.19.0` | Original license files (CC0 / `COPYRIGHT` and MIT/Apache), `windows-sys-range-patches.md` (digests, revisions) | Admit the already-locked `windows-sys` without replacing either crate. Exit: upstream range bump. |

Consumers outside `Cargo.toml` that name these paths and so must change
together with any move: `nix/lib/workspace-filter.nix`,
`tests/supply_chain_dependency_pin.rs`, `xtask` (`check-vendored-advisories`,
`check-rust-footprint`, `check-root-layout`), `ci.yml`'s change filter, the
fuzz manifests under `crates/*/fuzz*/`, and the inventory generators in
`scripts/`. For `crates/deps/`: `xtask` (`check-single-home`,
`check-workspace-dep-inheritance`, `check-no-virtio-fs`), `tests/release_assets.rs`,
`release.yml`, `security.yml`, the `release` recipe in the `Justfile` and the
Python and TypeScript SDK packaging scripts. Nothing in either
directory is unused, so nothing is removed.

## `specs/`, `schema/`, `assets/`, `model/`

Each has one owner and stays at the root, because tools address it by
path rather than by search:

- `specs/` is durable decisions and contracts only (policy in
  `specs/README.md`); work status lives in GitHub issues. Read by
  `check-adr-coverage`, `check-spec-hygiene`, `check-claim-catalog` and
  `check-witness-citations`.
- `schema/` holds checked-in machine-readable interfaces. Rust types are the
  source: emitters (`crates/mvm-sdk/src/bin/emit_schema.rs`,
  `crates/mvm-client/src/bin/emit_policy_schema.rs` and
  `emit_instruction_trust_schema.rs`, and the `xtask` generators
  `gen_sdk_surface.rs` and `gen_stubs.rs`) write or read these files, and the
  generators produce the SDK stubs from them. `mvm-conformance` steps read some
  of them, and `nix/lib/workspace-filter.nix` admits the directory.
- `model/` is the conformance register: the `*.toml` files are the source and
  `CONFORMANCE.md` is generated from them. Read by `check-conformance`,
  `check-claim-catalog` and `mvm-conformance`.
- `assets/` holds the two entitlement plists a release archive carries.
  `release.yml` copies them in and `install.sh` signs with them at install
  time; no `build.rs` reads them. The same entitlement keys are also written in
  code, and none of these copies is generated from another:
  `mvm_core::native_signature::RequiredEntitlement` (what a signed binary is
  verified against and what in-process signing applies),
  `scripts/release/sign_macos.py` (release signing), the HVF supervisor's
  self-signing plist (`crates/mvm-hostd/src/bin/mvm-hvf-supervisor.rs`) and
  `install.sh`'s key table and fallback profile. Only the fallback profile is
  held byte-identical to `assets/mvm-supervisor.entitlements`
  (`install_sh_builtin_entitlement_matches_the_checked_in_profile`). A change
  to a required entitlement must visit all of them.

## `nix/` by role

The Linux image layer (kernels, base root filesystems, builder image, Stage 0
seeds) belongs to `mvm-images`, and the guest runtime ships with each `mvmctl`
release;
[ADR-054](https://github.com/tinylabscom/mvm/blob/main/specs/adrs/054-image-boundary-linux-layer.md)
records the boundary. `mvm-images`' source has no `mvm` flake input, so it
builds nothing from `nix/`. The published image set mvm pins
(`crates/mvm-core/images.lock`) predates that change; what remains on the image
side is tracked in
[mvm-images#49](https://github.com/tinylabscom/mvm-images/issues/49) and
[mvm-images#64](https://github.com/tinylabscom/mvm-images/issues/64), and
release evidence in
[#4764](https://github.com/tinylabscom/mvm/issues/4764).

| Role | Paths | Notes |
| --- | --- | --- |
| Workload-author library | `lib/default.nix`, `lib/mk-guest.nix`, `lib/mkFunctionWorkload.nix`, `lib/native-runtime.py` (and its `.md`), `lib/factories/`, `profiles/`, `wrappers/` | `mkGuest` stays in mvm (ADR-054 rule 5). Checked by `nix/tests/` and `tests/nix_flake_structure.rs`; `mvm-cli` also embeds the oneshot wrappers. |
| Guest and host package builds | `packages/`, `lib/mvm-host-binaries.nix`, `lib/crates-io.nix`, `lib/workspace-filter.nix`, `lib/static-crates-cargo-deps.nix` | See below. `packages/libkrunfw.nix` stays in mvm by decision (ADR-054). |
| Release packaging | `packaging/` (`release/`, `homebrew/`, `aur/`, `nixpkgs/`), `prebuilt-release.nix` | `packaging/` is run by `release.yml`, `ci.yml`, `ci-main.yml`, `revocations.yml` and the distro and Homebrew workflows. `prebuilt-release.nix` is read by the root `flake.nix` and repinned by `release.yml` and `just release`. Signing and verification paths; do not move. |
| Host operations | `ops/` (bootstrap, systemd, Hetzner runners, permissions) | Scripts that mutate host state live here by rule; `workspace-shard.yml` runs `ops/hetzner/job-cleanup.sh`. |
| Examples | `examples/` | `llm-agent`, held by `crates/mvm-cli/tests/agent_workload_example.rs`. |
| Flake entry | `flake.nix`, `flake.lock` | The library flake that workload flakes import. |

In `packages/`:

- `default.nix` is the host package set that `nix/flake.nix` exports:
  `mvmctl.nix`, plus `libkrun.nix`, `libkrunfw.nix` and
  `embedded-rust-toolchain.nix`. `xtask check-kernel-pin-freshness` and
  `scripts/check-cargo-toolchain.sh` check pins among them.
- `rust-platform.nix` supplies the root-pinned compiler to the first-party Rust
  recipes and the embedded-toolchain wrapper; `workspace-unpack.nix` is their
  shared unpack step.
- `mkGuest` (`lib/mk-guest.nix`) calls `mvm-guest-agent.nix`, `mvm-setpriv.nix`
  and `mvm-audit-probe.nix` directly.
- `guest.nix` is a set of guest-side recipes (`mvm-guest-agent*.nix`,
  `mvm-runner.nix`, `mvm-setpriv.nix`, `mvm-gpu-shims.nix`,
  `mvm-sdk-cdylib.nix`, `mvm-egress-client.nix`, `mvm-addon-dns.nix`,
  `mvm-exit-report.nix`) that `nix/flake.nix` exports as Linux packages. It was
  the interface for image flakes. The guest runtime `mvmctl` ships is built
  with cargo instead (`mvm_build::guest_runtime`), and no workflow here builds
  these exports. Tests and gates still read several of the recipes
  (`tests/nix_flake_structure.rs`). Whether to keep or remove the export is
  open under [#4839](https://github.com/tinylabscom/mvm/issues/4839).

## Where things are checked

`check-root-layout` (root allow-list), `check-doc-links` and
`check-cli-help-matches-docs` (docs), `check-adr-coverage` and
`check-spec-hygiene` (specs), `check-conformance` (model). Run them with
`cargo run -p xtask -- <gate>`.

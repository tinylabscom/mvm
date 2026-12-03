# Cleanup inventory (umbrella #4839)

Backing: preview
Validation: none — this records measurements taken on one commit; it is not a claim of enforcement.

Measured at `152ed1cebf1009da677f2298fab8209a49ffe671` (origin/main, 2026-10-31); §1 and §2 were re-verified at `dcc9acc2a59266a3e4c73c4d201b9e17e6914b34` (origin/main, 2026-11-05). It owns no status: the issues
do. Every number below comes from the command printed beside it. Scope is the
three #4839 checklist boxes named in §0; it does not touch #3731.

## 0. Boxes this document addresses

- §1 "Record supported binaries, guest artifacts, targets/features, released contracts, and security invariants. Use the repository graph and verify its coverage."
- §1 "Split the inventory into atomic child workstreams with owners, dependencies, acceptance criteria, and validation commands."
- §6 "Inventory capabilities, flags, environment/configuration options, modes, backends, compatibility layers, and supported combinations; retire only those shown obsolete."

## 1. Supported shape

### 1.1 Graph coverage (what was and was not checked)

Re-run on 2026-11-12 after a full-mode reindex of `main` at `aaf74fcb11` (`codebase-memory-mcp cli index_repository --mode full`, 106,437 nodes, 650,007 edges, `indexed_at` 2026-11-12T17:31:47Z, `generation_matches: true`). Before it, the graph was indexed 2026-10-08 in `fast` mode and excluded the `src/bin` directories of `mvm-hostd` and `mvm-agentd`, so it could not verify the binary list.

- `check_index_coverage` on the binary entry points reports `metadata_match` and no recorded issue for `crates/mvm-cli/src/commands/mod.rs`, `crates/mvm-hostd/src/bin/{mvm-broker,mvm-host-signer,mvm-network-endpoint,mvm-mailbox}.rs`, `crates/mvm-builder-guest/src/bin/{mvm-host-vm-init,mvm-builderd}.rs`, `crates/mvm-agentd/src/bin/{mvm-guest-agent,mvm-runner}.rs`, `crates/mvm-setpriv/src/main.rs` and `src/main.rs`. The three `src/bin` scopes are no longer excluded.
- Known gaps the tool still reports: `crates/mvm-cli/src/commands/build` and `crates/mvm-cli/src/commands/env` are excluded subtrees (by directory name), fuzz corpora, Python virtual environments and caches are excluded, and `Justfile`, `scripts/dev-env.sh`, `crates/mvm-runtime/examples/hvf-egress-guest/init.c`, `crates/mvm-sdk/sdks/typescript/src/protocol/protocol.ts` and `public/tailwind.css` parse partially. `crates/mvm-core/images.lock` is not a source file and is not tracked.
- The coverage signal is best-effort: no recorded issue does not prove completeness. The lists below are still derived from `cargo metadata`, `images.lock`, ADR-001 and CLAUDE.md, with the graph used to confirm that each binary entry point is indexed. The guest agent's entry point is `crates/mvm-agentd/src/bin/mvm-guest-agent.rs` (`[[bin]]` in `crates/mvm-agentd/Cargo.toml`).

### 1.2 Packages and binaries

- `cargo metadata --no-deps --format-version 1` -> **28 packages** (all workspace members), **52 `bin` targets** in 14 packages, re-counted 2026-11-12 at `b9731f0039` (the rest are library-only).

| Package | Bins | Binaries |
|---|---|---|---|
| `mvm-agentd` | 18 | `audit-probe`, `emit_protocol_schema`, `fake-runner`, `mvm-addon-dns`, `mvm-addon-vsock-bridge`, `mvm-builder-agent`, `mvm-display-bridge`, `mvm-egress-client`, `mvm-entrypoint-test-wrapper`, `mvm-exit-report`, `mvm-guest-agent`, `mvm-guest-netinit`, `mvm-oci-entrypoint`, `mvm-ping`, `mvm-runner`, `mvm-seccomp-apply`, `mvm-setpriv-fixture`, `syscall-probe` |
| `mvm-build` | 1 | `mvm-test-image-lock-holder` |
| `mvm-builder-guest` | 3 | `mvm-builderd`, `mvm-host-vm-init`, `stage0-init` |
| `mvm-client` | 2 | `emit_instruction_trust_schema`, `emit_policy_schema` |
| `mvm-contract` | 2 | `emit_assurance_schema`, `emit_pack_spec_schema` |
| `mvm-core` | 2 | `emit_broker_schema`, `mvm-extension-pack-verify` |
| `mvm-fs` | 1 | `mvm-extension-image` |
| `mvm-gpu` | 1 | `mvm-gpu-endpoint` |
| `mvm-hostd` | 11 | `mvm-apfs-snapshot-helper`, `mvm-audit-signer`, `mvm-broker`, `mvm-extension-provider`, `mvm-host-agent`, `mvm-host-signer`, `mvm-hvf-supervisor`, `mvm-libkrun-supervisor`, `mvm-mailbox`, `mvm-network-endpoint`, `mvm-signer-helper` |
| `mvm-hostlib` | 2 | `emit_host_abi_methods`, `emit_host_abi_schema` |
| `mvm-sdk` | 6 | `emit_addon_schema`, `emit_runtime_schema`, `emit_sdk_ctors`, `emit_sdk_env`, `emit_sdk_errors`, `emit_workload_schema` |
| `mvm-setpriv` | 1 | `mvm-setpriv` |
| `mvmctl` | 1 | `mvmctl` |
| `xtask` | 1 | `xtask` |

Roles (from CLAUDE.md, cross-checked against the table): host CLI `mvmctl`; host daemons in `mvm-hostd`; builder-VM binaries `mvm-host-vm-init`, `mvm-builderd`, `stage0-init` (embedded by `mvm-cli/build.rs`) plus `mvm-setpriv`; guest runtime archive `mvm-guest-bins-v<version>.tar.gz` carrying the `mvm-agentd` guest bins, `mvm-setpriv`, `libmvm_host_services.so` (glibc and musl) and the GPU shims; schema emitters `emit_*`; test probes/fixtures (`audit-probe`, `fake-runner`, `syscall-probe`, `mvm-ping`, `mvm-setpriv-fixture`, `mvm-entrypoint-test-wrapper`, `mvm-test-image-lock-holder`).

### 1.3 Guest artifacts and released contracts

- `crates/mvm-core/images.lock` (`schema_version = 2`): image set `image-set/v0.2.4` from `tinylabscom/mvm-images` with a pinned `manifest_sha256`; `[compatibility] builder_boot_abi = 1`; sections `[image_set]`, `[compatibility]`, `[boot_image]`, `[stage0_kernel]` (aarch64 and x86_64 seeds), `[legacy]` (`boot-image/v0.1.5`). Command: `grep -nE '^\[|^(name|release_tag|builder_boot_abi)' crates/mvm-core/images.lock`.
- Image set is the Linux layer only (ADR-054); overlay, SDK sidecars and initramfs are retired roles that `mvmctl` assembles from the guest runtime archive shipped with each release.
- Release artifacts (`.github/workflows/release.yml`): `mvmctl-<target>.tar.gz` (+ `.sha256`, bundle) for `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` (built against musl; Intel macOS is deferred, matrix lines 208-229), each carrying `libmvm_hostlib`; `mvm-guest-bins-v<version>.tar.gz` + `.sha256` + bundles (built by `guest-bins.yml` via `mvmctl dev guest-bins`); deb/rpm packages; signed `checksums-sha256.txt`.
- Guest-bins members (`cli-commands.md` "Guest Binaries", `GUEST_BINS_MANIFEST_FILE` in `crates/mvm-build/src/guest_runtime.rs`): per arch `bin/` (`mvm-guest-agent`, `mvm-guest-netinit`, `mvm-seccomp-apply`, `mvm-display-bridge`, `mvm-runner`, `mvm-egress-client`, `mvm-addon-dns`, `mvm-exit-report`, `mvm-ping`, `mvm-oci-entrypoint`, `mvm-setpriv`), `initramfs/mvm-guest-agent`, `lib/{glibc,musl}/` (`libmvm_host_services.so`, GPU shims), plus `sdk-py/mvm/` and `manifest.json`.
- Contracts: signed `ExecutionPlan`; `.mvmpkg` bundle (`mvm_core::plan::bundle`); image-set contract; builder boot ABI 0/1/2; base-image contract 0/1; C ABIs `mvm_hostlib_*` and `libmvm_host_services.so`; guest-agent vsock protocol.
- Current versions (read from source 2026-11-06 at `d6b4a29f84`; re-grep before relying on them): `mvm_hostlib` ABI 1.13 (`MVM_HOSTLIB_ABI_MAJOR`/`MVM_HOSTLIB_ABI_MINOR` in `crates/mvm-hostlib/src/lib.rs`); bundle manifest `BUNDLE_SCHEMA_VERSION` 7 and `ExecutionPlan` `SCHEMA_VERSION` 1 (`crates/mvm-contract/src/plan/`); image-set reader `IMAGE_SET_SCHEMA_VERSION` 3 with 2 accepted as legacy, `images.lock` `builder_cache_contract` 5; Workload IR 0.2 (`crates/mvm-contract/src/ir/version.rs`); guest vsock `PROTOCOL_VERSION` 2 in `mvm-agentd` and 3 in `mvm-core`.

### 1.4 Targets and features

- Targets: macOS 26+ Apple Silicon HVF (default); macOS 13-25 libkrun (explicit); Linux KVM Firecracker (default builder); QEMU (opt-in); `apple-container` (opt-in); wasm tier. Builder auto-detect: Apple Silicon macOS -> hvf, Linux+KVM -> firecracker, else qemu (CLAUDE.md "Builder backend selection").
- Cargo features per package: see the `features` array of `cargo metadata` above; notable gates are `embed-host-bins`, `manifest-verify`, `release-channel`, `libkrun-sys`, `libkrun-live`, `hvf-live-validation`, `wasm-backend`, `trusted-apfs`, `test-support`, `bdd` (mvm-conformance).

### 1.5 Security invariants

- The ADR-001 claims table (`specs/adrs/001-microvm-security-posture.md`, the table headed `| # | Claim | Witnesses | Authority | Status |`) has **21 numbered rows** (re-checked 2026-11-05: rows 1-21 at `specs/adrs/001-microvm-security-posture.md` lines 947-967). CLAUDE.md's text says "rows 1–19" and names claims 1–20; the table is authoritative (and has 21). That prose lag is a doc discrepancy to fix, not a code one.
- `xtask` registers 88 distinct `check-*` names (`grep -oE '"check-[a-z0-9-]+"' xtask/src/main.rs | sort -u | wc -l`); the CI gate list is derived from the workflows, not from `check-all`. Local entry points: `just ci`, `just check gated`, `just lint fmt`, `just lint clippy`, `just test doc`.
- Standing invariants: no NIC in any workload or builder VM (`check-single-network-path`); no SSH in microVMs; host Nix never used; vsock-only auditable data plane.

## 2. Child workstreams

Owners: the issue has no assignees and the repository has no CODEOWNERS, so an owner here is the accountable role, not a person. `maintainer` is the repository maintainer, who decides scope and merges; it stands until a named person takes a workstream. `runtime owner`, `producer and consumer owners` and `PS-21 coordinator` are the roles the umbrella's own tracking comments already use for the native/release, final archive/public consumer and evidence-closure lanes. A named assignee replaces the role. Box numbers are the line of the checkbox in the #4839 body at the time of the original mapping and have drifted since; match by text. "Blocked" names what must land first. Status lives in the issues, not here.

| WS | Owner | Boxes (body line) | Doable now? | Depends on / blocked by | Acceptance | Validation |
|---|---|---|---|---|---|---|
| W1 Baseline | maintainer | 369, 370 | yes (this document) | none | §1-§2 re-verified against the current commit; every row cites a command | `cargo metadata --no-deps --format-version 1`; `cargo run -q -p xtask -- check-spec-hygiene` |
| W2 Slop and duplication | maintainer | 374, 375, 376, 377 | yes, per crate | W1 | no narration or history comments; one authority per helper; narrowed public APIs | `just lint clippy`; `cargo nextest run --workspace` |
| W3 Dependencies and crates | maintainer | 386 | yes | W1; #4542 | each first-party crate and feature has a consumer or is removed end to end | `cargo metadata`; `just check gated` |
| W4 Release compilation | maintainer | 394, 396 | needs a release build | W1; a quiet host | cache and rerun causes measured; fix shown in the real release workflow | `cargo build --release --timings`; release workflow run |
| W5 Toolchain, dev, CI | maintainer | 400, 405 | partly | #4840 (box 400) coordinated with #4657 and #4412; box 405 needs W3 | local validation matches the owning CI gates; platform, WASM, fuzz, eBPF, supply-chain coverage kept | `just ci`; workflow runs |
| W6a Rust review | maintainer | 412 | yes, per change | W2, W3 | ownership, cancellation, cleanup and panic paths reviewed for touched code | `cargo nextest run --workspace` |
| W6b Tests | maintainer | 413 | yes | W2 | existence/text tests replaced by outcome tests; BDD kept | `cargo nextest run --workspace`; `cargo test -p mvm-conformance --features bdd` |
| W6c Docs | maintainer | 415, 463 | after W2-W6b | all code workstreams | docs, CLI reference, recipes and CI match behaviour | `check-doc-links` |
| W7 Thin CLI over MvmClient | PS-21 coordinator | 219, 220, 221, 223, 224, 245, 247 | yes, library side first | #3730, #4412-#4416 | zero production CLI reaches; typed client plus hostlib/SDK parity; Studio runs without subprocess backfill | `check-thin-cli`; `check-no-cli-shellout`; client public-API tests |
| W8 HVF recovery lifetime | runtime owner | 246, 254, 255, 256, 257 | no: the separate owner process and its recovery contract were removed (ADR-061 §"Decision record 022"); boxes resume on the in-process HVF path | #4655; boxes 255-257 blocked by 254, then 257 by the landed product implementation | recovery receiver contract verified; failure-path evidence; Firecracker-only gates removed after landing | per-box focused tests; macOS HVF run |
| W9 Secrets | maintainer | 235 | yes | `specs/contracts/secret-store-kms-contract.md` | library-owned local provider seam with authorization, audit and secret-safe types | `cargo nextest run -p mvm-core -p mvm-client` |
| W10 Demo critical path | runtime owner; producer and consumer owners | 133, 140-151, 156, 157, 158, 427 | no | each blocked by its owning issue (#4764 release, #4655, #4511, #4510, #4509, #4508, #4507, #4391, mvm-packs#84/#77/#76/#31); 133 and 157 need a live HVF run, 158 needs all twelve | final-candidate HVF witness with correlated allow/deny audit | per issue |
| W11 PS-06 Firecracker | runtime owner | 443, 444, 445, 446, 447, 448 | 443 yes; 448 is a design decision | 444-447 blocked by 448 (process-host design) and by a released Linux producer | persistent lifecycle, metadata preserved, genuine producer witnessed | Linux KVM host runs |
| W12 Image and pack trust | producer and consumer owners | 328, 329, 330, 331, 332, 333 | verification only | mvm-images#49/#64, #4100, #4764; 333 needs publication across architectures | image identity distinct from application identity; revocation authorities separate; atomic publication | `check-claim-catalog`; release verification workflow |
| W13 Accepted contracts (ADR review) | maintainer | 347, 348, 349, 350, 351, 353, 354, 355, 357 | yes, as doc-and-witness reconciliation | #3422-#3426, #4184 (347); #4788 (348); #4577 (357) | each ADR clause maps to a retained, fresh witness | `check-adr-coverage`; `check-witness-citations`; `check-asserted-absence` |
| W14 Studio and MVMD | maintainer | 338, 339 | coordination only | Studio PR 29; MVMD repository | adapter and contract boundaries preserved, nothing duplicated | cross-repository review |
| W15 Protected goals and security posture | maintainer | 301, 302, 321 | 321 yes; 302 needs a quiet host and a KVM or HVF machine | W1 (321); applicable backends (302) | claims mapped to enforcement and witnesses; cold and warm startup evidence recorded | `check-claim-catalog`; bench commands |
| W16 Legacy retirement | maintainer | 267, 268, 269 | yes, per interface | W1; consumer proof per item | each removed interface named with callers, docs, fixtures and CI updated together | `rg` of the removed name; `just ci` |
| W17 Umbrella completion | maintainer | 158, 210, 460, 461, 462 | no | all above | every child complete or linked to a disposition; final before/after evidence | `cargo fmt --all --check`; `cargo test --workspace`; `cargo clippy --workspace -- -D warnings`; `just check gated` |

Count: 78 boxes in `/tmp/boxes.txt` at the time of writing; box 158 appears in both W10 and W17 by design.

Open issues referenced in the umbrella body were 40 at the first measurement (`gh issue view` on every `#NNNN`); re-run before relying on that.

### 2.1 Duplicated helpers: what is left and why

Measured at `b9731f0039`. `sha256_hex` of a byte slice now has one authority, `mvm_contract::hash::sha256_hex`; the copies in `mvm-runtime` (`artifacts.rs`) and the `mvm-build` fixture example call it. Command: `rg -n 'fn (sha256_hex|copy_tree)\b' crates`.

- `sha256_hex` in `mvm-cli/build.rs` and `mvm-builder-guest/src/builder_boot/payload.rs`: neither crate has an `mvm-contract` edge by design (build script and builder-VM guest closure); kept.
- `sha256_hex` in `mvm-compiler/src/pack/python/mod.rs`: not a hasher, it validates a `sha256:` string; a different function under the same name.
- `sha256_hex_of` in `mvm-build/stage0_kernel.rs` and `sha256_hex` in `mvm-cli/.../image/cache.rs`: file hashing and digest-string parsing; different contracts.
- `copy_tree` in `mvm-cli/.../image/materialize.rs`: recreates symlinks, silently skips devices and FIFOs (unpacked OCI tree); iterative.
- `copy_tree` in `mvm-runtime/.../builder_runner/driver_builder.rs`: recreates symlinks, removes what an earlier build left, and refuses devices and FIFOs with an error (guest-written output).
- `copy_tree` in `mvm-client/.../pack_scenario/fs.rs`: refuses symlinks, enforces depth and entry budgets and records file hashes; a bounded reader, not a plain copier.
- `copy_tree` in `mvm-build/examples/mvm-app-deps-fixture-tool.rs`: skips symlinks and non-files; example only.
- `copy_tree` in `mvm-builder-guest/src/bin/stage0-init.rs`: seed environment with no `mvm-fs` or `mvm-contract` edge; overwrites symlinks and copies every non-directory.
- `read_manifest`: the definitions return different types and no two are identical, so none is merged.

The host-side Rust copies differ in symlink, special-file and pre-existing-destination handling, so merging them would change behaviour; each stays as recorded.

### 2.1a Free functions defined in three or more crates

Rule: no free function name is defined in three or more crates unless a reason is recorded here. Reproduce with the scan below (non-test code, column-0 `fn` only, so methods and trait-impl methods are excluded; `main`, `new` and `default` skipped). The current output is 92 names, each covered by a row. A second pass that hashed every body after whitespace removal found only three identical bodies across crates: `workspace_root_from_manifest_dir`, `default_vcpus` and `invalid`.

```python
import subprocess, re, collections
defs = collections.defaultdict(set)
pat = re.compile(r'^(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)')
for f in subprocess.check_output(['git', 'ls-files', 'crates/*.rs']).decode().split():
    m = re.match(r'crates/(?:deps/)?([^/]+)/(.*)', f)
    if re.search(r'(^|/)(tests|benches|examples|fuzz)/|tests?\.rs$', m.group(2)):
        continue
    lines = open(f).read().split('\n')
    for i, l in enumerate(lines):
        if l.startswith('#[cfg(test)]') and lines[i + 1].startswith('mod '):
            break
        d = pat.match(l)
        if d and d.group(1) not in ('main', 'new', 'default', 'run'):
            defs[d.group(1)].add(m.group(1))
for n, c in sorted(defs.items()):
    if len(c) >= 3:
        print(n, ' '.join(sorted(c)))
```

Folded onto one authority (gone from three or more crates):

- `pid_alive` (was `mvm-backends` x3, `mvm-hostd`, `mvm-vmm` x2): every caller now calls `mvm_vmm::host::process_liveness::pid_is_alive`, and the `read_pid` wrappers over `read_pid_file` are gone with them. The `mvm-host-agent` copies were a bare `kill(pid, 0) == 0` plus an unfiltered parse; the shared probe also refuses pid 0 and 1 and treats a zombie as gone, so a stale worker marker can no longer address the caller's own process group. Remaining `pid_alive`: `mvm-build` (`image_lock.rs`, `u32` owner record, raw `kill`, where EPERM must read as stale) and `mvm-runtime` (`standby_pool.rs`, a `u32` adapter over the same probe).
- `sha256_file` (was `mvm-build`, `mvm-cli`, `mvm-core`): the `mvm-cli` wrapper is gone; `mvm-build`'s converts into `Sha256Hex` and its error type.
- Streaming file hashing in `mvm-runtime` (two `hash_file` copies) now calls `mvm_core::crypto::image_verify::sha256_file`, and `mvm-build`'s `file_digest` is a one-line call to it.

Kept, by reason. Each name below is defined in three or more crates and is not one function:

- Per-crate macro: `workspace_root_from_manifest_dir` expands `env!("CARGO_MANIFEST_DIR")`, which names the crate that contains the call, so a shared copy would return the wrong directory.
- One protocol, one frame and error type each (a shared reader would need a generic over them and would change error text): `read_frame`, `write_frame`, `encode_frame`, `encode_response`, `read_request`, `read_response`, `write_response`, `decode`, `parse`, `parse_args` (each binary's own flags), `parse_head`, `parse_number`, `read_u16`, `read_u32`, `read_u64` (different cursor types, endianness and error types), `hex_nibble` (`Option` vs `Result`, lower-only vs both cases), `is_sha256_hex` (lower-only vs either case; the `mvm-core` copy is crate-private). `exchange` is three unrelated exchanges: the guest agent's reply to a pending mailbox reader (`mvm-agentd`, `mailbox_reader.rs`), the length-prefixed client request and typed reply to the mailbox service (`mvm-core`, `mailbox/frame.rs`), and the HVF stop-gate nonce challenge (`mvm-hostd`, `supervisor/lifecycle/hvf_stop.rs`); each has its own stream, message and error type.
- Constructors into the crate's own error enum, so they cannot share a body: `io_at`, `io_error`, `invalid`, `error`, `refusal_message`, `refuse`, `refused`.
- Filesystem helpers with different safety contracts (symlink, mode, `O_NOFOLLOW`, directory, size-limit or durability behaviour): `copy_file`, `copy_tree`, `copy_artifact`, `create_private_dir`, `private_directory`, `directory`, `write_private`, `remove_if_present`, `sync_dir`, `read_regular`, `read_record`, `read_manifest`, `record_path`, `manifest_path`, `load_index`, `load`, `validate_manifest`, `safe_join`, `walk`, `scan`, `path`, `read`, `non_empty`.
- Digests of different things: `hash_file` (guest-agent source stamp, workspace graph, pack stream, chunked manifest, warm artifact with size and regular-file check), `file_digest` (`mvm-client` returns `Option` for a missing file; `mvm-fs` digests a chunk list), `digest`, `sha256_hex` (rows above), `canonical`, `seal`.
- `default_vcpus`: `mvm-cli` delegates to `mvm_client::default_vcpus` for its clap defaults; `mvm-core`'s is a `u8` serde default.
- Verb names for unrelated functions with different signatures and domains (service loops, request handlers, build steps, lifecycle calls): `accept_loop`, `admit`, `answer`, `append`, `assemble`, `call`, `check`, `classify`, `configure`, `connect`, `create`, `dispatch`, `emit`, `enabled`, `evaluate`, `execute`, `handle_connection`, `info`, `install`, `list_sessions`, `lock`, `offer`, `open`, `prepare`, `remove`, `render`, `report`, `resolve`, `run_build`, `serve`, `start`, `store`, `take`, `validate`, `verify`, `write`, `write_entry`.

## 3. Capability and flag inventory

§3.1-§3.3 were first derived from the clap definitions (no built binary then). Per-verb flags come from `mvmctl <verb> --help`. Source method: `rg -c '^\s*#\[arg\('` -> 901 `#[arg]` attributes; `derive(...Subcommand)` -> 58 matches; `derive(...Args)` -> 213. A script then parsed every `Subcommand` enum for its variants.

### 3.1 Global flags (struct `Cli`, `commands/mod.rs`)

`--log-format`, `--fc-version`, `--builder <libkrun|qemu|hvf|firecracker>`, `--kernel-source <compile|download|auto>`, `-v/--verbose` (alias `--debug`).

### 3.2 Top-level verbs (enum `Commands`)

Visible: machine, build, dev, deploy, deployments, kernel, generate, template, init, doctor, backend, prepare, explain, why, bench, plugin, completions, watch, pack, run, bootstrap, env, manifest, image, shell-init, ops, network, catalog, cache, pool, secret, bundle, trust, policy, pull, search, agent-session, deps, capture, artifact. Hidden: dashboard, `__sdk-no-vm`, `__builder-vm-bootstrap`, `__builder-egress-supervisor`, `__builder-shell-job`, storage, reconcile, seccomp-audit, persistent-builder, `__qemu-vsock-bridge`.

### 3.3 Subcommand enums (script output)

- `commands/agent_session.rs` `AgentSessionAction` (7): `open`, `ls`, `show`, `park`, `resume`, `renew`, `replay`
- `commands/backend/mod.rs` `BackendCmd` (4): `list`, `add`, `remove`, `detect`
- `commands/build/group.rs` `BuildCmd` (9): `compile`, `validate`, `kernel`, `runtime-overlay`, `sdk-sidecar`, `address`, `image-set`, `guest-bins`, `export-template` (hidden)
- `commands/build/kernel.rs` `Cmd` (1): `build`
- `commands/build/persistent_builder.rs` `Sub` (4): `start`, `submit`, `stop`, `status`
- `commands/build/runtime_overlay.rs` `Cmd` (1): `build`
- `commands/build/sdk_sidecar.rs` `Cmd` (1): `build`
- `commands/bundle/mod.rs` `BundleAction` (4): `fetch`, `push`, `install`, `gc`
- `commands/capture/mod.rs` `CaptureCmd` (3): `project`, `resolve`, `verify`
- `commands/catalog/mod.rs` `CatalogAction` (3): `list`, `search`, `info`
- `commands/deployments/mod.rs` `DeploymentsAction` (1): `ls`
- `commands/deps/mod.rs` `DepsAction` (5): `inspect`, `audit`, `capture`, `install`, `capture-live`
- `commands/env/caller_identity.rs` `Action` (2): `enroll`, `show`
- `commands/env/group.rs` `EnvCmd` (8): `caller-identity`, `bootstrap`, `cleanup`, `uninstall`, `update`, `verify-release`, `verify-runtime`, `sign`
- `commands/generate.rs` `GenerateAction` (3): `sdk`, `template`, `prompt`
- `commands/image/boot/mod.rs` `BootAction` (4): `status`, `check`, `update`, `verify`
- `commands/image/dev.rs` `DevAction` (1): `ensure`
- `commands/image/mod.rs` `ImageAction` (8): `build-layer`, `pull`, `ls`, `inspect`, `rm`, `boot`, `dev`, `revocations`
- `commands/image/revocations.rs` `Action` (2): `update`, `status`
- `commands/manifest/alias.rs` `AliasAction` (3): `set`, `rm`, `ls`
- `commands/manifest/mod.rs` `ManifestAction` (8): `ls`, `info`, `rm`, `prune`, `verify`, `tag`, `alias`, `export-oci`
- `commands/manifest/tag.rs` `TagAction` (3): `add`, `rm`, `ls`
- `commands/mod.rs` `Commands` (50): `machine`, `build`, `dev`, `deploy`, `deployments`, `kernel`, `generate`, `template`, `init`, `doctor`, `backend`, `dashboard` (hidden), `prepare`, `explain`, `why`, `bench`, `plugin`, `completions`, `watch`, `pack`, `run`, `__sdk-no-vm` (hidden), `bootstrap`, `__builder-vm-bootstrap` (hidden), `__builder-egress-supervisor` (hidden), `__builder-shell-job` (hidden), `env`, `manifest`, `image`, `storage` (hidden), `shell-init`, `ops`, `network`, `catalog`, `cache`, `pool`, `reconcile` (hidden), `secret`, `bundle`, `trust`, `policy`, `pull`, `search`, `agent-session`, `deps`, `capture`, `artifact`, `seccomp-audit` (hidden), `persistent-builder` (hidden), `__qemu-vsock-bridge` (hidden)
- `commands/ops/attest.rs` `AttestAction` (3): `export`, `verify`, `status`
- `commands/ops/audit.rs` `AssetAction` (1): `id`
- `commands/ops/audit.rs` `AuditAction` (16): `tail`, `verify`, `sessions`, `asset`, `prune`, `show`, `posture`, `verify-cert`, `publish-root`, `prove`, `verify-inclusion`, `provenance`, `receipts`, `decisions`, `usage`, `transcript`
- `commands/ops/audit.rs` `ProvenanceAction` (1): `export`
- `commands/ops/audit.rs` `ReceiptsAction` (2): `export`, `verify`
- `commands/ops/audit.rs` `DecisionsAction` (6): `list`, `show`, `export`, `trace`, `impact`, `similar`
- `commands/ops/cache.rs` `CacheAction` (4): `prune`, `info`, `status`, `repair`
- `commands/ops/config.rs` `ConfigAction` (3): `show`, `edit`, `set`
- `commands/ops/group.rs` `OpsCmd` (3): `metrics`, `config`, `mcp`
- `commands/ops/mcp.rs` `Transport` (1): `stdio`
- `commands/ops/network.rs` `NetworkAction` (4): `create`, `list`, `inspect`, `remove`
- `commands/ops/secret.rs` `SecretAction` (7): `put`, `get`, `set`, `login`, `providers`, `ls`, `rm`
- `commands/ops/transcript.rs` `TranscriptAction` (5): `arm`, `disarm`, `reconcile`, `list`, `export`
- `commands/pack/mod.rs` `PackAction` (15): `ls`, `rm`, `system`, `list`, `rollback`, `prune`, `download`, `update`, `info`, `verify`, `lock`, `compile`, `search`, `pull`, `registry`
- `commands/pack/mod.rs` `SystemAction` (5): `list`, `rollback`, `prune`, `download`, `update`
- `commands/pack/registry/mod.rs` `RegistryAction` (5): `install-local`, `ls`, `rm`, `update`, `revocations`
- `commands/pack/registry/revocations.rs` `Action` (1): `update`
- `commands/plugin.rs` `PluginAction` (2): `list`, `install`
- `commands/policy.rs` `PolicyAction` (5): `resolve`, `show`, `validate`, `diff`, `groups`
- `commands/pool.rs` `PoolAction` (3): `warm`, `status`, `refill` (hidden)
- `commands/storage/mod.rs` `StorageAction` (2): `info`, `gc`
- `commands/template.rs` `TemplateAction` (3): `list`, `search`, `info`
- `commands/trust/instructions.rs` `InstructionsAction` (4): `init`, `sign`, `verify`, `policy`
- `commands/trust/mod.rs` `TrustAction` (7): `add`, `list`, `remove`, `instructions`, `attest`, `receipt`, `audit`
- `commands/vm/artifact.rs` `Cmd` (4): `model-inspect`, `model-validate`, `model-config`, `model-build`
- `commands/vm/checkpoint.rs` `CheckpointCmd` (7): `create`, `restore`, `ls`, `rm`, `fork`, `diff`, `verify`
- `commands/vm/exec.rs` `ReceiptAction` (1): `verify`
- `commands/vm/fs.rs` `FsCmd` (7): `read`, `write`, `ls`, `stat`, `mkdir`, `rm`, `mv`
- `commands/vm/group.rs` `VmCmd` (23): `pause` (hidden), `resume` (hidden), `snapshot` (hidden), `save` (hidden), `checkpoint` (hidden), `cp` (hidden), `fs` (hidden), `proc` (hidden), `prompt`, `diff`, `apply`, `undo`, `redo`, `replay` (hidden), `display`, `wait` (hidden), `boot-report` (hidden), `set-ttl` (hidden), `telemetry`, `sandbox` (hidden), `session` (hidden), `volume` (hidden), `rekernel`
- `commands/vm/proc.rs` `ProcCmd` (6): `start`, `ls`, `signal`, `kill`, `stdin`, `wait`
- `commands/vm/sandbox.rs` `SandboxAction` (1): `gc`
- `commands/vm/session.rs` `Cmd` (10): `ls`, `info`, `kill`, `set-timeout`, `start`, `attach`, `exec`, `run-code`, `console`, `reap`
- `commands/vm/snapshot.rs` `SnapshotCmd` (2): `ls`, `rm`
- `commands/vm/volume.rs` `VolumeCmd` (10): `create`, `unlock`, `lock`, `catalog`, `snapshot`, `restore`, `delete`, `mount`, `ls`, `unmount`

TOTAL 57 enums 315 variants


Caveat: the script is a regex over source, so variant names use the kebab-case of the Rust name unless `name =` is set, and a `rename_all` attribute would be missed.

### 3.4 Environment knobs

Documented as removed or non-existent:

| Knob | Source of the statement | Status in code |
|---|---|---|---|
| `MVM_NETWORKING`, `MVM_GATEWAY_BIN` | CLAUDE.md: gone with the gateway | no literal anywhere |
| `MVM_ACK_UNRESTRICTED_NETWORK` | CLAUDE.md claim 10: never existed | no literal, and no public doc names it any more |
| `MVM_NO_VM` | read by the SDKs (`__sdk-no-vm`) | not a Rust literal |

### 3.5 Backend x platform x feature combinations

> Superseded in part: the `attestation-tpm2` feature and its `tss-esapi`
> dependency were removed by [#6071](https://github.com/tinylabscom/mvm/pull/6071);
> the feature counts below are as measured on the commit above.

Selectors come from `BACKEND_DESCRIPTORS` in `crates/mvm-runtime/src/catalog.rs` (selector, aliases, tier); the platform column is `public/src/content/docs/reference/platform-support.md` plus CLAUDE.md's builder section. Eight `BackendKind`s exist (`crates/mvm-contract/src/protocol/vm_backend.rs:1276`).

| `--hypervisor` selector (alias) | Tier | Workload host | Builder role | Auto-detected? | Cargo gate |
|---|---|---|---|---|---|---|
| `firecracker` | 1 | Linux with `/dev/kvm`, x86_64 and aarch64 | default builder on Linux+KVM; persistent builder refuses it | yes (workload default) | none |
| `hvf` (`hypervisor`) | 2 | macOS 26+ Apple Silicon | default builder on Apple Silicon macOS | yes on macOS 26+ | `hvf-live-validation` for the live lane only |
| `libkrun` (`krun`) | 2 | macOS 13-25 Apple Silicon (preview); builds on Linux/KVM only via explicit `--builder libkrun` | explicit only, never auto-detected, never a fallback | no | `libkrun-sys`, `libkrun-live`, `builder-libkrun` (default in `mvm-build`) |
| `qemu` | 2 | any host; Linux without `/dev/kvm` runs TCG | auto-detect answer for every host that is neither Apple Silicon nor Linux+KVM | no | none |
| `apple-container` (`container`) | 2 | macOS Apple Silicon, HVF runner with Apple's container kernel | none | never (opt-in) | none |
| `wasm` | 3 | host `wasmtime`, claim-free, no guest network | none | never | `wasm-backend` |
| `web-linux` | 3 | browser (QEMU-Wasm), claim-free | none | never | none |
| `mock` | 3 | tests; refused outside `test-support` builds (`AnyBackend::require_hypervisor_selectable`, `crates/mvm-runtime/src/backend.rs:395`) | none | no | `test-support` |

Builder selector (`--builder` / `MVM_BUILDER_BACKEND`): `hvf`, `firecracker`, `libkrun`, `qemu`; `builder_attempt_order` (`crates/mvm-build/src/builder_backend_select.rs:558`) returns one element, so there is no fallback. `docker` is refused outright (`backend.rs:396`).

Host/architecture lanes CI actually builds or smokes (from `strategy.matrix` in `.github/workflows`, parsed with PyYAML; re-derive with the one-liner in §4):

| Workflow job | Lanes |
|---|---|---|
| `release.yml` `build` | `aarch64-apple-darwin` (macos-latest); `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` (both ubuntu-24.04; the x86_64 one builds the musl target) |
| `release-smoke.yml` `first-run-smoke` | macOS+HVF (self-hosted M1), Linux+Firecracker (ubuntu-24.04) |
| `ci-main.yml` `test-musl-confinement` | `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` |
| `homebrew-smoke.yml` | ubuntu-latest, ubuntu-24.04-arm, macos-26 |
| `distro-packages.yml`, `installer-compat.yml` `distro` | debian:stable, ubuntu:24.04, fedora:latest, rockylinux:9, each x86_64 and aarch64 |
| `e2e-docs.yml` | Linux/Firecracker 2 shards; macOS 2 shards |
| `publish-npm.yml`, `publish-pypi.yml`, `sdk-registry-smoke.yml` (SDK hostlib) | darwin-arm64, linux x64/arm64 gnu, linux x64 musl (npm) |

Not covered by any matrix row: libkrun, QEMU, `apple-container`, `web-linux` and `wasm` as workload backends have no per-backend platform lane here; they run inside the generic workspace shards or feature-gated tests. Whether that is deliberate is not decided in this document.

Cargo features: 90 non-default features across 17 of the 28 packages (`cargo metadata --no-deps --format-version 1 --offline`). Defaults: `mvm-contract` -> `protocol`; `mvm-build` -> `builder-libkrun`; `mvm-client` -> `manifest-verify`; `mvmctl` -> `mvm-cli/manifest-verify`. The root `mvmctl` package re-exposes `attestation-tpm2 dev embed-host-bins host hostd-transport hvf-live-validation libkrun-live libkrun-sys native-caller-identity release-artifact-bootstrap release-channel template-registry-s3 test-support trusted-apfs user`. Feature-conditional behaviour that changes a supported combination: `embed-host-bins` (release/CI builds always on), `manifest-verify` (without it self-update and image verification cannot run), `release-channel`, `contributor-bootstrap` (source-checkout bootstrap), `trusted-apfs`, `custom-dns`, `ebpf-telemetry`, `network-perf`.

### 3.6 Live compatibility layers

| Layer | What is still accepted | Reader | Retirement condition |
|---|---|---|---|---|
| Builder boot ABI 0 / 1 / 2 | `BuilderBootAbi::{LEGACY=0, PAYLOAD=1, NO_MVM_BINARY=2}` (`crates/mvm-core/src/image_set/boot_abi.rs:38-44`). With a boot payload source registered the range is 0..=2 (`WITH_PAYLOAD`, `:78`); without one only 0 (`LEGACY_ONLY`, `:71`) (`crates/mvm-builder-guest/src/builder_boot/abi.rs:15-23`). `images.lock` pins ABI 1. | `supported_image_abis`, `crates/mvm-build/src/builder_boot/stage.rs:45` | published builder image declares ABI 2 (mvm-images change, CLAUDE.md) |
| Image-set retired roles | `ImageSetRole::RetiredGuestRuntime` (`crates/mvm-core/src/image_set.rs:446`): overlay, `{"sdk_sidecar": libc}`, initramfs members parsed, never selected or fetched; also skipped at `crates/mvm-core/tests/bundle_export_boot_assets.rs:290` | image-set parser | mvm-images drops the `mvm` input |
| Portable `.mvmpkg` boot assets | `BOOT_ASSET_OVERLAY_ROLE`, `BOOT_ASSET_INITRAMFS_ROLE` (`crates/mvm-core/src/plan/bundle.rs:995,1000`), the one remaining reader of overlay/initramfs members | bundle export | replacement decided in #3928 |
| Base-image contract 0 / 1 | `BaseImageContractRange::SUPPORTED` = `LEGACY(0)..=LINUX_LAYER(1)` (`crates/mvm-core/src/image_set/base_contract.rs:78`); a set declaring none is read as 0 by `base_image_contract_or_legacy` (`crates/mvm-core/src/image_set.rs:299`); marker `/etc/mvm/base-image-contract` (`base_contract.rs:38`) | image-set acquisition | mvm-images declares a contract (tinylabscom/mvm-images#64), then 0 can be dropped |
| `builder_boot_abi_or_legacy` | a set with no declared ABI is read as 0 (`crates/mvm-core/src/image_set.rs:318`) | same | same as ABI 0 |
| `--hypervisor` aliases | retained: `container` -> apple-container (named in CLAUDE.md and `reference/architecture.md`). Intentionally removed: `krun` and `hypervisor` (only the catalog tests named them). `AnyBackend::require_hypervisor_selectable` now refuses any name the catalog does not recognise, so a typo no longer runs Firecracker; `from_hypervisor` keeps its default only for internal callers that pass a vetted name | `require_hypervisor_selectable` at every CLI entry point | n/a |
| `MVM_BUILDER_BACKEND` retired names (retained) | unknown values warn and fall through to auto-detect. Kept: CLAUDE.md documents it as the selection contract and `builder_backend_select.rs` tests pin it; refusing instead is a behaviour change that needs its own decision | `builder_backend_select.rs` | a decision to refuse unknown names |
| `[legacy]` section in `images.lock` (intentionally removed) | `boot-image/v0.1.5` pin: its only reader was a parse-and-compare test (`LegacyImageTrain`); no code selected it and `release-boot-image.yml` no longer exists | removed | n/a |
| Subcommand aliases (retained) | `ls` (machine ps), `console` (machine attach), `checkpoint` (volume snapshot), `app`/`volume` (run flags `--application`/`--mount`), `--debug` for `-v`: each is named in `public/src/content/docs/reference/cli-commands.md`, guides or tests, so it has a consumer. Found by `rg 'visible_alias' crates/mvm-cli/src` | clap | a consumer-free alias is deleted, not retained |
| Subcommand aliases (intentionally removed) | hidden aliases `list` (agent-session, manifest), `show`, `delete` (manifest), `new`/`ls`/`rm` (network), `ls`/`rm` (trust), `status` (caller identity): no docs, fixtures, CI or packaging named them; the canonical names (`ls`, `info`, `rm`, `create`, `list`, `remove`, `show`) are unchanged | removed | n/a |
| Hidden verbs and flags (retained, not yet proven unreachable) | 34 `hide = true` sites. Internal re-exec verbs (`__builder-*`, `__qemu-vsock-bridge`, `__sdk-no-vm`) are spawned by mvmctl itself and are required; the `vm/group.rs` hidden verbs are classified dispatchable by `commands/tests.rs:584`. Each remaining one needs a per-verb caller proof before deletion | clap | per-verb proof |
| Legacy pack signing identity and cutoff (intentionally removed) | The `mvm-templates` publish-workflow identity, its 2026-11-06 cutoff, `registry_pack/historical.rs` and the nine-digest allow-list: every published bundle in `tinylabscom/mvm-packs` main is signed under the current identity, and the built-in policy trusted the old one only before the cutoff. The built-in `agent`/`runtime`/`mvm` policy now lists the current identity alone; a bundle signed only under the old one is refused (`a_pack_signed_only_under_the_former_identity_is_refused_by_the_built_in_policy`). An operator policy may still name the old identity as a plain string | removed | n/a |
| `legacy_portable_runtime.rs` (security boundary, **live**) | `VerifiedLegacyPortableRuntime` (858 lines) verifies an original schema-4 portable `.mvmpkg` with its overlay, verity and initramfs boot assets against the host trust store (`FsTrustStore`, `verify_plan_bundle`, `select_boot_asset_members`). Class: signed-bundle verification, not compatibility sugar. Not expired: it has a production producer, `LegacyPortableRuntimeProof` is built in `mvm-client/src/launch/bundle_runtime.rs:175` and attached at `:272` for an installed bundle whose boot assets carry no CLI runtime | `runtime_evidence.rs:148-162,380,540-542,781`; `checkpoint/runtime_binding.rs:61-71`; `mvm-vmm/src/host/runtime_meta.rs:440`; `mvm-vmm/src/fc/runtime_artifacts.rs:177`; `mvm-runtime/src/universal_initramfs.rs:117`; `mvm-hostd/src/plan_admission/assurance_runtime.rs:56`; SDK host-ABI type `LegacyPortableRuntimeProof`; documented at `reference/cli-commands.md:176` | same condition as the portable `.mvmpkg` boot-asset row above: replacement decided in #3928, plus no persisted checkpoint still carrying `RuntimeLaunchBinding::LegacyPortable` |
| `legacy_bundle_runtime.rs` (security boundary, **no in-tree producer found**) | `VerifiedLegacyBundleRuntime` (595 lines) verifies a pinned bundle for a legacy image whose runtime is baked into its rootfs (the builder-boot-ABI-0 shape) and re-checks the selected rootfs and initrd against signed artifact roles. Class: signed-bundle verification. No date-based expiry exists. A grep for non-test constructors of `LegacyBundleRuntimeProof` or `legacy_bundle_runtime = Some` finds only the `fixtures` module (`cfg(any(test, feature = "test-support"))`), tests and the binding's config-restoring match in `protocol/runtime_release.rs`; the live entry points are a deserialized operator input and persisted metadata, so a producer outside this tree or an old checkpoint cannot be ruled out by reading | `ProviderWorkloadConfig.legacy_bundle_runtime` (`mvm-hostd/src/operator_admitted_trial_booter.rs:151,703`, `Deserialize`); persisted `RuntimeLaunchBinding::LegacyBundle` read at restore (`checkpoint/runtime_binding.rs:96-117`, `mvm-vmm/src/host/runtime_meta.rs:427-433`, `mvm-vmm/src/fc/runtime_artifacts.rs:176,196`); `runtime_evidence.rs:288-309,550-555`; `env/verify_runtime.rs:79-80,177-188` (refuses it); SDK host-ABI types in `host_abi.py`/`host_abi.ts` (hostlib ABI 1.7); `cli-commands.md:176` | no deserialized producer and no retained checkpoint carries a `legacy_bundle` binding, which needs a measurement this inventory did not take |
| `runtime_evidence.rs` and `runtime_evidence/namespace.rs` (current boundary, **not legacy**) | `verify_runtime_for_launch`, `verify_release_runtime_for_launch`, `verify_runtime_binding`, the lifecycle lease and the owner-only namespace root authenticate the guest runtime a launch binds, for the current release, source and CLI-assembly paths. Only the `LegacyBundle` and `LegacyPortable` arms (`:36-37,148-162,288-380,540-555`) are legacy; the file is not a deletion candidate | callers in `mvm-client` (`launch/bundle_runtime.rs`, `launch/runtime_source.rs`, `portable_boot_assets.rs`), `mvm-cli` (`fork_vm_full.rs`), `mvm-hostd` and `mvm-conformance` | n/a; only its two legacy arms follow the rows above |
| `mvmctl env verify-runtime` (`env/verify_runtime.rs`, current diagnostic, **not legacy**) | Offline release-only report; it refuses a config carrying either legacy proof (`:79-80`), so it is not a reader of the legacy layers. Registered in `env/group.rs:14` | clap | n/a |
| `LEGACY_AGENT_UID = 990` (format compatibility, **live**, adjacent, not a signing identity) | `crates/mvm-builder-guest/src/builder_agent_uid.rs:19`: builder images built before mkGuest fixed its account set name the agent at 990 and have no 901; the image's own `/etc/passwd` decides (`agent_uid_for_image`). The published ABI 1 builder image is one of them | `agent_uid_for_image` at builder boot | a published builder image whose `/etc/passwd` names 901 replaces every pinned one (mvm-images change) |

### 3.6a Proposed deletion list (not executed by this document)

Nothing below is deleted by the PR that adds this section. Each item needs maintainer approval, and items touching signed-bundle verification need the secure-execution review before any code moves.

1. **Legacy pack identity (executed).** Deleted per the row in section 3.6; see that row.
2. **`legacy_bundle_runtime.rs` and the `LegacyBundle` arms (blocked on a measurement).** Candidate for deletion once it is shown that nothing outside this tree supplies `ProviderWorkloadConfig.legacy_bundle_runtime` and no retained checkpoint or VM metadata names `runtime: "legacy_bundle"`. Deleting it removes a type from the hostlib host ABI (1.7) and the Python and TypeScript host-ABI bindings, so it needs an ABI version decision first. Evidence to gather: `legacy_bundle` in persisted `runtime_meta` across supported hosts, and the operator-admitted trial booter's callers.
3. **`legacy_portable_runtime.rs` and the `LegacyPortable` arms: do not delete.** It has a production producer and is the verifier for the portable boot-asset path; its retirement belongs to #3928.
4. Leave `runtime_evidence.rs`, `runtime_evidence/namespace.rs` and `verify_runtime.rs` in place; only their legacy arms follow items 2 and 3.


## 4. Reproduce

`git rev-parse HEAD` = `9168754adca89a00dbaf4bee109bd1966b2081bf` for §3.4-§3.6 (§1-§3.3 were measured at `152ed1cebf1009da677f2298fab8209a49ffe671`). Other commands: `cargo metadata --no-deps --format-version 1 --offline`; the `rg` commands above; matrix lanes via PyYAML over `.github/workflows/*.yml` `jobs.*.strategy.matrix`; `gh issue view 4839 --json body`.

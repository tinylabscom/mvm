---
title: Manifests
description: How mvmctl turns an mvm.toml into a built image or a named machine.
---

> **Status:** `mvm.toml` / `Mvmfile.toml` is schema v1. A manifest selects
> exactly one source: `flake = ...` for the build/slot flow, or `image = ...`
> for `mvmctl machine create`. `mvmctl manifest push` and `pull` are not yet
> implemented.

A manifest is the user-facing primitive for "what source should back this VM
and how should it be sized." It can sit next to a `flake.nix` for source-built
microVM images, or it can name an OCI image for a durable `mvmctl machine`
spec.

The root manifest may include ordered, local launch defaults containing only
`cpus`, `mem`, and further `include` paths. The root selects its own source;
permission composition remains in `[policy]` and signed pack documents, not
in arbitrary merged manifests. See [Configuration file](/guides/configuration/#reuse-launch-defaults).

```
my-service/
├── mvm.toml       # source selector + sizing (this file)
├── flake.nix      # present for flake-backed builds
└── …              # your app source
```

For a flake-backed manifest, the flake is the source of truth for what's inside
the microVM, and the manifest selects the flake/profile plus sizing. For an
image-backed manifest, `machine create` persists the manifest's runtime shape as
a named machine spec without requiring host Nix.

## Schema v1

```toml
# Source selector: choose exactly one. Omitting both defaults to flake = "."
flake = "."                   # any flake ref accepted
# image = "alpine:3.20"       # OCI image for mvmctl machine create

profile = "default"           # flake package selector; machine profile is CLI-selected
cpus = 2
mem = "1024M"                 # memory cap
mem_initial = "512M"          # optional initial host commitment
net = false                   # default-deny unless true or allow_hosts narrows it
gpu = false                   # opt in to the CUDA/NVML remoting plane
# gpu_device = 1              # optional host ordinal; implies gpu = true
volumes = ["state:/data/state:1G"]   # persistent; NAME:/GUEST:SIZE

[network]
allow_hosts = ["api.example.com:443"]   # "http://HOST[:PORT]" also admits plain HTTP under production

[policy]                      # authored policy for runs that name this project
profile = "agent-apis"        # a profile name or a path relative to this file
include = ["./policy/extra.toml"]   # extra groups

[dev]
init = []                     # dev-only; machine start fails closed today

name = "openclaw"             # optional; display + S3 channel hint
```

Unknown keys are rejected. `image` and `flake` are mutually exclusive; setting
both is an error.

Each `volumes` entry declares a persistent volume as `NAME:/GUEST:SIZE`. It
takes no host path and no mode. The guest path must pass the guest mount
allow-list (for example `/work` or `/data`), the size must be at least 1 MiB,
names and guest paths must be unique, and one guest path cannot sit inside
another.

`machine create` (and `machine start --manifest`) creates each declared volume
on the host as the encrypted managed volume `<machine>_<name>`, for example `web_data`, and attaches it read-write at
its guest path. The profile must grant writable disk images, so `restrictive`
refuses. Creating the existing machine again (`machine create --force`)
reattaches the same volume; a changed size
is refused. Dropping a declaration detaches the volume and keeps it, and
`machine rm` detaches the machine's declared volumes and keeps them too, so
nothing here deletes data: `mvmctl machine volume` manages the volumes themselves.
A volume is sealed again after it is attached. `machine start` unlocks the
machine's declared volumes just in time and seals them again when the machine
stops or the start fails; a volume you attached by hand still has to be
unlocked with `mvmctl machine volume unlock` first. If a declared volume has
been detached, `machine start` refuses until `machine start --manifest`
reattaches it. Every other command that builds
or launches from a manifest (`machine build`, `machine run`, `run` and the
rest), and the SDK launch paths, refuse a manifest that declares volumes.
`machine create` needs an explicit machine name when the manifest declares
volumes; it does not generate one, because the volumes are named after it.

A declared volume costs time and disk in proportion to its declared size, not
to what the guest has written: `machine create` formats and encrypts the whole
image, `machine start` decrypts all of it and `machine stop` re-encrypts all of
it. While the machine runs the host holds about twice the declared size (the
sealed archive and the plaintext), briefly about three times while
`machine stop` writes the new archive.

Projects scaffolded by an older `mvmctl init` contain `data_disk = "0"`, and
some carry a `[dev]` table with `volumes`. Neither key exists any more, so such
a manifest no longer parses: delete those lines and declare volumes in the
top-level `volumes` list.

:::caution[Flush before machine stop]
On HVF, `machine stop` does not ask the guest to flush before the VM is
stopped. From reading the code (not observed), libkrun, QEMU and
apple-container behave the same way. Recent writes to any writable managed
volume, declared or attached by hand, can be lost or left corrupted across a
stop. A plain `sync` does not help: the workload seccomp profile denies it and
it still exits 0. Flush each file you need with `sync <file>` (an `fsync`)
inside the guest before `machine stop`, for example
`mvmctl machine exec web -- sync /data/state.db`. Ad-hoc `machine exec` is not
granted under the `standard` profile, so a machine created with `--profile
standard` relies on its workload to `fsync` what it writes before the stop.
This flow has not been verified on Firecracker either.
:::

Each field's owner:

| Field | Owner | In manifest? |
|---|---|---|
| `flake` / `image` | mvmctl source selector | **Yes**, exactly one effective source |
| `profile` | flake defines, mvmctl selects | **Yes**, as selector |
| `cpus` | mvmctl — host-side sizing | **Yes** |
| `mem` | mvmctl — host-side sizing | **Yes** |
| `mem_initial` | mvmctl — optional balloon initial commitment | Optional |
| `net`, `[network].allow_hosts` | mvmctl — effective egress policy | Optional |
| `gpu` | mvmctl — enable the remoted CUDA/NVML plane | Optional |
| `gpu_device` | mvmctl — pin the VM to one host GPU ordinal | Optional; implies `gpu = true` |
| `[dev].init` | mvmctl — future dev-only init hook | Parsed, start fails closed today |
| `volumes` | mvmctl — declared persistent volumes | Optional; only `machine create` and `machine start --manifest` accept them |
| `[policy]` | mvmctl — the authored policy profile and groups a run of this project resolves; `--policy` replaces it. See [Policy and profiles](/guides/policy-and-profiles/) | Optional |
| `name` | mvmctl — display in `ls`, optional S3 channel key | Optional |

Anything not in this list belongs in the flake (kernel/rootfs content, NixOS
modules, services) or in `mvmd` (multi-VM topology, tenant policy, runtime deps).

An unpinned GPU launch exposes the backend's available device ordinals. Setting
`gpu_device = N` instead pins the VM to host ordinal `N`: the guest sees one
device at ordinal `0`, mapped to that host device. An ordinal outside the
backend's current device count is refused before the endpoint starts.

## The everyday flow

Three commands. That's the user model.

```bash
mvmctl init .              # scaffold mvm.toml + flake.nix in cwd
$EDITOR mvm.toml           # tweak sizing / profile to taste
mvmctl machine build               # discover manifest, run nix build, persist artifacts
mvmctl machine run --manifest .                  # boot the built microVM
```

Repeated edits are just edits. The next `mvmctl machine build` re-reads `mvm.toml` and re-runs the build. Resource changes (`cpus`, `mem`) update silently; identity changes (`flake`, `profile`) trip a drift refusal that asks you to `--force` or rename — see [Drift detection](#drift-detection) below.

For an image-backed durable machine:

```toml
image = "alpine:3.20"
cpus = 2
mem = "512M"
net = false
volumes = ["workspace:/work:2G"]
```

```bash
mvmctl machine create alpine-dev --manifest ./mvm.toml
mvmctl machine start alpine-dev
```

`machine create` stores a strict JSON spec under `MVM_HOME`, and
`machine start` boots it through the admitted OCI-backed launch path.
`[dev].init` is intentionally fail-closed at start until its runtime
transport is implemented.

A slot built from an image boots exactly as `--image` does. `mvmctl run
--manifest` and `mvmctl machine run --manifest` read what the slot holds, not
which flag named it, so when the run has egress the workload gets the same
proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` and the
lowercase forms) and the same NIC-less backend as an `--image` run of that
image.

### Manifest discovery

Only `mvmctl machine build` takes an optional positional `[PATH]` (defaulting to `.`). `mvmctl machine run` and `mvmctl run` take `-m/--manifest <PATH>` instead, because their positional slot is the trailing argv:

```bash
mvmctl machine build                              # walks up from cwd looking for mvm.toml
mvmctl machine build /abs/path/to/mvm.toml        # explicit file path
mvmctl machine build /abs/path/to/project-dir     # explicit directory (resolves to mvm.toml inside)
```

Walk-up rules (Cargo-style): start at cwd, look for `mvm.toml` then `Mvmfile.toml` in each ancestor, stop at the first match, at a `.git` boundary, or at the filesystem root.

### `mvm.toml` vs `Mvmfile.toml`

Both filenames are accepted with the same parser and schema. Use whichever fits your repo's convention. Two files in the same directory is an error (`"found both mvm.toml and Mvmfile.toml in <dir>; pick one"`).

## Scaffolding new projects

`mvmctl init` creates a minimal `mvm.toml` + `flake.nix` in the target directory:

```bash
mvmctl init my-service              # scaffold into ./my-service
mvmctl init .                       # scaffold into cwd
```

### Presets

```bash
mvmctl init my-api --preset python      # Python HTTP service
mvmctl init my-web --preset http        # generic HTTP server
mvmctl init my-db  --preset postgres    # PostgreSQL
mvmctl init my-job --preset worker      # background worker / cron-like
mvmctl init my-vm  --preset minimal     # bare minimum (default)
```

Each preset emits a different `flake.nix` plus a `mvm.toml` with sensible resource defaults (`cpus = 2, mem = "1024M"` for HTTP/Python, `cpus = 1, mem = "512M"` for workers, etc.).

### Prompt-driven scaffolding

```bash
mvmctl init my-api --prompt "FastAPI app with Postgres backend"
```

The built-in heuristic planner picks a preset from the prompt by default, even when a model or `OPENAI_API_KEY` is available. To opt into model-assisted planning, set `MVM_TEMPLATE_PROVIDER=openai` (requires `OPENAI_API_KEY`) or `MVM_TEMPLATE_PROVIDER=local` (requires a local base URL). Explicit `MVM_TEMPLATE_PROVIDER=auto` probes an OpenAI-compatible local endpoint at `127.0.0.1:11434` or `127.0.0.1:8080`, then falls back to OpenAI if a key is set. Set `MVM_TEMPLATE_PROVIDER=heuristic` to force the built-in planner.

The planner outputs a structured plan (preset, features, http port, entrypoint, resources) — no free-form Nix or shell. Generated `flake.nix` comes from a fixed preset corpus, not from the LLM.

## Building

```bash
mvmctl machine build                                 # discover manifest, build
mvmctl machine build --force                          # rebuild even if the cache hits
mvmctl machine build --update-hash                    # recompute Nix FOD hash (after package version bump)
```

Sizing is a launch-time decision: pass `--cpus` / `--memory` to `mvmctl
machine run`, or persist them on a named machine via its manifest.

Build artifacts are stored in a content-addressed registry under `~/.mvm/templates/<sha256(canonical_manifest_path)>/artifacts/revisions/<revision_hash>/`. The manifest's *path* identifies the project; `revision_hash = sha256(flake.lock + profile)` content-addresses the actual build outputs.

Build produces immutable image artifacts. Snapshot and warm-start recovery are
separate backend capabilities; use `mvmctl doctor` before requesting them.
An unsupported request fails closed instead of downgrading to image-only.

## Listing / inspecting / removing

Manifest registry operations live under `mvmctl manifest`. (`mvmctl machine ps` / `mvmctl machine inspect` / `mvmctl machine stop` continue to operate on **machines** — those are unchanged. `machine ps` has a visible `ls` alias.)

```bash
mvmctl manifest ls                            # list built slots (manifest path, name, last built)
mvmctl manifest ls --json                     # machine-readable
mvmctl manifest ls --orphans                  # slots whose manifest file is gone

mvmctl manifest info                          # details for the manifest at cwd / walked-up
mvmctl manifest info /path/to/project         # explicit
mvmctl manifest info --json                   # full manifest + revision + provenance JSON

mvmctl manifest rm                            # remove the slot keyed by current manifest
mvmctl manifest rm /path/to/project --force   # idempotent
mvmctl manifest rm --manifest-file            # also delete mvm.toml on disk (off by default)
```

For running VMs (separate concern), continue to use `mvmctl machine ps` / `mvmctl machine stop <vm>` / `mvmctl machine logs <vm>` etc.

## Booting

```bash
mvmctl machine run --manifest .                            # boot from slot keyed by manifest at cwd
mvmctl machine run --manifest /path/to/project           # explicit
mvmctl machine run --manifest /path/to/project -- uname -a   # ephemeral one-shot
```

If no current revision exists, you get an error with a hint to run `mvmctl machine build`. If the manifest's `cpus`/`mem` differ from what the slot's snapshot was taken at, the snapshot is ignored and a cold-boot from the rootfs proceeds (with a warning).

### Backend mismatch

If the slot was built on Firecracker but you boot on a different backend (or vice versa), `mvmctl machine run` warns and proceeds when artifacts are compatible (cold-boot from rootfs); hard-errors only when the artifact shape can't be loaded.

## Local registry inspection / cleanup

The `mvmctl manifest *` namespace is where slot-registry operations live:

```bash
mvmctl manifest verify                          # checksum integrity check (local)
mvmctl manifest verify --revision <hash>        # specific revision
mvmctl manifest prune --orphans                 # cleanup builds whose source mvm.toml is gone
mvmctl manifest prune --orphans --dry-run       # preview what would be removed
```

`mvmctl cache prune --orphan-builds` is a convenience that bundles `manifest prune --orphans` into the broader cache-cleanup pass.

## Sharing via a registry (planned)

Pushing a built slot to an S3-compatible registry and pulling it on another machine is **planned but not yet implemented**. The open question is where pull installs the slot when the source's `manifest_path` does not exist on the target. The shape will be:

```bash
# producer
mvmctl manifest push [PATH] [--revision <hash>]

# consumer
mvmctl manifest pull <CHANNEL-OR-HASH> [DIR]
mvmctl manifest pull <CHANNEL> <DIR>       # writes mvm.toml in DIR, installs artifacts
mvmctl manifest verify --check-signature    # cosign verify (gated on plan 36)
```

Until plan 39 lands, transfer is via flake-level artifacts (Nix's own caching + `flake.lock`). Most of the time that's enough.

## Drift detection

The slot's `manifest.json` records the manifest's identity-shaping fields (`flake`, `profile`) at last build. If you edit `mvm.toml` to change either of those without `--force`, the next `mvmctl machine build` aborts with:

> Manifest at `<path>` declares `flake=X, profile=Y`. The slot at `<sha256>` was last built with `flake=X', profile=Y'`. Pass `--force` to overwrite, or pick a different manifest directory.

This catches typos, "I'm in the wrong cwd" mistakes, and accidental flake-ref churn. Resource changes (`cpus`, `mem`) update silently; only the build-identity fields trip the gate.

## Schema versioning

`mvm.toml` carries an implicit `schema_version = 1`. Future fields are additive (default-valued), so older manifests keep parsing. Bumping the major schema version requires explicit opt-in:

```toml
schema_version = 2   # bumped manifest
```

A manifest declaring `schema_version` higher than the running mvmctl supports errors with `"this manifest declares schema_version=N; this mvmctl supports M; upgrade mvmctl"`.

## What's NOT in the manifest

To keep the schema small and the boundaries crisp, the following are explicitly out:

- **What's installed in the rootfs** → flake (via `mkGuest`).
- **NixOS configuration / systemd services / users** → flake.
- **Kernel cmdline tweaks** → flake (kernel package).
- **Build-time deps on other flakes** → flake `inputs` + `flake.lock`.
- **Runtime deps on other VMs (lifecycle ordering, health gates)** → `mvmd` (separate repo).
- **Per-tenant network bridges, tap names, IP allocation** → `mvmd`.
- **Network policy** → `mvmctl machine run` flags or `~/.mvm/config.toml` defaults. The manifest only carries simple machine defaults (`net`, `allow_hosts`).
- **Secrets / env vars at boot** → `mvmctl machine run`-time injection or `mvmd` instance config.

## See also

- [Nix flakes guide](./nix-flakes.md) — writing the `flake.nix` half of the equation
- [CLI reference](../reference/cli-commands.md) — full flag/option list

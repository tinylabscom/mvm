---
title: "Releases & downloads"
description: "How mvm's v* release tags publish the CLI, how boot images reach it from the pinned image set, and how each install path consumes them."
---

Every `v*` git tag fires **`release.yml`**, which builds `mvmctl` for the
currently published targets (`aarch64-apple-darwin`,
`x86_64-unknown-linux-gnu`, and `aarch64-unknown-linux-gnu`), packages each as
`mvmctl-<target>.tar.gz` (binary + adjacent host helpers + `resources` + man
pages), builds the guest runtime `mvm-guest-bins-v<version>.tar.gz` (the
programs and libraries mvm runs inside a guest, for both guest architectures),
generates `checksums-sha256.txt`, cosign-signs the tarballs, the guest runtime
and its `.sha256` sidecar, the manifest and the SBOM, attests build provenance,
and publishes one GitHub Release. A release binary assembles its runtime
overlay, universal initramfs and SDK sidecars from that guest runtime. It does
not build, mirror or re-sign boot images: kernels, root filesystems, the
builder image and the Stage 0 seeds come from the image set pinned by
`crates/mvm-core/images.lock`, published by
[`mvm-images`](https://github.com/tinylabscom/mvm-images), as described in
[Image releases and the support window](#image-releases-and-the-support-window).

## Promotion: a release reaches users only after a fresh install boots

`release.yml` publishes every tag as a GitHub prerelease. A stable tag stays
one until the `first-run-smoke` job has installed it the way a new user
would — the tag's own `install.sh`, pinned to the tag, into a throwaway `HOME`,
builder bootstrap included — and run the README's first command,
`mvmctl machine run --image alpine -- echo <token>`, with stdin closed and a
time budget. It then boots twice more from the same `HOME`, each with its own
token and budget. The second boot is the first to take the runtime overlay and
initramfs from the cache rather than from the download it has just made, so it
must print its token and must not replace any file the first boot cached. The
third binds an SDK host service (`--host-service host.time.v1`), which downloads
the published SDK sidecar, and the guest must find the SDK library under
`/mvm/sdk`. A release binary refuses or fetches again any of these artifacts
whose `VERSION` is not its own, and only the later boots reach that check. The
fourth grants egress to one host
(`--image curlimages/curl:8.21.0 --allow-host example.com`) and the guest must
fetch it over HTTPS, which starts the network endpoint shipped beside `mvmctl`.
The smoke runs on the self-hosted Apple Silicon runner (HVF) and on a
hosted Linux runner with KVM (Firecracker). When every lane prints its tokens,
`promote-release` makes the tag a full release and GitHub's latest, and
dispatches the site deployment that bakes it into `https://runmvm.com/install.sh`
as the offline fallback. A release candidate runs the same smoke and stays a
prerelease.

Until then nothing moves a user onto the tag: `install.sh` installs the newest
full release, `mvmctl env update` follows GitHub's latest marker, and the
served installer's fallback still names the previous release. A red smoke
leaves the tag staged; the fix ships as a new tag. The same check runs locally
with `just e2e smoke-fresh-install [version]`, leaving `~/.mvm` and `~/.local`
alone.

The lanes live in `.github/workflows/release-smoke.yml` (lane `first-run`), which
`release.yml` calls. To prove them on the real runners before a tag depends on them,
dispatch that workflow against a published tag:
`gh workflow run release-smoke.yml --ref main -f lane=first-run -f tag=v0.18.0-rc.1`. The
installer and the smoke script come from the dispatched ref; the binaries and
artifacts come from the tag. That exercises the runners, the installer, and
that tag's first run. It does not exercise code that has not been released yet:
for that, tag a release candidate, which runs the same lanes and stays a
prerelease.

## Before publication: the Linux archive boots

The Linux release archives carry static musl binaries; every other lane before
publication builds `mvmctl` and its host binaries from the tree against the
runner's glibc. The two libcs reach the kernel through different syscalls for
the same call, and the network endpoint's seccomp filter kills it for any call
it does not list, so a defect of that kind passes every source-built lane. That
is how v0.22.0 shipped an endpoint that died on every egress grant.

So `release.yml` does not publish until `release-archive-smoke` has run the
same smoke against the `x86_64-unknown-linux-gnu` archive its `build` job just
uploaded: the archive is checked against the checksum the build recorded,
unpacked, `mvmctl` is linked into a throwaway `HOME` as the installer links it,
`mvmctl bootstrap` runs, and all four boots, egress included, must print their
tokens on a hosted runner with KVM (Firecracker). The installer is not used
because it refuses an archive without the signature the publish step adds.
There is no aarch64 leg: no hosted arm64 runner exposes KVM. CI's
`test-musl-confinement` lane covers both architectures without a guest, running
the endpoint's seccomp tests against the musl build on every pull request.

The lane lives in `.github/workflows/release-smoke.yml` (lane `release-archive`).
Dispatch it with the id and attempt of an earlier release run to smoke the
archive that run built:
`gh workflow run release-smoke.yml --ref main -f lane=release-archive -f run_id=<id> -f run_attempt=<n> -f tag=<tag>`.

## How each install path consumes a release

| Path | What it pulls |
|------|---------------|
| `install.sh` (curl one-liner) | the newest full `v*` release publishing `mvmctl-<target>.tar.gz` (or `MVM_VERSION`): that tarball + `checksums-sha256.txt` + its `.bundle`, then `mvm-guest-bins-v<version>.tar.gz` + its `.bundle`, checked the same way and staged in the release directory's `guest-runtime/` (a release that predates the asset installs without it) |
| `brew install tinylabscom/mvm/mvmctl` | the same tarball, via the tap formula |
| `cargo install --git https://github.com/tinylabscom/mvm mvmctl` | source from the repository (CLI binary only; no adjacent helper bundle). `mvmctl` is not on crates.io; only `mvm-contract` is published there |
| `mvmctl env update` | the tarball for the latest release and that release's guest runtime, which it fetches and verifies before the in-place swap |
| `mvmctl dev kernel build --source download` | the kernel member of the pinned image set, verified against its signed root |
| `mvmctl dev runtime-overlay build --source download` (releases that predate the guest-runtime asset only) | `runtime-overlay-<arch>.tar.gz` from the pinned image set, verified against its signed root; the tarball contains `overlay.ext4`, `overlay.verity`, `overlay.roothash`, `VERSION`, and `checksums-sha256.txt`, installed into `~/.mvm/cache/image-set/<root-sha256>/runtime-overlay/<member-version>/<arch>/`. Current releases have no `--source download`: they assemble the overlay from their guest runtime |

## Image releases and the support window

Boot images — the builder VM, the default and rootless workload images, the
workload and Stage 0 kernels, the runtime overlay and the SDK sidecars — are
built and signed in [`tinylabscom/mvm-images`](https://github.com/tinylabscom/mvm-images)
and published as `image-set/v*` releases. Each release carries one signed
root, `image-set.json`, that names every member by digest and size. Image
changes land in `mvm-images`. The `mvm` tree's own image flakes under
`nix/images/` were deleted, together with the `release-boot-image.yml` and
`kernel-build.yml` workflows that published from them; the `mvm` tree cannot
build an image, and a request for one says so rather than failing on a missing
flake.

Which URLs a CLI reads depends on its version:

| `mvmctl` version | Builder VM, default image, kernels, Stage 0 | Runtime overlay, SDK sidecar, initramfs |
|---|---|---|
| v0.17.0 and earlier | its own `v{version}` release on `tinylabscom/mvm` | its own `v{version}` release |
| v0.18.0-rc.1 | `tinylabscom/mvm` release `boot-image/v0.1.5`, signed by `release-boot-image.yml` | its own `v{version}` release |
| releases cut after 2026-09-24, before the in-tree images were deleted | the `mvm-images` `image-set/v*` release pinned by the binary's `images.lock`, admitted only after the root verifies against that release's `release.yml` identity | its own `v{version}` release, whose copies `release.yml` mirrored from the same pinned set |
| releases after the mirror ended, before the guest runtime asset | the same pinned `image-set/v*` release | the same pinned `image-set/v*` release; the CLI's own release carries no image assets |
| releases that publish `mvm-guest-bins-v{version}.tar.gz` | the same pinned `image-set/v*` release | assembled on the host by `mvmctl bootstrap` from that guest runtime, its own release's signed asset; until the binary has bootstrapped once, the pinned image set's copies |

Nothing in that table is deleted. `boot-image/v*` and every `v*` release stay
published, so an older CLI keeps finding the bytes it was built against. What
changes over time is what is published next:

- **Mirroring (ended).** CLI releases used to attach the pinned set's assets
  under the names CLI releases had always carried, re-signed after the release
  verified them against the signed root. Once the runtime overlay, SDK sidecar
  and initramfs were fetched from the image set directly, the mirror was
  removed; CLI releases from then on carry no image assets.
- **Legacy producer retirement.** No new `boot-image/v*` release is published:
  the producer was deleted with the in-tree image flakes. The `legacy` entry in
  `images.lock`, which records that producer's release and signing identity,
  stays until 2026-12-31 and is removed in the first release after that date.
  It is a record for the support window, not a fallback: no current CLI
  selects it.
- **Pin updates.** `update-image-pin.yml` runs every Monday at 09:23 UTC and on
  demand. It verifies the newest `image-set/v*` root's keyless signature and
  opens a pull request that advances `images.lock`; it never merges. The merge
  queue's boot lanes then fetch, verify and boot the proposed set before it
  lands. An image-only change therefore needs a pin update, not a CLI release.
- **Rollback.** Selecting an earlier image set is an `images.lock` change back
  to an existing, verified `image-set/v*` release. Rolling a current CLI back
  to `boot-image/v*` is not possible: those releases publish no signed root for
  the lock to pin.

## Member identity

A release binary that publishes its own guest runtime assembles the runtime
overlay, the SDK sidecars and the initramfs from it, files them under its own
version (`~/.mvm/cache/runtime-overlay/<version>/<arch>/` and the matching
initramfs and sidecar directories), and computes the overlay's verity root
hash on the host. It never attaches the image set's copies; until it has run
`mvmctl bootstrap`, a launch refuses and names that command. Everything below
describes the image set's members, which only a release that predates the
guest-runtime asset still installs and boots.

The runtime overlay, the SDK sidecars and the initramfs that `mvmctl` fetches
from the image set are identified by the signed root its `images.lock` pins,
not by the CLI's own version. Each member carries the `VERSION` of the `mvm`
workspace that `mvm-images` built it from, which is usually not the version of
the CLI that later pins the set.

`mvmctl` files each member under the digest of that root —
`~/.mvm/cache/image-set/<root-sha256>/` for the runtime overlay and SDK
sidecars, `~/.mvm/cache/initramfs/image-set/<root-sha256>/` for the
initramfs — and records the member's own `VERSION`, read from the verified
bytes, beside it. A later boot expects that recorded version and makes every
other check unchanged. A cached member from a root the binary no longer pins is
not used; the pinned root's member is fetched instead.

Whether a host can run a set is decided by the compatibility the signed root
declares — the guest-agent protocol range and the builder cache contract —
which is checked before any member is fetched. A CLI version bump therefore
does not need a new image set. A change to the declared compatibility does.

Artifacts built from a selected `mvm-images` checkout, or from this source tree,
are still checked against the running CLI's version.

## Runtime overlay assets

The image set still publishes the shared guest-runtime overlay as a member:

- `runtime-overlay-<arch>.tar.gz`

A release binary that ships its own guest runtime assembles the same payload
from that archive instead, and its cache entry carries the same files.

It is the readonly guest-runtime payload consumed by
overlay-backed boots — part of the shipped surface for the backends that admit
`RequiredOverlay`, not an optional side channel or a developer-only cache
convenience.

The tarball is verified against the signed root before extraction. Inside it,
the canonical payload is still per-file checked: `overlay.ext4`,
`overlay.verity`, `overlay.roothash`, `VERSION`, and an inner
`checksums-sha256.txt`. When `mvmctl` installs that payload into
`~/.mvm/cache/image-set/<root-sha256>/runtime-overlay/<member-version>/<arch>/`, every required-overlay boot
re-hashes those cached files before attach and refuses to mount the overlay if
the cache entry has drifted.

Only **guest-executed** runtime binaries belong in this artifact. Host-side
helpers and supervisors still ship in the `mvmctl-<target>.tar.gz` bundle next
to `mvmctl`.

## Runtime overlay rollout contract

Operationally, runtime-overlay updates are a **release + restart** story:

- A fresh boot on an admitted backend resolves the running `mvmctl`'s runtime
  overlay — assembled from its own guest runtime, or the pinned image set's
  member for a binary that has not adopted one — re-verifies the cached
  artifact checksums, and mounts it read-only inside the guest.
- A stopped VM picks up the overlay the host now resolves on its next
  `machine start` or `machine restart`.
- A running VM keeps the overlay version it already booted with until restart.
- mvm does **not** hot-remount or live-swap a different runtime overlay into an
  already-running guest.

That means the normal rollout path is:

1. Publish the new `mvmctl` release, pinning an image set whose declared
   compatibility covers it.
2. Update hosts to that release.
3. Restart overlay-backed VMs when you want them to adopt the new runtime.

## Rollback / downgrade behavior

Rollback follows the same pinning rule:

- If you downgrade `mvmctl` to an earlier release, the host resolves that
  release's runtime overlay: assembled from its own guest runtime when it
  ships one, otherwise the one the image set it pins carries (or, for releases
  that predate the image set, published on its own release).
- Running VMs are unchanged until restart.
- Restarted VMs come back on the downgraded version's overlay, assuming the
  matching assets are still available and verified.

If a backend cannot safely consume the runtime overlay for a given boot shape,
it must fail closed rather than silently falling back to a writable or
version-skewed runtime path.

## Verifying provenance

All release tarballs are cosign-signed (keyless, GitHub OIDC). To verify
manually:

```bash
cosign verify-blob \
  --bundle mvmctl-<target>.tar.gz.bundle \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp 'https://github.com/tinylabscom/mvm/.github/workflows/release.yml@refs/tags/.*' \
  mvmctl-<target>.tar.gz
```

`mvmctl env update` verifies the checksum manifest and the tarball in-process,
with no `cosign` needed. `install.sh` verifies with an installed `mvmctl` or
`cosign` when it finds one; on a fresh host it authenticates the archive
against the hash the published installer carries before using its `mvmctl` as
the verifier. Both refuse a missing or invalid signature. The guest runtime
`mvm-guest-bins-v<version>.tar.gz` is verified the same way, and a release
binary that downloads it itself checks its `.sha256` sidecar and then its
bundle before reading it.

## Cutting a release (maintainers)

The CLI and the image set are released separately, from two repositories, and
neither waits on the other.

### CLI (`v*`, this repository)

```bash
just release --dry-run 0.29.0   # print every step, change nothing
just release 0.29.0             # or 0.29.0-rc.1 for a release candidate
```

The one recipe runs Clippy, bumps the workspace version, prepends the
changelog, runs the workspace suite against the bumped tree and opens a
`release/v<version>` pull request with auto-merge enabled. It waits for the
checks and the merge queue, then tags the release PR's merge commit (never a
later `main`) and pushes the tag, which starts `release.yml` (see
[Promotion](#promotion-a-release-reaches-users-only-after-a-fresh-install-boots)).
It refuses to tag a merge commit that is not on `origin/main` or not at the
version, and a local tag on any other commit. It then reports the
`release.yml` run and exits non-zero if that run failed or was cancelled.

It is safe to re-run from any point: each run reads the tag on origin, the
release PRs and the branch, and continues from there. A pull request closed
unmerged is left closed and ignored: the run opens a new one from the branch,
or prepares the branch again if it was deleted. A prepare that stopped part way
is not resumed; the run prints the one-line cleanup and changes nothing.
Three steps stay manual, and the recipe prints the exact command for each when
it finishes: merging the `chore/prebuilt-pin-v<version>` PR that
`promote-release` opens, dispatching `publish-crates.yml` with
`dry_run=false`, and dispatching `installer-compat.yml`. A release candidate
is never promoted, so it has only the last of those.

Source builds also use a separate, commit-addressed channel:
`source-host-helpers.yml` publishes Sigstore-signed helper bundles for each
`main` commit under `source-builds-` plus the full 40-character commit SHA.
Each prerelease tag targets that exact commit and is never promoted to Latest.
Each contains three platform archives and their three `.bundle` signatures.
It replaces neither release train and has nothing for a dirty or unpublished
revision. Existing assets in the legacy `source-builds` release are preserved;
new clients consult it only when the per-commit archive returns HTTP 404.

Publication retries preserve complete archive/signature pairs and can resume
whole missing platform pairs. An archive-only or signature-only partial pair
fails closed: an operator must decide how to finish it using the original
matching bytes. Never blindly regenerate, clobber or delete signed assets.
Concurrent uploads cannot overwrite an existing asset; a losing upload may
fail and require a retry. Existing tags are resolved to their actual commit
(including annotated tags), not trusted through a symbolic `target_commitish`.
Historical backfill and partial-pair repair require separate authorization;
this workflow does not provide a backfill dispatch feature. See
[source-build recovery](/contributing/development/) for the exact-base override
and explicit local-build path available to already-built fixed-URL clients.

### Image set (`image-set/v*`, mvm-images)

In an `mvm-images` checkout on `main`:

```sh
git pull --ff-only
just release 0.2.3
```

That verifies the tree and tags `image-set/v0.2.3`; the workflow builds both
architectures, signs the root and publishes it after a protected-environment
review. Then advance `crates/mvm-core/images.lock` in this repository. The
`update-image-pin` workflow proposes the change; to do it by hand:

```sh
gh release download image-set/v0.2.3 --repo tinylabscom/mvm-images \
  -p image-set.json -p image-set.json.bundle
cosign verify-blob --bundle image-set.json.bundle \
  --certificate-identity-regexp 'https://github.com/tinylabscom/mvm-images/.github/workflows/release.yml@refs/tags/image-set/v0.2.3' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  image-set.json
cargo xtask repin-image-lock image-set.json
```

`repin-image-lock` rewrites the tag and digest from the verified root. An
image-only change needs no CLI release, and rolling back means pointing the lock
at an earlier verified set.

## Homebrew tap setup (one-time, maintainers)

The `update-homebrew-tap.yml` workflow renders the formula on each release and
pushes it to the `tinylabscom/homebrew-mvm` tap. It clones over HTTPS with
`https://x-access-token:${HOMEBREW_TAP_TOKEN}@github.com/...`, so the token must
be a **PAT with Contents-write access** to the tap repo — the default
`GITHUB_TOKEN` cannot push to a second repository, and a deploy key would
require switching the clone URL to SSH.

### 1. Create the tap repo

The token is scoped to it, so it must exist first:

```bash
gh repo create tinylabscom/homebrew-mvm --public \
  --description "Homebrew tap for mvmctl"
```

The workflow writes `Formula/mvmctl.rb`; it creates the `Formula/` directory if
absent, so no manual seeding is required.

### 2. Create the token (fine-grained PAT, recommended)

GitHub → **Settings → Developer settings → Personal access tokens →
Fine-grained tokens → Generate new token**:

- **Resource owner:** `tinylabscom` (the org, not a personal account).
- **Repository access:** *Only select repositories* → `tinylabscom/homebrew-mvm`.
- **Permissions → Repository → Contents:** *Read and write*.
- **Expiration:** set a renewal window and calendar a refresh.

Org caveat: the `tinylabscom` org must allow fine-grained PATs, and an org owner
may need to approve the token before it works. If that path is blocked, fall
back to a **classic PAT** with the `repo` scope (broader — prefer fine-grained
when allowed). Copy the token; it is shown once.

### 3. Add the secret to the main repo

The secret lives on `tinylabscom/mvm` (where the workflow runs), named exactly
`HOMEBREW_TAP_TOKEN`:

```bash
gh secret set HOMEBREW_TAP_TOKEN --repo tinylabscom/mvm
# paste the token when prompted (it is not echoed)
```

### 4. Verify

Dispatch the workflow once against an existing release tag (works after this
workflow is on the default branch):

```bash
gh workflow run update-homebrew-tap.yml --repo tinylabscom/mvm -f tag=v0.15.2
gh run watch --repo tinylabscom/mvm
```

On success the tap gets `Formula/mvmctl.rb` and `brew install
tinylabscom/mvm/mvmctl` resolves. If the secret is missing or wrong, the
*Push to tap* step fails loudly (`::error::HOMEBREW_TAP_TOKEN not set`) rather
than silently doing nothing.

After that, every `v*` release auto-updates `Formula/mvmctl.rb` in the tap.

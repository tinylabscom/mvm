# CLI command grouping map (Plan 178 / ADR-058) — LOCKED

Old→new mapping, settled (decisions D1–D6). ~57 flat top-level variants →
top-level daily verbs + a small set of noun groups; internals hidden.
**Clap group = `commands/<group>/` subdirectory, one file per subaction**
(folds in Plan 153's directory split).

## Principles
1. Daily-driver verbs / primary entry points stay top-level.
2. No single-member or semantically-forced groups (no `net`, no `store`).
3. Don't super-group commands that already own subcommands (avoids 3-level
   nesting): `image`/`catalog`/`manifest`/`artifact` stay separate.
4. Internal/subprocess commands hidden from `--help`.

## Top-level

**Daily verbs / entry points:**
`up` · `run` · `exec` · `invoke` · `ls` · `console` · `down` · `logs`
· `dev` · `doctor` · `init`
(run-family `up`/`run`/`exec`/`invoke` collapse is committed-intended,
deferred to Task 7 — see plan.)

**Already-grouped domains kept top-level** (each owns subcommands):
`image` · `catalog` · `manifest` · `artifact` · `network` · `secret`
· `bundle` · `deps` · `storage` · `cache` · `pool` · `session` · `volume`
· `snapshot`

## Groups (clap group = directory)

**`deployments/`** (additive, 2026-09-02) — `deployments ls` reads the
local-first deploy store (`<mvm_home>/deployments/<ir-hash>/deploy.json`).
Sits beside `deploy` (the write path) the way `deps` sits beside build.

**`topology`** (additive, 2026-11-30; owner-approved exception to principle 2)
— `topology admit`, one member, in one file (`topology.rs`). A topology has
its own lifecycle (signed generations per tenant) and admitting one changes
what every later launch of the tenant may do, so it is not folded into
`policy` or `run`, where that change would be a side effect.

**`backend/`** (additive) — `backend list` · `add` · `remove` · `detect`:
the per-backend host-component sets from the release archive's component
table. Install-lifecycle verbs beside `env`; `detect` is install.sh's
read-only probe.


**`dev`** — contributor-only `dev compile` · `dev validate` · `dev kernel` ·
`dev runtime-overlay` · `dev sdk-sidecar` · `dev address` · `dev image-set` ·
`dev guest-bins`. User package construction lives at `machine build`.

**`vm/`** — act on an existing/running VM: `vm pause` · `resume` · `snapshot`
· `ttl`(was `set-ttl`) · `wait` · `boot-report` · `diff` · `cp` · `fs`
· `proc` · `sandbox` · `forward`. (`session`/`volume`/`snapshot` already
own subcommands → kept top-level; revisit if they read better under `vm`.)

**`trust/`** — provenance (extends existing `trust add/list/remove`):
`trust attest` · `receipt` · `audit`. (`sign` is NOT here — the only `sign`
is `env::sign`, install/entitlement re-signing → `env sign`. `bundle`/`deps`
already own subcommands → keep top-level; fold in only if it reads better.
The clear single-verb wins are `attest`/`receipt`/`audit`.)

**`ops/`** — `ops metrics` · `ops config` · `ops mcp`.

**`env/`** (D5) — `env bootstrap` · `cleanup` · `uninstall` · `update`
· `sign` (`env::sign` — re-sign mvmctl+supervisors with the VMM entitlements).
Lift `dev`/`doctor`/`init` OUT of `env/` to their own top-level modules so
`env/` = the `env` group 1:1.

## Hidden (`#[command(hidden)]`)
`shell-init` · `reconcile` · `persistent-builder`
(`__qemu-vsock-bridge` already hidden.)

## Settled decisions
- D1 `build` group (not `pkg`). D2 image/catalog/manifest/artifact separate.
- D3 no `net` (keep `network`); `forward`→`vm`. D4 no `store`.
- D5 `env` group; dev/doctor/init top-level. D6 run-family → Task 7 (intended).

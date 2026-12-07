//! Every CLI subcommand must declare its audit
//! posture, at every level of the clap tree.
//!
//! The persistent-observability exit test
//! `every_command_emits_audit_entry` is the eventual goal: drive
//! every `mvmctl` subcommand end-to-end and assert ≥1 audit entry
//! per. That end-to-end coverage needs hermetic test fixtures for
//! every command (many need a running VM, lima, or network), so it
//! grows incrementally as commands gain testable setups.
//!
//! What this scaffold ships is the **enforcement that every command
//! has a declared audit posture**, recursively. The test walks
//! `mvm_cli::cli_command()` and checks each leaf — top-level
//! subcommands AND the leaves of every `DelegatesToSub` subgroup —
//! against the declared [`AUDIT_POSTURE`] table. Feature-gated leaves
//! that the clap tree exposes only in some builds are handled as
//! small, explicit exceptions inside the walk. Adding a new CLI verb
//! (top-level or nested) without a corresponding entry fails the
//! test until the new verb is classified.
//!
//! Each subcommand is classified as one of:
//!
//! - [`AuditPosture::Emits`] — the command MUST emit ≥1 audit entry on
//!   success. The entry kind is named (`LocalAuditKind::*`, a
//!   `cmd.*` envelope, or a `plan.*` chain event).
//! - [`AuditPosture::ReadOnly`] — the command only reads host state.
//!   No audit entry expected.
//! - [`AuditPosture::DelegatesToSub`] — the verb is a subcommand
//!   group; its inner table classifies the leaves. The walk
//!   descends recursively for each `DelegatesToSub`, so nested
//!   subgroups (e.g. `manifest tag add`) are covered to arbitrary
//!   depth without special-casing.
//! - [`AuditPosture::InteractiveOrControl`] — interactive PTY surface
//!   (`console`, `exec`, `dev`), shell/installer surfaces
//!   (`bootstrap`, `init`, `shell-init`), or pure control-plane
//!   commands whose audit channel is the inner protocol.
//!
//! When a clap subcommand has its own subcommands but its posture
//! here is NOT `DelegatesToSub` (e.g. `audit` is `ReadOnly` even
//! though it has tail/verify/show leaves, all of which are read-
//! only), the walk doesn't drill — the operator-facing classification
//! is the unit. Promote to `DelegatesToSub(inner)` to enforce
//! per-leaf coverage there.

use std::collections::BTreeMap;

/// Audit classification for one CLI subcommand. See module docs for
/// the meaning of each variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditPosture {
    Emits(&'static str),
    ReadOnly,
    DelegatesToSub(&'static [(&'static str, AuditPosture)]),
    InteractiveOrControl,
}

// ──────────────────────────────────────────────────────────────────
// Per-subgroup leaf tables.
// ──────────────────────────────────────────────────────────────────

const MANIFEST_TAG: &[(&str, AuditPosture)] = &[
    ("add", AuditPosture::Emits("ManifestTagAdd")),
    ("rm", AuditPosture::Emits("ManifestTagRemove")),
    ("ls", AuditPosture::ReadOnly),
];

const MANIFEST_ALIAS: &[(&str, AuditPosture)] = &[
    ("set", AuditPosture::Emits("ManifestAliasSet")),
    ("rm", AuditPosture::Emits("ManifestAliasRemove")),
    ("ls", AuditPosture::ReadOnly),
];

const MANIFEST_SUB: &[(&str, AuditPosture)] = &[
    ("ls", AuditPosture::ReadOnly),
    ("info", AuditPosture::ReadOnly),
    ("rm", AuditPosture::Emits("SlotRemove")),
    ("prune", AuditPosture::Emits("SlotPrune")),
    ("verify", AuditPosture::ReadOnly),
    ("tag", AuditPosture::DelegatesToSub(MANIFEST_TAG)),
    ("alias", AuditPosture::DelegatesToSub(MANIFEST_ALIAS)),
    // `manifest export-oci` copies a slot's image.tar.gz onto the
    // host filesystem and emits `LocalAuditKind::ImageExportOci`.
    ("export-oci", AuditPosture::Emits("ImageExportOci")),
];

const STORAGE_SUB: &[(&str, AuditPosture)] = &[
    ("info", AuditPosture::ReadOnly),
    ("gc", AuditPosture::Emits("StorageGc")),
];

const SANDBOX_SUB: &[(&str, AuditPosture)] = &[("gc", AuditPosture::Emits("SandboxGc"))];

const CALLER_IDENTITY_SUB: &[(&str, AuditPosture)] = &[
    // Explicit credential bootstrap runs before ordinary startup creates signing
    // or audit state; it reserves and records only the native caller identity.
    ("enroll", AuditPosture::InteractiveOrControl),
    ("show", AuditPosture::ReadOnly),
];

// `mvmctl backend <sub>` — per-backend host component sets. `list` and
// `detect` only read the component table and the host; `detect` runs before
// startup as install.sh's probe. `add`/`remove` rewrite files in the
// install.sh release directory and record that host change.
const BACKEND_SUB: &[(&str, AuditPosture)] = &[
    ("list", AuditPosture::ReadOnly),
    ("add", AuditPosture::Emits("ConfigChange")),
    ("remove", AuditPosture::Emits("ConfigChange")),
    ("detect", AuditPosture::ReadOnly),
];

// Environment/install lifecycle grouped under `env <sub>`.
const ENV_SUB: &[(&str, AuditPosture)] = &[
    ("bootstrap", AuditPosture::InteractiveOrControl),
    (
        "caller-identity",
        AuditPosture::DelegatesToSub(CALLER_IDENTITY_SUB),
    ),
    ("cleanup", AuditPosture::Emits("SlotPrune")),
    // Written once the uninstall has removed the install and a state directory
    // remains to hold the entry. A successful `--purge`, a run with no state
    // directory, a `--dry-run` and a refused uninstall write none — by design,
    // not by omission.
    ("uninstall", AuditPosture::Emits("Uninstall")),
    ("update", AuditPosture::Emits("UpdateInstall")),
    ("verify-release", AuditPosture::ReadOnly),
    ("verify-runtime", AuditPosture::ReadOnly),
    ("sign", AuditPosture::ReadOnly),
];

// Operational verbs grouped under `ops <sub>`. Postures unchanged.
const OPS_SUB: &[(&str, AuditPosture)] = &[
    ("metrics", AuditPosture::ReadOnly),
    ("config", AuditPosture::Emits("ConfigChange")),
    ("mcp", AuditPosture::InteractiveOrControl),
];

// `kernel build` compiles/downloads a microVM kernel into the local
// cache. Like `compile`, it produces build outputs but doesn't touch the
// security audit chain — the Stage-0 supply-chain events the compile arm
// may trigger are emitted by the shared bootstrap, same as `dev`.
const TEMPLATE_SUB: &[(&str, AuditPosture)] = &[
    ("list", AuditPosture::ReadOnly),
    ("search", AuditPosture::ReadOnly),
    ("info", AuditPosture::ReadOnly),
];

const KERNEL_SUB: &[(&str, AuditPosture)] = &[("build", AuditPosture::ReadOnly)];

// `dev runtime-overlay build` primes the shared guest-runtime cache for the
// current host version. Like the other build-time cache preparation verbs here,
// it does not emit a local audit-chain entry of its own.
const RUNTIME_OVERLAY_SUB: &[(&str, AuditPosture)] = &[("build", AuditPosture::ReadOnly)];

// The explicit sidecar build primes a content-verified cache and delegates
// supply-chain audit events to the shared Stage 0 runner.
const SDK_SIDECAR_SUB: &[(&str, AuditPosture)] = &[("build", AuditPosture::ReadOnly)];

// Contributor build-time verbs grouped under `dev <sub>`.
const DEV_SUB: &[(&str, AuditPosture)] = &[
    // Reads an IR document and prints its content identity; no state change.
    ("address", AuditPosture::ReadOnly),
    ("compile", AuditPosture::ReadOnly),
    ("validate", AuditPosture::ReadOnly),
    ("kernel", AuditPosture::DelegatesToSub(KERNEL_SUB)),
    (
        "runtime-overlay",
        AuditPosture::DelegatesToSub(RUNTIME_OVERLAY_SUB),
    ),
    ("sdk-sidecar", AuditPosture::DelegatesToSub(SDK_SIDECAR_SUB)),
    // `dev image-set` builds one target of the local image checkout in the
    // builder VM and publishes it into the pair-scoped local image cache.
    // Like the other build-time cache preparation verbs here, it does not
    // emit a local audit-chain entry of its own.
    ("image-set", AuditPosture::ReadOnly),
    // `dev guest-bins` packages guest binaries from the shared guest-build
    // cache into an archive in a caller-named directory. It produces a build
    // output and touches no security state, so it emits no audit-chain entry.
    ("guest-bins", AuditPosture::ReadOnly),
    // Hidden fixture command: writes a caller-owned archive only.
    ("export-template", AuditPosture::ReadOnly),
];

const NETWORK_SUB: &[(&str, AuditPosture)] = &[
    ("create", AuditPosture::Emits("NetworkCreate")),
    ("list", AuditPosture::ReadOnly),
    ("inspect", AuditPosture::ReadOnly),
    ("remove", AuditPosture::Emits("NetworkRemove")),
];

const CACHE_SUB: &[(&str, AuditPosture)] = &[
    ("info", AuditPosture::ReadOnly),
    ("status", AuditPosture::ReadOnly),
    ("prune", AuditPosture::Emits("CachePrune")),
    // Clears a degraded builder store; emits CachePrune on the real run
    // (op=builder_store_repair). A `--dry-run` is read-only, but the posture
    // tracks the acting path.
    ("repair", AuditPosture::Emits("CachePrune")),
];

// `mvmctl pool`.
const POOL_SUB: &[(&str, AuditPosture)] = &[
    ("warm", AuditPosture::Emits("PoolWarm")),
    ("status", AuditPosture::ReadOnly),
    // The standby a run leaves behind: the same warm, recorded the same way.
    ("refill", AuditPosture::Emits("PoolWarm")),
];

const CHECKPOINT_SUB: &[(&str, AuditPosture)] = &[
    ("create", AuditPosture::Emits("CheckpointCreated")),
    ("restore", AuditPosture::Emits("CheckpointRestored")),
    ("fork", AuditPosture::Emits("CheckpointForked")),
    ("diff", AuditPosture::ReadOnly),
    ("ls", AuditPosture::ReadOnly),
    ("rm", AuditPosture::ReadOnly),
    // Reads the signed audit chain to verify lineage; emits nothing itself.
    ("verify", AuditPosture::ReadOnly),
];

// `mvmctl image boot` — the cached default boot image's own lifecycle.
// `status` reads the cache, `check` adds a read-only releases query, and
// `update` replaces the cached bytes, which is the same acquisition the
// `pull` leaf records.
const IMAGE_BOOT_SUB: &[(&str, AuditPosture)] = &[
    ("status", AuditPosture::ReadOnly),
    ("check", AuditPosture::ReadOnly),
    ("update", AuditPosture::Emits("ImageFetch")),
    ("verify", AuditPosture::ReadOnly),
];

// `mvmctl image dev ensure` primes the dev default-tenant image cache, the
// same build-time cache-preparation class as `dev sdk-sidecar build`: it
// does not emit a local audit-chain entry of its own.
const IMAGE_DEV_SUB: &[(&str, AuditPosture)] = &[("ensure", AuditPosture::ReadOnly)];

// `mvmctl image revocations` — `update` advances the image-set revocation
// checkpoint and records it; `status` only re-verifies the applied list.
const IMAGE_REVOCATIONS_SUB: &[(&str, AuditPosture)] = &[
    ("update", AuditPosture::Emits("ImageSetRevocationUpdate")),
    ("status", AuditPosture::ReadOnly),
];

const IMAGE_SUB: &[(&str, AuditPosture)] = &[
    ("build-layer", AuditPosture::InteractiveOrControl),
    ("pull", AuditPosture::Emits("ImageFetch")),
    ("ls", AuditPosture::ReadOnly),
    ("inspect", AuditPosture::ReadOnly),
    ("rm", AuditPosture::Emits("CachePrune")),
    ("boot", AuditPosture::DelegatesToSub(IMAGE_BOOT_SUB)),
    ("dev", AuditPosture::DelegatesToSub(IMAGE_DEV_SUB)),
    (
        "revocations",
        AuditPosture::DelegatesToSub(IMAGE_REVOCATIONS_SUB),
    ),
];

// `mvmctl pack` manages the versioned attested-pack cache and signed workload
// packs. `rollback` swaps the active pointer and emits `PackCacheChange`;
// `prune` removes bytes and reuses `CachePrune`. System `download` and
// `update` refuse while no system pack class is published. Workload `update`
// follows the verified pull path and records its pin.
const PACK_REGISTRY_REVOCATIONS_SUB: &[(&str, AuditPosture)] = &[(
    "update",
    AuditPosture::Emits("RegistryPackRevocationUpdate"),
)];

const PACK_REGISTRY_SUB: &[(&str, AuditPosture)] = &[
    ("ls", AuditPosture::ReadOnly),
    ("install-local", AuditPosture::Emits("RegistryPackPin")),
    ("rm", AuditPosture::Emits("RegistryPackRemove")),
    ("update", AuditPosture::Emits("RegistryPackPin")),
    (
        "revocations",
        AuditPosture::DelegatesToSub(PACK_REGISTRY_REVOCATIONS_SUB),
    ),
];

const PACK_SYSTEM_SUB: &[(&str, AuditPosture)] = &[
    ("list", AuditPosture::ReadOnly),
    ("rollback", AuditPosture::Emits("PackCacheChange")),
    ("prune", AuditPosture::Emits("CachePrune")),
];

const PACK_SUB: &[(&str, AuditPosture)] = &[
    ("ls", AuditPosture::ReadOnly),
    ("new", AuditPosture::InteractiveOrControl),
    ("rm", AuditPosture::Emits("RegistryPackRemove")),
    ("info", AuditPosture::ReadOnly),
    ("verify", AuditPosture::ReadOnly),
    ("search", AuditPosture::ReadOnly),
    // Both write only the file they were asked for (a lock or a flake
    // directory) and touch no host state, like `dev compile`.
    ("lock", AuditPosture::ReadOnly),
    ("compile", AuditPosture::ReadOnly),
    ("pull", AuditPosture::Emits("RegistryPackPin")),
    ("update", AuditPosture::Emits("RegistryPackPin")),
    ("registry", AuditPosture::DelegatesToSub(PACK_REGISTRY_SUB)),
    ("system", AuditPosture::DelegatesToSub(PACK_SYSTEM_SUB)),
];

/// `deployments` is a read-only inventory of the local deploy store.
const DEPLOYMENTS_SUB: &[(&str, AuditPosture)] = &[("ls", AuditPosture::ReadOnly)];

/// `topology admit` writes `topology.admitted`, or `topology.admission_refused`.
const TOPOLOGY_SUB: &[(&str, AuditPosture)] =
    &[("admit", AuditPosture::Emits("topology.admitted"))];

// Beginner machine UX. `machine run` translates into the same
// transient-runner path as top-level `run`, so it shares `run`'s
// `InteractiveOrControl` posture (it streams guest output; the admitted
// execution path emits via the inner plan/run protocol). The persistent-spec
// mutations use `ConfigChange` because they rewrite the operator's machine
// inventory; lifecycle wrappers delegate to existing interactive/control
// surfaces after first resolving the named machine.
const MACHINE_MAILBOX: &[(&str, AuditPosture)] = &[("recv", AuditPosture::Emits("mailbox.read"))];

const MACHINE_SUB: &[(&str, AuditPosture)] = &[
    ("mailbox", AuditPosture::DelegatesToSub(MACHINE_MAILBOX)),
    ("run", AuditPosture::InteractiveOrControl),
    ("ps", AuditPosture::ReadOnly),
    ("build", AuditPosture::Emits("TemplateBuild")),
    ("create", AuditPosture::Emits("ConfigChange")),
    ("inspect", AuditPosture::ReadOnly),
    ("rm", AuditPosture::Emits("ConfigChange")),
    ("reconfigure", AuditPosture::Emits("ConfigChange")),
    ("start", AuditPosture::InteractiveOrControl),
    ("restart", AuditPosture::InteractiveOrControl),
    ("exec", AuditPosture::InteractiveOrControl),
    ("shell", AuditPosture::InteractiveOrControl),
    ("stop", AuditPosture::Emits("VmStop")),
    // Containment records before stopping; a failed stop leaves the workload
    // quarantined. Replacement records before advancing the workload epoch.
    ("quarantine", AuditPosture::Emits("workload.quarantined")),
    ("replace", AuditPosture::Emits("workload.replaced")),
    ("set-timeout", AuditPosture::Emits("VmTtlSet")),
    // Verify a signed `.mvmpkg` and preview its posture. Read-only: no
    // install, no boot, no audit-chain emission.
    ("check-artifact", AuditPosture::ReadOnly),
    // Verified sealed readback additionally bypasses command signing/startup.
    // Ordinary logs retain their existing startup and live-follow behavior.
    ("logs", AuditPosture::ReadOnly),
    // View-only by default. With `--input` it is an interactive control
    // surface whose audit channel is the display input gate's own chain
    // entries (`display.granted`, `display.refused`, `display.input_event`).
    ("display", AuditPosture::InteractiveOrControl),
    ("attach", AuditPosture::InteractiveOrControl),
    // Hangs up the client attached to a console session. The guest request is
    // recorded as an inbound RPC (`verb=console-detach`), and a detach that
    // disconnected someone closes their span with `ConsoleSessionEnd`.
    (
        "detach",
        AuditPosture::Emits("NetworkPolicyAllow(verb=console-detach)+ConsoleSessionEnd"),
    ),
    // Read-only lineage navigator over the checkpoint + image DAGs. Verifies
    // each hop against the signed chain but makes no trust decision and writes
    // nothing — no audit-chain emission.
    ("timeline", AuditPosture::ReadOnly),
    // Time-travel restore verbs: launch a fresh, re-admitted VM at a prior
    // checkpoint/image state. The two sub-paths emit different chain markers: a
    // checkpoint restore emits `checkpoint.restored` (plus the fork boot's own
    // admission trail); an OCI image restore emits `image.reverted` before it
    // re-runs through the admitted run path.
    (
        "revert",
        AuditPosture::Emits("CheckpointRestored+image.reverted"),
    ),
    (
        "rewind",
        AuditPosture::Emits("CheckpointRestored+image.reverted"),
    ),
    (
        "advance",
        AuditPosture::Emits("CheckpointRestored+image.reverted"),
    ),
    // Agent-facing fork/restore of a vm_full checkpoint into a fresh child VM.
    // Both capture (fork only) and branch admit a new plan, so the child
    // follows the normal admitted launch trail (`plan.launched`) and the
    // checkpoint operation emits `checkpoint.forked`.
    (
        "fork",
        AuditPosture::Emits("CheckpointForked+plan.launched"),
    ),
    (
        "warm-restore",
        AuditPosture::Emits("CheckpointForked+plan.launched"),
    ),
    (
        "restore",
        AuditPosture::Emits("CheckpointForked+plan.launched"),
    ),
    // Advanced single-VM verbs folded under `machine` (hidden from default help).
    // The audit postures are unchanged from when these lived under `vm <sub>`.
    ("pause", AuditPosture::Emits("VmStop")),
    ("resume", AuditPosture::Emits("VmStart")),
    ("snapshot", AuditPosture::DelegatesToSub(SNAPSHOT_SUB)),
    ("save", AuditPosture::Emits("CheckpointCreated")),
    ("checkpoint", AuditPosture::DelegatesToSub(CHECKPOINT_SUB)),
    ("cp", AuditPosture::Emits("VmFileCopy")),
    ("fs", AuditPosture::Emits("VmFsMutate")),
    ("proc", AuditPosture::DelegatesToSub(PROC_SUB)),
    // Chain-signs the delivery and completion of every prompt, and binds each
    // step checkpoint with `checkpoint.created`.
    (
        "prompt",
        AuditPosture::Emits("CheckpointCreated+agent.prompt_delivered"),
    ),
    ("diff", AuditPosture::ReadOnly),
    // Reviewed workspace apply: snapshots the host tree it overwrites,
    // journals the apply, and emits the manifest Merkle root.
    ("apply", AuditPosture::Emits("WorkspaceApply")),
    ("undo", AuditPosture::Emits("WorkspaceUndo")),
    ("redo", AuditPosture::Emits("WorkspaceRedo")),
    // Replay: fork-boots a checkpoint and re-runs the input journal,
    // emitting one MachineReplay per run plus the fork/step audits.
    (
        "replay",
        AuditPosture::Emits("MachineReplay+CheckpointCreated"),
    ),
    ("wait", AuditPosture::ReadOnly),
    ("boot-report", AuditPosture::ReadOnly),
    // Reads the collector's status and sealed records beside the VM.
    ("telemetry", AuditPosture::ReadOnly),
    ("set-ttl", AuditPosture::Emits("VmTtlSet")),
    ("mailbox-expire", AuditPosture::Emits("MailboxExpired")),
    ("rekernel", AuditPosture::Emits("VmRekernel")),
    ("sandbox", AuditPosture::DelegatesToSub(SANDBOX_SUB)),
    ("session", AuditPosture::DelegatesToSub(SESSION_SUB)),
    ("volume", AuditPosture::DelegatesToSub(VOLUME_SUB)),
];

const VOLUME_SUB: &[(&str, AuditPosture)] = &[
    ("create", AuditPosture::Emits("VolumeCreate")),
    ("unlock", AuditPosture::Emits("VolumeOpen")),
    ("lock", AuditPosture::Emits("VolumeLock")),
    ("snapshot", AuditPosture::Emits("VolumeSnapshot")),
    ("restore", AuditPosture::Emits("VolumeRestore")),
    ("rm", AuditPosture::Emits("VolumeDelete")),
    // Remote-only control-plane mutation. The authenticated gateway records
    // the signed deletion audit after enforcing tenant authority.
    ("delete", AuditPosture::InteractiveOrControl),
    ("catalog", AuditPosture::ReadOnly),
    ("mount", AuditPosture::Emits("VmVolumeAdd")),
    ("ls", AuditPosture::ReadOnly),
    ("unmount", AuditPosture::Emits("VmVolumeRemove")),
];

const SECRET_SUB: &[(&str, AuditPosture)] = &[
    ("put", AuditPosture::Emits("SecretPut")),
    ("set", AuditPosture::Emits("SecretSet")),
    // Every consent outcome, refusals included, is a secret-audit
    // `oauth_login` entry, dual-emitted to the chain when it is reachable.
    ("login", AuditPosture::Emits("secret.oauth_login")),
    ("get", AuditPosture::Emits("SecretGet")),
    ("ls", AuditPosture::ReadOnly),
    // Reads the catalog compiled into this binary. No store access, no
    // network, no tenant scope — nothing to audit.
    ("providers", AuditPosture::ReadOnly),
    ("rm", AuditPosture::Emits("SecretRm")),
];

const ATTEST_SUB: &[(&str, AuditPosture)] = &[
    ("export", AuditPosture::ReadOnly),
    ("verify", AuditPosture::ReadOnly),
    ("status", AuditPosture::ReadOnly),
];

const SESSION_SUB: &[(&str, AuditPosture)] = &[
    ("start", AuditPosture::Emits("SessionStart")),
    ("ls", AuditPosture::ReadOnly),
    ("info", AuditPosture::ReadOnly),
    ("attach", AuditPosture::InteractiveOrControl),
    ("exec", AuditPosture::InteractiveOrControl),
    ("run-code", AuditPosture::InteractiveOrControl),
    ("console", AuditPosture::InteractiveOrControl),
    ("kill", AuditPosture::Emits("Kill")),
    ("set-timeout", AuditPosture::Emits("VmTtlSet")),
    ("reap", AuditPosture::Emits("Kill")),
];

const AGENT_SESSION_SUB: &[(&str, AuditPosture)] = &[
    // Creating the durable record is covered by the top-level command
    // envelope; parking, resuming and renewing also append their lifecycle
    // entries.
    ("open", AuditPosture::Emits("cmd.agent-session")),
    ("ls", AuditPosture::ReadOnly),
    ("show", AuditPosture::ReadOnly),
    ("park", AuditPosture::Emits("session.parked")),
    ("resume", AuditPosture::Emits("session.resumed")),
    ("renew", AuditPosture::Emits("session.renewed")),
    // Fork-boots a session checkpoint and re-delivers its recorded prompts,
    // each as a chain-signed `agent.prompt_delivered` entry.
    (
        "replay",
        AuditPosture::Emits("CheckpointForked+agent.prompt_delivered"),
    ),
];

const PROC_SUB: &[(&str, AuditPosture)] = &[
    ("start", AuditPosture::Emits("VmProcStart")),
    ("ls", AuditPosture::ReadOnly),
    ("signal", AuditPosture::Emits("VmProcSignal")),
    ("kill", AuditPosture::Emits("Kill")),
    ("stdin", AuditPosture::Emits("VmProcStdin")),
    ("wait", AuditPosture::ReadOnly),
];

// `snapshot` now covers only the Firecracker instance-snapshot inventory verbs
// (`ls` / `rm`). The machine-state save/restore verbs were retired in favor
// of `checkpoint --class vm-full` / `checkpoint restore`.
const SNAPSHOT_SUB: &[(&str, AuditPosture)] = &[
    ("ls", AuditPosture::ReadOnly),
    ("rm", AuditPosture::Emits("SnapshotDelete")),
];

const ARTIFACT_SUB: &[(&str, AuditPosture)] = &[
    // Architecture-aware artifact-model commands. All static
    // (read manifest / validate / emit a Firecracker config / build an
    // artifact via the builder); none touch the host audit chain.
    ("model-inspect", AuditPosture::ReadOnly),
    ("model-validate", AuditPosture::ReadOnly),
    ("model-config", AuditPosture::ReadOnly),
    ("model-build", AuditPosture::ReadOnly),
];

// Bundle / trust subcommand tables.
//
// `bundle fetch` is verify-only in this commit (no extraction),
// so it's `ReadOnly`. When the registry-replacement flow lands
// and fetch starts mutating `~/.mvm/templates/<bundle-sha256>/`,
// this row flips to `Emits("BundleFetch")`.
//
// `trust` mutates `~/.mvm/trusted-publishers/`. add/remove emit
// audit entries (publisher trust is host-trust-boundary state);
// list is `ReadOnly`.
const BUNDLE_SUB: &[(&str, AuditPosture)] = &[
    ("fetch", AuditPosture::ReadOnly),
    // `bundle install` mutates the local bundle registry under
    // `~/.mvm/bundles/<sha>/` and emits
    // `LocalAuditKind::BundleInstall` via `mvm_core::audit::emit`.
    ("install", AuditPosture::Emits("BundleInstall")),
    // `bundle gc` removes one (or all) installed bundles and emits
    // `LocalAuditKind::BundleGc` on the success arm.
    ("gc", AuditPosture::Emits("BundleGc")),
    // `bundle push` publishes a verified bundle to an image registry and
    // emits `LocalAuditKind::BundlePush` naming the digest it landed at.
    ("push", AuditPosture::Emits("BundlePush")),
];

// trust add/remove mutate `~/.mvm/trusted-publishers/` and emit
// `LocalAuditKind::{TrustAdd, TrustRemove}` via
// `mvm_core::audit::emit`. These were
// promoted these from `InteractiveOrControl` to `Emits(...)`.
// `trust audit transcript <sub>` — opt-in forensic capture lifecycle. arm /
// disarm / export emit chain-visible lifecycle kinds; list is read-only. (The
// failure-path `TranscriptRefused` is emitted by `export` on refusal, not a
// separate leaf.)
const TRANSCRIPT_SUB: &[(&str, AuditPosture)] = &[
    ("arm", AuditPosture::Emits("TranscriptArmed")),
    ("disarm", AuditPosture::Emits("TranscriptSealed")),
    ("list", AuditPosture::ReadOnly),
    ("export", AuditPosture::Emits("TranscriptExported")),
    // Authenticated cleanup appends transcript.retired before unlink; exact
    // already-retired/no-op reconciliation does not append duplicate evidence.
    ("reconcile", AuditPosture::Emits("transcript.retired")),
];

// `trust audit <sub>` — the chain inspection/verification verbs are read-only;
// `transcript` is the one emitting subgroup (promoted to DelegatesToSub so its
// emitting leaves are classified). The Merkle transparency-log verbs
// (`publish-root` / `prove` / `verify-inclusion`) emit no audit-chain entry of
// their own: `publish-root` writes a signed-root sidecar derived from the chain
// (not a new chain event), and `prove` / `verify-inclusion` are pure reads —
// the same audit posture as `verify-cert`.
// `trust audit receipts <sub>` — both verbs are pure reads of the chain-signed
// log. `export` derives receipts and an evidence archive from entries that are
// already there; `verify` only reads an archive file and never touches the
// chain at all. Neither appends, which is the point: an exporter that emitted
// its own entry would change the log it is trying to attest.
const RECEIPTS_SUB: &[(&str, AuditPosture)] = &[
    ("export", AuditPosture::ReadOnly),
    ("verify", AuditPosture::ReadOnly),
];

// `trust audit provenance <sub>` — read-only PROV-O/Turtle export of the
// chain-signed audit log. Does not emit new audit events.
const PROVENANCE_SUB: &[(&str, AuditPosture)] = &[("export", AuditPosture::ReadOnly)];

// `trust audit decisions <sub>` — read-only queries against the cached
// decision-store derived from the chain-signed audit log.
const DECISIONS_SUB: &[(&str, AuditPosture)] = &[
    ("list", AuditPosture::ReadOnly),
    ("show", AuditPosture::ReadOnly),
    ("export", AuditPosture::ReadOnly),
    ("trace", AuditPosture::ReadOnly),
    ("impact", AuditPosture::ReadOnly),
    ("similar", AuditPosture::ReadOnly),
];

/// `trust audit asset id` reads a file or directory tree, hashes it, and
/// prints — no state is written, so the leaf is `ReadOnly` like `verify`.
const ASSET_SUB: &[(&str, AuditPosture)] = &[("id", AuditPosture::ReadOnly)];

const AUDIT_SUB: &[(&str, AuditPosture)] = &[
    ("tail", AuditPosture::ReadOnly),
    ("verify", AuditPosture::ReadOnly),
    ("show", AuditPosture::ReadOnly),
    ("timeline", AuditPosture::ReadOnly),
    // Lists sessions from a verified chain; writes nothing.
    ("sessions", AuditPosture::ReadOnly),
    ("posture", AuditPosture::ReadOnly),
    ("verify-cert", AuditPosture::ReadOnly),
    ("publish-root", AuditPosture::ReadOnly),
    ("prove", AuditPosture::ReadOnly),
    ("verify-inclusion", AuditPosture::ReadOnly),
    ("prove-consistency", AuditPosture::ReadOnly),
    ("verify-consistency", AuditPosture::ReadOnly),
    // Aggregates the chain's `host.ai.usage` entries into a per-destination
    // metering view; a read over the verified chain, writes nothing.
    ("usage", AuditPosture::ReadOnly),
    // The only verb under `audit` that writes to the chain rather than reading
    // it: a prune appends a signed `chain.pruned` record before deleting the
    // segments it names. Emitting is the whole point — a deletion with no entry
    // behind it is indistinguishable from tampering.
    ("prune", AuditPosture::Emits("chain.pruned")),
    ("receipts", AuditPosture::DelegatesToSub(RECEIPTS_SUB)),
    ("provenance", AuditPosture::DelegatesToSub(PROVENANCE_SUB)),
    ("decisions", AuditPosture::DelegatesToSub(DECISIONS_SUB)),
    ("transcript", AuditPosture::DelegatesToSub(TRANSCRIPT_SUB)),
    ("asset", AuditPosture::DelegatesToSub(ASSET_SUB)),
];

/// `trust instructions <sub>` — instruction-file provenance. Writing a policy
/// and writing a signature both change what the host will trust, so both are
/// recorded; `verify` and `policy` only read.
const INSTRUCTIONS_SUB: &[(&str, AuditPosture)] = &[
    ("init", AuditPosture::Emits("TrustInstructionsInit")),
    ("sign", AuditPosture::Emits("TrustInstructionsSign")),
    ("verify", AuditPosture::ReadOnly),
    ("policy", AuditPosture::ReadOnly),
];

const TRUST_SUB: &[(&str, AuditPosture)] = &[
    ("add", AuditPosture::Emits("TrustAdd")),
    ("list", AuditPosture::ReadOnly),
    ("remove", AuditPosture::Emits("TrustRemove")),
    (
        "instructions",
        AuditPosture::DelegatesToSub(INSTRUCTIONS_SUB),
    ),
    // Provenance verbs folded into `trust <sub>`.
    ("attest", AuditPosture::DelegatesToSub(ATTEST_SUB)),
    ("receipt", AuditPosture::ReadOnly),
    ("audit", AuditPosture::DelegatesToSub(AUDIT_SUB)),
];

// Sealed deps-volume cache. `deps inspect` is
// read-only (pretty-prints meta.json + sidecars without mutating
// the volume). `deps audit` re-runs the CVE scan, rewrites
// `cve.json`, bumps `meta.json.last_audit_at`, and atomically
// renames the volume directory to its new sealed hash — every
// processed volume gets one `LocalAuditKind::DepsAudit` line.
const DEPS_SUB: &[(&str, AuditPosture)] = &[
    ("inspect", AuditPosture::ReadOnly),
    ("audit", AuditPosture::Emits("DepsAudit")),
    ("capture", AuditPosture::Emits("DepsAudit")),
    ("install", AuditPosture::Emits("DepsAudit")),
    ("capture-live", AuditPosture::Emits("DepsAudit")),
];

const CAPTURE_SUB: &[(&str, AuditPosture)] = &[
    ("project", AuditPosture::InteractiveOrControl),
    ("resolve", AuditPosture::ReadOnly),
    ("verify", AuditPosture::InteractiveOrControl),
];

/// Every top-level `mvmctl` subcommand keyed by its clap name.
///
/// Order matches the `Commands` enum in
/// `crates/mvm-cli/src/commands/mod.rs`. Adding a new command? Add
/// an entry here — the test below fails until you do.
const AUDIT_POSTURE: &[(&str, AuditPosture)] = &[
    (
        "actor",
        AuditPosture::DelegatesToSub(&[("launch", AuditPosture::Emits("cmd.actor"))]),
    ),
    // Environment / installer surfaces: bootstrap/cleanup/
    // uninstall/update/sign grouped under `env <sub>`.
    ("env", AuditPosture::DelegatesToSub(ENV_SUB)),
    // Top-level `mvmctl bootstrap` — installer surface (host tooling + builder
    // VM image and workload-kernel acquisition). Same posture as `env bootstrap`
    // and `init`.
    ("bootstrap", AuditPosture::InteractiveOrControl),
    ("doctor", AuditPosture::ReadOnly),
    ("backend", AuditPosture::DelegatesToSub(BACKEND_SUB)),
    // `bench` emits nothing itself: it spawns `mvmctl run` once per sample,
    // and each of those launches carries its own `cmd.run` envelope and its
    // own signed-plan admission. Auditing the harness on top would double-count
    // the launches it exists to measure.
    ("bench", AuditPosture::InteractiveOrControl),
    // Renders a completion script to stdout and touches nothing.
    ("completions", AuditPosture::ReadOnly),
    // `plugin` writes integration files into the project directory and starts
    // nothing. Its subcommands are leaves, not a delegating group.
    (
        "plugin",
        AuditPosture::DelegatesToSub(&[
            ("list", AuditPosture::ReadOnly),
            ("install", AuditPosture::InteractiveOrControl),
        ]),
    ),
    // Resolves and validates the Studio install; spawns nothing today.
    ("dashboard", AuditPosture::ReadOnly),
    // Deploy mutates the local sealed-artifact store and is wrapped by the
    // top-level cmd.* audit envelope even when no remote is configured.
    ("deploy", AuditPosture::Emits("cmd.deploy")),
    ("deployments", AuditPosture::DelegatesToSub(DEPLOYMENTS_SUB)),
    ("topology", AuditPosture::DelegatesToSub(TOPOLOGY_SUB)),
    // Runtime-pack readiness report — reads the local pack cache only, no
    // mutation and no audit-chain emission.
    ("prepare", AuditPosture::ReadOnly),
    ("shell-init", AuditPosture::InteractiveOrControl),
    ("init", AuditPosture::InteractiveOrControl),
    // `generate` is a project-scaffolding surface, like `init`.
    ("generate", AuditPosture::InteractiveOrControl),
    // `template` is a read-only catalog browser (bundled + remote).
    ("template", AuditPosture::DelegatesToSub(TEMPLATE_SUB)),
    ("watch", AuditPosture::InteractiveOrControl),
    // VM lifecycle. `up` and `invoke` are retired (folded into `machine run`'s
    // argv lifecycle + `--entrypoint` action). `run` survives hidden as the SDK
    // Sandbox transport (`run --mode live/plan`); its posture is unchanged.
    // Read-only unless --review explicitly writes a confirmed project-policy
    // edit, so classify the whole verb by its strongest posture.
    ("explain", AuditPosture::InteractiveOrControl),
    ("why", AuditPosture::ReadOnly),
    ("run", AuditPosture::InteractiveOrControl),
    ("__sdk-no-vm", AuditPosture::InteractiveOrControl),
    ("__builder-vm-bootstrap", AuditPosture::InteractiveOrControl),
    ("__builder-shell-job", AuditPosture::InteractiveOrControl),
    (
        "__builder-egress-supervisor",
        AuditPosture::InteractiveOrControl,
    ),
    // Contributor compilation and artifact preparation stay grouped under
    // `dev <sub>` while retaining their existing per-operation audit verbs.
    ("build", AuditPosture::Emits("cmd.build")),
    ("dev", AuditPosture::DelegatesToSub(DEV_SUB)),
    ("kernel", AuditPosture::DelegatesToSub(KERNEL_SUB)),
    ("manifest", AuditPosture::DelegatesToSub(MANIFEST_SUB)),
    ("storage", AuditPosture::DelegatesToSub(STORAGE_SUB)),
    ("persistent-builder", AuditPosture::InteractiveOrControl),
    // Hidden internal helper: a long-running host-side
    // AF_VSOCK<->UNIX bridge for the QEMU workload backend. Pure transport
    // plumbing spawned by `mvm_runtime::qemu`; never emits audit events.
    ("__qemu-vsock-bridge", AuditPosture::InteractiveOrControl),
    ("catalog", AuditPosture::ReadOnly),
    ("image", AuditPosture::DelegatesToSub(IMAGE_SUB)),
    ("pack", AuditPosture::DelegatesToSub(PACK_SUB)),
    // Beginner microVM workflows.
    ("machine", AuditPosture::DelegatesToSub(MACHINE_SUB)),
    // Operational surfaces.
    // metrics/config grouped under `ops <sub>`.
    ("ops", AuditPosture::DelegatesToSub(OPS_SUB)),
    ("network", AuditPosture::DelegatesToSub(NETWORK_SUB)),
    ("cache", AuditPosture::DelegatesToSub(CACHE_SUB)),
    ("pool", AuditPosture::DelegatesToSub(POOL_SUB)),
    // Reconcile-on-entry convergence. The non-dry-run
    // path emits one `RegistryReconcile` per healed drift item.
    ("reconcile", AuditPosture::Emits("RegistryReconcile")),
    ("secret", AuditPosture::DelegatesToSub(SECRET_SUB)),
    // Bundles + trust store.
    ("bundle", AuditPosture::DelegatesToSub(BUNDLE_SUB)),
    ("trust", AuditPosture::DelegatesToSub(TRUST_SUB)),
    // Authored workload policy: resolving, showing, validating, diffing and
    // listing only read policy files. `resolve -o` writes the caller's own
    // output file, not host state.
    ("policy", AuditPosture::ReadOnly),
    // Signed registry packs: `pull` records a lockfile pin after verified
    // install; `search` only reads the registry index and the lockfile.
    ("pull", AuditPosture::Emits("RegistryPackPin")),
    ("search", AuditPosture::ReadOnly),
    (
        "agent-session",
        AuditPosture::DelegatesToSub(AGENT_SESSION_SUB),
    ),
    // Sealed deps-volume cache verbs.
    ("deps", AuditPosture::DelegatesToSub(DEPS_SUB)),
    ("capture", AuditPosture::DelegatesToSub(CAPTURE_SUB)),
    // Artifact-model commands.
    ("artifact", AuditPosture::DelegatesToSub(ARTIFACT_SUB)),
    // Host-side developer tool: ptrace a command and report syscalls. No host
    // audit-chain emission of its own; classified as interactive/control.
    ("seccomp-audit", AuditPosture::InteractiveOrControl),
];

// ──────────────────────────────────────────────────────────────────
// Recursive walk helpers.
// ──────────────────────────────────────────────────────────────────

/// Path through the subcommand tree, e.g. `["manifest", "tag", "add"]`.
type Path<'a> = Vec<&'a str>;

/// Render a path for error messages: `manifest tag add`.
fn path_str(path: &[&str]) -> String {
    path.join(" ")
}

/// Walk the (declared, clap) trees in lockstep. Reports every leaf
/// in clap that's missing from the declared table (`missing`) and
/// every entry in the declared table that's stale w.r.t. clap
/// (`stale`).
fn audit_walk(
    declared: &[(&'static str, AuditPosture)],
    clap_sub: &clap::Command,
    parent_path: &[&str],
    missing: &mut Vec<String>,
    stale: &mut Vec<String>,
) {
    let declared_map: BTreeMap<&'static str, AuditPosture> = declared.iter().copied().collect();
    let clap_names: Vec<String> = clap_sub
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect();
    let clap_set: std::collections::BTreeSet<&str> =
        clap_names.iter().map(String::as_str).collect();

    // Missing-in-table: clap names not present in declared.
    for name in &clap_names {
        if !declared_map.contains_key(name.as_str()) {
            let mut p: Path = parent_path.to_vec();
            p.push(name.as_str());
            missing.push(path_str(&p));
        }
    }
    // Stale-in-table: declared names not present in clap.
    for name in declared_map.keys() {
        if !clap_set.contains(name) {
            let mut p: Path = parent_path.to_vec();
            p.push(name);
            stale.push(path_str(&p));
        }
    }

    // Recurse into DelegatesToSub entries whose clap subgroup
    // actually exists.
    for (name, posture) in declared {
        if let AuditPosture::DelegatesToSub(inner) = posture
            && let Some(sub_clap) = clap_sub.find_subcommand(name)
        {
            let mut child_path: Path = parent_path.to_vec();
            child_path.push(name);
            audit_walk(inner, sub_clap, &child_path, missing, stale);
        }
    }
}

#[test]
fn every_subcommand_at_every_level_has_audit_posture_declared() {
    let cmd = mvm_cli::commands::cli_command();
    let mut missing: Vec<String> = Vec::new();
    let mut stale: Vec<String> = Vec::new();
    audit_walk(AUDIT_POSTURE, &cmd, &[], &mut missing, &mut stale);

    assert!(
        missing.is_empty(),
        "{} CLI subcommand path(s) lack an audit-posture declaration \
         in tests/audit_total_coverage.rs: {:?}. Add an entry \
         (Emits | ReadOnly | DelegatesToSub | InteractiveOrControl) \
         before merging the new command.",
        missing.len(),
        missing
    );
    assert!(
        stale.is_empty(),
        "{} stale audit-posture entry/entries for subcommand path(s) \
         the clap tree no longer exposes: {:?}. Remove or rename to \
         match the current clap subcommand name(s).",
        stale.len(),
        stale
    );
}

/// Visit every `(path, posture)` pair in the declared tree.
fn for_each_posture(
    declared: &[(&'static str, AuditPosture)],
    parent_path: &[&str],
    visit: &mut impl FnMut(&[&str], AuditPosture),
) {
    for (name, posture) in declared {
        let mut p: Path = parent_path.to_vec();
        p.push(name);
        visit(&p, *posture);
        if let AuditPosture::DelegatesToSub(inner) = posture {
            for_each_posture(inner, &p, visit);
        }
    }
}

#[test]
fn audit_posture_table_has_no_duplicate_subcommand_names_at_any_level() {
    // No duplicate name within a single (sub)group. A duplicate
    // across different parents is fine (e.g. `manifest ls` and
    // `network list` aren't the same).
    fn check(group: &[(&'static str, AuditPosture)], parent_path: &[&str]) {
        let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for (name, _) in group {
            assert!(
                seen.insert(*name),
                "duplicate AUDIT_POSTURE entry for subcommand {:?} \
                 inside parent path {:?}",
                name,
                path_str(parent_path)
            );
        }
        for (name, posture) in group {
            if let AuditPosture::DelegatesToSub(inner) = posture {
                let mut child: Path = parent_path.to_vec();
                child.push(name);
                check(inner, &child);
            }
        }
    }
    check(AUDIT_POSTURE, &[]);
}

#[test]
fn audit_posture_emits_entries_reference_known_audit_kinds() {
    // Best-effort lint: every `Emits(spec)` value should mention at
    // least one token that maps to a real audit category — either a
    // `LocalAuditKind` variant name (CamelCase) or a `plan.*` chain
    // event. This catches typos like `Emits("VmStrt")` without
    // needing reflection into the LocalAuditKind enum.
    //
    // The check uses a static allowlist; expanding the allowlist is
    // a deliberate change tied to the actual audit-emission code.
    const KNOWN_TOKENS: &[&str] = &[
        // LocalAuditKind variants the Emits rows reference. Keep
        // alphabetised within sections so a new audit kind's
        // addition is one obvious line.
        // Top-level + per-subgroup mutation kinds:
        "CachePrune",
        "ConfigChange",
        "ConsoleSessionEnd",
        "DepsAudit",
        "Kill",
        "MachineReplay",
        "MailboxExpired",
        "ManifestAliasRemove",
        "ManifestAliasSet",
        "ManifestTagAdd",
        "ManifestTagRemove",
        "CheckpointCreated",
        "CheckpointForked",
        "CheckpointRestored",
        "NetworkCreate",
        "NetworkRemove",
        "PackBuild",
        "PackCacheChange",
        "PoolWarm",
        "RegistryReconcile",
        "SecretGet",
        "SecretPut",
        "SecretRm",
        "SecretSet",
        "SandboxGc",
        "SessionStart",
        "SlotPrune",
        "SlotRemove",
        "SnapshotDelete",
        "StorageGc",
        "TemplateBuild",
        "Uninstall",
        "UpdateInstall",
        "VolumeCreate",
        "VolumeLock",
        "VolumeOpen",
        "VolumeRestore",
        "VolumeDelete",
        "VolumeSnapshot",
        "VmFileCopy",
        "VmFsMutate",
        "VmProcSignal",
        "VmProcStart",
        "VmProcStdin",
        "BundleGc",
        "BundleInstall",
        "BundlePush",
        "ImageExportOci",
        "ImageFetch",
        "TranscriptArmed",
        "TranscriptExported",
        "TranscriptSealed",
        // Managed payload retirement is a signed original-capture event,
        // rather than a LocalAuditKind operator-log variant.
        "transcript.retired",
        // Topology admission writes its decision to the tenant's chain.
        "topology.admitted",
        "TrustAdd",
        "TrustRemove",
        "TrustInstructionsInit",
        "TrustInstructionsSign",
        "VmRekernel",
        "VmStart",
        "VmStop",
        "VmTtlSet",
        "VmVolumeAdd",
        "VmVolumeRemove",
        "WorkspaceApply",
        "WorkspaceRedo",
        "WorkspaceUndo",
        // Plan-64 audit-chain events.
        "plan.admitted",
        "plan.launched",
        "session.parked",
        "session.resumed",
        "session.renewed",
        // Plan-326 chain-structure event: `trust audit prune` records the
        // removal in the chain before deleting the segments it names.
        "chain.pruned",
        // Per-workload containment: `machine quarantine` and `machine replace`
        // each write a chain-signed entry (see `mvm_hostd::containment`).
        "workload.quarantined",
        "workload.replaced",
        // `machine mailbox recv` signs one payload-free read entry.
        "mailbox.read",
        // Top-level command audit envelopes.
        "cmd.actor",
        "cmd.agent-session",
        "cmd.build",
        "cmd.deploy",
        // Image time-travel restore marker.
        "image.reverted",
        // Signed registry packs: a pull records (or replaces) a lockfile
        // pin; `pack registry rm` records the pin and entry it dropped.
        "RegistryPackPin",
        "RegistryPackRemove",
        "RegistryPackRevocationUpdate",
        "ImageSetRevocationUpdate",
        // Secret-service entries: the recorder emits `secret.<action>`
        // for the action the service names, and a consent run names
        // `oauth_login` whatever its outcome.
        "secret.oauth_login",
    ];

    let mut failures: Vec<(String, &'static str)> = Vec::new();
    for_each_posture(AUDIT_POSTURE, &[], &mut |path, posture| {
        if let AuditPosture::Emits(spec) = posture {
            let hit = KNOWN_TOKENS.iter().any(|tok| spec.contains(tok));
            if !hit {
                failures.push((path_str(path), spec));
            }
        }
    });
    assert!(
        failures.is_empty(),
        "{} Emits row(s) name no known audit token — typo, or the \
         allowlist in audit_posture_emits_entries_reference_known_audit_kinds \
         needs the new token added alongside the new LocalAuditKind variant. \
         Offenders: {:?}",
        failures.len(),
        failures
    );
}

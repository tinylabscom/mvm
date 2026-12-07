# Lifecycle and unsafe review: reviewed to date (umbrella #4839)

Backing: preview
Validation: none — this records what was read and what was fixed, as stated in the fixing PRs; it is not a claim that the review is exhaustive and enforces nothing beyond the `undocumented_unsafe_blocks` lint it cites.

The umbrella issue owns status. This file records the "reviewed to date" half of the box
"Review ownership, allocation, errors, state transitions, cancellation, lock/task ownership,
cleanup/rollback, unsafe/FFI boundaries, and panic paths affected by changes" in
[#4839](https://github.com/tinylabscom/mvm/issues/4839). The ongoing half is the PR checklist item in
`AGENTS.md` ("Definition of Done", item 7).

**The review is not exhaustive.** The tables list the areas read, the defects they produced, and,
separately, the files that were not read. Absence from the "read" column is not evidence of
soundness. "Read" is taken from the fixing PR descriptions and the review notes for the lane; the
line ranges are as recorded there and were not re-derived when this file was written.

## Cold-launch lease and generation durability

Reviewed `RuntimeLifecycleLease::{acquire, bind, bind_unsynced}`,
`KernelBoundLaunch::bind`, the runner's cold start
(`start_workload_custodied_with_release`, `boot_bound_workload_guarded`,
`durability`), the cold HVF channel, and every reader of
`runtime-evidence/<vm>`: kernel custody, installed-bundle release, retirement
on `machine rm` and transient completion, the stop path, and the checkpoint
and fork paths that reach a generation through `vms/<name>/mode.json`'s
runtime launch binding. Those last need a live, activated VM, so they only
ever see synced records. Reconcile, doctor and the host budget read only
`vms/<name>`.

A cold launch whose guest is activated over vsock syncs the lease entry, the
runtime generation and any pending canonical-kernel record on the
console-start scoped thread beside the driver boot, before starting the
console follower, joined before activation. A failed or unfinished sync kills
the guest unactivated and keeps the generation. A guest without an activation
step syncs before its VMM starts. Standby spawns and the cold HVF channel
sync before spawn, and a bind whose sync fails there removes its generation.
A new lease entry is synced before an installed bundle records the VM as its
user, so a registry use cannot outlive its release record.

The deferral changes only what survives a power loss or kernel crash between
spawn and activation, and no VMM survives either. A killed launcher loses
nothing it wrote; the subprocess witness kills one inside the sync after the
VMM started and checks reconcile and a same-name relaunch. Limits: a failed
sync whose kill also fails leaves an unactivated VMM, as a failed admission
sync does. An installed-bundle use left behind by any other crash is refused
with an error naming the file to remove once no VM of that name runs. The
canonical-kernel witness needs the pinned kernel and is ignored by default.
No power-loss test was run.

## Direct coordinator process observation

Reviewed the read-only `policy coordinator` route through client
`process_status`, host observation, the bounded status exchange and connected
socket peer helpers. Observation owns only its socket and drops it on every
success or refusal. It neither launches a process nor initializes a home,
keys, socket, spawn lock or durable store. Existing activation, pending
obligations, publication recovery and resident ownership remain unchanged.

Linux uses `SO_PEERCRED`; macOS reuses the connected-peer PID helper and adds
`getpeereid` for the effective UID. The same connection supplies credentials
before sending Status and carries the reply. Nonblocking connect and all
status reads/writes share one absolute five-second IPC deadline. Unsupported
platforms refuse. Canonicalization and OS scheduling stalls are not bounded.
The reply must match protocol 1, peer PID/UID, requested canonical home and
detached lifetime; a managed self-claim cannot establish service provenance.

Focused tests cover a connected detached reply, replacement of the socket
pathname without reconnecting, wrong home/protocol/PID/UID/lifetime,
missing/stopped sockets without state creation, expired and trickled-frame
deadlines, malformed/truncated/oversized replies and CLI startup bypass.
This is diagnostic process observation, not readiness, current authority,
commit permission, restart/reap supervision, reboot persistence or confinement
from same-user processes. Socket delegation is not excluded by these checks.
No service manager or live workload was exercised; this review does not
extend backend security guarantees or change the broader same-host threat
model. Legacy service startup validation and wire meanings remain, but
native manager observation code and its D-Bus dependencies are removed.

## Conformance authenticated HVF cleanup

Reviewed the conformance reaper, its scenario after-hook, interrupt handler,
temporary-home guard and world destructor, plus the existing CLI stop route
and HVF authenticated-stop boundary. Home-local runtime evidence selects VM
names, not numeric PID authority. The harness delegates validation,
authentication, finalization and state removal to `mvmctl machine stop` in an
isolated child with a 45-second deadline per candidate. It does not read
identity-file contents or remove VM directories or pool records itself.

Identified supervisors and processes whose paths match an HVF candidate home
are excluded from raw signals, including custom-named helpers. Exclusion
markers persist across cleanup sweeps. Missing evidence, refused or timed-out
stop, newly observed home-local candidates and surviving protected processes
remain unknown; later disappearance does not clear an unknown report.
Unconfirmed cleanup retains owned temporary homes. Explicit guard completion
returns one report for the step to assert; Drop remains the unwind backstop.
Unrelated homes are neither stop targets nor sources of global cleanup failure.
Non-HVF-only homes retain the existing helper TERM/KILL cleanup.

Hermetic tests cover command isolation, production stdin-configured argv,
malformed/missing/FIFO evidence, stop refusal and timeout, cross-home
separation, custom-helper exclusion, later sweeps and retained temporary-home
ownership. The shared bounded runner sends zero-cap output streams to null so
this child neither captures secrets nor waits on descendant-held output pipes.
The ignored native entry point requires an explicitly opted-in private root,
CLI binary and exactly one expected VM; compiling it is not live evidence.

Limits: this is a test-harness cleanup review, not a new review of backend
authentication, kernel lifetime observation or release guarantees. Process
tables and filesystem discovery are observations, not an atomic lifecycle
lock; work starting after the final scan is outside this witness. Conservatively
excluding helpers in an HVF home can leave a helper survivor and fail cleanup.
No native reaper run, successful public Claude boot/release, Linux confinement
or hardware finalization was established by these hermetic tests.

## Endpoint gate-probe control transport

Reviewed the client launch probe, endpoint config projection, listener binding
and dispatch, and ordinary/owned endpoint spawn evidence. Gate probes use a
separate host-only Unix socket for both Wire and FlowMux endpoints; the guest
data protocol remains fixed by admission. The endpoint binds the control
socket before reporting process readiness, with the existing private-directory
and mode-0600 listener discipline. Only `GateProbeRequest` is accepted there,
and the existing projected gate answers without forwarding, granting egress,
recording workload audit, or authenticating a guest session.

The control listener accepts at most four concurrent probes with no queued
task waiters, limits each request body to 8 KiB before allocation, and gives
the entire request/response exchange five seconds. These limits apply only
to probes, not guest or connector traffic. Four DNS-sized samples fit the
request cap, while a normal launch uses one connection and performs no
external I/O in its probe. Focused tests cover over-cap prefixes, stalled
prefixes/bodies, a nonreading response peer and connection saturation.

The existing endpoint process owns the listener. Reaping removes its path;
ordinary restart reconciles stale sockets, while owned spawn refuses existing
evidence. A failed probe still refuses launch. The added subprocess witness
covers both modes, admitted HTTPS and refused ports, forward-request refusal,
private permissions, unchanged guest authentication, and teardown. This does
not witness a native VM boot or Linux confinement; those remain live CI checks.

## Persistent start admission ownership

The persistent-source slice under
[#5520](https://github.com/tinylabscom/mvm/issues/5520) reviews the machine
lifecycle guard from source and volume preparation through host admission,
backend dispatch, authenticated readiness and rollback. The client retains
source preparation, writable-volume leases and post-dispatch acceptance.
Hostd borrows the caller-held `MachineLifecycleLock`, validates its name and
cold state without reacquiring it, retains the selected `VerifiedRuntimeSet`
through one durable admission, and spends that admission on the existing
persistent dispatch tail.

Pre-dispatch lock, runtime and required-audit refusals start no backend.
Confirmed post-start rollback records failure before reaping state under the
same guard. An unconfirmed native start or stop records an unsealed outcome and
retains runtime, name and volume custody; it does not authorize cleanup or a
second attachment. `plan.launched` remains client-owned after the private
host-socket gate probe, mailbox setup, authenticated guest readiness, grant
readback, budget recording and lease commit.

Mock and source-level tests cover stage order, runtime tampering, audit
durability refusal, lock mismatch and uncertain lease retention. They do not
qualify Linux Firecracker, a billable GCP host, or the formal cold/warm
performance requirements.

## CLI transient cold preparation ownership

The next [#5520](https://github.com/tinylabscom/mvm/issues/5520) source slice
prepares admitted CLI cold authority in hostd before warm/template/cold
selection. Hostd orders runtime attachment, one launch-scoped selected-runtime
verification and one signed admission with its durability obligation, without
starting a backend. The existing Required-tier sync may overlap selection and
isolated guest initialization, but the retained config still blocks warm claim,
non-activation boot or workload activation until that sync succeeds. The opaque
capability retains the exact lowered config, policy, runtime evidence, admitted
plan and immutable audit continuation; serialized plan JSON remains a
projection only.

Warm claim and cold dispatch consume the same one-shot authority. A lost warm
reservation returns that exact unspent capability, while warm success or a
terminal refusal returns only the audit continuation. Writable image locks stay
with the CLI until cold is selected, then transfer once through the existing
CLI-transient finalization. Confirmed teardown permits the deferred launch,
posture, exit and seal narrative. Uncertain stop retains runtime, scratch and
writable-image custody and leaves the session unsealed. Planless warm parents
and template snapshots remain explicit, non-migrated alternatives.

Mock-backed tests cover preparation order with zero starts, one signed
admission, deferred launch audit, absent persistent budget hooks and
uncertain-stop retention. Existing runner tests cover Required-sync refusal
before activation or non-activation boot; the wrapper has no new live-backend
witness. These tests do not qualify native HVF or Firecracker behavior or the
formal cold/warm performance requirements.

## Local transient admission ownership

The `LocalBackend` transient source slice under
[#5520](https://github.com/tinylabscom/mvm/issues/5520) keeps image, volume,
secret-reference and command/session preparation in the client. Hostd borrows
the client's existing `MachineLifecycleLock`, validates its matching name and
cold state without reacquiring it, then uses the shared source preparation
boundary for runtime attachment, one launch-scoped verification and one
admission before the existing immediate admitted dispatch.

Synthesized and externally signed authorities remain alternatives inside this
one source. External envelopes retain their pinned signer and durable replay
ledger requirements; neither plan JSON nor request fields replace signed
authority. Confirmed failure retains the existing client cleanup owner.
Uncertain stop returns before terminal cleanup, so volume, secret, runtime and
audit custody remain available for reconciliation. This migration adds no
persistent readiness, lease-finalization or deferred CLI audit semantics.

Mock and source-level tests cover both authorities, lifecycle refusal before
attachment, replay and signer refusal, rootfs/runtime mismatch, final-gate
rollback, immediate audit ordering and uncertain-stop retention. They do not
qualify native HVF or Firecracker behavior, strengthen Preview resource claim
18, or satisfy the formal cold/warm performance requirements.

## Entrypoint and installed-bundle preparation ownership

The ordinary entrypoint/session slice under
[#5520](https://github.com/tinylabscom/mvm/issues/5520) keeps slot, rootfs,
kernel, backend, VM-name and verity resolution in `mvm-client`. Non-portable
boots now enter the shared hostd preparation boundary for source attachment,
one launch-scoped runtime verification and one admission before their existing
legacy or native-owned dispatch tail. Installed bundles remain an authenticated
ordinary-source attachment: archive, enrollment, canonical-kernel and pin
checks stay in the client attachment, while the existing final gate rechecks
the registry pack at dispatch.

The returned capability retains the exact config, `VerifiedRuntimeSet` and
opaque admitted context. Plan JSON and `SessionAuditSubstrate` remain
projections. Legacy dispatch still owns its launch, grant, budget, mailbox and
failure-audit order. Native HVF dispatch still requires the original owner and
retains that custody when activation or stop is uncertain. Producer-owned
portable assets are a distinct source reviewed separately below.

Mock and source-level tests cover preparation order, refusal before backend
start, one-use admission, runtime/config identity checks, installed-bundle
pin/no-fallback and dispatch recheck behavior, native ownership and uncertain
stop custody. They do not qualify a live HVF or Firecracker launch, Linux
confinement, a billable GCP host, or the formal cold/warm performance
requirements.

## Producer-owned portable entrypoint preparation

The following [#5520](https://github.com/tinylabscom/mvm/issues/5520)
source slice keeps slot, rootfs, kernel, backend, VM-name and verity
resolution, plus the original non-serializable
`PreparedPortableBootAssets`, in `mvm-client`. Portable remains a distinct
private hostd source alternative. Hostd invokes the client's narrow one-shot
capabilities in source integrity/revocation recheck and exact closure
application → one launch-scoped release-runtime verification → one admission
→ admission substrate application → retained runtime equivalence → portable
asset final-equivalence order, then returns the exact config,
`VerifiedRuntimeSet` and opaque admission to the existing legacy or
native-owned dispatch tail.

The installed-bundle exclusion is checked before portable application.
Portable staging directories and retained publisher proof stay owned by the
client object through verification and dispatch; neither plan JSON nor
`SessionAuditSubstrate` reconstructs that trust. A post-admission final-config
refusal records the existing `guest-runtime` failure against the same
admission context. Existing Required durability, legacy grant/budget/mailbox
finalization, native ownership, rollback and uncertain-stop custody are
unchanged.

Mock-backed hostd tests and a private client capability fixture cover ordered
one-use preparation, pre-admission source/runtime refusal, post-admission
config substitution, the exact admission's `guest-runtime` failure, single
admission and exact runtime retention into the existing dispatch paths.
Existing entrypoint tests cover portable/bundle exclusion, native custody and
uncertain stop. They do not qualify a live HVF or Firecracker launch, Linux
confinement, a billable GCP host, or the formal cold/warm performance
requirements.

## Booted filesystem quick-fork preparation

The booted filesystem quick-fork source slice under
[#5520](https://github.com/tinylabscom/mvm/issues/5520) keeps only source
arguments, parent-derived resources and kernel selection, and UI in the CLI.
`mvm-client` retains the authenticated `MaterializedFsQuickFork`, derives the
only admissible child rootfs path, and owns child name, tenant and effective
secret-binding equivalence, one operation-local nonce ledger, audit
continuation and the fresh launch-scoped runtime evidence. Unbooted
publication, full-VM fork, retained restore, warm and operator sources are
unchanged.

Hostd's private filesystem-fork source orders runtime attachment, one fresh
selected-runtime verification and one admission, then spends the exact
`AdmittedPlan` through the existing filesystem-fork dispatch. Plan JSON remains
a projection. The materialized child rootfs is both source and instance path,
so preparation cannot replace it. Existing fork finalization still adds no
immediate grant acceptance or host-budget charge. A confirmed refusal retains
artifact locations; an uncertain stop emits no clean success or terminal
failure and leaves the materialized source and audit state for reconciliation.

Focused source and mock tests cover preparation order, runtime and admitted
child mismatch refusal, one-use dispatch, exact rootfs identity, unchanged
grant/budget behavior, final-gate refusal and nonterminal uncertain-stop
classification. They do not qualify a native Firecracker or HVF launch,
strengthen ADR-001 claims, establish durable replay beyond the operation-local
ledger, or satisfy the formal cold/warm performance requirements.

## Full-VM fork retained-source capability

The full-VM fork slice under
[#5520](https://github.com/tinylabscom/mvm/issues/5520) authenticates checkpoint
lineage, exact metadata, restored-rootfs identity and retained runtime into one
non-serializable hostd source capability before fresh child admission. The
`mvm-client` checkpoint facade accepts only fork intent, then derives parent
metadata and authority, rootfs materialization, retained runtime config,
generation assets, bundle, network mode, agent verbs, tenant, secret
attenuation, grants, seccomp and backend identity. It admits once and binds the
opaque `AdmittedPlan` to exact child name, image, backend and runtime identity
before spending it. Caller-supplied tenant and plan JSON in `ForkParams` remain
projections: hostd overwrites both from the admitted owner before any clone or
restore.

Firecracker and HVF production restorers are constructed inside the client
facade from authenticated checkpoint origin; the CLI cannot bless an arbitrary
callback with a backend enum tag. Hostd also compares admitted backend, source
origin and typed restorer before invoking it, after spending admission.
Firecracker keeps its runtime/device evidence and predecessor grant projection;
HVF keeps native restore ownership and receives no predecessor projection. The
lower checkpoint transaction still checks the child grant subset and tenant
lineage, reseeds identity, restores paused, refuses a NIC before resume, commits
child checkpoint metadata, and returns a typed uncertain-stop outcome when
rollback cannot be confirmed.
The retained full-VM fork dispatch uses the same post-live workload-ledger
recheck and uncertain-stop policy as the prior direct restore wrapper, after
the child is live and registered and before returning it to the caller.
A containment commit since admission stops the child; if that stop cannot be
confirmed, the typed uncertain-stop outcome retains child custody rather than
reporting a successful fork. Fixture tests cover quarantine after admission,
including a failed stop.
`plan.launched`, post-restore identity/grant delivery and runtime metadata
persistence retain their existing source order.

The fresh child uses the existing operation-local nonce ledger. That witnesses
one-use admission within this invocation only; it is not durable replay evidence
across a process crash. Fixture-backed facade tests exercise source
authentication, altered metadata/runtime/rootfs refusal, exact fresh child
projection, backend-mismatch spending without restorer invocation, and opaque
plan/tenant delivery to the lower boundary. Existing checkpoint transaction
tests cover no-NIC ordering and rollback classification. They do not qualify a live
Firecracker or HVF restore, broaden ADR-001 claims, establish formal cold/warm
performance, or migrate same-identity sealed resume, warm claim, operator trial
or the final architecture gate.

## Planless warm-parent preparation

The warm-parent preparation slice under
[#5520](https://github.com/tinylabscom/mvm/issues/5520) moves pool warming and
detached refill behind one opaque `mvm-client` capability. The capability owns
the resolved backend, boot shape, canonical `StandbyCompat`, release-runtime
evidence and built-runtime custody. Its constructor refuses plan JSON, tenant,
CPU grants and placement, secrets, services, mailbox, ports, caller
registration and admission durability. The runner remains the owner of runtime
lifecycle binding, runtime metadata-before-boot, parent boot, capture and
backend-specific saved-state versus resident-HVF retention.

A factory parent is host capacity, not a workload. No `AdmittedPlan` is minted
for it and no workload audit chain is borrowed to publish it. After capture,
the client signs the checkpoint metadata digest with the host snapshot
identity; saved-state claim lookup authenticates that bounded source evidence.
Legacy parents carrying only their authenticated audit-chain creation record
remain claimable during the transition; fallback applies only when the new
signature is absent, never when present evidence is malformed or fails
verification.
Capture/evidence failure discards the unpublished checkpoint, while individual
spawn failures remain best-effort and ownership-uncertain native failures
retain their guards. A failed stop while discarding an unpublished resident
parent likewise returns an uncertain cleanup error retaining the refill lock
and checkpoint instead of continuing or reporting cleanup. Multi-image warming
classifies both native boot custody and cleanup custody, propagating either
intact before attempting another source. Existing runner source and mock tests
cover metadata before boot/capture,
plan/tenant/grant/channel stripping, no NIC/workload channel, failed capture
cleanup, stale-parent quarantine and refill counting.
These are source and hermetic-mock witnesses only: they do not qualify a live
HVF or Firecracker parent, a child claim, cloud/GCP, or cold/warm performance.

## Template transient snapshot acceleration remains disabled

The template-transient source slice under
[#5520](https://github.com/tinylabscom/mvm/issues/5520) retires the CLI's raw
snapshot-directory, slot and `FlakeRunConfig` assembler. A mechanically
eligible template source with snapshot metadata is classified as having a
disabled accelerator. A compatible authenticated warm claim still runs first;
after a warm miss, the source selects the existing cold path without allocating
a slot, creating partial restore state or calling a runtime restore primitive.
An admitted CLI source remains explicitly template-restore-ineligible while
retaining its existing warm-claim eligibility. The cold launch mode, warm-miss
reason and audit outcome are unchanged; no failed restore is fabricated.

Template restore remains disabled because no approved capability yet enforces
strict HMAC, signature, epoch, retained-runtime binding, and paused no-NIC
verification before resume. The unauthenticated public runtime entry point is
removed, and an architecture gate rejects direct template-restore calls or raw
CLI/client snapshot path/config assembly. Same-identity `vm_full` restore and
sealed instance resume remain separate authenticated sources with their
existing lineage, HMAC/epoch/runtime and no-NIC checks. This source-only
retirement does not promote or broaden any ADR-001 claim and provides no live
backend or performance evidence.

## Admitted warm-child claim ownership

The admitted warm-child slice under
[#5520](https://github.com/tinylabscom/mvm/issues/5520) keeps the CLI at the
selection and Optional/Required policy boundary. The CLI computes the canonical
`StandbyCompat`, selects one compatible parent and maps a miss, ineligible
shape, unsupported backend or reservation loss to the existing cold reason or
required refusal. Grant ceilings are not compatibility-key material. The CLI
does not construct a claim context, take authority from its `RefCell`, invoke
the host runner, or recover authority from signed-plan JSON.

`CliAdmission` remains the client-owned one-shot slot. An eligible admitted CLI
launch contains only hostd's private `PreparedCliCold`: the exact lowered
config, launch-scoped runtime evidence, policy, durable admission obligation
and `AdmittedPlan`. The client facade consumes that owner with the selected
`StandbyHandle`, authenticates the parent checkpoint source, constructs the
runner claim context and calls the hostd claim facade. Hostd rechecks backend,
source/runtime/config/plan and policy binding, then spends admission before the
runner can fork or resume. The runner remains the only owner of retained-parent
runtime and digest validation, child policy/endpoint/broker construction,
no-NIC-before-resume, fresh identity/genid/clock, seccomp/grant/late-volume
handshakes, and claim commit.

The exact states are **prepared**, **selected**, **dispatched**, and
**claimed/refused/uncertain**. A pool miss or selection-time incompatibility
never leaves `prepared`. `ReservationLost` is the sole dispatched attempt that
restores the exact prepared allocation, plan identity and runtime evidence;
Optional may cold-dispatch it, while Required refuses without doing so. Every
final-gate or runner refusal leaves only the deferred audit continuation and
cannot cold retry. A successful claim transfers the lifecycle lock with the
child and removes the consumed pool entry. Healthy-parent reservation rollback
and failed-parent quarantine remain runner-owned.

`StopUnconfirmed` is nonterminal even though launch authority is spent. It
retains parent reservation/cleanup custody, child lifecycle state, runtime and
writable artifacts for reconciliation; the CLI neither cold-falls back nor
seals a terminal completion. In particular, a failed identity/seccomp/grant
handshake followed by a failed child stop returns the typed
`StopUnconfirmed`/CLI `UncertainStop` path rather than an ordinary claim
refusal. Required audit synchronization may still overlap selection and
isolated initialization, but hostd waits before claim authority is released.
The CLI's existing deferred `plan.launched`, posture, exit and seal sequence
remains unchanged.

Focused source gates prove that CLI production code cannot name hostd's
prepared authority, `ClaimContext`, or direct backend/hostd claim functions.
A selected record already marked `Claimed`, or confirmed absent because the
winner consumed and removed it, is reservation loss and restores the exact
capability. An unreadable or malformed record is not evidence of a winner and
remains a terminal refusal. Production client-facade tests with test-support
backends cover successful transfer and success-only pool removal, exact
slot/plan/nonce/runtime-evidence and continuation restoration across both
claimed-record and removed-record races, subsequent Optional cold dispatch,
terminal preparation spending, deferred audit shape, and uncertain-stop
retention/classification. CLI policy tests cover Optional cold versus Required
refusal and prohibit uncertain cold fallback. Existing runner tests cover
malformed-record refusal, pre-claim identity/runtime/config refusals,
retained-parent mismatch, policy/grant/seccomp delivery, rollback/quarantine
and uncertain-stop custody. These are compile, source and hermetic-mock
witnesses only. They do not qualify a native HVF or Firecracker claim, Linux
confinement, cloud/GCP behavior, formal cold/warm performance, operator trial,
or same-identity restore.

## Operator-admitted trial preparation capability

The operator trial now keeps operator-owned campaign/session joining,
attestation posture, backend and artifact digest checks, signed extension
promotion, authority attenuation, declaration/network/audit labels and
controller lifecycle assembly in `operator_admitted_trial_booter`. The
attach-if-absent → one launch-scoped selected-release verification → signed
admission with Required durability → final gates/assurance bind → dispatch
sequence is owned by a private, one-shot hostd capability over the shared
`prepare_launch` and admitted-start tail. The same `Arc<VerifiedRuntimeSet>`
reaches admission and dispatch; assurance compares that retained release
identity and the selected config/rootfs/kernel/verity observations rather than
authenticating a second release archive.

This is deliberately a structural, no-behavior-change migration. An
operator-selected legacy bundle remains on the existing authenticated legacy
branch and has no release `RuntimeIdentity`; portable runtime selection is not
exposed by the operator configuration. This source and mock evidence does
**not** qualify the legacy format as a current release artifact or justify a
release-only production claim. Retiring it requires separate compatibility
evidence and policy approval.

Required audit synchronization retains its overlap contract: isolated
initialization may overlap the sync, but workload activation, controller,
secret, writable-volume, egress and mailbox authority remain behind its
successful completion. If the controller plane is missing after start, a
confirmed stop produces the ordinary terminal refusal. A failed stop returns
typed uncertain custody retaining the exact backend, VM identity, admission,
available enforced-grant state and audit owner, without a terminal failure
audit or cleanup claim. The same owned policy applies to post-start grant,
budget, assurance-session and mailbox rollback uncertainty. The campaign
runner propagates that custody and stops instead of converting it to missing
evidence and advancing to another trial.

Focused source and hermetic tests cover source ordering, retained runtime
identity, tamper/refusal-before-start behavior, authority attenuation, audit
labels and controller rollback classification. They do not qualify a live
Firecracker/HVF trial, hardware attestation, cloud/GCP behavior, native
backend custody, Nix artifacts or formal launch performance.

## Final workload dispatch source boundary

The final [#5520](https://github.com/tinylabscom/mvm/issues/5520) source gate
classifies workload dispatch into fresh-authority and same-identity owners.
Fresh authority remains with the private hostd admitted tail, typed client
facades for CLI cold, warm claim, filesystem quick fork, operator trial and
full-VM fresh-child fork, explicit native/actor ownership, and named lower
runtime/backend implementations. A cold-tier durable-session resume stages a
retained filesystem into a fresh boot under a newly signed plan; it is not a
same-identity restore exception.

Same identity has one owner that runs a guest. Sealed instance resume enters
`verify_and_resume*` and its guarded no-NIC load/resume implementation, and is
not forced through fresh admission. `mvmctl vm checkpoint restore` still enters
the client facade and the runtime's restore owner, which refuses every caller:
the vm_full same-identity transaction behind it was removed, and restore will
return as a boot origin of the admitted launch path.

The generic public client prepared-start functions and raw checkpoint restore
reexports are removed. Full-VM fresh-child dispatch accepts only the concrete
Firecracker and HVF restorers selected from authenticated checkpoint origin;
the hostd boundary no longer accepts an arbitrary callback hidden behind a
backend tag. The production-source gate strips comments, strings and test-only
items, retains the raw-template checks, rejects additional same-identity owners
or fresh dispatch in those modules, and pins the exact typed seams.

Fixture and compile-fail evidence covers the source/API boundary. Existing
HMAC, epoch, runtime, no-NIC and vm_full lineage witnesses remain the behavioral
evidence. This source classification does not qualify a live Firecracker/HVF
restore or launch, cloud/GCP behavior, Nix artifacts, or formal cold/warm
performance.

## Signed application HVF startup diagnostics

Reviewed in [#5681](https://github.com/tinylabscom/mvm/pull/5681): standalone
`mvm-hostd` verifier feature selection, supervisor descriptor preflight and
early caller/input binding, `ColdHvfChannel` failure retention, and the private
failure-record writer. Default helper builds now include registry signature
verification; explicitly feature-stripped builds cannot produce the HVF binary.

The startup transition remains prepared → uncertain → activated. A failed
activation retains the original `ColdHvfBootFailure` and supporting guards;
formatting borrows diagnostic text and grants no stop or release authority.
Optional diagnostic recording follows namespace validation and precedes caller
preparation. It does not create missing parent directories or turn an unsuitable
diagnostic path into a new launch refusal. Writes assume trusted, stable
ancestors; this is not descriptor-pinned confinement. Text is bounded and
home-path/control-character sanitized, not general credential redaction.

Focused tests cover genuine descriptor verification and tamper refusal,
standalone build features, private paths, missing-parent preservation, and a
never-launched failure retaining its supporting guard until explicit release.
A source-order tripwire covers recorder placement. Actual native startup
failure recording, unconfirmed-child recovery, confirmed rollback, and a
successful public Claude boot/stop remain outside this source-only witness.
No retained runtime state or native credential was changed by the patch.

## Audit-chain module ownership

The ADR-061 prerequisite relocates the existing chain signer, file writer,
checkpoint cache, recorder, mirror, dedup and transcript/bound sinks into
`crates/mvm-hostd/src/audit/`. Supervisor module and flattened exports retain
the same concrete identities. This changes Rust source ownership, not runtime
resource ownership or the security claims of ADR-001.

The archived focused review read module declarations/imports, file-signer
batch/Drop and sidecar-lock ownership, and the bound recorder's direct journal
path, weak sink binding, health persistence and expiry refusal. The direct
journal operation stays restricted to the common audit module
(`pub(in crate::audit)`). The bound sink moves with the recorder rather than
widening this method to crate visibility.

Existing transition owners remain: the host caller supplies signing authority;
the file signer serializes append/rotation with the sidecar lock; callers own
batch durability waits; Drop best-effort flushes deferred entries; endpoint
startup owns registration and the bound sink owns its epoch-local health.
An expired weak binding still refuses instead of falling back to unbound
recording. No cancellation, lock, key, event, serialization, recovery or
retirement transition is changed by the mechanical move.

The [implementation report](../../xtask/data/evidence/adr-061/audit-chain-implementation-report.md)
separates historical review/checks from recovery evidence at `d772741916`.
Recovery compared current source modulo imports/visibility; it did not repeat
the historical runtime validation. Combined checks and the separately owned
file/checkpoint/emitter directory-policy changes require integration validation.
This is not a new review of producer adapters, native completion, the combined
signer helper, mailbox features or backend isolation.

## Guest-runtime first-use publication

Reviewed `mvm-build`'s `runtime_pieces`, `cache_install`, `runtime_overlay`,
`initramfs`, `sdk_sidecar`, and the OCI installer in `guest_agent_build`, plus
the CLI first-use caller through `mvm-client::release`. Archive verification
and launch admission remain separate and unchanged.

Each version/architecture artifact slot (also libc for a sidecar) has one
stable sibling file lock. Builders own it from the reuse decision through
construction, publication, final validation and provenance recording;
standalone installers, explicit discard and initramfs eviction use the same
owner. Locked internal installers do not reacquire it. Dropping the guard
explicitly unlocks on success or error; this lock is not a process-lifetime
or custody-transfer proof.
SDK staging and stale-stage cleanup use the libc slot name under the shared
architecture parent, so independently owned libc slots cannot share staging.
An abandoned staging directory remains subject to the existing cleanup rule.
The initramfs resolve-miss path no longer deletes a directory based on a
stale observation before it has a candidate.

The OCI installer owns its slot, prepares and validates all four candidate
binaries before touching cached files, reuses identical regular files, and
renames changed files without a remove/copy gap. Preparation failure leaves
the previous valid binaries intact. This is not a multi-file transaction:
an I/O failure during publication can still leave a mixed replacement.

Filesystem/archive fixtures cover competing callers waiting for each slot,
successful assembly and reuse, refused candidates preserving existing output,
overlapping libc staging, and wrong-architecture OCI candidates preserving a valid set. The existing
CLI concurrent first-use regression remains enabled. No live backend,
hardware boundary, crash-durability or hostile-host guarantee was added.
Read-only launch resolvers do not hold snapshot leases: explicit replacement
or discard of a different generation remains outside this first-use repair.

## Initial committed project policy generation

The focused review in [#5654](https://github.com/tinylabscom/mvm/pull/5654)
covers `mvm-core/src/host_interface/activation_barrier.rs`, the
`mvm-hostd/src/policy_generation` coordinator/store, host plan admission,
and their CLI/client launch, persistent-start, checkpoint and restore callers.
The resident coordinator owns generation-one publication under the exclusive
barrier; launch/restore callers retain shared guards through their transitions.
Publication records durable intent, a no-clobber project closure and the active
index. Missing or inconsistent activation state refuses reuse rather than
falling back to staged files. Backend owners retain workload teardown custody.

Review found relative IPC project identities could resolve against the resident
process's working directory and ordinary pre-activation runs unnecessarily
required that process. Regression tests cover requester-side canonicalization,
server-side relative-path refusal, and absent-helper compatibility before
activation. Host verification also rejects generation-bearing plans that omit
or widen committed CPU-share grants. The CLI already refused CPU-share-limited
entrypoints; this was not a demonstrated CLI bypass.

This review does not establish live policy cutover, generation updates,
deactivation, or other-backend support. No effect-fencing/route-transfer or
fleet transaction is implemented. The live evidence is restricted to the
Linux/Firecracker scenarios cited in the PR; it does not replace review of
unrelated lifecycle paths or claim crash recovery can resume an incomplete
publication automatically.
## Actor conversation waits and recovery

Reviewed the MVMC v2 invocation budget, guest-local single-exchange admission,
caller-disconnect handling, authenticated enrollment/lease validation, host
conversation waits, durable peer delivery worker, and HVF mailbox idle handling.
Caller patience narrows signed authority; queueing and handshake consume the
original monotonic budget. Concurrent local requests receive an explicit refusal,
and both active and busy frame decoders have absolute deadlines. The guest owns
one exchange worker, not an unbounded thread per caller.

Cold guest clocks can lag newly issued enrollment and lease timestamps. The guest
authenticates signatures and static bindings before waiting for actual guest time
to reach issuance, then repeats full validation before use. Waiting is bounded by
the original caller deadline and a short validation phase; it neither adjusts the
clock nor accepts early authority. Invalid signatures, contradictory windows,
expiry, and cancellation remain refusals.

The delivery worker retries transient unavailability with capped jittered
backoff, using the persisted attempt/expiry limits and original sealed message.
Only configured mailbox and builder control ports survive HVF transport idle
eviction; service deadlines and EOF still apply. Integrity refusals do not
schedule a timer retry, though a later unrelated wake can retry a retained
record within its existing budget.

On 2026-11-17, `scripts/actor-live-hvf.sh` completed the trusted-host development
two-guest workflow: forbidden template and oversized message refusal, durable
call/reply and ACKs, parent application exit zero, and two terminal reservations.
Child application-terminal observation was uncertain during release; native
teardown was established separately through original ownership. The separate
`actor_response_survives_helper_process_crash_before_signed_ack` process test
witnesses exact-config recovery of an accepted response before the parent result
ACK. Neither witness establishes automatic actor-supervisor restart, VM crash
recovery, same-UID helper confinement, production assurance, latency, or density.

## Original HVF actor liveness

Reviewed `HvfRunningVm::status`, `OwnedInstance::try_exited`,
`ConnectedInstance::connect_bound`, the supervisor stop-control exchange, and
the actor controller's activation/resource/lifecycle/serve error boundaries.
An original live owner previously fell through into a fresh name-based control
connection. Status now returns from retained child custody for both live and
exited observations; observation errors remain errors. Attached status still
requires its authenticated generation-bound probe. Exit finalization checks,
stop authority, resource release, and terminal accounting are unchanged.

Pure branch regressions cover live/exited/unknown original status without
attachment and attached-generation refusal. An in-process supervisor protocol
test covers repeated observation connections: the serial server has no
extra-owner rejection rule. This does not identify the cause of a particular
live EOF, nor prove guest application readiness. No guest execution or broad
supervisor/lifecycle review is implied by this focused change.

## HVF shutdown after an audited topology deadline

The per-VM timer requests shutdown only after its own epoch's expiry pass
returns a committed fence and signed audit entry. Cold and fork boots use the
same run-loop flag as the stop control; a warm claim supplies the flag of the
original supervisor during the existing ownership transfer. If a replacement
already finished the report, the original owner requires a matching signed
record in the bounded live audit segment. An external replacement without a
matching record, or unavailable evidence (including a rotated record), does not
request shutdown. The timer never signals a PID,
publishes finalization, or decides a replacement. The existing native exit,
finalization and effect-holder cleanup checks still own their results; a
request without that evidence remains unconfirmed.

The liveness regression loses the coordinator's fence reply, blocks the audit
append, then restores it and retries. Shutdown is requested only after the
retry; the fenced epoch and its standby slot do not change. A separate
regression distinguishes a recovered predecessor expiry from an external
replacement without an expiry. These use ledger fixtures, not a running
standby, and do not prove resident-pair teardown, promotion or recovery.

## Superseded: manager-owned policy coordinator identification

This records the former implementation, not the current command contract.
The direct coordinator observation review above and decision record 111's
2026-11-21 amendment (ADR-110 §"Decision record 111") supersede it. The native manager transport has been removed;
`mvmctl policy coordinator` no longer queries or requires a service manager.

Covers `mvm-hostd/src/policy_generation/managed.rs`, the `Status` request and
connection handling in `policy_generation/coordinator.rs`, and the
`mvmctl policy coordinator` caller, for
[#5255](https://github.com/tinylabscom/mvm/issues/5255). A systemd user
manager owns the process: it creates, restarts and reaps the unit, and the
coordinator only refuses to serve when it is not that unit. The client owns a
native manager connection and one coordinator stream, not the service. The
fixed user-manager socket is kernel-authenticated before native EXTERNAL/P2P
authentication; the same connection remains alive across both observations.
Only `GetUnit` and typed property reads are sent. An unloaded unit is unknown,
not evidence that its unit file is absent. No subprocess or loading/start
operation is used.

All IPC shares one absolute five-second budget after home validation. Partial
reads and writes cannot renew it, and an expired deadline sends no request
bytes. The native transport caps authentication at 4 KiB and frames at 16 KiB
before allocating a body; unsolicited descriptors are refused and disposed.
The socket shutdown guard covers failed or canceled authentication and
observation. A read canceled midway becomes unusable. Linux uses a zero-sized
ancillary buffer and close-on-exec reception; non-Linux socket-pair fixtures
do not qualify arbitrary ancillary truncation on those platforms.

The coordinator stream moves to one blocking exchange task so the native
reader can progress. Its handle is awaited rather than detached on timeout,
and the stream itself enforces the original deadline. The native owner stays
alive through that join and the final observation. Return drops both
connections. This IPC budget is not a hard bound on filesystem lookups or OS
scheduling stalls. There is no retry. The CLI observes before configuration,
signer, command-audit, telemetry and update startup. No durable state is
written, so there is nothing to recover: a restart between the two manager
observations is reported as unknown. The
detached spawn path, activation and generation storage are unchanged and not
re-reviewed here. Not reviewed: a provisioned unit on a real host, restart
limits, and any commit, migration or signing path.

## Publication obligation and recovery

Covers `GenerationStore::publish_initial` and `GenerationStore::recover` in
`mvm-hostd/src/policy_generation/store.rs`, for
[#5255](https://github.com/tinylabscom/mvm/issues/5255). A durable
`pending.json` is written first, then the activation marker, the record and
the index, and removed last; readers and activations refuse while it exists,
and recovery removes files only. A rolled-back first publication also removes
the activation marker. Launch and restore ask the coordinator to recover when
they find an obligation, and the coordinator holds an exclusive owner lock so
only one process recovers.
Still open: an activation marker with no index and no obligation can no longer
be produced by publication, only by outside damage, and is still refused with
no automatic recovery. Recovery in the same boot after a failed directory sync
relies on the later successful sync of the obligation's removal to cover the
earlier rename, and a filesystem that reports a writeback error only once could
make that sync succeed without the rename being durable. On a filesystem
without no-replace rename the record is published by link then unlink, and a
crash between them leaves a record that recovery refuses. A failure after the
obligation is written is exercised only by stopping between the store's own
step functions, not through a real failing `fsync`, and the unresolved-error
wrapping inside `publish_initial` has no test driven by a real failure.
Migration exclusion and prepared-head signing custody are untouched.

## Workload ledger store

Covers `mvm-hostd/src/policy_generation/workload_store.rs`, the
`CommitWorkload` request in `policy_generation/coordinator.rs`, the readers in
`mvm-core/src/host_interface/workload.rs` and `mvm-hostd/src/containment.rs`,
for [#5255](https://github.com/tinylabscom/mvm/issues/5255). The policy
coordinator is the only writer of the containment ledger. Files, all under
`policy-generations/workloads/`: `ledger.json` (sequence plus entries) and
`pending.json` (the obligation, `Migrate` or `Commit{sequence, sha256}`).

Commit order, under the store's lane and the coordinator owner lock: recover,
migrate if the ledger is absent, apply the change, write `pending.json`
durably, replace `ledger.json` durably, remove `pending.json`. A quarantine of
an already quarantined workload returns the current commit without writing; a
replace must name the workload's current epoch. Readers refuse while
`pending.json` exists (checked before and after reading the ledger), on a
malformed, oversize or non-regular ledger, and read the legacy file only when
no canonical ledger exists. A reader that sees the obligation waits and
re-reads, up to 100 rounds of 10 ms, before it refuses, so a commit in flight
does not fail a launch. A stranded obligation is resolved by a `Recover`
request: `quarantine`, `replace` and every launch, start, resume, restore and
fork path send it, on every host and backend, when they see one
(`recover_workload_ledger`, one `stat` otherwise). A reader reached some other
way refuses until one of those runs.

Interruptions: after the obligation and before the ledger rename, the ledger
still has `sequence - 1` and recovery removes the obligation; after the rename,
the ledger bytes match the recorded hash and recovery removes it; matching
neither leaves the obligation, readers and further commits refuse, and the
answer on the wire is `Unresolved`. Recovery runs at bind, on `Recover`, and
before every commit.

Migration: pre-validate the legacy file (size, strict parse, count and name
bounds; a bad file changes nothing), write `Migrate`, create the archive
directory, exchange it with `host-interface/workloads.json` so that path is a
directory, write `MOVED` inside it, read the archived file, write `ledger.json`
at sequence 0, remove the obligation. Any older binary's rename onto that path
fails and its read fails. A resumed migration repeats from the obligation; a
legacy write landing before the exchange is what the ledger starts from. The
archive is never deleted or rewritten.

Bounds: 16384 workloads, of which the last 1024 are reserved for quarantine
(a replace cannot create an entry inside the reserve), names 1 to 256 bytes,
4 MiB per ledger. The byte limit has the same reserve: a replace that creates a
new entry is refused once the ledger would exceed 4 MiB minus 1024 worst-case
escaped entries; a quarantine keeps the full limit.

Ownership: the store holds an exclusive lock on a file inside the ledger
directory for its life, so a second owner is refused however the home path is
spelled (a symlink, a different spelling). The coordinator's own owner lock is
separate and unchanged. A migrated ledger is never rebuilt: a fenced legacy
path with no migration obligation and no canonical file is an error, because
the archive predates every later commit. Waiting activations cannot take the
last 32 handler slots, which keeps a quarantine from being refused at the
connection limit by activations alone.

Limits: a launch reads the ledger at admission and again once its VM is live,
before grants, charges, the launch record, the assurance session and the
mailbox process. A refusal on that second read stops the VM the launch started
and records `plan.failed` at stage `workload-contained`, so a quarantine or
replacement committed in between is seen either by the operator's stop or by
the launch itself. The guest can run for the interval between spawn and that
read. Only hostd's admitted start, warm claim and checkpoint fork read it a
second time; a start that reaches the backend without an admitted plan in hand
(`start_prepared` in `mvm-client`, the unadmitted branch of the transient exec
path in `mvm-cli`) does not, so the operator still stops the machine after
quarantining. The admitted start, the CLI warm-claim path and the checkpoint fork
call site are each tested with a workload quarantined after admission: the
child is stopped and the caller gets an error, not a claimed child, and a stop
that fails is reported as uncertain. The warm claim is tested on the mock
backend through `claim_warm` in `mvm-client`, and the fork with a Firecracker
shaped checkpoint and a recording restorer; neither runs a real VMM. Only a
quarantine is tested at those two sites, not a replacement. Mailbox
destination commits are ordered by this lane only on the production local path
(next section). Quarantine and replace need the coordinator process and are
refused when it cannot start. A failure
after the obligation is exercised by stopping between the store's steps, not
through a failing `fsync`.

## Mailbox destination commit order

Covers `enroll_destination` and `commit_destination` in
`mvm-hostd/src/policy_generation/workload_store.rs`, their requests in
`policy_generation/coordinator.rs`, `mvm-hostd/src/mailbox_commit.rs`, the
final-commit hook on `FileJournalAnchor` in
`mvm-core/src/mailbox/journal/anchor.rs`, and `serve_local` in
`mailbox_process.rs`, for [#5255](https://github.com/tinylabscom/mvm/issues/5255).
A production, non-actor mailbox destination takes the last step of every
journal commit through the workload ledger's lane, so a quarantine or
replacement and a destination commit have one order. The helper writes and
signs the journal record outside the lane; the lane then moves the destination's
tip, and only after it answers does the helper write its local anchor.

The ledger gains `destinations`, keyed by a 64-hex destination id (the stem of
the destination's storage files). Each entry holds the workload, its execution
epoch, the destination's verifying key, a tip (cursor and 64-hex head) and
`changed`, the ledger sequence at which the entry was inserted or its tip last
moved. At most 4096 destinations are recorded.

Enrollment, under the lane after recovery. A helper enrolls on every start, so
enrollment is idempotent. An existing entry with the same workload, epoch and
key is answered first, with its tip and its `changed` sequence and nothing
written, even if the workload has since been quarantined or replaced: a commit
that landed first must still be anchored. Any other binding is refused, because
a destination's key and binding never change. A new entry is refused for a
quarantined workload or an epoch other than the workload's current one, and is
inserted at the enrollment's tip. When the insert would pass 4096 entries or
take the serialized ledger into the quarantine byte reserve, entries whose
workload has moved to another epoch are dropped first, since they can never
commit again, and then the least recently changed entries one at a time until
the ledger fits. The enrollment is refused only if it does not fit with no other
destination. An evicted live destination enrolls again at its own anchor tip,
which gives up the coordinator's rollback check for that step.

Commit, under the lane after recovery, in this order: an unenrolled destination
is refused as not enrolled; a head that names another workload or epoch, or
whose signature does not verify under the enrolled key, is refused; a head whose
`next` equals the recorded tip is answered as committed without a write, even if
the workload has since been quarantined or replaced, so an acceptance that
happened stays accepted; a head whose `expected` is not the recorded tip, or
whose cursor is not one past it, is refused as divergent; a quarantined workload
or a changed epoch is refused; otherwise the tip is set, `changed` and the
sequence are bumped and the ledger is written with the same obligation-first
discipline as a workload commit. A refusal of the request itself happens before
any write and is reported as `Refused`; a destination that is not enrolled is
reported as `Unenrolled`. Every other failure of a destination request, such as
an unreadable ledger, is reported as `Unresolved`, never as a refusal. An
interrupted commit is `Unresolved`, and `Recover` settles it from the ledger on
disk. The signing key signs prepared heads under the domain
`mvm.mailbox.prepared-head.v1` and nothing else.

Helper: it generates the signing key beside its anchor, enrolls at the anchor's
tip before the journal opens, and refuses to start unless the recorded tip is
the anchor's or exactly one cursor ahead of it (a commit taken before the local
write was lost). After the journal opens, the anchor must be at the enrolled
tip, so a commit the owner took must be explained by a journal suffix. Every
anchor advance, including the open-time reconcile of a suffix the anchor has
not seen, calls the owner first. A definite refusal fails the commit, poisons
the journal and stops the helper. A commit answered `Unenrolled` enrolls again
at the tip it started from and sends the same signed head once more. An unknown
answer sends the same signed head again, up to three attempts in all with a
short wait between them, asking the owner to recover between attempts when it
reported an interrupted commit; if none is answered the commit fails and the
helper stops, and the next start reconciles from its journal. Destination
requests share the waiting-request bound that activations use, so they cannot
take the slots reserved for workload commits, and they do not take the
activation lock. A launch without a reachable coordinator refuses a production
mailbox.

Actor mailboxes: in a production posture each call journal and the control
journal of an actor endpoint is its own destination. The id is the SHA-256 of a
domain string, the endpoint's address and execution epoch, the purpose (`call`
or `control`) and the message id (zero for control). The endpoint signs prepared
heads with a key in its state directory. Every open of a journal enrolls it
again, one idempotent round trip, then checks after the open that the anchor
reached the enrolled tip. One pair of stop flags is shared by all of an
endpoint's journals, so a refusal or an unknown outcome on any of them stops the
helper. Per-call destinations are retired by the same least-recently-changed
rule. A production actor helper without a coordinator refuses to serve.
Development-posture actor journals are not ordered.

Limits: development-posture actor journals are not ordered. Every journal
record costs one durable write by the coordinator. A helper that is frozen
holds no lane, and the commit it was about to make is refused after the
quarantine, while a record it already wrote but did not commit is left in its
journal until a reopen is refused. A development mailbox is not ordered by the
ledger. A production helper whose serving run ends only because a commit's
outcome stayed unknown, after it had announced ready and while its VM is still
live, drops everything and opens again from disk after a doubling wait of one to
thirty seconds, through the same start as the first: re-enrolling with the
coordinator reconciles a commit whose reply was lost. There is no attempt limit;
the VM's life bounds it. A refusal, a quarantine, a failure before readiness, a
journal error that is not an unknown outcome, and a helper that crashes or is
killed are not restarted, and nothing in the helper restarts the coordinator
itself; the next launch's `ensure` does. A record the helper appended that the
coordinator never received is committed through the coordinator while the
journal reopens, which moves the anchor past the tip enrolled just before it;
that is accepted, while an anchor behind that tip, or at its cursor under
another head, is still refused. A re-sent guest message then completes the
record already written instead of adding a second copy. The guest sees
connection errors for as long as the gap lasts. When the per-VM helper sees its
workload quarantined it stops serving, runs one bounded expiry-and-compaction
pass whose commits are marked retention-only and accepted by the ledger, and exits. The mark is signed
by the destination key and trusted from the host helper; the ledger cannot check
that a marked commit only expires or compacts. A test runs the whole
helper loop against an in-process coordinator: a quarantine that lands while the
helper is parked on the guest, with nothing due, ends it with the retention
pass and a permission-denied exit. A second test quarantines with a message
already past expiry: the helper reads the ledger again after its wait on the
guest and before its ordinary maintenance, so the pass expires the message and
the destination's tip advances. Stopping a VM sends its helper SIGTERM; the
helper ends its loop on that signal and, when the workload is quarantined, runs
the same pass before it exits, so a quarantine followed by a stop still expires
what is due. The stop kills the helper two seconds after the signal, and a pass
cut off there leaves the remainder unexpired; the pass is bounded in rounds,
not in time. A third test stops a parked helper after a quarantine and sees the
overdue message expired, and a test of the helper binary sees it exit with
status zero on the signal. A quarantined
workload's store can also be expired with no VM and no helper:
`expire_quarantined_mailbox` in `mailbox_process/offline.rs`, reached through
the optional `MvmClient::expire_quarantined_mailbox` that the local backend
implements and through `mvmctl machine mailbox-expire`. It refuses unless the
ledger names the workload quarantined at the stored plan's epoch, and while the
VM or the recorded helper pid is alive. It opens the store under the custody
manifest the host signed at the production launch rather than a launch posture:
the stored plan must hash to its own id and the manifest must name that id and
nonce. It enrolls as the helper does, marks every commit retention-only, and
commits only expiry and compaction, at most 4096 commits a call. It expires
what is due at the time of the call; nothing schedules it, so a record whose
deadline or retention ends later stays until someone calls again. It needs the
VM's state directory, because the stored plan and the helper's pid file are
there, so a store whose VM was removed is not reachable this way. The
journal admits one writer, so a second call at the same time, or a helper that
has the store open, makes the call refuse as busy. A test stops a helper
with a message outstanding, quarantines the workload, and sees the call expire
the message once its deadline passes and the destination's tip advance. A
helper whose ordinary maintenance commit raced the quarantine between its read
and the commit, and actor journals, which have no expiry at all, are still not
covered. An actor endpoint's
opener takes the ordering choice as a required argument, so a new opener has to
name it; nothing stops one from naming the unordered choice for a production
launch. A
connection that has been accepted but has sent no frame holds a connection slot
until its read timeout.

## Compile-time AES-GCM boundary

Reviewed `crates/mvm-crypto/src/aead.rs`,
`crates/mvm-core/src/crypto/aead.rs`, and the seal/open paths and independent
cipher tests in `crates/mvm-core/src/net/session.rs`. The shared crypto crate
only instantiates the existing `aes-gcm` implementation in its own optimized
compilation unit. It borrows fixed-size keys and nonces for one operation and
returns owned ciphertext/plaintext; it owns no persistent keys, process, task,
lock, or lifecycle state.

The public `aead::Aead` trait lets implementations define their key, nonce,
and error types. `Aes256Gcm` remains the concrete selection at both production
call sites; no algorithm negotiation, protocol switch, or new cipher is added.
Integration tests cover trait-object dispatch and a downstream refusal-only
implementation with different associated types.

The callers retain key zeroization, nonce generation, associated-data selection,
framing, signature verification before session decryption, sequence advancement,
replay checks, and existing error mapping. The at-rest encryption `expect`
retains its existing message and failure condition. The leaf adds a known AES-256-GCM
vector and wrong-key/nonce/AAD, truncated-tag, and byte-tampering tests; the
independent direct-cipher tests in `mvm-core` remain. This is not a review of
the upstream cipher implementation or of the broader snapshot/session lifecycle.

## Mechanical gate

`clippy::undocumented_unsafe_blocks` is `deny` workspace-wide ([#5438](https://github.com/tinylabscom/mvm/pull/5438);
about 200 `SAFETY` comments were written after reading each site, and three packages that had skipped
the lint table now inherit it). The earlier unsafe documentation pass for `mvm-setpriv` and
`mvm-host-services` is [#4993](https://github.com/tinylabscom/mvm/pull/4993). The lint checks that a
comment exists, not that its claim is true; the sites were read, but a comment is not a proof.

## Reviewed areas and defects fixed

| Area reviewed | Defect class | Fixed in | Files read and found sound or fixed |
| --- | --- | --- | --- |
| Silent `let _ =` on teardown and rollback paths | cleanup failure discarded | [#4989](https://github.com/tinylabscom/mvm/pull/4989) | builder pipeline teardown, transient-run Ctrl-C handler, Firecracker `teardown_paused` restore branches, idle-pool claim rollback (`crates/mvm-vmm/src/fc/idle_pool.rs`) |
| Production `unwrap` on guaranteed values | panic path encoded in types | [#4992](https://github.com/tinylabscom/mvm/pull/4992) | `embed_toolchain::strip_glibc`, stage0 nix-seed lift, `vm artifact` prefix resolution, TypeScript decorator site scan, manifest image validation |
| Panics and truncation on hostile sizes | arithmetic overflow, narrowing casts, lock poisoning | [#5168](https://github.com/tinylabscom/mvm/pull/5168) | `mvm-fs` ext4 writer and `elf.rs`; cpio writer in `mvm-builder-guest`; `mvm-agentd/src/process_rpc.rs` and `mvm-core` instance metrics locks. Census is heuristic (script, not a parser) |
| Unproven `expect`/`unwrap` in six crates | panic path | [#5352](https://github.com/tinylabscom/mvm/pull/5352) | `mvm-fs`, `mvm-net`, `mvm-client`, `mvm-bundler`, `mvm-http`, `mvm-hostd`; poisoned-mutex expects and static schema parses left alone on purpose |
| Other typed-error conversions | panic path | [#5075](https://github.com/tinylabscom/mvm/pull/5075), [#5083](https://github.com/tinylabscom/mvm/pull/5083), [#5139](https://github.com/tinylabscom/mvm/pull/5139) | empty workloads, bare image refs, unnamed persistent requests; agentd, vmm and hostd reachable panics; registry `block_on` bridge inside a tokio runtime |
| Persistent builder pid and kernel cache | signalling pid 0 (own process group); racy fixed staging name | [#5385](https://github.com/tinylabscom/mvm/pull/5385) | persistent-builder stop path, `extract_bundled_kernel` |
| Pid-file readers | corrupt pid file reaching `kill(2)` | [#5388](https://github.com/tinylabscom/mvm/pull/5388), [#5395](https://github.com/tinylabscom/mvm/pull/5395) | `EndpointPid::parse`, broker, audit-signer, network-endpoint, QEMU and GPU endpoint pid readers; one `signalable_pid` rule in `crates/mvm-vmm/src/host/process_liveness.rs` |
| Stale pid file at boot | boot proceeding past an unremovable pid file | [#4991](https://github.com/tinylabscom/mvm/pull/4991) | libkrun and QEMU boot paths |
| Killed boot-timeout child never reaped | kill without `wait()` leaves a zombie in a long-lived parent | [#5489](https://github.com/tinylabscom/mvm/issues/5489) | libkrun driver boot and vsock-timeout paths now kill and reap through `driver::kill_and_reap`, with a waitpid-based no-zombie test; the `hvf_restore.rs` sites are owned by #5490 and the `hvf/stop_state.rs` and `fc/idle_pool.rs` sites listed with the gap were test-only and already reaped |
| FlowMux registry and UDP relay | peer-chosen stream id overflow; unsolicited datagrams holding an association; UDP slot leak on open failure | [#5390](https://github.com/tinylabscom/mvm/pull/5390) | `crates/mvm-hostd/src/supervisor/endpoint/flowmux/registry.rs`, `udp_relay.rs`. The slot-leak fix has no test (needs fd or thread exhaustion) |
| HVF guest PC, SMP unwind, HTTP flow cancellation | guest-chosen PC overflow; panic wedging `thread::scope`; cancellation unwatched after response head | [#5402](https://github.com/tinylabscom/mvm/pull/5402) | `crates/mvm-vmm/src/hvf/smp.rs` (non-test code), `http_flow.rs`, `open_flow.rs` lines 1-352 |
| HVF standby parent teardown | start error paths leaving the parent VM running when the recorded pid was unsignalable | [#5491](https://github.com/tinylabscom/mvm/issues/5491) | `crates/mvm-vmm/src/driver/hvf/standby.rs` (`recorded_pid_or_stop`): every recorded-pid refusal stops the just-booted parent through the owned-stop path; failing-before test with a negative pid |
| HVF snapshot and cancellation lifecycle | pause/capture races, completion notification | [#4994](https://github.com/tinylabscom/mvm/pull/4994), [#5064](https://github.com/tinylabscom/mvm/pull/5064), [#4983](https://github.com/tinylabscom/mvm/pull/4983) | fixed under the HVF owner work; not re-read for this table |
| Volume, checkpoint and peer-EOF custody | custody, removal guard, EOF after timeout refusal | [#4880](https://github.com/tinylabscom/mvm/pull/4880), [#4957](https://github.com/tinylabscom/mvm/pull/4957), [#4864](https://github.com/tinylabscom/mvm/pull/4864), [#4879](https://github.com/tinylabscom/mvm/pull/4879) | fixed under the volume and vmm owner work; not re-read for this table |
| Unsafe/FFI documentation | missing `SAFETY` claims | [#4993](https://github.com/tinylabscom/mvm/pull/4993), [#5438](https://github.com/tinylabscom/mvm/pull/5438) | every `unsafe` block in the workspace has a comment; see the gate above |
| Restore readiness teardown | failed restore leaving its supervisor running | [#5490](https://github.com/tinylabscom/mvm/issues/5490) (fix on `fix/5490-hvf-restore-teardown`, PR pending) | `crates/mvm-vmm/src/driver/hvf_restore.rs` (`await_restored`): both error returns after the ready marker now stop and reap the spawned supervisor through the owned child handle, with the outcome logged; the published record is validated by `restored_identity` and the pid read stays on the guarded `process_liveness` helper |
| Firecracker restore VMM swap and guest egress redial | per-VM helper stopped in the gap between VMMs; guest session left alive on a dead write side, so never redialled | [#6114](https://github.com/tinylabscom/mvm/issues/6114) (partial) | `mvm-vmm/src/fc/io.rs` (`load_snapshot_inner` holds the swap lock; the kernel releases it if the restore dies), `host/process_liveness.rs` (`state_dir_has_vm_to_serve`), the `mvm-hostd` endpoint keeper and mailbox helper, every write path in `mvm-agentd/src/flowmux/pump.rs`. Not witnessed on a live host; an idle session is redialled only after a guest-originated write fails |

## Endpoint provisioning handoff

### Host capacity reservation

Ordinary admitted launches and actor pre-plan reservations share the generic
`admission-budget/reservations.json` memory/CPU ledger. A short exclusive lock
serializes legacy-charge measurement, pending holds and durable reservation
creation; it is not held across signing or boot. Admission retains the actual
permit, not a readiness boolean. The physical VM name is frozen at dispatch;
coordinated reservations refuse physical-name substitution.

Prepared ordinary holds can be released before effects. Dispatching/unknown
holds remain charged after launcher failure. A successfully recorded ordinary
running hold carries the original PID and start identity and can reclaim only
memory/CPU on confirmed death of that identity. Missing/malformed PID files are
not proof. A caller-owned ordinary launch with no PID marker can refund only
through its original successful runtime stop and resource-drop callback, and
only when it has no managed lease keys. A failed stop, managed lease ambiguity,
or failed accounting write retains capacity and reports the refusal; this is
not complete ordinary volume-cleanup reconciliation. Actor-coordinated holds
cannot use that refund and never auto-release: the original lifecycle
owner must confirm death and resource cleanup and commit the terminal result
before invoking digest-bound reconciliation.

Ordinary runs without a configured host memory/CPU ceiling do not create a
pending journal. They still write their legacy charge for a later configured
ceiling. Actor holds are always journaled and an unbounded ordinary permit
cannot be promoted into a coordinator hold.

The ordinary Firecracker launch script now writes the existing `fc.identity`
pid/start sidecar from the process that will exec Firecracker, while keeping
the bare `fc.pid` wire unchanged. Accounting requires those files' PIDs to
match. HVF and libkrun publish their own pid/start identities and refuse
unavailable identity publication before guest execution. No process is signaled
by recapturing a PID. Older or unsupported bare-only evidence remains unknown;
there is no new name-only recovery command. Lost-owner reconciliation and
managed-volume cleanup evidence remain explicit availability limitations.

The actor coordinator combines this prepared host hold with its separate scope
reservation before one dispatch authorization. These are conservative prepared
holds, not atomic cross-file writes. Interrupted coordination may overreserve;
it must not grant capacity twice or automatically dispatch a recovered request.
No ordinary launch initializes an actor journal. Unadmitted warm-factory
capacity is not newly accounted here, and no resident-capacity or timing claim
is promoted.

Actor cold-start refusals now retain runtime-origin no-dispatch evidence only
before the first possible helper/native dispatch. The opaque evidence binds
the physical VM name, complete admitted plan (including nonce), and original
signed envelope. Missing state/PIDs, successful rollback, and missing original
VM custody cannot mint it. The endpoint boundary is conservative even when its
particular configuration would not spawn a process.

Admission validates that evidence and durably emits `plan.cancelled` before
changing a dispatching hold. Coordinated holds enter charged `NoDispatch`,
which cannot authorize another launch; the lifecycle owner still writes its
cancelled journal and terminal audit before digest-bound refund. Root cleanup
uses its existing never-dispatched terminal transaction only for the matching
attempt. Ordinary cancellation retains a digest-bound terminal tombstone.
Both cleanup owners retry a failed cancellation audit/accounting write from
the retained original proof; they do not treat a successful rollback as evidence.
Unknown and partial starts retain their original native/helper owners.
Crash recovery cannot reconstruct the opaque runtime proof from process absence.
Reviewed paths are runtime actor startup, the shared cold runner, admitted-start
failure handling, root cleanup, child cancellation, and host-budget transitions;
this is not a new review of backend teardown or live native execution.

The focused launch-lifecycle review for
[#5117](https://github.com/tinylabscom/mvm/issues/5117) follows the admitted
cold-start and resumed-session paths through `WorkloadRunner`, the real
network endpoint spawner, and the endpoint's bound-audit readiness handshake.
The handshake already follows binding and probing the serving audit sink;
this review adds no second readiness gate.

The post-spawn provisioning tail in
`crates/mvm-runtime/src/workload_runner/runner/spawner.rs` must retain cleanup
ownership until its fallible telemetry provisioning record is written. The
existing `EndpointGuard` covers that interval, then hands cleanup back to
`ClaimGuards` on success. The regression tests exercise a real stand-in child
and its pid/environment sidecars, not a guest VM or real FlowMux session.

Cleanup retains the existing reaper's semantics: identity-checked SIGTERM and
best-effort removal of sidecars, fingerprints, and telemetry state. It does not
wait for termination or return signal/removal errors; the provisioning error
remains the launch error. A crash, an unremovable path, or a process that ignores
SIGTERM is not newly guaranteed clean. Bound audit health evidence is retained,
not reset for reuse. This is not an exhaustive review of warm restore,
supervisor teardown, or actor lifecycle, and completes no phase-0 gate.

## Flow-audit lifecycle boundary

The focused review for [#5538](https://github.com/tinylabscom/mvm/issues/5538)
covers the changed FlowMux decision and session-cleanup paths, the bound-recorder
adapter and shared asynchronous-recorder bridge, and endpoint readiness.
It is not a new review of every file in the earlier census below.

The transition owners are:

- The admitting host supplies the workload plan and execution epoch; a builder
  supplies an explicit non-workload identity.
- Endpoint startup requires a successful write through the actual bound sink.
  The sink carries no lifecycle control capability and adds no post-boot
  registration handoff.
- One endpoint-owned state serializes write outcomes across all its sessions.
  Missing records remain marked incomplete after recovery of the journal;
  suppressed UDP repeats do not reset the failure streak.
- An operation whose required audit write fails is refused. After journal
  recovery, later recorded operations may proceed, but the missing evidence
  remains recorded as incomplete.
- Session completion cancels its forwarding work and flushes accumulated health.
  The health file begins `active`, never `complete`; an unclean exit or failed
  health-file write cannot establish a complete epoch. Signed epoch sealing and
  crash-recovery integration remain separate contracts.

Health creation exclusively reserves an owner-only path before publishing its
first snapshot. An interrupted, even empty, reservation refuses reuse. Updates
use the shared atomic durable writer: sync a private temporary, rename it into
place, then sync the parent directory. Failed rename retains temporary cleanup;
successful rename disarms old-name cleanup. This path uses creation-time modes
and libc rename without extending the endpoint's seccomp allowlist.

UDP closure retains the relay and its capacity charge until the worker exits;
the session thread never joins a live relay while handling CloseUdp or Reset.
Nonblocking transport I/O and readiness preserve blocking read behavior while
bounding a whole frame write by one credit-wait deadline. Session locking ends
before the write can wait, so incoming cancellation can still be authenticated.
Final cleanup closes the transport, cancels and joins relay owners, releases
their charges, then flushes suppression counts. Native socket tests cover a
non-reading guest, slow draining, partial-frame failure, and continuous denied
datagrams; ordinary association closure leaves unrelated TCP flows intact.

The endpoint-process witnesses verify missing-sink refusal and signed,
plan-bound denial records; they do not establish live HVF/Firecracker behavior.
Backend-specific verification is recorded in the implementing issue and PR,
not inferred here.

VM lifetime remains with the existing runner/backend owners. Automatic
termination after three production audit-write failures remains unimplemented
under #5538; this audit-only slice adds no stop control, post-boot target
acquisition, or backend-based startup refusal. Completing that requirement needs
qualified lifecycle ownership and confirmed rollback, not a new lookup by name
or PID. Original-owner persistent Firecracker work remains subject to the
deferral and process-model decision in
[#5522](https://github.com/tinylabscom/mvm/issues/5522).

## Instance-bound recovery and foreground completion

The focused review for [#5621](https://github.com/tinylabscom/mvm/issues/5621)
covers health-probe restart dispatch, the client launch/stop/remove paths,
CLI initialization and transient teardown, and the warm-claim handoff.
It does not qualify a new backend or establish live hardware behavior.

The existing per-machine resume lock serializes named lifecycle transitions.
Health recovery retains the authenticated HVF instance that triggered the
probe and checks it before stop effects; replacement passes fresh admission.
Library and CLI removal retain the transition through resource cleanup.
An absent stop also takes the transition before name-based effects.
Fresh definition creation and saved-state removal share payload cleanup that
preserves the lock inode, including when discarding an earlier machine's
orphaned snapshots and mount registry.

Guest initialization runs on its original connected stream outside that lock.
Completion reacquires the lock before metadata updates or rollback. Foreground
transient cleanup likewise checks retained runtime-directory custody and,
for backends with same-directory restore, the original HVF instance or
Firecracker process identity. The retained directory handle is a negative
replacement check on a trusted host, not an authorization credential.
Warm claims transfer the child transition guard from preparation through
foreground custody capture; failure rollback runs before that guard drops.
An unconfirmed child stop retains its state and parent reservation instead
of making the parent available or deleting control state.

The regression fixtures cover stale completion, stopped/preparing transitions,
failed-stop lease retention, and guarded warm handoff. Fixture results,
workspace gates, and remaining live qualification are recorded on the issue;
this source-review record does not turn those fixtures into a guest-boot
witness. Other direct backend consumers and the broader restore lifecycle
have not received an exhaustive new review here.

## Mailbox journal fence

`JournalFence::fence` (`crates/mvm-core/src/mailbox/journal/fence.rs`) writes a durable
`journal.fence` marker into a journal store. Journal open, which is what the mailbox
helper's start path calls, now refuses a fenced store with `JournalError::Fenced` before
it scans the directory. Fencing takes the same writer lock open takes, so it returns
`Busy` and writes nothing while any writer has the store open, and it cannot succeed under
a running helper. While the returned guard lives no writer can open the store, and
dropping it leaves the store fenced. Presence of anything at the marker path decides; its
content is never parsed. Fencing twice succeeds, and the directory sync runs on a repeat
so a retry after a failed sync becomes durable.

What it does not do: nothing calls it yet. It does not stop a helper that already has the
store open. The locks are advisory, so a process that writes the files without the journal
API is not excluded. It does not fence the anchor or the source-intent directory.

## Files NOT read

None of the following was read for lifecycle, ownership or cancellation defects. Treat them as
unreviewed.

- `crates/mvm-vmm/src/driver/hvf_restore.rs` lines 1-380 and 620 to the end (the part between was read).
- Snapshot codecs: `crates/mvm-vmm/src/hvf/snapshot.rs` and `crates/mvm-vmm/src/snapshot.rs`.
- `crates/mvm-vmm/src/hvf/kernel_boot.rs`: most of `run_primary` and the device wiring.
- Tests in `crates/mvm-vmm/src/hvf/smp.rs`.
- `crates/mvm-hostd/src/supervisor/endpoint/flowmux/`: `ingress.rs`, `tcp_relay.rs`, `open_flow.rs` beyond line 352, `socket.rs`, `wire.rs`, `resources.rs`.
- `crates/mvm-vmm/src/driver/libkrun.rs` configuration building.
- Async cancellation safety outside FlowMux.
- The volume bridge beyond its wire codec (`crates/mvm-agentd/src/volume.rs`, `crates/mvm-client/src/volume/`).

## Known and unfixed

Found during the #5390 review. Every gap recorded here has since been fixed; the row
that remains describes its fix so the next reader sees the resolution without digging.

| Item | Site | Owner | Next step |
| --- | --- | --- | --- |
| `HvfVm::create` did not destroy the VM or release the GIC config when GIC creation fails — fixed by an RAII guard (`PendingHvfVm`) over the setup seam (`VmSetup`), so every early return after `hv_vm_create` drops into cleanup, and by `commit` releasing the config on the success path too; cleanup order is unit-tested with a fake seam, the real-FFI check on a live HVF host is still owed (tracked in #5492, fix on branch `fix/5492-hvf-gic-guard`) | `crates/mvm-vmm/src/hvf/hv_impl.rs` (`HvfVm::create`) | HVF owner | merge the fix, then confirm `mvmctl` launch/teardown on a real macOS HVF host (the failure itself is not injectable through the real framework) |

## Fixed after this table was written

| Item | Site | Fixed in | Files read and found sound or fixed |
| --- | --- | --- | --- |
| FlowMux registry kept `Closed` entries for the session lifetime; retired entries are now dropped, with reuse refused by the allocator's high-water mark | `crates/mvm-hostd/src/supervisor/endpoint/flowmux/registry.rs` (`StreamRegistry::retire`, `open_guest`/`open_host` watermark) | #5493 | `registry.rs`; removal is safe because every retire path has already had its final frame admitted by the session validator, relay threads gate on the per-stream `retired` flag, and ID ordering survives in the allocator counters. Verified by `open_close_cycles_do_not_accumulate_registry_entries` and `a_retired_stream_id_cannot_be_reopened_by_the_peer` |

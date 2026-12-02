# ADR-110 — The evidence archive, and the difference between checked and asserted

Backing: preview
Validation: none

**Status: Accepted**

**Folded in 2026-12-01** (#4839): decision record 111, "Host-trusted evidence
freshness across workload transitions" (Accepted for the initial local project
generation design; broader evidence freshness, atomic apply, and live rollover
remain proposed), as the section 'Decision record 111' below.

## Context

`mvmctl trust audit receipts export` printed a JSON array of signed
`ExecutionReceipt`s derived from the chain-signed audit log. Two things made
that less than it appeared.

**It dropped evidence without saying so.** `map_event_to_receipt_type` matched
thirteen event names and returned `None` for everything else; the caller wrote
`None => continue`. Every `flow.egress.allowed` / `flow.egress.denied`,
`stream.subscribed`, `stream.input_granted`, and `gateway.transcript_sealed`
entry left no trace in the output. An export containing no egress was
byte-indistinguishable from an export whose egress entries were skipped — and
egress decisions are the record backing claim 10.

**A receipt did not link back to the log.** It carried a `plan_id` and some
hoisted labels, but no digest of the audit line it derived from, no leaf index,
no inclusion proof, and no signed root. The RFC 6962 machinery to fix that
already existed (`mvm_contract::merkle`, `mvm_hostd::audit::merkle`) and nothing
connected receipts to it.

## Decision

Ship a `.mvmev` evidence archive: a plain tar with a signed manifest, mirroring
the `.mvmpkg` manifest-plus-signature shape in `mvm_core::plan::bundle`.

```
manifest.json              signed EvidenceManifest
manifest.sig               detached signature
host.pub / host.did        the key everything is checked under
receipts/NNNN-<type>.json  signed ExecutionReceipts
cited/<leaf>.json          in-scope entries with no receipt mapping
proofs/leaf-<index>.json   one inclusion proof per LEAF
audit/<tenant>*.jsonl      the raw chain lines
```

Four decisions inside that are worth recording.

### Format-level canonicalization

`EvidenceManifest.schema_version` is also the format's canonicalization
identifier. Schema 1 means RFC 8785 JCS over JSON restricted to integer numbers
and ASCII string values and object keys. Any change to that rule requires a
schema bump. The restriction makes ECMAScript float rendering and UTF-16 versus
UTF-8 key-order differences unreachable.

`manifest.json` is a pretty-printed `SignedEvidenceManifest` envelope; those
file bytes are not signed. A verifier parses the envelope, selects the nested
manifest, validates the version-1 value space, re-canonicalizes it, and checks
the Ed25519 signature over those canonical bytes. `archive_id` is SHA-256 over
the same canonical manifest with `archive_id` replaced by the empty string.
Signed execution receipts follow the same canonicalization and blank-ID rule.

The public evidence-archive reference is normative for the member layout,
verification order, three-result procedure, and operator-visible ASCII input
constraint. Frozen cross-language vectors pin the canonical bytes, archive ID,
signature, and rejected values under `tests/vectors/`.

### 1. Every in-scope entry is accounted for, exactly once

`map_event` returns a two-armed `EntryMapping` rather than an `Option`. An
event with no receipt mapping becomes a citation; the match is exhaustive, so
an event added later cannot leave the export by falling through. The compiler
refuses the shape of the original bug — an attempt to reinstate it as a guarded
arm fails with `E0004`.

Receipts plus citations cover every in-scope entry. That is what makes "this
export is complete" checkable rather than a property of whichever events
happened to be on the mapping list.

### 2. Completeness is `attested` or `derivable`, never a boolean

Under a `--plan-id` filter a verifier can check that every listed leaf really
sits in the authenticated tree at its stated index, and that no listed leaf was
fabricated. It **cannot** rule out an omitted in-scope entry: a subsequence
carries nothing that would attest its own completeness, and detecting the gap
needs the whole log.

So the manifest carries a signed host assertion and records that it is one.
`--full-chain` removes the limit by construction — a tenant-scoped archive
embeds every leaf, so a verifier compares `leaves.len()` against
`audit_root.tree_size` and derives coverage with no host assertion involved.

`CompletenessResult` therefore has three arms, not two. Folding `Attested` into
`Passed` is how an assertion gets reported as a check.

### 3. Every leaf gets a proof, not every receipt

The first implementation gave proofs only to receipts. Running it end to end
produced a legitimate archive — one whose in-scope entries were all citations —
that the verifier rejected for having no proofs.

The fix was not to relax the check. A citation carried a leaf index and a
digest bound to nothing a verifier could check independently of the host's
signature over the manifest. Proofs are now keyed by leaf index
(`proofs/leaf-<index>.json`) so one rule covers both kinds, and every leaf in
the manifest is independently bound to the signed root.

### 4. Inclusion is two checks

`verify_membership` attests that a leaf is in the host-signed tree. It says
nothing about *which* leaf the member beside it came from: a proof built for a
different entry verifies perfectly well and attests the wrong thing.

So inclusion also requires `proof.leaf_index == leaf.index`. This is not
theoretical — mutating the writer to build every proof for leaf 0 leaves a
"every proof verifies against the signed root" test green, and fails only the
binding test.

## Consequences

`mvmctl trust audit receipts verify <archive>` reports three independent
results and exits with a bitmask (1 integrity, 2 inclusion, 4 completeness).
One failing does not short-circuit the others, so a report names every problem
rather than the first. `Attested` contributes no bit — it is not a failure —
and the caveat prints on the always-on `ui::notice` channel, because a limit
nobody sees is not a limit that was stated.

The membership composition moved from a private function in `mvm-cli` into
`mvm_contract::merkle::verify_membership`, so the archive verifier and the
existing `verify-inclusion` verb cannot drift apart. `publish_root`'s
build-and-sign half moved to `mvm_hostd::audit::merkle::sign_root_in` for the
same reason: the archive needs a signed root as a value, without the sidecar
write.

## Limits

Stated so no later reader has to infer them:

- Plan-scoped completeness is host-attested. Only `--full-chain` makes it
  verifier-derivable.
- Tail truncation of the underlying chain stays undetectable, unchanged from
  claim 8. An archive cannot be more complete than the log it reads.
- Sealed transcripts are cited by the root already written into the chain, not
  embedded. `--with-transcripts` is **not implemented and not advertised**; the
  writer refuses it rather than quietly citing roots while a caller believes it
  carried ciphertext. The store and layout are decided below; the remaining
  blocker is that nothing anchors a transcript in production.
- `SignedEvidenceManifest.signed_at` is outside the signed material and remains
  forgeable, exactly as on a receipt envelope. The archive's content address is
  signed.
- `ArchiveScope` does not carry `deny_unknown_fields` — it is an internally
  tagged enum, where that attribute interacts badly with serde's tag buffering.
  The four structs an untrusted archive actually deserializes into
  (`LeafCitation`, `TranscriptCitation`, `EvidenceManifest`,
  `SignedEvidenceManifest`) all carry it.

## Which transcript store the archive uses

The archive's transcript citations come from **`config::mvm_transcripts_dir`** —
`<mvm_home>/audit/transcripts/<tenant>/<capture-id>/` — and never from
`config::vm_stream_transcript_dir`.

These are two subsystems, not two homes for one thing:

| | `vm_stream_transcript_dir` | `mvm_transcripts_dir` |
|---|---|---|
| What | the workload's captured stdout/stderr | operator-armed forensic capture |
| Path | `<vm_state_dir>/stream/` | `<audit_dir>/transcripts/<tenant>/<capture-id>/` |
| Lifetime | lives and dies with the VM | outlives it, under `audit/` |
| Addressed by | VM name | tenant, then capture id |
| Read by | `mvmctl machine logs` | `mvmctl trust audit transcript` |
| Anchored in the chain | no | yes, by design |

An archive only ever learns of a transcript through a
`gateway.transcript_sealed` chain entry, and that anchor belongs to the
forensic subsystem. The stream capture is operational VM state that is
deliberately outside the chain; carrying it in an evidence archive would place
unanchored bytes beside anchored ones and blur what the archive attests.

### The layout is `<tenant>/<capture-id>`, and now has one definition

Two doc comments in `config.rs` disagreed: one described
`<tenant>/<capture-id>/`, the other `<tenant>/<vm>/<capture-id>/`. The only
consumer built the former, so the latter was stale. The VM is deliberately not
a path component — a capture names its VM in its manifest binding, and readers
discover captures by scanning tenants, which a VM-keyed path would defeat.

`config::transcript_capture_dir{,_at}` is now the single constructor, and
`a_forensic_capture_is_tenant_then_capture_id_with_no_vm_component` pins the
shape so the two ends cannot drift again.

## Transcript anchors are wired in production

Sealing through the operator transcript command emits
`gateway.transcript_sealed`, and the stream plane's
`anchor_sealed_transcript` records the same event for completed and replayed
captures. Evidence collection can therefore discover production transcript
anchors; whether a caller requests their inclusion remains an archive policy
choice rather than a missing transcript-subsystem prerequisite.

## Decision record 111: Host-trusted evidence freshness across workload transitions (folded 2026-12-01)

Backing: preview
Validation: none

### Status

Accepted for the initial local project generation design in
[#5391](https://github.com/tinylabscom/mvm/issues/5391); broader evidence
freshness, atomic apply, and live rollover remain proposed under
[#5386](https://github.com/tinylabscom/mvm/issues/5386). The implementation
is local and unmerged, not a shipped re-attestation capability or an amendment
to ADR-001's security claims.

The initial slice uses a separate, automatically managed
`mvm-policy-coordinator` within the `mvm-hostd` boundary. It supports only
Linux/Firecracker local flake projects with a matching prebuilt manifest slot
and whole-host quiescence. It captures generation 1, binds it into signed
admission, and refuses missing or corrupt state rather than reading staged
inputs. Updates, deactivation, running-workload cutover, signed-pack policy
sources, and other backends remain outside this slice.

The live `policy_generation` witness on 2026-11-17 passed two scenarios and
all seventeen steps: activation, staged CPU-widening refusal, committed
entrypoint and relative flake runs returning exit 7, and refusal of an
entrypoint policy requiring an unsupported CPU-share grant. Its 469 unselected
scenarios did not run. This is targeted Linux/Firecracker evidence, not
all-backend or rollover evidence. Final repository gates and publication
remain separate.

### Context

MVM is a verifiable, secure execution platform. Its backends run workloads,
while the signed plan, policy admission, host enforcement, and audit evidence
determine what a particular execution was authorized to do and what can be
checked later. Validating an old signature does not establish that its policy
is still in force, that its workload is still running, or that a resumed guest
is in the state the signature once described.

The current paths have different semantics. A durable agent-session resume
verifies its resume point, synthesizes and admits a new plan, and advances the
session generation. A checkpoint revert launches a fresh, re-admitted VM. A
paused instance's snapshot resume verifies its snapshot and replay epoch and,
on the sealed Firecracker path, waits for post-restore reseeding before marking
the guest admitted; this is not the same operation as creating a new signed
plan. The `trust attest` export is a host-signed identity report carrying no boot
or hardware measurement, and its verifier checks signer trust and signature,
not the freshness of a measured workload state.

These are useful but distinct kinds of evidence. Treating any one as a
universal "currently attested" result would strengthen the guarantee without
a corresponding enforcement path or witness.

### Proposed decision

#### Name the claim before checking its freshness

Every verifier-facing result must state what it checked:

| Evidence | What it can establish today | What it cannot establish by itself |
| --- | --- | --- |
| Signed execution plan and admission record | A trusted host admitted a particular plan, at that decision point, under the then-applicable policy | That later actions remained authorized after revocation or policy change |
| Digest-pinned artifact and snapshot integrity | The checked bytes match an authenticated identity, with the snapshot replay and restore checks appropriate to its backend | That those bytes are currently admitted, running, or ready |
| Chain-signed audit entry or evidence archive | The recorded event is attributable to the trusted host; full-chain archive coverage is verifier-derivable where available | An event that the host never recorded, or a missing tail of the host's log |
| Host attestation identity report | A trusted host key signed the report body | Measured guest boot, verifier-challenged freshness, or protection from a malicious host |

Do not infer one row from another. In particular, a newly signed report over a
sentinel measurement is not fresh proof of the running workload, and a verified
build is not an admitted replacement.

#### Freshness is an operation-specific decision

The local admission owner remains authoritative. The party requesting an
effect presents the relevant plan or capability; the host resolves current
policy and checks expiry, revocation, generation, and required backend
enforcement before granting that effect. A cached artifact or successful
signature check cannot renew authorization. Managed cross-host transport may
convey evidence, but does not create a second local authority. There is no
single default duration that turns every signed artifact into authority.

The following is an inventory and intended review boundary, **not** a claim
that every transition is already enforced end to end:

| Transition | Prior evidence that may become stale | Required review before protected effects | Failure and recovery |
| --- | --- | --- | --- |
| New launch or replacement | Prior workload's image, plan, generation and grants | Resolve the replacement's exact artifact and current policy; sign and admit its own plan; verify backend readiness before cutover | Keep the old workload only while its own enforcement remains trustworthy and authorized; do not promote a built candidate on verification, admission or readiness failure |
| Durable agent-session resume | Prior residency's plan, approval head and checkpoint | Verify checkpoint integrity and current approval head; admit a new plan for the next session generation | Refuse without advancing the session on a failed check; a repeated identical transition does not admit a second plan |
| Paused-instance snapshot resume | Prior snapshot epoch, guest entropy state and any authority that expired while paused | Preserve snapshot/replay and reseed checks; separately determine whether the original plan and effect grants remain authorized before permitting their use | Refuse or isolate effects when authority cannot be established; stop an unadmitted restored guest and make interrupted recovery unambiguous |
| Applied policy change, lease expiry or revocation | Earlier grant or admitted policy projection | Withdraw the old authority from affected running instances; use the existing policy owner and applicable per-effect gate, not network reachability or an old signature, to authorize later effects | Stop an instance if its changed permissions cannot be enforced in place; record the decision without exposing payloads or secrets |
| Workload termination | Any evidence of a live instance | No new effect under the terminated instance's identity; a successor needs its own admission and epoch where applicable | Distinguish termination from a lost heartbeat or unknown state; do not infer physical erasure |

Each implementation must name its transition owner, durable audit evidence,
decision deadline, cancellation behavior, crash recovery, and typed refusal.
Rechecking only when an operator asks to export evidence cannot substitute
for enforcement before a protected action. A versioned format migration is
required if the signed plan or wire meaning changes; [#5158](https://github.com/tinylabscom/mvm/issues/5158)
owns the separate decision on a plan-borne execution epoch.

#### Trust boundary and witnesses

This first track protects against an untrusted workload and stale or replayed
authorization on a **trusted host**. The host holds the signing keys and
controls launch material. Neither host signatures nor optional host TPM
measurements provide an independently qualified malicious-host boundary.
Verifier-issued challenges, genuine boot measurements, hardware key custody,
and remote verification against a compromised host require separate
contracts and witnesses before such claims can ship.

For the first implemented transition, tests must witness a successful renewal
or refusal at the production admission/effect boundary, not merely validate
a declaration. Include stale policy or epoch, replay, incorrect principal or
artifact, missing enforcement, cancellation, and recovery as applicable to
that transition. Keep mock evidence labeled mock; a live-backend claim needs
a live-backend witness. Preserve end-to-end launch and readiness measurement
including admission.

### Consequences and next review

The current signed-plan, snapshot, lease, and mailbox contracts remain the
sources of authority. This proposal adds no new independent verifier, extra
guest network path, or mandatory TPM.

#### Atomic policy apply

The operator chose an atomic apply boundary. Editing an authoring file is
staging, not publication of a policy in force. A proposed
`mvmctl policy apply` operation would validate the complete candidate and
its dependencies before changing any running authority. Launch and restore
must consume the committed policy generation, not whichever authoring bytes
happen to be on disk. The operation cannot report success until every
affected live instance is replaced or safely bound to the new signed
admission and the new generation is durable.

The first project generation is published by an explicit
`mvmctl policy activate PROJECT` operation, not by the first launch or by
editing `mvm.toml`. For generation 1 the operator chose **whole-host
quiescence** rather than inferring an affected project from legacy VM names:
activation refuses if any workload may be starting, running, paused, or
restoring. It durably binds the exact source closure and effective policy
before any opted-in launch can use that generation. Once activated, later
edits remain staged and cannot disable the committed-policy path by
changing the project manifest. `policy apply` and live rollover remain
separate transitions; activation is not a substitute for either.
The coordinator must serialize activation with **all** local launch and
restore paths, including ordinary runs, before checking for live work. A
best-effort VM listing that skips backend errors cannot prove quiescence;
an unknown probe or untracked transient session refuses activation rather
than being counted as stopped. A checked listing alone is not a complete
live-workload inventory. Source-bound per-project activation can relax this
restriction only after every launch/restore records authoritative source
identity and unknown legacy workloads remain a refusal.

The host-side admission owner must serialize apply with launches, resumes,
and other applies. It needs a durable binding from each live workload to
the policy inputs and effective generation it was admitted under. An apply
that cannot identify or fence every affected workload refuses publication;
it must not guess from a VM's name or re-read a mutable policy file and
call that the already-admitted policy. A default or project policy and a
named profile/group are different input sources, but must resolve
through the same policy owner. An unsupported source
cannot silently opt out of live policy updates.

This owner is local to MVM, not `mvmd`. Today the CLI calls
`mvm-hostd::plan_admission` and the selected backend directly rather than
handing the whole boot to a resident supervisor (ADR-014). Initial activation
now has a resident publication owner and generation-bound admission, while
`ResolvedPolicy` itself remains an authored-input result, not a committed
generation. The per-VM network endpoint creates a static egress projection.
No production policy-cutover caller exists. None of these is already the
single-owner apply transaction. Implementing a policy-generation type
without connecting launch, effect fencing and recovery to that owner
would add a dormant control, not this capability.
The local host-interface adapter also loads
`<mvm_home>/host-interface/policy.json` directly at admission; that
host-level policy is distinct from a workload's `mvm.toml`, named profiles
and groups. Versioning that one file alone would not stage or apply the
policies that ordinary workload launches resolve. The first production
slice must identify which authoring source it covers, and unsupported
sources must not be reported as covered by its atomicity claim.
The current local admission path already records an `AssetKind::Policy`
identity for the resolved network policy in the signed plan. Reuse that
effective-policy evidence; it is not a committed generation or a digest
of every contributing project/profile/group file. Neither new source
binding nor an apply transaction can be inferred from that asset alone.
Hashing authoring files *after* resolving them is not enough: a concurrent
edit could bind a digest of bytes the resolver never used. Capture and
verify one exact source closure at the resolution/commit boundary, then
admit from that immutable closure rather than re-reading loose files.
The closure must include the project's manifest as parsed, every profile
and group document actually inspected (including an excluded group's
`required` bit), the resolved identity of built-in and verified-pack
references, the selected default and explicit policy references, and the
backend/platform predicates used for conditional layers. Record the bytes
at each parser read, not a later read of its path. A missing user file
whose absence selected a built-in must not later shadow that committed
selection. A path, digest, and effective policy alone are insufficient
if launch still follows mutable names or filesystem links. The first
versioned format must preserve these identities and refuse unknown
fields or an incomplete closure; its concrete encoding and migration
belong to the implementing contract.
The first Linux/Firecracker candidate reader currently bounds and retains
parsed local policy text and refuses signed-pack policy references, direct
symlinks and multiply linked sources instead of claiming to commit those
inputs. The initial activation implementation publishes this closure and
launch/restore consume it for activated projects; ordinary unactivated runs
still read authored files as before.

The selected owner is the existing **local host-service boundary**:
move lifecycle policy admission and cutover coordination behind
`mvm-hostd`, exposed to CLI and SDK through the existing client contract.
The authored workload-policy parser and composition rules belong in one
shared module, `mvm_core::policy::authored`, below both `mvm-client` and
`mvm-hostd`.
`mvm-client` owns caller-facing policy selection and launch folding;
`mvm-hostd` must independently validate the immutable committed closure
with those same rules. Moving the resolver alone does not commit policy
or move authority out of the current CLI launch path.
Keep backend-specific prepare, stop and handoff under their existing
backend contracts. A one-shot CLI process with a file lock cannot fence
an already-running endpoint or recover an interrupted handoff after it
exits; delegating local authority to `mvmd` would break standalone
execution. The remaining transaction and backend contracts still need
their own implementation and witnesses before this can ship.
`mvmctl` must start or connect to the local coordinator automatically;
operators must not run a second daemon-start command. A coordinator
failure refuses an unsafe apply instead of falling back to one-shot
authorization.
The resident `mvm-host-agent` currently registers VMs and serves host
services; it does **not** own their launches or policy cutovers. Use a
distinct local lifecycle coordinator
within the `mvm-hostd` boundary, auto-started or contacted by `mvmctl`.
Do not grant the per-tenant, keyless `mvm-host-agent` authority over host
launches merely because it is already resident: it parses guest traffic
and runs under tenant containment. The coordinator must preserve the
separate broker and signer key-custody boundary, keep durable local state,
and recover after CLI exit. It is not a new cloud service or a dependency
on `mvmd`.

**Amendment, 2026-11-21 — no service-manager prerequisite.** The maintainer
explicitly rejected a systemd dependency for this continuation. This supersedes
the earlier requirement for systemd-owned coordinator identification in
[#5255](https://github.com/tinylabscom/mvm/issues/5255#issuecomment-7054714824).
Neither systemd nor another platform service manager is required for local
coordinator activation or observation. No service installation or qualification
is a prerequisite for this path.

The existing automatically started coordinator remains a detached process.
Its serialized spawn lock and lifetime-held exclusive owner lock preserve one
durable writer per canonical MVM home. Launch and restore retain the activation
barrier; uncertain publication remains an obligation requiring owner recovery.
These mechanisms are not supervised restart, reaping, logout survival or
reboot persistence. Future actor/mailbox commit ordering must establish its
MVM-owned lifetime and authority fences rather than treating a status reply
or an external service manager as their substitute.

`mvmctl policy coordinator` observes an existing socket without spawning,
creating state, or contacting a manager. On Linux and macOS it checks kernel
peer PID and UID before sending `Status`, then requires the reply to match
the protocol, peer PID/UID, canonical home and detached lifetime on that same
connection. Connection setup is nonblocking and refuses an unavailable
connection rather than retrying. The frame exchange shares one five-second
absolute IPC budget; filesystem canonicalization and arbitrary OS scheduling
stalls are not hard-bounded by that budget. Missing state, unsupported
platforms, malformed replies, mismatched identities and expired budgets fail
without a launch fallback.

This is current connected-socket peer observation only, not proof of launcher
provenance, readiness, current authority or permission to commit. It does not
exclude same-user impersonation or socket delegation and does not weaken
ADR-001's broader same-host threat model. No PID lookup after reconnect can
upgrade this observation into a lifetime handle.

Legacy `--managed-home` service-mode validation and `Lifetime::Managed` wire
meaning remain for compatibility, but the direct command refuses that claim
instead of presenting it as verified provenance. The legacy managed-status
API explicitly returns unsupported. Its native manager transport and D-Bus
dependency are removed; no service-manager setup instructions are required
by the direct path. Linux request-side same-user checks and the 256-handler
ceiling are unchanged.

Publishing a project's first generation is ordered so that a crash can never
leave a reader authorizing from an unconfirmed index. The coordinator first
durably writes a small bounded `pending.json` naming the project and its
closure, then the activation marker, then the record, then the index, and only
then removes `pending.json`. While `pending.json` exists, every reader and every
activation refuses, even if the index already names the project. A failure
after the obligation is written is reported as an unresolved outcome rather than
a refusal, and the coordinator recovers at startup, before the next
activation, and when a launch or restore finds the obligation and asks it to. Recovery only removes files: an index that names the project with
the matching closure and a matching record is a committed publication and the
obligation is dropped; an index that does not name the project means the
publication never committed, so a matching record and the obligation are
removed, and when no index exists at all the activation marker is removed as
well, since only this publication can have written it, so a rolled-back first
publication leaves a clean store; anything that does not match is left in place
and keeps refusing.

The coordinator is also the single writer of the per-workload containment
ledger (quarantine flag and execution epoch). Quarantine and replace are commit
requests to it, applied under its owner lock with the same obligation-first
discipline as a generation: a durable `pending.json`, then the ledger, then the
obligation removed. Readers do not ask the coordinator; they read the canonical
ledger file directly and refuse while an obligation exists, after a brief bounded wait for one in flight. The first commit
migrates the pre-coordinator `host-interface/workloads.json` by exchanging that
path with a directory and then reading the archived original, so a binary older
than this change fails closed on every read and write of that path afterwards.
A launch that read the ledger before a quarantine commit can still start after
it; the operator stops the machine after quarantining. Quarantine and replace
now need the coordinator process and are refused when it cannot start.

The same lane orders a production mailbox destination's journal commits. A
destination enrolls with the key it signs prepared heads under, enrolls again
idempotently on every helper start, and asks the coordinator to move its tip
before it writes its local anchor. The coordinator refuses a commit once the
workload is quarantined or replaced, so a containment decision and an
acceptance have one order; an acceptance that was committed first stays
accepted, and a same-binding re-enrollment is answered after a quarantine so it
is anchored. When the table is full, destinations of replaced epochs are
retired first, then the least recently changed; a retired live destination
enrolls again at its own anchor tip, which gives up the coordinator's rollback
check for that step. In a production posture an actor endpoint's per-call
journals and its control journal are each a destination, and each open of one
enrolls it again; development-posture mailboxes are not ordered.
A helper that exits after an unknown outcome is not restarted automatically.

This coordinator is an implementation of [#5097](https://github.com/tinylabscom/mvm/issues/5097)'s
local host-interface responsibilities, not a second authority alongside
`HostInterface`. Local mode resolves and applies locally without central
admission or mandatory hardware attestation; managed mode must accept only
the policy, epochs and lease authority its authenticated `mvmd` provider
supplies. The same client operation may drive both without making `mvmd`
a prerequisite for local launch. A managed node that is disconnected
cannot claim a newly published remote policy took effect immediately:
its signed offline lease bounds already-authorized operations and expiry,
and reconciliation is required before fresh authority is granted.
Atomicity here is **per local host transition**, not an instantaneous
fleet-wide commit across unreachable nodes.

#### Prepare, then roll over

Prefer a prepared replacement to a cold stop. The old workload may continue
under the old committed generation **while the candidate is being built**.
The candidate can have its image and runtime verified. If it initializes
early, its own signed launch preflight and isolation must already hold; it
has no egress, secrets, writable volume, mailbox authority, or
production-readiness claim before its applicable admission checks complete.
Preparing it is not publishing the new policy. The old and new workloads
must not both hold active authority over the same identity, mailbox, or
effect route.

The transaction has one externally visible authority switch, after
preparation:

1. Parse, resolve and validate the candidate against the host ceiling;
   retain its exact source identities and digest. Prepare the replacement
   without granting external authority. If preparation fails, the old
   workload remains on its still-authorized policy; apply fails.
2. Lock the policy generation and the affected workload transitions.
   Reconcile running and paused instances; refuse if an affected instance
   cannot be identified or controlled.
3. Fence the old generation from *new* effects, then drain or cancel
   in-flight effects as the changed policy requires. A timeout or uncertain
   delivery is not a successful drain. Preserve accepted, still-authorized
   mailbox messages; acceptance, delivery and application acknowledgement
   are distinct. If the old workload's enforcement is untrustworthy, stop
   it rather than trying to keep it serving through cutover.
4. Complete the candidate's signed-plan admission under the new generation,
   check backend enforcement and readiness, and durably record the source
   digest, affected instances and outcome. Switch the host-owned route or
   mailbox owner to that candidate only when the old authority is fenced
   and the new authority is ready. Stop the old instance after ownership
   moves.
5. Release transition locks only after the committed generation and
   single active owner agree. On a crash, keep both sides' external effects
   fenced until durable state decides the owner; do not replay a success
   response from an incomplete transition.

Before the authority switch, candidate failure may leave the old workload
running only while its former policy is still authorized. After the new
generation is committed, restarting the old workload under its former
grant is not rollback: failure to activate the candidate must refuse
effects and report an unavailable/unknown outcome. This procedure aims
to minimize interruption, not promise zero downtime for stateful work or
on a backend without a safe handoff. The exact cutover must be witnessed
on each advertised backend.

The first implementation must connect three ownership edges before
advertising `policy apply`: (1) admission records the exact source closure
and committed generation for each affected instance, (2) every launch and
restore reads that committed generation rather than staged files, and
(3) the host can fence an old instance's already-open external effects,
transfer its host-owned route or mailbox, and reconcile an interrupted
handoff. A candidate's readiness is not merely a successful build or a
mock supervisor launch. A backend or policy source without those edges
must refuse apply, not pretend to roll over.

#### Backend acceptance sequence

The first restricted implementation targets a local project `mvm.toml`
workload on Firecracker. HVF follows as the next claim-bearing workload
backend; libkrun follows under its own backend witness. QEMU's dev/test
tier and the explicit Wasm/browser portability tiers are also in the
eventual backend scope, but retain their existing tier limits: policy
rollover does not confer claim-10 egress on QEMU or microVM isolation on
Wasm. A backend without a safe live handoff must refuse that operation
until its own supported lifecycle implements the same atomic authority
switch; no backend may silently use an old grant or downgrade to another
runtime. Unsupported in the first release is an open delivery item, not
an acceptable final product state. Do not promote an all-backend claim
from a Firecracker or mock-only witness.

This is the *proposed* operation, not a description of current behavior.
If a direct edit could still be read on a launch before apply, or an
unobserved old endpoint could still forward after apply succeeds, the
atomic promise would be false. During migration, refuse an unsupported
affected launch or apply rather than silently accepting that gap.

The first candidate for #5386 is paused-instance snapshot resume. The local
client's `resume_sealed` verifies the snapshot and records the guest's
post-restore reseed, but does not itself re-resolve plan or policy authority.
The per-VM network endpoint constructs one egress gate from its admitted
policy at endpoint assembly. It checks each new destination against that
gate, not against a newly loaded policy file. A request-time destination
check therefore cannot by itself notice a policy change that happened while
the instance was paused. The `fc.admitted` marker means the restored guest
confirmed its reseed; it is not a newly signed plan.

The operator requires policy changes to affect **already-running** workloads,
not only their next admission. Recommend **both boundaries, for different
checks**: before restoring vCPUs, the existing admission owner must establish
that the prior instance's authority is still usable. For a running instance,
the host must withdraw affected authority on a policy change; the existing
network, secret and mailbox gates continue to decide each protected effect.
Rechecking a destination against the same static egress gate does not
refresh its authorization. If a prepared replacement or safe handoff is
unavailable, do not report a successful apply while the old workload can
still act under invalid authority. Stop it and refuse or report an
unavailable outcome; do not silently mutate the gate behind an unchanged
plan.

An offline lease is an explicit signed exception only for the operations
and expiry it already permits. The plan's short validity window gates
*launch admission*; checking its `valid_until` again on resume would
incorrectly turn it into a workload lease. Arbitrary external edits to
project `mvm.toml` and named profiles are still read
at launch outside the explicitly activated project path, without a common
resident file-to-instance binding for live cutover. A watcher
learns of an edit after it happens and cannot substitute for the atomic
apply owner. Initial committed generations do not provide `policy apply`:
live cutover still requires effect fencing, ownership transfer and
crash-recovery witnesses before any security claim can change.

Before implementing the resume preflight, trace whether its endpoint and
signed plan survive pause on each supported backend, and which policy or
revocation sources actually declare mid-lifetime invalidation. Do not add a
second policy owner, mark an unverified guest ready,
or claim a revoked instance was contained while it could still act. If
the production path has no missing enforcement under its declared
contract, select another evidenced transition instead of adding a
redundant gate.

Promotion from proposed to accepted requires review of the selected
transition, its owner, its refused states, and its observable evidence.

# ADR-062 — Workload actors: recipe identity, residency, supervision, and causal evidence

Backing: preview
Validation: none — this is a proposed design. A depth-one actor lifecycle
slice (#5672) is on main but in no release tag, and no witness qualifies it.

**Status:** Proposed
**Date:** 2026-11-14
**Owner:** `mvm` maintainers
**Absorbs:** the workload actor model (decision record 051, 2026-08-25), now
section 0, and the proposed rebuild outbox (record 060), now section 4.2. Both
were Proposed and stay Proposed here.
**Complements:** ADR-001, ADR-014, ADR-004, ADR-035, ADR-057 and
ADR-110.
**Related issues:** #5097 (distributed host interface), #4622 (shared mailbox
daemon and its key-custody decision D1), #5510 (density), #5121 and the
factory-edge presentation merged in #5396.
**Tracked in:** #5544 (design, decisions and phases) and its checklist. Of the
first issues, #5538 is open, #5539 is closed as completed, and #5543's remaining
scope moved through #5756 into #5686. Nothing here may be described as shipped,
and no ADR-001 claim changes, until the evidence listed at the end exists.
**Continuation design:** [#4622](https://github.com/tinylabscom/mvm/issues/4622)
and sections 4.1 and 4.2. Neither accepts a mailbox protocol amendment or
qualifies cross-epoch Call completion.

**Folded in 2026-12-02** (#4839): decision record 063, "Disconnected host
authority, recovery, and observation retention" (Proposed for repository
adoption; direction approved in the owning issue's design discussion; it owns
disconnected host authority, local recovery and observation retention), as
the section 'Decision record 063' below. Its numbered sections and their §
references are its own, not this ADR's.

## Context

MVM microVMs are used as functions, not only as isolated sandboxes: a workload
receives a message, does bounded work, replies, and waits. Section 0 names
this the workload actor model and section 10 rejects an in-process actor
framework. ADR-057 gave the mailbox Erlang-style semantics: `call`, `cast`, `reply`, monitors,
links, signed restart policy and `ExecutionEpoch` fencing.

What remains undecided is the lifecycle around those messages:

- **Identity across VMs.** An actor outlives any one VM: it is restarted,
  rebuilt, parked and moved. Today evidence is keyed by run, and
  `mvmctl explain <name>` is ambiguous when a name is reused.
- **Residency.** An actor blocked in receive does not need a running VM. The
  density target (500 to 1,000 resident microVMs per host, #5510) depends on
  waiting actors costing a mailbox and saved state, not a running process.
- **Failure.** "Let it crash" must mean rebuild from signed inputs, never
  patch or resume a crashed guest.
- **Evidence across actors.** The audit chain, `session.sealed` RFC 6962
  roots, the stream plane's sealed roots (ADR-035) and the evidence archive
  (ADR-110) are each per run. Nothing links a message in one actor to its
  effect in another.
- **Application tracing.** Developers already use tracing and expect
  OpenTelemetry. That data must survive a VM failure without being mistaken
  for evidence.

## Function-model overview

The interface is function-like; the logical lifetime is actor-like. A workload
receives immutable signed inputs, performs capability-bounded work, and emits
an explicit result or reply. These are not mathematically pure functions:
identical inputs need not produce identical output or effects. Section 0 names
one VM incarnation with its mailbox, lifecycle handle, authority and evidence;
this proposal extends logical identity across incarnations, not across
multiple workloads inside one guest.

Read the model through [identity](#1-identity-workload-epoch-recipe),
[state classes](#2-state-classes), [residency](#3-residency-is-a-condition-not-a-lifecycle-state),
[continuation](#41-explicit-continuation-across-incarnations),
[evidence](#5-evidence-and-tracing) and [custody](#6-storage-and-encryption).
ADR-057 remains the mailbox authority, not the superseded messaging
contract of decision record 046 (a retired proposal: see specs/README.md
§"Retired proposals"). No new actor framework, public invocation schema or SDK API is
defined here.

Every incarnation uses the existing signed-plan admission and isolation path.
Required checks precede applicable readiness, disclosure and effects; child
authority only attenuates under every parent and policy ceiling. No guest NIC,
SSH or generic privileged machine-exec/control path bypasses the admitted
application interface. A sandboxed code-runner may process declared code/script
inputs under its capabilities; callers gain no arbitrary platform-control
authority. External API credentials stay in ADR-023's host-service boundary;
narrowly scoped internal decryption keys are different and do not themselves
authorize effects.

MVM owns local execution, mailbox and context contracts without MVMD, an
external account or external key service. Optional MVMD adds fleet routing
and orchestration, not plaintext access or a second local authority. Packaged
MVM background components are not external-service dependencies; their presence
does not qualify an unattended OS-manager deployment profile.

## Decision

### 0. The workload actor

A **workload actor** is one microVM incarnation together with:

- one capability-bound mailbox (ADR-057), its only inbound message path;
- one `ActorHandle`, the lifecycle capability its parent holds;
- one attenuated authority envelope;
- one audit lineage rooted in the signed `ExecutionPlan` it booted under.

It is not a new runtime object, only the name for a workload seen through those
four bindings. Section 1 extends its identity across incarnations.

Four invariants:

1. **One guest is one actor.** No multi-workload guest, no nested
   virtualization.
2. **Every actor is an ordinary admitted workload.** Spawning a child reuses
   plan synthesis, signing, admission, backend dispatch, secrets, network
   policy and the audit chain unchanged. A child is not a privileged object.
3. **Authority only attenuates.** A child's capabilities, egress, secrets,
   filesystem, tools, resources and delegation are subsets of every applicable
   parent, workflow, tenant, template and host ceiling.
4. **Every message is bounded and audited, with declared durability.**
   ADR-057's admission and durability classes apply; an accepted `cast` is
   never silently dropped. No control path may deliver a message the mailbox
   contract would refuse, and no lifecycle transition may escape the
   chain-signed log.

**One vocabulary.** Mailbox addresses, message IDs, envelopes, correlation,
causation, acknowledgements and delivery outcomes have exactly one definition,
in `mvm_contract::protocol::mailbox`. `ActorHandle` is not a second address: it pairs a redacted lifecycle token
with the child's `MailboxAddress`, and never carries a VM name, node address,
CID, socket path or file descriptor.

**What exists.** The depth-one slice (#5672) is on main: the
`launch_child`, `observe_child` and `release_child` verbs of `host.actor.v1`,
their contracts in `mvm_contract::protocol::workload_actor`, the host journal in
`mvm-hostd`'s `actor_lifecycle` module and `mvmctl actor`. It is in no release
tag and qualifies nothing in this ADR. Still open from the original slice: the
negative witnesses for each invariant, namely a child requesting authority its
parent lacks is refused, an over-bound message is refused rather than truncated,
a response survives a host crash between accept and acknowledgement, and the
exchange is in the chain-signed log with no payload bytes.

Related mechanisms are also on main, none of which qualifies anything in this
ADR:

- A per-workload epoch gate and ledger (`mvm-core`
  `host_interface/epoch_gate.rs` and `host_interface/workload.rs`).
- Host-held liveness deadlines for units whose admitted topology declares a
  period (`mvm-hostd` `liveness.rs`). Expiry fences the epoch and writes
  `liveness.epoch_replaced`; it starts no successor.
- A plan-bound egress audit sink (`mvm-hostd`
  `audit/bound_sink.rs`) whose health record reports `host_record_incomplete`
  after a failed write.
- A `stage` label on `host.flow.denied` and `dns.refused` refusals
  (`mvm-hostd` `supervisor/audit/denial_stage.rs`).
- A `session.sealed` entry with an RFC 6962 root per admitted run (`mvm-hostd`
  `audit/session.rs`). It is per plan session, not per epoch, and a crashed
  session stays unsealed.
- Topology admission through `mvmctl topology admit` (#6076; `mvm-client`
  `topology.rs`).
- Fixed audit reasons for launch failures in place of error text (#6131;
  `mvm-hostd` `plan_admission/containment_recheck.rs`).

### 1. Identity: workload, epoch, recipe

Three identifiers, each with one job:

| Identifier | Meaning | Stable across |
| --- | --- | --- |
| Workload ID | The logical actor; the name a mailbox address resolves to. | Restart, rebuild, park, wake, move |
| Execution epoch | One VM lifetime of that workload (`ExecutionEpoch`). | Nothing: every boot, restore or wake is a new epoch |
| Recipe hash | Digest over the measured inputs of the signed plan: image, kernel, verity roots, asset identities (claim 19) and policy. | Identical inputs only |

The definition/recipe is not the logical workload or a particular invocation.
A message is one immutable value; a Call requests an application Reply, while
a conversation relates messages and explicit task progress. One incarnation
may handle many Calls, and a task may span incarnations. These are conceptual
distinctions, not a new `InvocationId` or wire schema. The policy epoch tracks
authorization policy separately from the execution epoch and boot identity.

At admission the host signs one binding per epoch: workload ID, epoch, recipe
hash, plan digest and policy version. The workload ID is a name; the recipe
hash is the proof of what ran. A rebuild that changes inputs keeps the workload
ID and records a new recipe hash under a new epoch, so a recipe cannot change
silently behind a name.

Evidence and traces have three views:

- **Per epoch** (the default): everything one VM did. A replacement epoch
  carries none of its predecessor's records.
- **Per workload**: the history of every epoch of one actor, requested
  explicitly.
- **Per recipe**: every epoch, under any workload ID, that ran the same inputs.

Locally the host issues workload IDs; in managed mode `mvmd` does. Neither may
mint an identity that the signed plan does not name.

The mailbox surface remains ADR-057's: one public capability-bound mailbox
identity per actor, with a bounded inbox and pending-send outbox internally.
The outbox is not a second address, service or per-actor process. Hosts and
workloads can independently initiate authorized `call` and `cast` operations
and issue scoped `reply` messages. Delivery acceptance is not an application
reply; Receive or Reply authority never implies general reverse Send authority.
Outbox durability follows the requested admission class.

Sender queuing, destination acceptance, delivery ACK, application Reply/result
and VM exit are separate observations. Stdout/stderr remain diagnostics.
A Cast requests no application Reply, not silent loss. Delivery is at least
once within finite expiry/retry bounds; application effects need their own
idempotency. Call waiting deadlines are separate from message expiry: timeout
does not prove non-execution, cancellation is not rollback, and a late Reply
cannot complete a different Call. Unreconciled effects remain `Unknown`.
ADR-057 owns acceptance classes, scoped ordering, deduplication and bounded
queues/credits; mailbox saturation cannot borrow another service's capacity.

### 2. State classes

A workload declares how its state survives, in the plan; host and organization
ceilings may only narrow it.

| Class | What survives an epoch | Attested by | Movable between hosts |
| --- | --- | --- | --- |
| Stateless | Recipe only | Construction | Anywhere the recipe is admitted |
| Restart-safe | Recipe, admitted volumes and the mailbox journal | Construction plus the journal | Wherever its volumes may go |
| Memory | Recipe plus an encrypted memory snapshot | Custody: the capturing host's signature for that epoch | Same VMM and architecture only |

A snapshot is attested by custody, not by derivation: nothing can recompute its
bytes from the recipe. Replaying a journal against a recipe re-executes work; it
does not reconstruct state, because untrusted code is not deterministic. Only
stateless and restart-safe workloads may be rebuilt on a different host from
their recipe. Shipping a memory snapshot between hosts is an optimization that
needs its own decision.

### 3. Residency is a condition, not a lifecycle state

Residency is independent of the authority states in #5097 (`Pending`, `Active`,
`Quarantined`, `Revoked`). A parked actor is still `Active`; it has no VM.

| Residency | Host cost | Entered when |
| --- | --- | --- |
| Running | Working set plus VMM | Delivery, timer, launch |
| Idle | Working set after free-page reporting | The workload blocks |
| Parked | No guest RAM or vCPU; retained recipe/state and bounded host bookkeeping | Blocked in receive with no pending timer, past a grace period |

"Parked" here describes one actor. It is not `ResidencyKind::Parked` in
`mvm-core`'s `residency.rs`, which is a standby-pool policy.

Rules:

1. **Receive is the park point; a message is the wake.** Timers move to the
   host while parked.
2. **A wake is a launch.** It runs the #5097 preflight. A scoped preflight
   cache may make it cheap, but a cache hit never bypasses revocation, policy
   version, or live capacity. A wake refused by revocation gives the waiting
   message a terminal receipt.
3. **Every wake is a new epoch.** Restoring the same snapshot twice therefore
   yields one current owner and one stale epoch that every broker refuses.
4. **Snapshots are node-local** and encrypted under a per-epoch key. If a
   managed node's lease expires while an actor is parked, stopping it means
   destroying that key.
5. **Residency is reported** through the host interface, so placement counts a
   parked standard-class actor as holding a slot but no memory.

This ADR does not change the warm-start requirement; it puts it on the message
path. Cold <300 ms, warm/wake <50 ms (admission included) and 1,000-workload
density are unverified acceptance targets, not current performance claims.
Snapshot and warm mechanisms require their own backend and fencing evidence.

### 4. Supervision: let it crash, rebuild from the recipe

- A crash is a `terminal_exit` observation (ADR-057 §9) for its epoch.
- The **host** applies the restart policy from the signed plan: strategy
  (one-for-one, one-for-all, rest-for-one), maximum restarts within a period,
  backoff, and an escalation mailbox. Guest code does not enforce supervision.
- A restart rebuilds from the recipe at the next epoch. It never resumes the
  crashed guest's memory.
- Exceeding the restart limit moves the workload to `Quarantined`.
- Restarts, give-ups and escalations are host-witnessed events (section 5).

### 4.1 Explicit continuation across incarnations

The workload deliberately persists bounded task progress and pending
conversation bindings, then explicitly reloads them under a new admission.
This is application continuation, not suspended-call-stack restoration,
deterministic journal replay or automatic repetition of uncertain effects.
Retained context supplies data, never the predecessor's grants.

#### Pending Calls and committed outcomes

[#5126's opt-in decision](https://github.com/tinylabscom/mvm/issues/5126#issuecomment-6669316870)
and its [rebuild confirmation](https://github.com/tinylabscom/mvm/issues/5126#issuecomment-6780490193)
record a product preference: transfer requires explicit opt-in in both the
conversation and signed workload plan. Durability alone is insufficient.
The signed representation and current-authority transfer mechanism remain
unqualified; ADR-057's epoch fencing remains authoritative.

A still-pending Call is not an already committed Reply/outcome. Authorized
recovery of a committed outcome reads history; it does not complete a new
Call or revive a superseded wait. The proposed V3 strict caller-epoch
completion rule does not automatically transfer a pending Call to a replacement,
even when its task context survives.

Eligible transfer would preserve immutable accepted envelopes and provenance,
prove durable old-owner fencing, and require fresh admission, scoped
Receive/Reply authority and key possession for the specific replacement.
A separate authenticated delivery decision must bind the current consumer
without retargeting the old envelope or making an old grant current.
Invocation-pinned, expired, revoked or unprovable items remain pinned or receive
a truthful terminal/uncertain disposition. A retained key revives no capability;
revocation cannot retract plaintext or keys a previous endpoint already saw.

#### Crash consistency and send intent

An atomic local commit of encrypted continuation plus durable send intent is
a **design target to prove**, not a shipped transaction or cross-owner
atomicity. It must preserve independent authorization, queue/credit admission
and finite storage budgets. Remote acceptance, replies and external effects
are outside that commit. If one safe transaction cannot own the necessary
state, compare a bounded recoverable-intent protocol with explicit outcomes.

Producers retain sealed bytes for retry under a stable immutable
message/content/context binding in the selected canonical version.
Authenticated duplicate recognition follows that version's reviewed rule,
not an invented cross-version raw JSON or signature-byte equality rule.
Lost commit responses require reconciliation, not a new identity.

As section 4.2 proposes, a never-dispatched intent may be freshly sealed by its authorized sender for an
admitted replacement. Eligibility requires evidence of no prior disclosure at
the actual source handoff boundary: a missing receipt or locally absent
dispatch marker does not prove no disclosure occurred. Partial or lost handoff
is possibly dispatched/`Unknown`, not permission to reseal or retry with a new
message ID.

Still open under #4622: transfer representation and eligibility, cancellation
scope and timeout/expiry races, context revisions/retention and key recovery,
and crash-safe ordering of Reply consumption, continuation update and ACK.
Existing ADR-057 retention and retry rules are not replaced by new defaults.

#### Example: ask a person, replace the VM, continue

This is the intended **qualified workflow**, not current functionality or SDK
syntax. It depends on the transfer and crash-consistency proofs above.

1. An admitted restart-safe workload has narrowly scoped Read and Write
   authority for its private continuation space, plus authority to ask a person
   a question and receive the exact Reply. Read does not confer Write, and a
   stateless declaration gains no persistence. Its plan and conversation
   opt into replacement continuation with finite expiry and waiting bounds.
2. It records "waiting for this answer" and the encrypted question's send
   intent under the proposed local commit. Destination acceptance and a
   person's application Reply are separate later events.
3. The VM goes away while waiting. A planned park retains admitted state; a
   crash causes recipe-based reconstruction, never reuse of crashed memory.
4. The person's authorized endpoint sends the encrypted Reply within its
   allowed window. Pending mailbox state can outlive the VM in the local
   durability domain; a keyless scheduler does not decrypt the answer.
5. A newly admitted incarnation, under a fresh epoch, may receive that Reply
   and explicitly continue only after the pending-conversation transfer proof,
   old-owner fencing, current authorization and scoped key release succeed.
   If the outcome was already committed, authorized history recovery instead
   retrieves it without reviving the old wait.
6. The workload durably records progress and ACKs under the reviewed ordering.
   Crash/lost-ACK duplicates require deduplication and application idempotency;
   external effects are not generally exactly once. Expiry, revocation, lost
   keys or unprovable ownership refuse or report uncertainty, never success.
   A late Reply cannot resurrect a timed-out Call.

### 4.2 Rebuild outbox: queue the intent, sign for the replacement

Proposed; ADR-057's restart and epoch rules remain authoritative. A developer
stays connected to one logical work session while approved declarative inputs
are rebuilt into a replacement VM, and tasks submitted meanwhile wait for it
without a second shell or an in-place guest install. Production application
messages use the same mailbox authorization rule; an application message
cannot authorize a production rebuild.

- **Queue an intent, not an envelope.** The outbox belongs to the sender's
  logical work session, not to the VM being replaced or the destination
  mailbox. The sender seals a new envelope only after the replacement is
  admitted. Signing for the old VM and retargeting later is rejected: sender,
  recipient, epoch, policy, route binding and ciphertext commitment are
  authenticated, and relaxing validation would make stale authority current.
  If a bounded, trustworthy outbox cannot be built, refuse sends while
  rebuilding.
- **What an intent binds.** Sender principal, logical task ID, payload
  commitment, intended workload and target revision, handler and schema
  version, deadline and authorization policy, under a finite byte, count and
  age budget. Its status may be `queued_for_rebuild`, never an acceptance,
  delivery or completion status: those are destination and application facts.
  A lost outbox-commit response is reconciled by task ID and payload
  commitment; conflicting reuse is refused.
- **Fence before cutover.** The old owner and every mailbox, credential, egress
  and shared-state holder are durably fenced before the new owner accepts
  MVM-mediated effects. A missing PID or a fresh directory does not show that a
  detached holder retired; unknown custody refuses the cutover. A replacement
  may be prewarmed alongside only if it cannot run effectful code before
  fencing.
- **Dispatch.** After the new VM and its handlers are verified, the sender
  rechecks capability, tenant, recipient, policy, handler and schema, expiry and
  route and epoch, then persists the canonical signed envelope, the
  task-to-envelope relation and a dispatch-start marker before any I/O. Only the
  destination's receipt is acceptance. A retry reuses the same signed envelope
  and message ID while its authority and epoch hold; it never mints a new
  envelope after a possible dispatch. An epoch change or unreconciled result is
  `unknown`.
- **Failure.** If the build fails, the old VM stays the ready owner where
  possible and queued intents stay visibly queued until bounded retry,
  cancellation or expiry; they are never sent to the old revision. Unsupported
  handlers, changed schemas, revoked grants, missing keys, outbox corruption,
  quota exhaustion and failed fencing refuse or block dispatch. Messages already
  dispatched or accepted under the old epoch do not move because a rebuild
  finished; that is section 4.1's transfer question.
- **Custody and ownership.** The local dev outbox may use a trusted-host
  encrypted store with stated key and host-loss limits; it cannot inherit a
  host-blind claim. `mvm` owns the outbox protocol, admission, deduplication and
  fencing. `mvmd` may orchestrate administrator-authorized production rebuilds,
  but mints no destination receipt, decrypts no host-blind message and
  overrides no local refusal.

Open: a reviewed finite-state model of outbox commit, build outcome, fencing,
switch, envelope persistence, dispatch, lost response, receipt and application
outcome, with crash injection at every commit and I/O edge; build-to-ready,
cutover and queued-send latency measured separately from cold and warm boot.
The local mailbox service and durable store (#4622) come first;
cross-host movement stays under #4631.

### 5. Evidence and tracing

The proposed [execution-history coverage contract](../contracts/execution-history-coverage.md)
specifies capture boundaries, output commitments, append-only checkpoint
verification, loss policies and replay limits. It does not promote this ADR's
implementation status or amend ADR-035's nonblocking output policy.

#### 5.1 Two tiers

- **Host-witnessed events are evidence.** Admission, the epoch binding, spawn
  and release, mailbox send and acceptance, egress allowed and denied,
  host-service calls, park, wake, exit, restart and quarantine. The host
  observes these itself; they are chain-signed and Merkle-committed.
- **Workload-asserted spans are telemetry.** Application (L7) spans the guest
  reports. The host records them with integrity from the moment it receives
  them, and labels them as asserted: the host can attest that the guest said
  something at a time, not that it was true (the checked/asserted distinction
  of ADR-110).

#### 5.2 Loss rules

- **Record, then respond.** A host-witnessed decision is appended to the audit
  journal before its result is returned to the guest or caller. It never passes
  through a buffer that may drop. A decision whose record cannot be written is
  refused, as an unauditable wall-clock kill already is.
- **Asserted spans stream as they happen** over the existing telemetry
  channel (`GuestService::Telemetry`), separate from mailbox, broker and
  network-flow framing (ADR-057 §12), into a small fixed host buffer. Dropped
  spans are counted, never silent.

#### 5.3 The host seals every epoch

On every exit, including a crash or kill, the host seals the epoch: a signed
record holding its RFC 6962 root and a completeness label:

- `complete`;
- guest stream truncated, with the number of spans dropped;
- host record incomplete, with the reason.

A sealed epoch is never silently partial.

#### 5.4 Causal links across actors

**Privacy and version boundary.** Initial V3 profile A is designed to encrypt
application payloads while exposing explicitly declared routing/authorization
metadata. All causal/trace-header descriptions in this ADR are proposals whose
placement and protection require their own versioned review. Profile A does not
permit indiscriminate disclosure of additional tracing fields. This ADR does not
amend ADR-057's wire contract or qualify the private-metadata profile B.

1. **Messages carry the sender's leaf hash.** The encrypted inner header of
   each mailbox envelope carries the hash of the sender's send entry. The
   receiver records it in its acceptance entry. Logs on different actors become
   hash-linked, so an auditor can prove that a message caused a spawn that
   caused an egress. It is never placed in the routing frame.
2. **Parents commit to children.** When a child is released, the parent's log
   records the child's final sealed root. The supervision tree becomes a tree of
   Merkle trees with one root per workflow run, verifiable with inclusion
   proofs.

#### 5.5 OpenTelemetry

- Guests use standard OpenTelemetry SDKs and export OTLP over vsock to one host
  collector per host. No guest NIC is added.
- The host overwrites identity resource attributes (tenant, workload ID,
  epoch, recipe hash). A guest cannot set them.
- Trace context travels in the encrypted inner header of mailbox envelopes, so
  a trace follows a message between VMs.
- Spans for host-witnessed events carry their leaf hash, linking telemetry to
  evidence without merging them.
- The OTLP parser is bounded and fuzzed like other host-guest framing (claim 5).

#### 5.6 Readback

All readback goes through `mvm-client`, extending
`mvm_client::explain::explain_local_run` rather than adding a path. Studio and
other embedders add no verifier, recorder or storage reader of their own.

### 6. Storage and encryption

**Keys.** Records are encrypted with a 256-bit AEAD under a per-workload key
derived from the tenant key, with a per-epoch subkey. Deleting a derived key
alone does not erase anything that a retained ancestor key can recover.
Cryptographic erasure requires destroying all recoverable key material,
including derivation and backup paths and retained copies. Rotation is not
erasure; neither can undo prior plaintext exposure or prove physical erasure.
A missing history key refuses recovery rather than minting a replacement or
reporting empty history. Selective workload/epoch erasure cannot be claimed
until the key hierarchy and retention mechanism satisfy these conditions.

**Mailbox custody.** ADR-057 §11 and #4622 govern mailbox keys: the shared
scheduler routes and stores sealed messages and holds no mailbox keys.
Signing and MAC secrets are also excluded from the shared scheduler.
Mailbox seal/open and authorization remain with VM-scoped holders; an
authorized host endpoint needs its own explicitly scoped custody, not ambient
access to other actors. Shared trace or snapshot infrastructure acquires no
mailbox-key authority from handling related records.

**Private context.** The continuation design (#4622) starts with a minimal
encrypted task/workload space,
not a boot-scoped memory image or an agent-only API. It carries attributable
untrusted data, not authority, following decision record 047, section 3 (a retired proposal: see
specs/README.md §"Retired proposals").
Future sharing needs explicit content capabilities and administrative RBAC;
fleet membership grants no ambient access, and read/write rights do not grant
policy administration. A plaintext-blind store cannot provide plaintext
server search or semantic scans. Context revision, provenance and retention
must be reconciled with decision record 047 rather than silently replacing its rules.
Mailboxes remain usable without a shared context pool.

**Local durability.** Continuation survives guest replacement only with its
backing storage, verifiable history, usable keys and current authorization
intact. It does not survive permanent host/disk/key loss by default or prove
whole-host rollback protection. Optional replication is a separate tier;
neither P2P transport nor OS service restart provides it.

**Who can read.** By default the host can read stored traces (trusted-host
tier), so local search, `explain` and export work. A host-blind tier, in which
the guest encrypts to the tenant's key and the host stores ciphertext only, is
selectable by policy where confidential-computing hardware exists, under the
tiers of ADR-057 §11. In both tiers the Merkle tree commits to the stored
records as stored, so completeness can be checked without decrypting.

**In flight.**

| Hop | Protection | Reason |
| --- | --- | --- |
| Mailbox endpoint to endpoint, including same-host vsock | End-to-end authenticated encryption per ADR-057 before entering scheduling, relay, retry or storage infrastructure | A shared service compromise must not disclose payloads or endpoint keys |
| Guest telemetry to its authorized host collector, trusted-host tier | Authenticated, bounded framing; the stream is bound to the VM through the socket the VMM was handed, never through a guest claim | The collector is an authorized telemetry recipient; this is not a plaintext exception for mailbox traffic |
| Cross-host transport, export | Encrypted transport | Leaves the host |

Inbox, outbox and dead-letter stores retain sealed payloads, including in
standalone local operation. Plaintext processing stays inside the declared
endpoint/custody boundary. Routing, size and timing metadata remain visible;
encryption does not conceal traffic patterns. An authorized host application
may read messages addressed to it, but a routing service is not therefore an
authorized endpoint.

The host-blind tier additionally requires confidential-computing memory
protection, attestation-bound key release and rollback witnesses under
ADR-057 §11, or refusal. Encrypting mailbox traffic does not hide guest
plaintext from a compromised ordinary hypervisor host.

**Residual.** Plaintext can exist in authorized endpoint/holder memory and in
host collector memory for trusted-host telemetry. Swap or crash dumps can
retain it unless the selected profile prevents that; state those limits.
This does not authorize plaintext mailbox buffers in shared intermediaries.

**Retention.** Set in the signed plan and capped by host and organization
ceilings; the smallest wins. Recovery after a failure exports a sealed epoch as
an evidence archive (ADR-110).

### 7. Cryptographic agility and post-quantum readiness

- Every signed or encrypted record names its algorithms, as the mailbox
  envelope's `EncryptionContext` and signature fields already do. Plans, audit
  records, checkpoint metadata and trace records gain the same fields, so an old
  record verifies under the algorithm it was written with. On main the topology
  envelope (`mvm-contract` `plan/topology/signing.rs`) also names its signature
  algorithm; the hybrid suites its types declare are not implemented.
- Two tracks, not ranked against each other:
  - **Authenticity:** hybrid Ed25519 + ML-DSA-65 for long-lived artifacts, audit
    and epoch seals and evidence archives first, then plans and packs, because
    that evidence has to stay verifiable for years.
  - **Confidentiality:** hybrid X25519 + ML-KEM-768 for mailbox key agreement,
    the connections the host originates and cross-host transport, evaluated in
    parallel and not queued behind signatures, because recorded traffic can be
    decrypted later.
- **Deferred:** post-quantum signatures on each message. About 3.3 KB per
  signature costs density and mailbox bounds before the threat requires it.
- Symmetric keys are 256-bit everywhere; hashes are unchanged.
- Release signing follows Sigstore's support and is tracked outside mvm.
- Zero-knowledge proofs are not used on any launch, wake or message path. They
  may be considered later for offline proofs over sealed epochs.

### 8. Pools: a resolver, not a shared mailbox

N instances of one function are N ordinary admitted actors, each with its own
exclusive mailbox. A **resolver** maps a function address to one worker:

- It returns one worker's address and key, narrowed from the capability the
  caller already holds. It mints no authority and admits nothing.
- The caller encrypts to that worker. The resolver never sees plaintext.
- When ordering matters, the ordering scope is hashed to a worker so a key stays
  on one worker.
- The resolver emits demand: the local standby pool or `mvmd` adds or parks
  workers. Scale-to-zero means every worker is parked.
- The contract lives in `mvm`, so local use needs no `mvmd`; `mvmd` provides the
  cross-host resolver.

### 9. Density budget

Everything above must fit one per-resident-VM host budget covering the VMM,
mailbox, trace collection, keys and buffers. The figures are to be set from the
#5510 baseline wave and then pinned in the perf budget registry
(`xtask/src/perf.rs`), which has no such per-resident-VM budget yet; the
proposal to test is 10 MiB host memory and 0.05% of a core idle per resident VM.

Current code is per VM where the rules below ask for sharing: a telemetry
collector worker owns one VM's session (`mvm-hostd`
`telemetry_collector/mod.rs`), a granted launch serves its mailbox from its own
host process (`mailbox_process.rs`), and each VM has its own
`mvm-network-endpoint`.

Specific rules:

- One trace collector per host, not per VM.
- One keyless mailbox scheduler is shared across tenants within a single
  unprivileged OS user and canonical MVM runtime instance, not per VM
  ([scope decision](https://github.com/tinylabscom/mvm/issues/5544#issuecomment-6929453494)).
  Separate OS users and runtime homes are not implicitly merged. Deployment
  profiles and authority/fencing qualification remain separate; shared
  scheduling does not combine mailbox-key custody.
- Trace buffers are small and fixed. Asserted spans are opt-in and sampled;
  host-witnessed events are always on and cost the guest nothing.
- Wake admission has its own budget, because every wake is an admission.
- Per-epoch seals and indexes let `explain` and audit verification cost scale
  with the epoch read, not with the whole chain.
- The recipe hash is the sharing key for read-only base pages, fork families
  and standby pools, within a tenant (ADR-004).

### 10. No actor framework

No in-process actor framework is the substrate; `kameo` was evaluated and
rejected, and ractor and tellus fall under the same reasoning. The actors are
microVMs: separate kernels behind vsock running workloads in several languages.
A framework's actors are tasks in one process, its references act as addresses
rather than capabilities, and its restarts keep the same address and mailbox
where MVM requires a new epoch (section 4). Against what ADR-057 requires
(durable cursors, deduplication, bounded encrypted queues, capability-bound
sends, host-stamped sender identity, payload-free audit) it supplies a bounded
channel and nothing else. What is adopted is the model, built on `mvm`'s own
types in `mvm-contract`. Revisiting this needs new evidence about the microVM
boundary, not a preference for the ergonomics.

## Compatibility with the factory-edge presentation (#5396)

The presentation needs none of this ADR. It uses explicit stop and fresh
launch, one host and the existing client path, and it claims no hot
replacement, message handoff, parking or cross-host delivery. This ADR must not
widen those claims, and must keep each beat working:

| Beat | What this ADR adds | Constraint it must keep |
| --- | --- | --- |
| 1–2, useful work and declared boundaries | Each workload has a workload ID and a recipe hash to display | Shown only through `mvm-client`; policy cards show only enforced permissions |
| 3–4, denial while other work continues | The denial is a host-witnessed event, recorded before the refusal is returned | Unrelated workloads show no denial; readback stays a preview in Studio until witnessed |
| 5, stop and fresh launch | A replacement is a new epoch, or a new workload ID if launched under a new name | The default per-epoch view shows the replacement with none of the old refusals; the old epoch's refusal stays on record |
| 6, evidence | Sealed epochs with completeness labels; per-epoch verification | Still evidence of admitted execution and host-mediated effects, not of internal computation or output correctness |

Requirements the presentation makes visible:

1. **Record-then-respond (5.2).** In repeated HVF runs, 11 of 12 denied runs
   wrote the expected audit entry; the cause of the miss is unknown. Under this
   ADR a missing denial is either impossible (the refusal is not returned
   without its record) or shows as an incomplete seal. It is never silent.
2. **One denial event shape.** The same scripted request was recorded as a
   refused DNS lookup in one run and a refused connection in another. The
   canonical event carries one type with a kind (lookup or connect).
3. **Explain by workload and epoch.** `explain` accepts a name but resolves it
   to a workload ID and epoch, removing the name-reuse ambiguity the runbook
   works around.
4. **Per-epoch default view (section 1).** Keeps the demo's assertion that a
   replacement carries none of the refusals.
5. **Chain growth.** The runbook notes that every lookup is a signed entry, so
   `explain` and `trust audit verify` slow the longer workloads run. Per-epoch
   seals and indexes (section 9) bound that cost.

## Consequences

- The actor model gains identity, residency, supervision and evidence rules. ADR-057's
  wire contract gains two fields in the encrypted inner header (sender leaf
  hash, trace context), which needs a protocol version step.
- #5097's host interface gains a residency report and a wake preflight.
- The audit pipeline gains a rule that decisions are recorded before results
  are returned, and per-epoch seals with completeness labels.
- Mailbox scheduling and custody follow ADR-057 §11 and #4622. Shared tracing
  and snapshot infrastructure must not widen that custody boundary.
- The warm budget becomes a messaging budget. The HVF warm gap, and warm claims
  for mailbox-granted launches (#4622), move onto the critical path.

## Alternatives rejected

- **Recipe hash as the only identity.** Every rebuild would look like a new
  workload and break the thread of evidence.
- **Parked as a fifth lifecycle state.** It would mix residency with authority
  and duplicate #5097's state machine.
- **Guest-buffered traces flushed at exit.** A crash loses the tail, which is
  the part an investigation needs.
- **Application spans as evidence.** A compromised guest controls its spans.
- **Treating a local hop as mailbox confidentiality.** A shared service can be
  compromised without control of the hypervisor. Local vsock traffic therefore
  keeps mailbox payloads encrypted; the trusted-host telemetry exception does
  not apply to it.
- **Several consumers on one mailbox.** Every worker would hold the mailbox's
  decryption key, and per-scope ordering would break.
- **A Rust actor framework.** See section 10.

## Owner decisions

The initial decisions were recorded on 2026-11-14. Mailbox custody follows
the subsequent ADR-057 §11 amendment and #4622; the inbox/outbox API model
was clarified on 2026-11-16.

1. One durable execution epoch per workload, shared by the plan, the host
   interface and the mailbox. The host-interface epoch, node-wide when this was
   decided, becomes per workload; on main, admission gates it per workload
   (`mvm-hostd` `plan_admission/host_gates.rs`). Locally the host issues it; in
   managed mode `mvmd` does, and an offline lease delegates a range. The policy
   epoch, node boot ID, telemetry producer epoch and placement generation stay
   separate.
2. Under `--prod`, three consecutive audit-write failures stop the workload. In
   development the workload keeps running and its epoch is sealed as host
   record incomplete. The threshold is revisited once measured.
3. The shared mailbox scheduler's D1 (#4622) follows ADR-057 §11: a keyless
   shared scheduler handles sealed messages; mailbox seal/open and authorization remain VM-scoped. This
   supersedes the earlier per-tenant key-holding-daemon wording. Authorized
   host endpoints require independently scoped custody as described in §6.
4. A per-workload mailbox storage key survives a wake; the per-epoch authority
   keys rotate. A compromise replace destroys both; any erasure claim must
   also satisfy the recoverable-key-material conditions in §6.
5. The guest agent may accept OTLP on a Unix socket inside the guest. This needs
   an explicit carve-out in `check-single-network-path` and the PRD's
   no-listening-socket rule before it ships.
6. Large resource grants come from a separate burst share of 25% of the host
   budget, revisited after the #5510 baseline.
7. A retired workload ID is never reissued in managed mode.
8. The production requirement is #5097: every actor operation runs through its
   fail-closed preflight, local production comes before managed production, and
   finishing and measuring preflight on the launch path gates the rest.
9. One public mailbox identity per actor, with bounded inbox/outbox state
   internally, supports independent bidirectional `call`, `cast` and `reply`.
   A Cast-only implementation or delivery ACK is not full Call/Reply support.

Still open: the per-VM density budget values, set from the #5510 baseline, and
whether cross-tenant base-page sharing is ever allowed.

## Evidence before acceptance

Each item needs a test or CI lane named in the implementing issue:

- A crash mid-stream produces a sealed epoch labelled with its dropped-span
  count, and every host-witnessed event before the crash is present.
- A denied egress is never returned to the guest without its audit record,
  including under induced journal failure, which refuses instead.
- Host and workload endpoints each initiate authorized messages in both
  directions. Application replies bind the exact original call and authorized
  responder; delivery ACKs, duplicate replies and late replies cannot complete
  another call.
- Shared scheduling, retry, journal and dead-letter paths expose neither
  plaintext payloads nor endpoint keys, including for same-host traffic.
- A wake preserves immutable sender provenance and historical acceptance while
  requiring fresh destination admission and Receive authority. Retaining a
  storage key cannot revive an expired or revoked capability or retarget the
  original envelope.
- Pending-Call transfer is qualified separately from committed-outcome
  recovery; neither retained context nor a late Reply revives a superseded wait.
- Crash injection at continuation commit, outbox commit, owner fencing, source
  handoff, receipt, Reply and ACK boundaries preserves authorization and
  budgets; conflicting task-ID reuse is refused and no old and new owner accept
  effects at once. Possibly disclosed work
  is never misclassified as never dispatched or automatically resealed.
- A wake under revoked policy is refused and the queued message receives a
  terminal receipt.
- Restoring the same snapshot twice leaves exactly one epoch that brokers
  accept.
- A guest-set identity attribute in OTLP is overwritten by the host.
- A message's causal link verifies across two actors from their sealed roots.
- The resolver never handles plaintext and cannot widen a caller's capability.
- A replacement epoch's default `explain` view shows no predecessor records.
- The density budget holds at the #5510 baseline counts with tracing enabled.

## Decision record 063: Disconnected host authority, recovery, and observation retention (folded 2026-12-02)

Backing: preview
Validation: none — architecture decision only; integrated runtime, power-loss,
cross-host and hardware witnesses are required before capability promotion.

**Status:** Proposed for repository adoption; direction approved in the
owning issue's design discussion.
**Date:** 2026-11-17
**Owner:** `mvm` maintainers
**Tracks:** [#5097](https://github.com/tinylabscom/mvm/issues/5097)
**Refines:** [Host interface and distributed execution](../contracts/host-interface-distributed-execution.md).
**Complements:** [ADR-001](001-microvm-security-posture.md) and
[ADR-057](057-mailbox-semantics-and-threat-model.md).
**Related proposal:** the sections above in this ADR, including the rebuild
outbox (section 4.2 there). That proposal is not accepted or implemented by this
decision.

This document records architectural choices, not implementation progress or
new shipped security claims. GitHub owns remaining work and acceptance.
Existing signed-plan, mailbox and backend contracts remain authoritative;
changes to their wire meanings require separate versioned review.

### Problem and goals

A ship, aircraft and ground vehicle must exchange authorized observations on
a closed mission network, continue bounded work during partitions, and
optionally connect to a control center. The host interface must enforce the
same policy locally in every connectivity condition. Sensitive execution
state should be disposable, while selected observations can survive power
loss under an explicit recovery policy. Small-device resource use and
admission-inclusive launch latency are design constraints, not exemptions
from verification.

### Approaches considered

| Approach | Tradeoff | Decision |
| --- | --- | --- |
| Central authorization for every operation | Immediate central decisions, but disconnected work and predictable local latency are unavailable. | Reject as the mandatory path. |
| Fully replicated authority on every peer | More available issuers, but distributed ownership, capture exposure and consensus costs move onto every device. | Reject as the initial design. |
| Local enforcement under signed, bounded authority | Fast local decisions and offline operation; requires explicit expiry, fencing and reconciliation. | Adopt, with narrowly delegated mission-local renewal. |

Purely volatile storage and universally recoverable storage are also rejected
as global defaults: neither expresses disposable execution together with
selectively retained observations. Retention is a per-data-class decision.

### Decision

#### 1. Deployment and connectivity are independent

Local execution remains usable without enrollment, `mvmd`, an external key
service or required TPM/TEE. Managed mission operation is opt-in.

A closed mission network can be air-gapped from the Internet while its nodes
communicate internally. Connected mode adds an authorized control-center
uplink. Physical isolation has no network delivery until an approved transfer
path exists.

Track peer connectivity separately from authority/uplink connectivity and
name the dependencies of each workload. Losing one peer does not imply losing
all peers or require every workload to stop. Preserve primary lifecycle
states `Pending`, `Active`, `Quarantined`, and `Revoked`; disconnected,
degraded and reconnecting remain conditions.

#### 2. A local controller owns enforcement; networking is replaceable

Use one shared host controller with bounded per-workload state, rather than
a general networking process or thread per VM. Retain narrowly scoped
per-workload custody helpers where the backend requires them; sharing does
not remove key isolation or lifecycle obligations.

Current code does not have this shape: the network endpoint, the mailbox holder
(`mvm-hostd` `mailbox_process.rs`) and the telemetry collector worker are each
per VM.

The non-root networking worker is separate from lifecycle authority and
long-lived key custody. It carries authorized ciphertext; it cannot authorize
launch, mint destination acceptance or widen grants. Platform enforcement
continues through existing backend mechanisms. Workload VMs have no NIC or
SSH path.

This worker belongs to the optional `mvmd` deployment, including on a closed
mission network without an Internet uplink. ADR-057's transport ownership
decision remains intact: `mvm` owns the transport-neutral peer contract;
`mvmd` owns the concrete cross-host transport and its Iroh adapter. Neither
offline operation nor SpiralCore integration adds a cross-host network
implementation to standalone `mvm`.

The logical interface composes existing contracts:

| Surface | Local owner and responsibility |
| --- | --- |
| Execution | Canonical policy/admission and backend lifecycle: verify, establish enforcement, launch, quarantine, stop, replace. |
| Mailbox | Canonical MVM capability, envelope, queue, receipt, replay and delivery rules. |
| Coordination | Optional `mvmd`-backed identity, policy/revocation distribution, route hints, heartbeat observations and reconciliation. |
| Object transfer | Authorized endpoint encoding/reconstruction through SpiralCore, inside mailbox authorization. |

The guest-facing contract is transport-independent, but required enforcement
is always local. The managed profile requires authenticated encrypted control
and workload channels across host-to-host and host-to-guest boundaries;
VM-to-VM values remain inside canonical mailbox encryption. Vsock alone is
not encryption. An unavailable required channel guarantee refuses admission
rather than silently falling back to plaintext.

A network-worker crash cannot disable expiry or local policy. Controller
failure must revoke effect paths and stop workloads through a qualified
backend supervisor/watchdog. If this cannot be enforced, the requested
managed profile refuses admission. Cleanup failure retains resource charges
and reports uncertainty; it does not imply successful stop.

#### 3. Shared trust, distinct identities and bounded delegation

Provision a signed mission configuration containing trusted issuers, eligible
node public identities, policy floors, authorized packages, communication
relationships, finite lease/restart limits and retention rules. Nodes generate
distinct private identity keys; a fleet-wide shared secret is not identity.
Separate identity, transport, mailbox, storage and policy-signing key purposes.

The authority chain is organization authority, bounded mission delegation,
then node/workload leases. Preissued leases permit operation before contacting
an issuer. One explicitly designated mission issuer may renew them without
the external control center. Its delegation binds eligible subjects,
operations, policy constraints, maximum child-lease duration and an absolute
mission expiry. It cannot widen authority, revive a known-revoked identity,
extend its own expiry or delegate further unless explicitly permitted.
Renewals must bind the current subject and authorization generation and be
replay-protected and auditable.

Do not elect a new issuer merely because the old one is unreachable. Issuer
replication/failover needs separately reviewed quorum and fencing semantics.
Admission, policy publication, revocation and exclusive ownership updates
require coordinated authority; route hints and telemetry may converge
eventually. Neither stale replicas nor route caches grant permissions.

A vehicle isolated from every authorized issuer cannot self-renew. Restart,
retry, clock correction and reconnect attempts cannot extend a lease.
Unseen revocations cannot be enforced during isolation: accepted offline
duration bounds that exposure. Mission durations and organization ceilings
must be explicitly chosen from operating requirements; there is no invented
universal lease duration.

#### 4. Time, replay and execution identity have separate roles

Distinguish mission/policy generation, monotonic workload execution epoch,
fresh boot/session identity, message identity/sequence, and clock evidence.
Unrelated nodes do not share one workload-ownership epoch.

Kuramoto-derived replay state is a checkpoint and logical step, not a
security timestamp. Physical synchronization, if added, is a separate
estimate with uncertainty. Neither phase agreement nor logical replay is evidence of
current authorization, global ordering or exclusive ownership.

Within a controller lifetime, use monotonic expiry deadlines derived
conservatively from validated lease time and clock uncertainty. Suspend,
resume and reboot must not reset elapsed lease time. If time validity cannot
be established, refuse lease-dependent operations and reauthorize. A local
ledger supports ordinary crash recovery, not malicious whole-host rollback;
stronger rollback/time claims require qualified hardware or independent
authority evidence.

#### 5. Local restart is distinct from relocation

Local restart on the disconnected vehicle is the first recovery scenario.
Connectivity loss alone does not rebuild a healthy workload. A signed policy
may instead require stop on dependency loss, or explicitly permit replacement
within the still-valid offline lease and finite restart budget.

The local controller fences the old incarnation and all effect holders,
checks termination, advances the epoch, verifies the same signed package
digest, and admits a clean replacement with fresh boot/session keys. Package
verification is not admission or readiness. Ordinary workloads stop at lease
expiry; explicitly authorized isolated computation requires its own finite
authority and cannot retain external effects. The recovery controller remains
available to authenticate and re-admit.

Do not restore suspect VM memory. Only explicitly authorized retained inputs
may feed the replacement. Old-epoch messages, capabilities and uncertain
effects are not silently retargeted or replayed. A controller that cannot
prove old-owner retirement refuses activation of a replacement.

Cross-host relocation is a separate operation: the destination verifies its
own backend/capacity/data availability and cannot become an effectful owner
until source fencing is verified. Timeout alone is insufficient. Lease-based
takeover would require validated clock/expiry assumptions and enforcement at
every relevant effect boundary. Without that evidence, relocation refuses.
A new epoch number cannot remotely stop an unreachable device.

#### 6. Connectivity observations and reconciliation

Heartbeats are small authenticated, encrypted observations with session and
sequence freshness, not evidence that a workload is healthy or dead. Piggyback
when practical. Retry uses exponential backoff with jitter, finite attempts,
attempt deadlines and cancellation. Retry exhaustion reports unreachable or
uncertain; it is not a fleet-wide terminal fact.

| Trigger | Transition owner and required action |
| --- | --- |
| Missed heartbeat | Local connection manager marks the link suspect and schedules bounded retries. |
| Retry exhaustion | Controller applies the signed dependency policy; remaining valid authority is unchanged. |
| Lease expiry or required enforcement loss | Controller closes affected capabilities and stops the workload by default. |
| Authorized local restart | Controller records fencing/retirement and new epoch before replacement authority becomes active. |
| Controller/host restart | Recover verified epoch, policy, replay and deadline evidence, or require external reauthorization. |
| Link returns | Establish a fresh authenticated session; reconcile revocation, policy, epoch, required assurance, queue state and receipts before restoring effects. |
| Cleanup or dispatched-result uncertainty | Preserve the uncertain outcome; do not invent completion or automatically repeat effects. |

Low-rate recovery rounds or link-change events may reconnect after the initial
retry budget, without prolonging a lease. Security reconciliation precedes
bulk data synchronization. Retransmission uses original immutable message
identity while its authority remains valid. Expired/stale-epoch items receive
the canonical refusal or terminal/unknown outcome, not rewritten envelopes.
Cancellation and deadlines do not roll back accepted external effects.

#### 7. Volatile execution and independently retained observations

| Data class | Retention and recovery decision |
| --- | --- |
| VM working state, active plaintext, session keys | Volatile by default; no intentional swap, dump, snapshot or temporary-file persistence. |
| Plaintext codec/reconstruction caches | Volatile by default; included in memory, cleanup and disclosure limits. |
| Observation records | Configurable discard, archive-only recovery, or explicit local recovery. |
| Epoch, replay, policy floor and lease/restart bookkeeping | Minimal protected ledger, or external reauthorization after loss. Never recreate authority from an empty store. |
| Audit evidence | Independently bounded encrypted retention, priority for security events and explicit gaps; no payload/secret logging. |
| Signed packages and trust configuration | Verifiable provisioning artifacts, not disposable runtime state. They do not alone authorize reboot. |

The capture-sensitive profile defaults retained observations to **archive-only
recovery**. Encrypt each retained object under a purpose-scoped data key and
wrap that key to an authorized recovery recipient. The vehicle may encrypt
offline using a preloaded recipient public key, but retains no local
recoverable copy of the corresponding archive decryption key. Drop transient
data keys and plaintext after the required operation. The recovery recipient
can be mission-local; this does not require a cloud service.

Record provenance, event identity, schema, recipient/key version and integrity
bindings under the archive policy. A committed archive receipt requires the
ciphertext and wrapped key to reach the configured durable storage boundary.
Data not yet committed can be lost on power failure. Recovery verifies the
original authenticated record before exposing it; it does not reenact old
workload authority or complete an old Call.

Local-recovery mode explicitly retains recoverable keys through an admitted
provider and therefore has a different capture-risk claim. Discard mode
retains neither the observation nor a durable receipt for its payload.
Unsupported custody or durability requirements refuse rather than downgrade.
Durable archive storage does not make the mailbox durable: mailbox acceptance,
object publication, delivery ACK and application completion remain separate.

A fully volatile host cannot reconstruct monotonic ownership and replay state
after power loss. It must obtain a fresh authorized activation from an issuer
with the required history before managed execution resumes. Observations may
survive as ciphertext even when that execution cannot resume offline.

#### 8. UOR-ADDR and SpiralCore optimize the canonical path

Reuse SpiralCore's shared object core and authorized transport integration
before selecting another QUIC/TLS implementation. Concrete cross-host
integration is owned by `mvmd` behind the existing peer contract; this ADR
does not replace its decided Iroh adapter. Any alternative carrier requires
review in that owner. Do not introduce a new mailbox broker, guest network
path, custom cryptography or policy authority. Encoding happens at an
authorized plaintext endpoint before canonical mailbox encryption; relays
forward sealed envelopes; receivers authenticate, decrypt, reconstruct and
verify before publication.

UOR-ADDR supplies typed canonical identity, not compression or access rights.
Bind realization/canonicalization version and algorithm alongside the label.
When original bytes matter, also bind exact-byte digest and length: equivalent
canonical values can have different original representations. Event identity
is separate from content identity; identical sensor values can be distinct
observations.

Reuse only verified receiver state in the same authorized scope. On cache
loss, reauthenticate and establish available state before choosing a recipe;
use an authorized cold representation or refuse. Never infer possession from
a stale cache advertisement. Keep content labels/inventories protected and
deduplication scoped; cross-domain equality can leak information.

Profiles cap addressing input, parser depth, manifest size, reconstruction
steps, decompressed bytes, CPU, cache memory and in-flight work even when an
upstream library accepts unbounded inputs. Do not compress secrets together
with attacker-controlled input in a shared context. Raw or conventional
compression can win on cost; no codec saving is assumed.

One aggregate host budget accounts for workers, tenant/workload state, queues,
indexes, caches and in-flight bytes. Reserve bounded control/receipt capacity
within that budget; bulk transfers cannot starve expiry, revocation or recovery.
Use backpressure and typed refusals at limits, not unbounded buffering or
silent message loss. Avoid blocking controller progress on socket I/O or
unbounded reconstruction work.

#### 9. Termination, destruction and assurance remain separate

Stop ends execution; quarantine removes ordinary capabilities; revoke
withdraws authority; destroy-data targets named keys/state. Missing heartbeats
alone never authorize destruction. A destruction request requires explicit
scope, issuer, freshness/replay checks and policy authority.

Close new effects/secret release, fence and stop affected workloads, revoke
sessions, destroy the designated keys, attempt memory cleanup, and record
outcomes without claiming success for unknown holders. The host controller
must not exit before required cleanup merely to simulate destruction.

Destroying every recoverable copy of a key can render its retained ciphertext
undecryptable; it cannot undo plaintext exposure or prove physical erasure.
Local destruction does not erase an archive whose recipient retains recovery
keys. Hardware attestation alone does not make the active host blind to
plaintext. ADR-001's trusted-host boundary and backend-specific evidence apply;
an unsupported stronger profile refuses.

#### 10. Node-to-node workload traffic

Nothing in this repository carries a workload flow to another host, and
nothing below should be built before its prerequisites hold. Until then a plan
naming a peer on another host is refused because the destination is not
reachable, not admitted under a weaker rule.

The hop must keep four properties:

| # | Property |
| --- | --- |
| I1 | The remote end is authenticated. A node accepts flows only for workloads it hosts, and refuses a question about another node's workload. |
| I2 | Default-deny survives the hop. Crossing a node boundary is never an implicit admission. |
| I3 | The audit chain records each decision on the node that made it. |
| I4 | No workload NIC appears. The transport is host-to-host and the guest still reaches it only over vsock. |

Both nodes admit, and neither defers to the other: the source node decides
whether this workload may reach that peer, the destination node decides whether
that peer may reach this workload, each through the code path it runs for local
traffic. The destination never trusts the source node's admission; a source
node is a peer, not an authority, and trusting it would let one compromised
node grant reach to every workload on every other.

Authentication is per channel, not per packet: one mutually authenticated,
confidential channel per node pair, with each flow inside it naming the
workload instance on both ends by node, workload, boot and plan digest, so a
restarted workload cannot inherit its predecessor's reach. A node answers
nothing about a workload it does not host, and refuses "no such workload" and
"not mine" with the same bytes so it cannot serve as a membership oracle. A flow
naming another node is refused before its contents are read. Peer channels and
flows per peer are capped; at capacity the new flow is dropped and no live flow
is evicted.

Prerequisites, all open:

- **A cross-node issuer.** A node can verify another node only under a key that
  is not node-scoped, learned from the issuer rather than from the peer. A
  node-peer keypair or shared cluster secret would be a second trust root beside
  the plan-signing root and is rejected (see §3 and §11).
- **Peers named by identity.** A peer is named by workload identity, never by a
  host-local address: local addressing is not unique across nodes, and a
  colliding name would deliver to a local workload with no admission check
  catching it.
- **Peer-scoped policy.** The policy language needs a grant that names a peer
  workload and an ingress declaration scoped to a source. A host-facing ingress
  mapping admits the whole host network and is not a substitute.

Rejected: stretching AF_VSOCK between machines (a CID is per-host and is not an
authorization input); a cluster-wide pre-shared key (one compromised node forges
every identity, and nothing distinguishes the hosting node from a claimant);
forwarding on the source node's admission; and tunnelling node traffic through
the ordinary egress path, which arrives as unsolicited host traffic without the
source identity I1 needs.

Open: the channel's wire format and carrier, the flow-announcement encoding,
and whether a node pair keeps one channel or one per tenant. All depend on the
issuer, and the concrete transport belongs to `mvmd` (§2).

#### 11. Node control surface: the issuer is the fleet's, verification is the node's

An issuer is an authority over a set of nodes: who may issue, what the key is,
how nodes learn it, and when it rotates are fleet decisions owned by `mvmd`. A
single host has no vantage point from which to make them. Verifying a presented
grant, and checking that it names this node and this boot, is the node's and is
not delegated, because a node that trusted a peer's account of its own
authorization would trust the party it defends against.

The node-side verifier this needs keeps three properties: a grant still names
exactly one node, and one naming another is refused before the grant is read
(reaching a peer is a different, peer-scoped object, not a lease with its node
check relaxed); the node holds verifying material only, since a node that can
sign as the issuer is an issuer; and an unknown key identifier fails closed
rather than trying every key the node has been told about.

A node control surface for `mvmd`, if built, identifies its caller by kernel
peer credentials read before the request is parsed, never by a field naming its
own sender, and answers a caller only about machines that caller registered,
refusing "not yours" and "no such machine" identically. A uid is not a tenant:
tenant scoping needs a caller identity from the same missing issuer. It reports
node capabilities by carrying the structure admission enforces rather than a
second description, and has no request variant for fleet work the node does not
serve. Wire types reject unknown fields, frames are capped on the length prefix,
and the registration table is bounded and refuses at capacity rather than
evicting a live entry.

Rejected: an issuer scoped to a node pair (still a second trust root);
authenticating callers by host-key signature alone (every process on the host
holds that key, so it cannot tell two local callers apart; it complements peer
credentials rather than replacing them); and answering "forbidden" for a machine
the caller does not own, which reveals that it exists.

Open: the issuer's key format and distribution, the multi-issuer verifier, the
process that hosts the surface (it is per node, so neither a per-workload
helper nor a per-tenant agent), and who registers machines with it.

### Missing pieces and qualification

Existing host-interface, lease and mailbox primitives are integration inputs,
not evidence that this complete architecture runs. Implementation needs
reviewed delegation/renewal and archive-custody contracts, controller restart
and enforcement-loss handling, cross-host key delivery, canonical queue
reconciliation and explicit resource profiles. Any public schema or signed
wire changes need versioned compatibility review.

Before promotion, run these focused experiments on pinned combined sources:

| Question | Smallest useful witness | Decision rule |
| --- | --- | --- |
| Can local recovery preserve authority bounds? | Three nodes with asymmetric partitions, lease expiry, VM restart, controller crash, suspend and clock rollback. | No widened authority, reset deadline/budget, duplicate effectful owner or stale-epoch acceptance; otherwise refuse that recovery profile. |
| Can observations outlive disposable execution? | Interrupt archive writes and power-cycle the sender; independently recover with the recipient key, including wrong-key and missing-key controls. | Only committed valid records recover; the sender has no retained archive decryption path in archive-only mode. This is not a physical-erasure witness. |
| Does SpiralCore help this deployment? | Matched raw, conventional compression and SpiralCore transfers across actual hosts, with cold/warm caches, receipt loss and cache reset. | Compare total link bytes, endpoint CPU, memory and completion percentiles including preparation and receipts; select only within the admitted resource profile. |
| Is the resident controller bounded? | Idle and saturated workload populations with concurrent transfers, full queues and stalled peers. | Control/expiry remains responsive, total resources stay bounded, and cold <300 ms / warm <50 ms launch budgets include admission. Report safe replacement separately. |

Security witnesses include issuer compromise scope, wrong tenant/key,
expired delegation, policy rollback, replay, revocation reconciliation,
decompression/queue pressure, audit pressure, cleanup failure and immutable
retry identity. Label simulation separately from native/backend evidence.

### Open decisions

Implementation review must set finite mission/lease/restart and resource
limits from operating requirements, choose supported archive algorithms and
recipient rotation/recovery custody, qualify per-backend memory/watchdog
controls, and define the combined SpiralCore/UOR dependency pins. No new
library dependency or installed wire format is selected by this ADR.
Mission-issuer replication, physical clock synchronization and cross-host
relocation qualification remain separate decisions; the default does not
depend on them.

### External reference baseline

These references inform the design, not MVM security or performance claims:

- [Kuramoto model](https://en.wikipedia.org/wiki/Kuramoto_model): coupled
  oscillator synchronization, not a secure timestamp or ownership protocol.
- [UOR-ADDR conformance](https://github.com/uor-Foundation/uor-addr/blob/69f6b3afa6a103b55d1ff1a46e7ed790d5fd4572/CONFORMANCE.md):
  typed canonical content identity; MVM must impose its own resource bounds.
- [SpiralCore architecture](https://github.com/R4-Laboratories/SpiralCore/blob/6b0edd8c9106c0f9380748de9ad7e3cf7ab199ae/README.md):
  endpoint optimization, canonical mailbox boundary and separately qualified
  transport paths.
- [SpiralCore MVM adapter](https://github.com/R4-Laboratories/SpiralCore/blob/6b0edd8c9106c0f9380748de9ad7e3cf7ab199ae/crates/spiralcore-mvm-adapter/README.md):
  bounded admission, receipt and object-publication distinctions. Upstream
  component reports are not independently reproduced here and do not qualify
  this three-node architecture or every MVM backend.

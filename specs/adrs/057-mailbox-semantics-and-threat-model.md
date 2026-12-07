# ADR-057 — Mailboxes are capability-bound, pass-by-value, and host-blind by tier

Backing: preview
Validation: none — this ADR fixes the contract and threat model; implementation
and claim witnesses belong to the dependent mailbox issues.

**Status:** Accepted
**Date:** 2026-10-24
**Owner:** `mvm` maintainers
**Tracks:** [#4622](https://github.com/tinylabscom/mvm/issues/4622) and
[#4627](https://github.com/tinylabscom/mvm/issues/4627)
**Implemented by:** #4622 (checklist), #4628, #4631, #4632, and #4633
**Supersedes:** decision record 046 (the secure message fabric) for mailbox identity, envelope ownership, delivery,
durability, storage, host-blindness, and the `mvmd` boundary. Decision record 046 was a
proposal, retired on 2026-12-01 with its non-mailbox lanes unimplemented: see specs/README.md §"Retired proposals".
**Reconciles:** ADR-062 §0. The workload actor model remains, but its inbox uses
the contract and identities defined here.
**Complements:** ADR-001, ADR-014, ADR-020, ADR-023, ADR-023 §"Decision record 003", and
ADR-057 §"Decision record 056".

Acceptance of this architecture is not an implementation or security-claim
promotion. Until its dependent witnesses pass, no release may advertise a
mailbox service, durable delivery, or host-blind mailbox confidentiality.

**Folded in 2026-12-02** (#4839): decision record 056, "Owner-mediated
application access", as the section 'Decision record 056' below. Its own status
is unchanged: the owner accepted the direction (option D, a typed,
host-mediated message channel) on 2026-10-20; the channel is not implemented,
and the record adds no claim and promotes none. This ADR numbers its decision
sections (1 to 15, D1 to D7); decision record 056 does not, and letters its
alternatives A to E.

## Context

MVM needs one small communication substrate for workloads, hosts, and users.
The first concrete use is a running workload asking an authorized user a
question and receiving a correlated response. The same substrate must later
support workload-to-workload and host-to-host delivery without turning a guest
NIC, stdin, telemetry, FlowMux, or a fleet coordinator into a second protocol.

Earlier proposed ADRs established useful constraints but assigned mailbox
authority too broadly:

- Decision record 046 combined mailboxes with streams, telemetry, input, system events,
  SQLite shards, and `mvmd` committed-command groups.
- The original workload actor model (now ADR-062 §0) selected decision record
  046's fabric vocabulary (a proposed `mvm_contract` module that was never
  written) and one `ExclusiveInbox` per workload.
- Prototype mailbox DTOs and crypto live in `mvmd`, even though standalone
  `mvm` must work without `mvmd`.

The mailbox program now has a narrower boundary. It carries immutable values,
has its own typed service, and is usable locally without fleet consensus. MVM
owns the canonical protocol and enforcement. `mvmd`, Iroh, relays, and future
overlays are replaceable orchestration or byte-transport components.

## Decision drivers

1. Sending transfers an immutable value, never a reference into sender-owned
   memory or storage.
2. Authority is explicit and denied by default. An address is not a
   capability.
3. Ordinary hosts, coordinators, and relays route bounded ciphertext and
   cannot mint sender or destination claims.
4. Delivery, retry, ordering, failure observation, storage, and selective
   receive have finite work and finite state.
5. Standalone `mvm` implements the same canonical protocol that optional fleet
   orchestration consumes.
6. The protocol does not promise global order, perfect failure detection, or
   general exactly-once execution.

## Decision

### 1. Repository and crate ownership

The sole canonical wire vocabulary lives under
`mvm_contract::protocol::mailbox`. The module remains `no_std + alloc`
compatible and contains only bounded, transport-neutral values:

```text
MailboxProtocolVersion       MailboxId
AuthorizationDomainId        MailboxAddress
MailboxPrincipal             BootId
ExecutionEpoch               MessageId
CorrelationId                CausationId
OrderingScope                SequenceNumber
MailboxMessageKind           ContentType
CapabilityReference          EncryptionContext
MailboxEnvelope              DestinationReceipt
DeliveryOutcome              MailboxBounds
```

The contract module defines canonical encoding, field bounds, algorithm and
schema identifiers, and signed-byte domains. It does not generate keys,
encrypt, decrypt, access a clock, store records, open sockets, choose routes,
or interpret coordinator placement.

Runtime ownership is divided without adding a crate merely for the design:

| Responsibility | Owner |
| --- | --- |
| Canonical DTOs, versions, bounds, and signed-byte layout | `mvm-contract::protocol::mailbox` |
| Signature, encryption, capability, replay, expiry, and receipt verification | `mvm-core::mailbox` |
| Bounded journal, deduplication, retention, dead-letter, and snapshot primitives | `mvm-core::mailbox` |
| Dedicated framed service and host-service client primitives | `mvm-host-services::mailbox` |
| Guest boot binding and workload-facing endpoint | `mvm-agentd::mailbox` |
| Activation epochs, local queue ownership, teardown, and durable-store orchestration | `mvm-runtime::mailbox` |
| Host API for send, receive, call, cast, reply, and monitor | `mvm-client` |
| Workload-language APIs using the same contract | `mvm-sdk` |
| Fleet enrollment, placement, route hints, and organization policy wrappers | `mvmd` |

No MVM crate imports `mvmd-types`. Canonical values contain no organization,
fleet, node, instance, placement-generation, or coordinator-RBAC identity.
Those are optional `mvmd` wrapper fields outside the signed MVM envelope.

### 2. Identity is split by purpose

Identity substitution is a protocol error. The following concepts are
distinct newtypes and have no implicit conversions:

| Identity | Lifetime and purpose |
| --- | --- |
| `MailboxPrincipal` | Stable signing identity for a workload, user, or admitted service. |
| `MailboxId` | Stable identity of one mailbox within one authorization domain. |
| `MailboxAddress` | Authorization domain, mailbox ID, and recipient principal; contains no route or host. |
| `BootId` | Fresh for every guest boot; binds one set of boot-scoped session keys. |
| `ExecutionEpoch` | Monotonic activation generation for a durable mailbox owner; increments before restart, restore, or movement becomes active. |
| transport identity | Rotatable endpoint identity certified to a principal and epoch for a bounded validity window. |
| route token | Opaque, rotatable lookup value exposed to routers; it is not a mailbox ID or authority. |

Workload root/control and user/control mailboxes are durable by default and
retain their `MailboxId` across an ordinary restart or host movement. A newly
active owner has a new `BootId` and a strictly greater `ExecutionEpoch`.
Messages and capabilities bound to an older epoch are refused after the new
epoch is active.

Transient child mailboxes are ephemeral by default. Restart destroys their
identity and creates a new mailbox unless the signed workload plan explicitly
declares a durable mailbox and grants the caller authority to retain it.

### 3. Envelope and visible routing metadata

The signed inner envelope contains at least:

```text
protocol and algorithm versions
tenant-scoped authorization domain
sender and recipient principals
mailbox ID
sender BootId and ExecutionEpoch
message ID, correlation ID, and causation ID
message kind and reply address
ordering scope and sequence number
issued-at, absolute expiry, and replay nonce
content type and plaintext-length class
capability reference and policy epoch
encryption context
ciphertext commitment
sender signature
```

The payload is immutable bytes. Encoding copies the payload into the encrypted
envelope; later sender mutation cannot affect accepted bytes.

The outer routing frame reveals only what a hop needs:

```text
outer protocol major version
authorization-domain route label
opaque destination route token
delivery ID
ciphertext length and padding class
expiry and hop limit
transport-binding identifier
```

Sender, recipient, mailbox ID, content type, correlation, causation, sequence,
capability, signature, and payload remain inside the ciphertext. Audit records
may contain stable content commitments and typed outcomes, never payload,
plaintext hashes, private keys, or payload-derived errors.

### 4. Capability verification is the authority gate

Knowing a mailbox address or route token grants no operation. A capability is
signed by the authorization-domain authority and binds:

```text
issuer and subject principal
tenant and authorization domain
allowed mailbox or mailbox namespace
send, receive, reply, monitor, or administer operation
allowed message kinds and content types
maximum payload, rate, outstanding calls, and queue contribution
minimum and maximum execution epoch where applicable
policy epoch, not-before, expiry, and revocation identity
delegation depth and attenuation constraints
```

Runtime verification checks the signature, issuer, subject, operation, tenant,
domain, mailbox, principal, epoch, bounds, time window, policy epoch, and
revocation state before payload disclosure or queue allocation. A sender field
inside the envelope never authorizes itself. Delegation may only remove
authority or tighten bounds.

Guest Receive and ACK use a separate, signed Receive capability and a distinct
per-boot guest-held mailbox ACK signing key, not the FlowMux egress identity or
the host's mailbox sealing key. The destination authority enrolls its public
key against the signed plan ID/nonce, recipient, current authenticated guest
boot and reader session, execution/policy epoch, capability ID, and validity
window. The guest must demonstrate possession over a fresh challenge before delivery;
the destination signs a lease binding that session, delivery, ciphertext
commitment, and deadline. ACKs are signed by the enrolled guest key over the
exact lease and are replay-checked and journaled before a terminal disposition.
A transport connection, inherited warm-parent key, or structurally valid
enrollment without signature and current-boot verification authorizes nothing.

### 5. `call`, `cast`, reply, cancellation, and admission

Version 1 has three application message kinds:

- `call` requests exactly one correlated application reply and waits until a
  monotonic local deadline derived from the signed absolute expiry;
- `cast` requests no application reply and returns after local validation and
  the declared admission level;
- `reply` names the original correlation ID and the exact reply capability.

<!-- absent:begin -->

Version 1 has no lossy `best_effort_cast`. Adding one requires a distinct kind,
API name, receipt, and bounds; it may never be an overload behavior for
ordinary `cast`.

<!-- absent:end -->

Timeout and cancellation are observations, not rollback:

- call timeout does not assert that the remote handler did not execute;
- cancellation is a best-effort correlated message and cannot revoke a result
  or external effect already accepted;
- a late reply is recorded with a terminal `late` disposition and cannot
  satisfy a later call, even if an application reuses a correlation value;
- correlation IDs are unique within the caller principal and execution epoch.

A full, unauthorized, expired, oversized, rate-limited, or shutting-down local
mailbox refuses synchronously before acceptance. A remote destination returns
a destination-signed typed receipt. Successful transport connection is not
mailbox authority.

### 6. Acceptance, delivery, ordering, and deduplication

Delivery is at least once. `MessageId` is stable across retries, and the
receiver retains bounded deduplication state through the message expiry plus
the declared retention window. A duplicate receives a signed `duplicate`
receipt referring to the original terminal disposition.

Receipts distinguish:

```text
accepted_ephemeral
accepted_local_durable
accepted_durable
duplicate
expired
refused
full
unavailable
late
dead_lettered
```

Only the destination mailbox authority may sign destination acceptance. A
relay, source host, transport, or `mvmd` route service cannot manufacture it.

Ordering is FIFO within one sender principal, destination mailbox, execution
epoch, and ordering scope. Gaps block only that scope until the missing
sequence arrives, expires, or receives a terminal disposition. There is no
order across senders, mailboxes, or epochs and no global total order.

`DeliveryOutcome::AcceptedLocalDurable` is a distinct version-two destination
receipt: the encrypted envelope, deduplication identity, and required delivery
state are fsynced outside the source VM's lifetime before signing. Its locally
fsynced chain head permits ordinary process-crash recovery but does not detect
a whole host rollback or survive destruction of all host storage. It is
available to standalone MVM without a fleet service or hardware dependency. The
existing version-one `DeliveryOutcome::AcceptedDurable` remains reserved for
independently witnessed rollback protection; an old receipt must never be
relabeled as local durability, and version-one readers reject the new outcome.
Neither receipt implies that an application processed or ACKed the message.

An exact same-ID, same-ciphertext retry of locally accepted history returns the
original signed version-two local receipt, including its original observation
time, after current authority and committed-state checks. Re-signing that body
must reproduce the original bytes; an unprovable acceptance is unknown, not a
new version-one `duplicate` that loses the acceptance tier. Different bytes
under the same ID conflict. Version-one `duplicate` behavior is unchanged.

The guest's local-durable outbox request is sender-owned pending work, not an
acceptance receipt. Its host retains the canonical sealed bytes and records a
bounded dispatch attempt before destination I/O. The guest removes the
pending request only after checking a version-two destination signature bound
to its boot-pinned mailbox authority, execution epoch, and message ID. An
older unit success cannot satisfy this path; wrong-key, stale-epoch, or
unverifiable replies keep the operation pending or yield a typed terminal
refusal. An already-dispatched envelope is not rewritten for a replacement
epoch, and this rule does not authorize transfer of an accepted message.

`DeliveryOutcome::AcceptedEphemeral` means the message is owned by the named
live mailbox epoch. If that epoch terminates, the signed epoch-terminal
observation closes the volatile queue; senders that need recovery use stable
IDs and retry into a newly authorized epoch. A partitioned observer may remain
uncertain until reconciliation; the protocol does not invent a terminal fact it
cannot observe.

### 7. Durability, retry, poison messages, and dead letters

Durable mailboxes use an encrypted append-only journal and independently
recoverable delivery state. Accepted history is not rewritten. A record binds
the tenant, mailbox, message ID, execution epoch, ciphertext commitment,
previous-record commitment, receipt state, and key version.

Retry work is bounded by the capability and mailbox policy. The initial
default is eight delivery attempts, with monotonic backoff timers and explicit
cancellation. A handler NACK identifies a typed retryable or terminal reason;
it never includes payload-derived text. Exhausted, malformed-after-decryption,
unsupported-content, and policy-terminal messages move to an encrypted
dead-letter journal in the same recipient authorization domain and receive a
terminal receipt.

Retention bounds journal bytes, message count, deduplication entries, attempts,
dead letters, and tombstones per mailbox and tenant. Disk full, rollback,
corruption, wrong key, and quota exhaustion fail closed. Crash recovery is an
idempotent reconciliation of durable state, not a sleep-polled foreground
path.

For the standalone local tier, a signed plan must declare a finite retention
window before admission; an absent policy does not imply an infinite default.
The versioned optional `MailboxGrant.retention` preserves old signed-plan
bytes when absent; a present duration is an explicit request bounded by host
policy, and expiry-plus-retention arithmetic fails closed on overflow.
The workload configures the requested window before the plan is signed; the
host operator independently configures a maximum. Neither has a permissive
default: without both, local-durable admission refuses, and a request above
the host maximum refuses rather than being silently clamped. Changing the
maximum affects new acceptance, not the recovery or retention deadline of
messages already accepted under a verified signed plan and custody binding.
Compaction first durably publishes an encrypted, destination-authenticated
snapshot of still-live delivery state and dedup tombstones through each
message's expiry plus that window, then advances the local chain head, and
only then prunes superseded records. Recovery verifies the appropriate old
prefix or committed snapshot after interruption; it never guesses a new
genesis from a gap. If the snapshot or retained tombstones cannot fit the
finite quota, new acceptance refuses rather than discarding replay evidence.
This host-local sequence does not detect rollback of the entire host.

The checkpoint is an immutable journal generation, not a second acceptance
authority. It binds the previous committed tip, the next monotonic cursor,
the history-key version, the exact signed retention window, and a content
commitment over the retained ciphertext, receipt bodies, leases, signed guest
ACKs, terminal dispositions, and dedup state. The destination signs this
commitment before encrypting and fsyncing the checkpoint. The local anchor
then advances to the checkpoint tip before any earlier record is removed.
Only terminal messages strictly past expiry plus their signed retention
window, and challenges owned by those messages, may leave that snapshot;
pending messages and their replay evidence remain until terminal settlement.
Recovery of a pre-anchor interruption requires the complete old prefix;
recovery of a post-anchor interruption requires the checkpoint and its
matching tip even when old files are still present or partly pruned. A
missing, divergent, oversized, or unverifiable checkpoint refuses rather
than falling back to a shorter history. Snapshotting cannot turn a leased
message into an unsigned host ACK or reset the original signed acceptance
time. The same bounded writer lock excludes concurrent admission, lease,
ACK, and compaction while this transition is in flight.

### 8. Selective receive is bounded and fair

Selective receive may match only authenticated inner-header fields declared by
the receiver API: message kind, sender principal, content type, correlation,
and ordering scope. The host-blind router does not evaluate these selectors.

The receiver maintains bounded indexes and a policy-capped candidate window.
One receive operation examines at most 256 candidates and returns a typed
scan_bound_reached result rather than scanning the whole mailbox. Aging gives
older eligible messages priority within a selector, and each selector has a
bounded consecutive-match budget so a hot pattern cannot starve other ready
messages. Unsupported selectors are refused; arbitrary predicates and payload
search are not protocol features.

### 9. Links, monitors, supervision, and failure observations

Monitoring is a capability-bound operation. A monitor lease binds observer,
target principal, mailbox, target execution epoch, policy epoch, expiry, and a
fresh monitor ID. An unauthorized observer learns neither existence nor
failure state.

Failure events are signed observations with a source and evidence class:

```text
terminal_exit
epoch_replaced
lease_expired
destination_refused
transport_unreachable
observation_uncertain
```

Only the first three are terminal for the named epoch. A timeout, partition,
or transport failure produces observation_uncertain, never a fabricated
death claim. Delayed events for an older epoch cannot affect a current owner.

A link is two accepted monitor leases plus a declared propagation policy; it
is not an implicit bidirectional capability. A supervisor acts only on a
verified event for the expected epoch and follows a signed, bounded restart
policy with maximum attempts, backoff, and escalation destination. A DOWN-style
event may trigger a compensating message or restart, but it never grants new
authority and is not a perfect distributed failure detector.

### 10. Restart, partition, reconnect, and movement

During a partition, each side preserves accepted durable state and bounded
retry state. Reconnect reauthenticates the transport binding, exchanges
high-water marks, retransmits stable message IDs, and deduplicates at the
destination. Expired messages receive a terminal receipt instead of delivery.

Movement uses a monotonically increasing `ExecutionEpoch`. Source fencing is
durable before destination activation. Mailbox, credential, egress, and effect
brokers refuse a stale epoch. A duplicate or interrupted handoff reconciles by
stable mailbox identity and epoch; no route hint can activate two owners.

These movement rules define the contract consumed by #4631. They do not claim
that migration is implemented.

### 11. Plaintext and host-blindness are tiered claims

| Assurance tier | Where plaintext and keys may exist | Defensible claim |
| --- | --- | --- |
| Development / trusted host | Sender and recipient processes; the host or debugger may inspect guest memory. | Authenticated encrypted protocol, not host-blindness. |
| Isolated production on ordinary virtualization | Sender and recipient guests; transport and stores hold ciphertext, but the hypervisor owner can inspect guest memory. | Relay- and service-process-blind payloads, not malicious-host confidentiality. |
| Host-blind sealed execution | Only measured sender/recipient confidential guests after attestation-bound key release; ordinary host and `mvmd` processes never receive decryption material. | Host-blind payload confidentiality after hardware, attestation, rollback, and key-release witnesses pass. |

The trusted-host local-durable receipt is an acceptance class, not an assurance
tier upgrade: the same host remains trusted for key custody and rollback. A
missing or rotated history/payload key must refuse recovery rather than mint a
replacement. Standalone MVM may keep versioned, purpose-separated keys in its
existing protected host key directory; an independently operated checkpoint
and optional confidential hardware remain upgrades, never implicit dependencies
of a local mailbox launch.

Encryption at rest, TLS, a microVM boundary, Keychain, TPM storage, or an
honest host does not by itself establish host-blind execution. A platform
without confidential-computing memory protection must refuse a requested
host-blind mailbox profile rather than silently relabel the ordinary tier.

#### Local key custody at fleet density (#4622)

One resident scheduler per host routes, queues, journals, and schedules wakes
for **sealed messages only**. It holds no mailbox key and cannot open or forge
a mailbox message. Seal/open and mailbox authorization belong to a VM-scoped
key holder, not the scheduler or the network endpoint. A host-wide key holder
would hold every mailbox key on a single-tenant host; putting those keys in a
daemon that parses guest input makes one parser compromise an all-mailboxes
compromise. A per-tenant key-holding daemon is therefore not the chosen
density tradeoff.

An existing per-VM supervisor is a candidate holder on HVF and libkrun,
subject to a witness for its guest-input boundary, key lifecycle, and
fail-closed admission. Firecracker has no separate per-VM supervisor today:
its VMM is not a substitute key holder, so it needs a VM-scoped helper or a
separately reviewed supervisor. Holders should wake on owned socket/process
events and may exit after an idle deadline; crash recovery reconciles the
durable journal and VM ownership without making a periodic idle poll the
delivery path. Acceptance requires measurement of recovery, first-message
latency, warm claims, and idle wakeups at fleet scale.

This is a **design decision, not a shipped guarantee**. Compromise of a
key holder exposes its own VM's mailbox. The scheduler sees message metadata
(including routing, size, timing, and queue activity) even though it cannot
read or forge payloads. A compromised host remains outside this isolation
claim; the host-blind tier above still needs its own hardware witnesses.

### 12. Dedicated service and resource isolation

Mailboxes receive a separately registered `GuestService` and dedicated vsock
port. They do not share machine-control, telemetry, broker, network-flow, or
workload-exit framing, queues, credits, listeners, or worker budgets.

Admission bounds exist per payload, sender, mailbox, tenant, and host for
queued bytes, queue depth, outstanding calls, selectors, delivery attempts,
connections, streams, timers, and journal work. Saturation returns a typed
mailbox result and cannot borrow another service's reserved capacity. The
implementation uses the smallest event primitive matching existing ownership;
this decision adds no repository-wide async runtime.

### 13. Overlay, transport, and orchestration remain replaceable

Mailbox protocol code depends on two MVM-owned interfaces:

```text
PeerOverlay: stable principal or mailbox -> authorized route candidates
PeerTransport: authenticated bounded byte channel -> path outcome
```

Overlay resolution conveys no send authority. Transport authentication conveys
no mailbox authority. The encoded canonical envelope crosses the byte
transport unchanged.

`mvm` defines the mailbox contract, authorization gates, and transport-neutral
interfaces; it does not implement a cross-host network. `mvmd` owns concrete
cross-host transport and orchestration, including the planned Iroh adapter
behind `PeerTransport`. Direct and customer-configured relay paths are the
default; public relay use requires explicit configuration and cannot be a
silent fallback. HeatNet/UOR and a future virtual NIC are evaluated separately
and cannot smuggle packet forwarding into mailbox authority.

`mvmd` may enroll principals, place workloads, distribute signed route hints,
and store or forward opaque ciphertext. It cannot define a second envelope,
signature domain, receipt, ACK format, or payload schema; decrypt payloads in
an ordinary coordinator; or become required for local delivery.

The MVM interfaces reuse operational lessons from the earlier `mvmd`
`AgentTransport` work without importing an `mvmd` crate or runtime dependency.
`mvmd` implements cross-host adapters for the interfaces and may adapt its
coordinator metadata into authorized route hints; it cannot edit, decrypt, or
re-sign the canonical envelope. Local mailbox delivery remains usable without
`mvmd`.

### 14. Prototype `mvmd` type migration

The existing prototype types are migration inputs, not protocol authority:

| Existing prototype | Canonical disposition |
| --- | --- |
| `mvmd_types::MailboxAddress` | Adapter to canonical `MailboxAddress`; fleet placement remains in an outer `mvmd` wrapper. |
| `MailboxAssignment` | `mvmd` placement wrapper only; no canonical equivalent and no signed-envelope authority. |
| `EncryptedMailboxEnvelope` | Decode through an explicitly versioned compatibility adapter, then re-encode as canonical `MailboxEnvelope`; never reinterpret bytes in place. |
| `DeliveryLease` | MVM runtime delivery state bound to message, mailbox, epoch, and delivery token. |
| `LeasedMessage` | Runtime API projection, not a wire-contract type. |
| `AckDelivery` / `NackDelivery` | Map to canonical destination outcomes after destination verification; coordinator acknowledgements are not destination receipts. |

The `mvmd.mailbox.v1` signature domain is never accepted as the MVM canonical
domain. `mvmd` may carry a bounded compatibility adapter for one declared
release window if inventory finds persisted rows or supported API clients.
The adapter is isolated from canonical verification, rejects unknown fields,
has fixture tests, and emits an explicit legacy-version result.

Declaring the prototype format disposable requires all of this evidence:

1. a production and staging inventory reports zero persisted V1 mailbox rows;
2. supported-client telemetry or a client registry reports zero V1 producers;
3. backup restore plus migration rehearsal finds no retained record needing V1;
4. release notes announce rejection before the decoder is removed;
5. the owner records the evidence on tinylabscom/mvmd#254.

Without that evidence, the bounded adapter is mandatory. Silent reinterpretation
and unbounded dual-format support are both rejected.

### 15. Performance contract

For bounded messages, online endpoints, a warm direct connection, and the
declared same-region topology, send-to-destination-acceptance p95 is below
300 ms. The hot path requires no global consensus, synchronous all-peer
replication, or fresh DHT lookup.

Ephemeral acceptance, durable acceptance, call response, local delivery,
same-host delivery, direct same-region delivery, customer relay, public relay,
offline delivery, and partition recovery are measured and reported separately.
Security never downgrades to satisfy latency.

## Proposed amendment: Call, Cast and Reply service decisions

**Status:** D2 to D5 and D7 are accepted, and D1 and D6 as noted under each
(2026-12-04). Nothing else here is accepted, wire-visible, or
implementable as a decision until a maintainer accepts it here, one item at a
time. It adds no claim to ADR-001 and promotes nothing. Sections 1-15 above
stay authoritative where they speak; D7 only restates them.

**Tracks:** [#4622](https://github.com/tinylabscom/mvm/issues/4622); also bears on
[#5255](https://github.com/tinylabscom/mvm/issues/5255) and
[#4633](https://github.com/tinylabscom/mvm/issues/4633).

Section 5 fixes what Call, Cast and Reply mean. It does not say how they are
carried, who admits them, what a caller sees when they are refused, or what
happens to an unanswered Call when the callee's epoch ends. The questions below
are the open ones. Each gives the options, a recommendation, and what the
choice blocks. D7 is the exception: it is recorded as decided.

### D1. Envelope: build on V1 now, or wait for V3

**Accepted 2026-12-04: option 3, with one exception.** Supervision messages
between the host and a controller (failure reports and orders) use the current
envelope until V3 exists: the host writes one and reads the other. Application
send paths wait for V3.

Question: does the Call/Cast/Reply service ship on the current V1 envelope, or
wait for the V3 profile that adds endpoint encryption?

Constraints already stated by the maintainer in the V3 design session:

- No approval was given to use the legacy plaintext or host-sealing path for V3.
- V3 retry equality is authenticated-body identity, not signature-byte
  identity. A retry compares the authenticated body; the original proof bytes
  are retained and not regenerated.
- Receive or Reply authority never implies general reverse Send authority.

Options:

1. Build the whole service on V1 now, including the guest send path.
2. Wait for V3 before writing anything.
3. Define conversation semantics (correlation, deadlines, late-reply handling,
   refusals, admission) independent of the envelope, and hold the guest send
   path until V3's field table exists.

Recommendation: option 3. The semantics do not depend on how a body is sealed,
and writing them once avoids a second rewrite. Do not extend the V1
host-sealing send path: it puts sealing in the host, which is what V3 is meant
to avoid, and any retry-equality rule built on it would have to be unpicked.
The guest send-path slice waits for the V3 field table.

Blocks: the kind-and-correlation send path and the guest-to-host slice wait on
this. The conversation core and the quota ledger do not.

### D2. Guest wire: sibling request or extended outbox frame

**Accepted 2026-12-04: the recommendation below.**

Question: how does a guest ask for a Call, Cast or Reply?

Options:

1. Extend the existing outbox frame with kind and correlation fields.
2. Add a sibling, separately versioned request next to the outbox frame.

Recommendation: option 2, defined independent of the envelope. The outbox
frame is the sender-owned pending-work record of section 6; giving it a second
meaning (conversation state) couples its retry rules to deadlines and replies.
A sibling request can be versioned and refused on its own, and an older guest
that knows only the outbox frame fails closed instead of misreading new fields.

Blocks: the guest-to-host and host-to-guest slices.

### D3. Refusal names and the advisory rule

**Accepted 2026-12-04: the four names and the advisory rule.**

Question: what refusals does a caller see, and what may it conclude from a
timeout?

Proposed names and meanings. These are proposals only; none is wire-visible
until accepted.

| Name | Meaning |
| --- | --- |
| RateLimited | A rate or outstanding-call limit was exceeded for this sender. Retrying later may succeed. |
| ShuttingDown | The destination mailbox is closing and takes no new work. |
| Expired | The message's signed expiry had passed when it was presented. |
| Unavailable | The destination is not reachable or not live in an authorized epoch. |

Each is synchronous: the refusal is returned before acceptance. Each is a
refusal and never consumes a dedup identity, so the same message ID may be
retried once the condition clears. This matches section 5 (a full, expired,
rate-limited or shutting-down mailbox refuses before acceptance) and the
existing rule that a refused message does not consume its identity. The
existing full and unauthorized outcomes are not redefined here.

Rule recorded by the maintainer: MVE1 is advisory only. It is not
authoritative termination, not evidence of non-execution, not a budget
release, and not permission to send a fresh message ID. Consequently a
TimedOut or Cancelled outcome means only that the caller stopped waiting. It is
never evidence that the callee did not execute, and never permission to reuse a
message ID or to treat the call's budget as returned. This restates section 5
(a timeout does not assert non-execution) for the two outcome names.

Recommendation: accept the four names and the advisory rule together. Splitting
them risks a caller reading Unavailable or TimedOut as "safe to resend as a new
message".

Blocks: the conversation core's outcome type can carry the advisory rule now as
documentation. The wire names block the send path and both directions' slices.

### D4. Unreplied Calls at epoch end or restart

Question: what happens to a Call that has no Reply when the callee's epoch ends
or the host restarts?

Options:

1. Resolve as Unavailable, always.
2. Carry the Call into the durable journal automatically when the destination
   is durable.
3. Resolve as Unavailable by default; carry into the journal only by explicit
   opt-in in both the conversation and the signed workload plan.

**Accepted 2026-12-04: option 3.** A carried call may run twice and may fail
the next epoch the way it failed the last, so opting in states that the work is
safe to repeat, and section 7's attempt limits apply to it.

It is the preference the maintainer recorded on #5126. Durability alone is not
sufficient reason to transfer: a durable mailbox says the message survives, not
that its sender agreed to have a pending wait outlive the epoch. Requiring both
the conversation and the signed plan keeps the decision in signed authority. A
pending Call is never revived as a wait by transfer (ADR-062 keeps this
separate from recovering a committed outcome). Until it is built, the behavior
is option 1.

Blocks: the epoch-end handling in the conversation core, and the transfer
work in #4622. The default (Unavailable) needs no new storage and can proceed.

### D5. Quotas and admission

**Accepted 2026-12-04: option 3.** The limit values are still open.

Question: where are max_outstanding_calls, max_messages_per_minute and
max_queue_contribution_bytes enforced?

Constraints:

- The scheduler (the mailbox scheduler inside the existing host daemon, no new
  crate, shared within one unprivileged OS user and canonical runtime instance)
  is keyless. Signing and MAC secrets are excluded from it.
- A counter or a mutex is never authority. Acceptance, receive and ACK need an
  authoritative compare-and-commit against the current generation.
- Accounting uses the actual encoded objects and retained evidence. Admission
  must reserve the worst-case completion evidence the message may later need,
  or refuse.

Options:

1. Enforce in the scheduler.
2. Enforce in the per-VM service, which holds the key and sees each message.
3. A ledger interface implemented in the per-VM service, shaped so a scheduler
   can later call it, with no quota state that outlives the authority that
   granted it.

Recommendation: option 3. The scheduler cannot be the authority because it is
keyless and a counter held there is not authority; the per-VM service can commit
and compare against the current generation. Defining the ledger as an
interface keeps fleet-density scheduling (#4622) possible without moving
authority. A quota that survives its grant's epoch would let a stale holder
spend a fresh one's budget, so ledger state is dropped with the authority.

Blocks: the quota ledger slice, and every send path, since admission precedes
acceptance. The limit values themselves are not decided here.

### D6. Audit entries

**Accepted 2026-12-04: the minimum below.** Every accepted Call, Cast and
Reply and every terminal disposition of a Call is a chain-signed entry.
Refusals are recorded too and may be aggregated.

Undecided. This records the questions and the minimum, not an answer.

Open questions:

- Which of Call, Cast, Reply, each refusal, and a late Reply emit an entry?
- Is a refusal an entry per attempt, or aggregated, given that refusals are
  synchronous and unbounded in number?
- Do entries carry the message ID, correlation ID and kind, and never payload
  bytes, as the stream plane's audit entries do?
- Is a late Reply recorded against the original Call or as its own event?

Minimum needed for chain coverage of the kind claim 8 gives plan admission:
every accepted Call, Cast and Reply, and every terminal disposition of a Call
(replied, late, expired, unavailable), is represented by a chain-signed entry,
and a refusal that consumed no identity is either recorded or explicitly
exempted by the accepted rule. This proposes no new numbered claim; any claim
language is a separate maintainer decision.

Blocks: audit wiring in every send path. Not the conversation core.

### D7. Transport ownership (decided)

Recorded as decided by the maintainer on 2026-11-16, consistent with sections
1 and 13. `mvm` has no network and implements no cross-host transport. `mvmd`
owns the Iroh adapter behind the peer transport interface. `mvm` keeps the
transport-neutral contract. Text in #4622 and #4633 saying that `mvm` owns the
adapter is stale and is superseded by this paragraph.

### What each decision unblocks

| Slice (columns accepted 2026-12-04) | D1 | D2 | D3 | D4 | D5 | D6 |
| --- | --- | --- | --- | --- | --- | --- |
| Conversation core (open as a PR) | no | no | outcome docs only | default only | no | no |
| Quota ledger | no | no | names | no | yes | no |
| Kind-and-correlation send path | yes | yes | yes | no | yes | yes |
| Guest to host | yes | yes | yes | yes | yes | yes |
| Host to guest | yes | yes | yes | yes | yes | yes |
| Boundary tests | per slice | per slice | yes | yes | yes | yes |

"Yes" means the slice cannot be built as final until the decision is accepted.
D7 blocks nothing; it is settled.

## Proposed amendment: the V3 envelope (in design)

The buildable design and byte layout are in
[`mailbox-v3.md`](../contracts/mailbox-v3.md), proposed and awaiting approval.

**Status:** Proposed, opened 2026-12-04. Nothing here is implemented or
wire-visible. It builds on endpoint-encrypted values with service-visible
admission metadata (profile A, recorded on #5544) and the suite recorded on
#5255 (HPKE with X25519, HKDF-SHA256 and AES-256-GCM), which still needs its
library review.

### Who can read a message

Decided in design on 2026-12-04. A body is encrypted once under a fresh message
key, and that key is locked separately for each reader named in the signed
header.

- **Live pairs.** The readers are the active VM and its standby. Each makes its
  own key pair at boot, shows possession of it, and is enrolled against its admitted
  plan; a sender refuses an unsigned or missing key. A key is replaced at every
  boot and after a stated age or message count. The signed plan grants the
  standby the ability to read up front; delivery to it still waits for
  promotion (ADR-064 section 5).
- **Replacements.** A VM booted later cannot open older messages. A sender keeps
  an unacknowledged message and adds a lock for the replacement; if the sender
  is gone, the message is reported unavailable. Adding a lock is not permission
  to deliver a message ADR-057 D4 resolves as unavailable.
- **Durable mailboxes.** A mailbox that asks for messages to survive while no
  recipient VM is running also names a key keeper as a reader. The keeper
  releases a message key to the next admitted VM. It can read every message of
  that mailbox, so no mailbox gets one unless its signed plan asks. A mailbox
  without a keeper reports unavailable instead.

This protects bodies from storage, scheduling and relay services. It is not
confidentiality from a compromised host on ordinary hardware, which can read
guest memory and, where it signs enrollment, substitute a key (section 11).

### Key keeper custody

Decided in design on 2026-12-04. The keeper sits behind a narrow interface that
does two things: hold a durable mailbox's private key, and release one message
key to one checked consumer.

- **Default.** A small host process per durable mailbox, started on demand,
  holding only that mailbox's key from MVM's protected key directory. Whoever
  controls the host can obtain the key. It is not the scheduler, the
  destination authority or a host or tenant key daemon (section 11).
- **Hardware, opt-in.** A signed plan may require that the private key never
  appears in host memory: a TPM, a secure element or a separate device. A host
  that cannot meet it refuses; it never falls back to the default. Hardware
  that only protects the stored key and releases it into memory does not meet
  the requirement. A device used during failover must be reachable within the
  recovery bound.
- **Both.** A message key is released only to a VM whose admitted plan, current boot and
  grant were checked and whose epoch the gate of ADR-064 section 5 holds
  current, and every release and refusal is a chain-signed
  entry. While the keeper is unavailable, durable messages wait.

Each reader entry names its own algorithm, because hardware may not support the
default curve.

Decided in design on 2026-12-04: the narrow interface is a trait, and the
first V3 release ships only the host-process keeper behind it. No hardware
keeper ships in that release, so a plan that requires one is refused. The trait,
the plan's keeper choice and the per-reader algorithm field must let a hardware
keeper, including an external device, be added later without changing the
envelope. P-256 is the expected algorithm for such hardware and is not yet
verified against any part.

### Message layout

Approved in design on 2026-12-04. The core and the reader locks are signed
separately.

| Part | Contents | Visible to | Signed by |
| --- | --- | --- | --- |
| Core | Version and algorithms; tenant; sender, its boot and epoch; destination mailbox; message and correlation IDs; kind and return route; ordering sequence; created and expiry times; capability and policy IDs; whether the work is safe to repeat; operation ID; priority class; required readers; fingerprint of the message key; padded size; commitment to the encrypted body | Host services | Sender, once |
| Reader lock | One per reader: reader, key, algorithm, locked message key, and the core it belongs to | Host services; only that reader unlocks | Sender, or the keeper releasing to a later VM |
| Body | Value, content type, causation and trace | Readers | Covered by the core |

- A lock added later never alters or re-signs the core. It cannot change the
  destination, expiry or permissions, and the receiver checks that its signer
  was allowed to add it. A retry is the same message when the authenticated
  core matches.
- The body cipher does not itself bind one ciphertext to one key, so the core
  carries a fingerprint of the message key and every reader checks it. Without
  it a sender could show two readers different values.
- The core names the readers it requires, and a message missing one of their
  locks is refused at acceptance. The destination derives that set from its
  versioned enrollment record, so a sender cannot omit the standby. While a
  pair has no enrolled standby, a send is accepted for the readers there are
  and its receipt says so. Each lock is cryptographically bound to its
  core.
- The core fixes no recipient epoch; delivery checks the current one.
- The operation ID is optional, belongs to the sending mailbox and survives a
  change of sender epoch, so a receiver can drop a promoted sender's repeat. A
  message marked critical has its operation ID saved in the sender's state cell
  before it is sent. Without that order, a sender that fails between sending
  and saving may repeat.
- Lifetime on one host is measured against the host's running clock and epoch
  numbers, not the calendar alone. After a reboot, a message whose age cannot
  be established is refused. See "Message age after a reboot" below.
- Priority is a signed class limited by the capability, with reserved queue
  space, so supervision and alarms do not wait behind bulk traffic.
- Readers per message, header size and body size are bounded.
- Records and audit entries carry IDs, commitments and outcomes, never values or
  keys. Who sends to whom, when and roughly how much stays visible.

### Message age after a reboot

Decided in design on 2026-12-04. A host may establish a stored message's age
after a reboot only with a clock it can show is trustworthy.

- The clock is the host's, never the guest's: authenticated time
  synchronisation, or a battery-backed clock that passes a check. Unknown
  status refuses, and so does a device with neither.
- The host durably saves the latest time it has seen and refuses an earlier
  reading.
- Doubt near a deadline counts as expired. The original deadline is never
  extended.
- Rolling back the host's whole storage can roll back the saved time. A
  malicious host is outside this protection.
- A host does not accept signed time from a pair partner. That would be a
  separate decision.

Open: what counts as authenticated synchronisation or a passing clock check on
each supported host, and the size of the doubt margin.

### Handing a call to a promoted standby

Decided in design on 2026-12-04. This applies to a call that D4 allows to be
carried, and for such a call it replaces section 7's attempt limit once a copy
has failed while holding it.

- The first time a copy fails while holding the call unsettled, the call may be
  handed once to the promoted standby, for one attempt.
- The handover is recorded durably before delivery, so a restart cannot grant it
  again.
- If that copy also fails while holding the call, the call is closed with a
  signed record that delivery was given up, and the sender is told. It never
  reaches a third copy. The record is not evidence that the work did not happen.
- A message that no failed copy had received does not use this allowance.
- Proposed with the design: a cast marked safe to repeat follows the same rule.
- Cost: a good call can be lost to two unrelated failures.

Delivery to a standby stays conditional on tests passing for audited
publication, retention and epoch-bound recovery (#4622).

### Permission to receive

Decided in design on 2026-12-04.

- The acceptance record is signed once and never changed.
- Acceptance entitles no VM to receive. Each delivery needs a fresh,
  short-lived permit from the destination mailbox authority, bound to the
  message, the receiving VM's current boot and epoch, and its key.
- Before signing one, the authority checks that the receiver is the current
  copy, the sender's and receiver's permissions are valid, the message has not
  expired and any handover allowance is not used up.
- A takeover ends the old copy's permits, and a late acknowledgement under one
  is refused.
- Holding a key that opens a message is never permission to receive it.
- While the authority is unavailable nothing is delivered, and waiting messages
  can expire.
- A permission revoked or expired while a message waits stops its delivery, and
  the sender is told. Permissions must outlast the messages sent under them.

### Encoding and portability

Decided in design on 2026-12-04.

- V3 records use their own fixed binary layout: a set field order, each
  variable field prefixed by its length, at most two lists in a record, never
  nested, and a bound on everything. Each message has exactly one valid byte form,
  and a decoder accepts nothing else. Signatures are checked over the bytes as
  received. The layout covers only these records and does not become a general
  serializer.
- Version and algorithm identifiers are present from the first version, and an
  unknown one is refused.
- A specification that stands on its own gives the byte table, the identifiers,
  the signing transcripts and the test vectors.
- The reference format code lives in `mvm_contract::protocol::mailbox`.
- Sealing and opening code builds without host dependencies, behind a small
  interface, so that guests, owner devices and possible outside users can use
  it. This narrows section 1's placement of encryption in `mvm-core` for V3;
  the crate is not yet chosen. The library review checks that the chosen
  post-quantum library builds without an operating system and for WebAssembly.
- Publishing a separate package, bindings for other languages, a stability
  promise to outside users and third-party extension fields are deferred. None
  of them requires a change to the bytes.

### Destination authority keys

Decided in design on 2026-12-04.

- Guests pin a long-term authority key at boot. A signer separate from the
  authority process holds it.
- It signs replaceable working keys, each with a rising generation number. A
  guest that has seen a newer generation refuses older ones. Rotating a working
  key needs no guest reboot.
- Restarting the authority is measured as part of the recovery bound, and a
  restart never reissues or forgets a handover.
- Limit: whoever controls the whole host can reach both keys. This contains a
  leaked working key or a compromised authority process only.

Open: which signer holds the long-term key, how that key itself is replaced, and
how working-key lifetime is bounded.

### Replacements, packs and software versions

Decided in design on 2026-12-04.

- A replacement states which message format and algorithms it supports, and is
  refused if they do not include what the signed plan requires.
- Only builds that pass the shared test vectors ship, and takeover tests pair an
  old build with a new one.
- V3 must work for every kind of pack `mvm-packs` publishes. A workload whose
  guest software cannot meet its plan's format is refused, never downgraded.

A pack built before V3 is refused when its plan asks for V3, until it is
rebuilt and republished. Nothing adds mailbox software to a pinned artifact at
launch. Such packs keep working without V3.

Open: for each launch source (OCI image, template, bundle, registry pack and
the other pack kinds), where the guest mailbox service comes from.

### Free text in sandbox mode

Accepted by the maintainer on 2026-12-04 for sandbox mode only, under the five
conditions recorded in the owner-mediated application-access contract. Sealed
production is unchanged.

### Limits and reserved capacity

Decided in design on 2026-12-04. The host operator sets both the ceiling on a
grant's three limits (messages per minute, outstanding calls, queue bytes) and
the journal and audit capacity reserved for supervision and critical messages.
There is no built-in value for either. With one missing, V3 refuses to start the
mailbox; a plan asking above the ceiling is refused, not trimmed. Diagnostics
name the missing setting.

### Audit events

Proposed, to be agreed with the mailbox audit and retention work (#4622). Each
is a chain-signed entry unless stated.

| Event | Extra fields |
| --- | --- |
| Message accepted (call, cast, reply) | Receipt tier, hosts holding it |
| Delivery permit issued | Receiving boot and epoch, authority key generation |
| Delivery acknowledged or refused by the receiver | Permit |
| Handover to a promoted standby recorded | Old and new epoch |
| Delivery given up | Reason |
| Delivery stopped by a revoked or expired permission | Capability |
| Call ended: replied, late, expired, unavailable | The call's message ID |
| Reader lock added; keeper key released or refused | Reader, lock signer |
| Authority working key issued or retired | Generation |
| Message age refused after reboot | Clock reason |
| Refusal that consumed no identity | Aggregated by sender, reason and period, with a count |

Entries carry message, correlation and operation identifiers, principals, kind,
priority class, epochs and commitments. They never carry bodies, keys,
plaintext-derived hashes or payload-derived errors.

The design needs from storage: capacity for a message's worst-case entries
reserved before acceptance; the handover record and the latest time seen made
durable before they are relied on; acknowledgements bound to the receiving
epoch; and replay evidence kept through expiry plus the retention window.

Review by the audit and retention work on 2026-12-04 found the table above not
yet implementable. Before it is agreed, the design must give each event an
identity, a deduplication key and a finite maximum count per message; bound
every field before the journal append; bound aggregated refusals, including
behaviour when audit is unavailable; separate acceptance, delivery and
application acknowledgement; and state a minimum journal and audit budget per
outstanding call, holder and handover, refusing a plan that cannot meet it
before the mailbox is ready. The existing journal's delivery-attempt reserve is
not used for the standby handover.

### Sandbox owner and device keys

Decided in design on 2026-12-04, for boxes with no signed topology.

- An owner key signs the list of the box and its devices, with a rising version.
  The box pins the owner key when it is created. A hosted service only carries
  the list and cannot add a reader.
- Each device has its own keys and rights, and is added or removed by signing a
  new list. Removing a device does not retract what it could already read.
- An offline recovery key, created at setup, can only replace the owner key.
  Setup does not finish until the saved recovery key has been shown to work.
- A recovery takes effect only after a waiting period set when the box is
  created. The owner's devices are told at once, and the current owner key can
  cancel it.
- Limits: losing both keys means setting the box up again; a locked-out owner
  waits the whole period; a stolen recovery key cannot be cancelled once the
  owner key is also gone; and the period depends on the host's clock, so it does
  not hold against whoever controls the host.

### Coordination with outside networking work

Decided on 2026-12-04. V3 design and its local implementation in `mvm` proceed
while the networking contribution of #5057 is qualified. The contributor is told
early about service and key changes. The hosted mailbox relay waits until that
contribution is qualified or the maintainer lifts the hold.

### Large results and one accepted answer

Proposed, for sandboxes.

- A result larger than one body is a signed manifest plus numbered parts. The
  manifest, readable only by recipients, gives the part count, total size, each
  part's commitment and the whole result's digest. Accepting the manifest
  reserves queue and record capacity for the whole result or refuses it.
  Nothing is visible until every part verifies, and expiry reclaims all parts.
- A question accepts one answer. The destination authority commits it in one
  durable compare-and-commit on the question's state, after checking the
  answering device's current permission and revocation, and signs the outcome
  before reporting success. A repeat of the same answer gets the same receipt; a
  different or late answer is refused and reported.

### Questions that wait across restarts

Decided in design on 2026-12-04. A sandbox gets no key keeper unless its plan
asks for one. After a box restarts, a pending message arrives once its sender is
online again and adds a lock for the new boot key; another device may answer
instead. The pending question is box state that survives the restart, and the
answering permission must outlast the wait.

### Replies

Decided in design on 2026-12-04. Proposed with the written design: the reply's
readers are derived from the caller the core names rather than listed in it, and
the permission travels in the delivery permit.

- A call carries a single-use reply permission bound to that call's core, and
  the core names who may read the reply, including the caller's standby. It
  grants no other send. One reply is accepted; an identical retry gets the same
  receipt and a different second reply is refused.
- A reply after the call's deadline is recorded as late and completes nothing.
  A timeout is never evidence that the work did not happen.
- A call carried to a promoted callee (D4) gets a fresh reply permission for the
  same call, issued by the destination mailbox authority.
- When the caller's epoch has ended, a reply to a call with a saved operation ID
  is delivered to the promoted caller as the outcome of its predecessor's call,
  marked as such. It completes no live wait, and the new caller decides whether
  it still applies. A reply to any other call of an ended epoch is recorded and
  refused. This is reading a committed outcome, which ADR-062 keeps apart from
  reviving a wait.

### Key holders per backend

Decided in design on 2026-12-04. Under this envelope a VM's mailbox keys are
held by a mailbox service inside the guest, under its own user; the application
sends and receives through a local socket and never holds a key. A compromised
application can misuse the mailbox while it runs but cannot copy the key. Apart from a key keeper a mailbox opted into, no host process holds
application mailbox keys.

| Backend | Where the key lives |
| --- | --- |
| Firecracker, HVF, libkrun, apple-container, QEMU (development only) | The guest mailbox service |
| Wasm | The runtime, a host process: weaker, recorded as such, and refused by a mailbox that requires VM isolation |
| A device with no operating system, once such a backend exists | In the VM; depends on that backend's isolation design |
| A microcontroller task | The task, or hardware where the part has it: weaker, recorded as such |

- A key is generated in the guest at each boot and never delivered by the host.
- A standby or a VM restored from a snapshot generates its key only after fresh
  randomness is confirmed, and never inherits one from the snapshot.
- Losing the mailbox service fails the unit for mailbox purposes. There is no
  plaintext fallback.
- Enrollment is the approved form above: proof of possession, signed against the
  admitted plan.

Section 11's VM-scoped host holder remains the arrangement for the older
envelope.

### Units on two hosts

Decided in design on 2026-12-04, for the pairs of ADR-064 section 15.

- Each VM makes its own key; no private key crosses hosts. The signed topology
  lists each host's public key, and a sender accepts an enrollment only from a
  listed host and only for units placed there. A compromised host can still
  enroll a false key for the units it hosts. Each host runs its own key keeper,
  and a durable message locks for both. The link between hosts is encrypted.
- A message marked critical or carrying an operation ID is accepted once both
  hosts store it; others once one does. The receipt states how many hold it.
- When the second host is unreachable, a send that needs both is refused as
  unavailable. A signed topology may instead let a pair continue on one copy,
  and each such receipt is marked.

### Groups

Decided in design on 2026-12-04 (ADR-064 section 16). Sending to a group is a
sender helper, not a message kind with a shared mailbox. A send to every member
encrypts the body once and signs one core per member, all sharing that body and
its commitments. Each core names its destination, the group and the membership
version, and carries its own locks, sequence and capability; each member has
its own delivery, acknowledgement and retries. It is one-way: a call goes to one member.
Group size is bounded by the reader limit.

### Gaps from design review

On 2026-12-04 the maintainer required all of these to be addressed in V3.
Items marked "decided" are settled in design; the rest are open requirements.

- **Post-quantum (decided).** The first V3 release builds hybrid key
  establishment, X25519 with ML-KEM-768, as ADR-062 section 7 orders. Message,
  lock and permit signatures stay classical. Every key and signature names its
  algorithm, and size limits allow for the hybrid suite of ADR-064 section 12.
  Proposed: hybrid is the only suite V3 accepts for message keys, and a CNSA
  2.0 topology is refused until its hybrid signatures exist. Open: the library,
  and how a hardware keeper that holds only classical keys fits a hybrid suite.
- **Evidence capacity (decided).** Supervision and critical messages have their
  own reserved journal and audit capacity, so ordinary traffic cannot exhaust
  it. Nothing is delivered without its record.
- **Cost per message (decided).** Signing, permits, receipts, audit entries and
  disk flushes are measured on Mac and Linux before the byte format is fixed.
- **Destination authority (decided).** See "Destination authority keys" below.
- **Upgrades (decided).** A topology uses one message format. It changes by
  admitting a new topology, never by silent fallback. How a replacement made
  by a different software version is handled is open.
- **Investigating a failed message (decided).** Nobody beyond the message's
  readers can open it unless the signed plan named an investigator key as a
  reader in advance. Such a key holds a lock on each message it is named for,
  failed or not.
- **Compromised standby.** A standby can read everything sent to its pair while
  it sits idle. The threat model states this as a limit.

### Compromised host and post-quantum requirement

Decided on 2026-12-04: post-quantum protection of message keys is a requirement,
with no classical-only fallback; V3 does not ship without it. Proposed with the
written design: a compromised host is limited and exposed by keeping
application keys off the host, recording and witnessing every enrollment, and
having guests check their own directory entry. Prevention needs attested
enrollment, which has a place in the format and is refused until a verifier
exists.

### Assurance required before acceptance

Confirmed by the maintainer on 2026-12-04. This amendment is not accepted, and
V3 is not described as working, until each item holds.

1. A written V3 threat model.
2. An exact byte format, with test vectors that a second, independent
   implementation reproduces.
3. A review of the encryption library.
4. Fuzzing of everything that decodes incoming data.
5. A checked model of delivery, takeover and reboot: there are never two
   current copies, and nothing reported unavailable runs later.
6. Refusal tests for each operation, and live takeover tests on each backend.
7. Measured cost and recovery time.
8. An independent adversarial review, with its findings closed.
9. No ADR-001 claim until its tests pass.

### Still open

Which hardware is supported after the first release; the byte table and
signing transcripts of the layout above; test vectors, parser fuzzing,
independent review and measured cost.

## Threat model

### In scope

- malicious or compromised senders and recipients;
- forged, tampered, replayed, delayed, duplicated, reordered, oversized, deeply
  nested, or high-rate frames;
- capability substitution, confused-deputy delegation, stale epochs, stale
  route hints, stale transport bindings, and revoked policy;
- malicious ordinary host services, `mvmd` coordinators, transports, and relays
  in the host-blind profile;
- queue, disk, memory, CPU, descriptor, timer, retry, selector, connection, and
  audit amplification;
- crash, truncation, rollback, partial write, partition, reconnect, duplicate
  handoff, and delayed failure observations;
- payload or error content reaching logs, metrics, audit, or routing metadata.

### Outside a claim unless the tier names a mechanism

- confidentiality from a malicious hypervisor on ordinary virtualization;
- availability against a host that destroys all local durable state and every
  configured replica;
- a perfect distributed failure detector;
- general exactly-once handler execution or external effects;
- global total ordering;
- traffic-analysis resistance beyond declared padding and metadata bounds;
- under the proposed V3 envelope, confidentiality from a compromised standby,
  which can read everything sent to its pair.

## Alternatives rejected

### Keep decision record 046's conversation-shard protocol as the mailbox authority

Rejected. It makes local delivery vocabulary depend on data groups and
committed positions owned by optional fleet consensus. Mailbox identity and
delivery work without `mvmd`; fleet replication adapts around them.

### Copy the `mvmd` prototype into `mvm-contract`

Rejected. The prototype lacks the complete identity, epoch, capability,
receipt, and algorithm-version contract and embeds the wrong ownership
direction.

### Treat an address, TLS session, or route as authority

Rejected. Each is discoverability or transport state, not permission to send,
receive, reply, monitor, or administer.

### Promise exactly-once delivery

Rejected. At-least-once delivery, stable IDs, receiver deduplication, and
idempotency receipts are implementable. External effects require their own
idempotency keys and durable receipts.

### Use telemetry, FlowMux, stdin, or machine control for mailbox messages

Rejected. Sharing authority or capacity lets one service widen or starve
another and makes payload data executable by accident.

## Consequences

Positive:

- one canonical protocol serves standalone and fleet operation;
- identity, authority, routing, transport, and placement cannot be substituted;
- accepted normal messages have typed, bounded outcomes;
- hosts and relays remain ciphertext-only where the assurance tier supports it;
- local and cross-host implementations can evolve independently behind stable
  interfaces.

Costs:

- at-least-once delivery requires application idempotency;
- durable mailboxes require encrypted journal, deduplication, retention, and
  crash-recovery state;
- monitor and supervisor semantics expose uncertainty instead of simplifying it
  into a false binary liveness claim;
- prototype `mvmd` clients and records require evidence-backed disposal or a
  bounded adapter;
- host-blind claims require confidential-computing and attestation evidence not
  supplied by this ADR.

## Required evidence before implementation issues close

- canonical codec and `no_std + alloc` checks;
- positive, tamper, wrong-key, wrong-identity, wrong-tenant, replay, expiry,
  stale-epoch, version, and boundary-size tests;
- immutable pass-by-value witness;
- dedicated-service queue and credit isolation witness;
- durable journal crash, rollback, corruption, rotation, retention, and
  deletion tests;
- retry, duplicate, late-reply, poison, dead-letter, selective-receive, and
  fairness tests;
- monitor, partition, delayed-event, restart, and stale-epoch tests;
- direct and relayed ciphertext-only transport tests;
- plaintext-location and key-release evidence for every advertised assurance
  tier;
- reproducible p50, p95, and p99 measurements for each declared topology and
  acknowledgement class.

## Decision record 056: Owner-mediated application access (folded 2026-12-02)

Backing: preview
Validation: none

### Status

**Accepted by the owner on 2026-10-20.** The owner took
[#4460](https://github.com/tinylabscom/mvm/issues/4460) on, which settles that
option D (a typed, host-mediated message channel) is the chosen direction. The
protocol, authorization, precedence and lifecycle are specified in
[owner-mediated application access](../contracts/owner-mediated-application-access.md).
Acceptance of the direction is not an implementation: the channel does not exist
yet, no sealed-image witness exists, and the open questions below are answered
in that contract or remain listed there. It adds no claim and promotes none;
claims 4, 8, 12, 15 and 17 keep the wording in ADR-001, and every limit recorded
below stands.

Related context: [#4222](https://github.com/tinylabscom/mvm/issues/4222) and
[#4227](https://github.com/tinylabscom/mvm/issues/4227).

### Context

An owner of a running application sometimes needs to talk to it: ask an agent
for its state, hand it a new task, answer a prompt, cancel a run. Today the
available paths are a poor fit:

- The PTY-over-vsock console is the only interactive transport and is dev-only.
  The host refuses it on a sealed image (`console_refused_on_sealed_image`,
  `enforce_accessible_gate`; claim 15).
- A declared application terminal exists as a signed grant
  (`ApplicationTerminalBinding` in `mvm-contract`'s `plan/verb_grant.rs`), and a
  bundle declaring `InteractiveTerminal` is refused under the `SealedProd`
  profile (`interactive_terminal_under_sealed_prod_is_refused`). It is an input
  to this decision, not evidence that sealed application access is supported.
- Workload stdin has a grant-gated, single-writer, secret-scanned route
  (`mvm-hostd` `stream/input_gate.rs`; `Preview` claim 17). It is stdin only:
  no program selection, no argv or env change.

The issue asks whether, and how, an authenticated owner may interact with a
running application through host-mediated message passing instead of shell or
administrative console access, without widening the sealed runtime console
surface.

#### Demo boundary

The agent-environment demo may use the existing development-only terminal path,
labelled development mode. That shows no sealed production support,
production admission or release readiness. Development access is never an
automatic fallback for a sealed package. Signature verification, package
integrity, host policy, credential isolation and the sealed-console refusal stay
as they are. This ADR is for after the demo.

#### Four things that must not be conflated

| Surface | What the owner reaches | Today |
| --- | --- | --- |
| Application message | A declared, typed operation the application chose to expose | Does not exist |
| Application terminal | A PTY to one declared program | Signed grant exists; refused when sealed |
| General shell / `exec` | Any program as the workload user | DevOnly verbs; refused under claim 4 |
| VM console | The guest console | Dev image only; refused when sealed (claim 15) |

### Decision drivers

1. A sealed image must not gain a shell, a PTY or a DevOnly verb (claims 4, 15).
2. Authority must come from the signed plan (claim 8), not from a connection
   that happens to be open.
3. Raw credentials stay on the host (claim 13); no guest NIC, no second
   network path (ADR-023 §"Decision record 003"). The channel is vsock.
4. Message passing is not automatically harmless: a message that selects a
   program, a path or a flag is a shell with extra steps.
5. Every grant, use, refusal and revocation is audit-visible and chain-signed.
6. Reuse the existing gates; do not grow a second decision point.

### Alternatives considered

#### A. Shell or console access for owners

Rejected. It is exactly what claims 4 and 15 forbid on a sealed image, and
making it available "for owners" turns a sealed image into a conditionally
accessible one. It remains the dev-mode path.

#### B. Declared application terminal on sealed images

An owner attaches a PTY to the one program the plan declares. Narrower than a
shell, but still an unstructured byte stream into an interpreter, which claim 17
notes cannot be policed by content (encoding, derivation and window-straddling
defeat the scan). It requires lifting the `SealedProd` refusal, which expands the
sealed console surface the issue says not to expand. Rejected for sealed
images; kept as the dev-mode behaviour.

#### C. Application stdin plane

Reuse the claim-17 route: grant-gated, single writer, secret-scanned across
frames, refusals audited. Cheapest, and already built. But it is a raw byte
channel to whatever reads stdin, so its safety depends on the application, and
it carries no request identity, so replies and cancellation cannot be bound to a
request. Acceptable as the transport substrate for option D's framing, not as the
interface.

#### D. Typed, host-mediated message channel (chosen)

The application declares a closed set of operations in its signed bundle. The
host accepts an owner request, checks it against the signed plan and local
policy, and forwards a bounded envelope to the guest agent over the existing
vsock flow multiplexing. The guest agent delivers it to the application's
declared handler; it never selects a program and never opens a PTY. Replies flow
back the same way.

#### E. Per-request bearer tokens

The host mints a short-lived token per request and the guest validates it.
Rejected as the primary mechanism: the guest becomes a verifier of owner
credentials, which puts authentication state inside the workload trust boundary,
and a token leaked through a message is a replayable credential. The useful part
(a per-request nonce) is kept inside option D, verified on the host.

### Decision (D, over C's framing)

Accepted as the direction; the contract carries the exact fields and bounds.

#### Authority

- **Owner** is a host-local principal, authenticated by the host with the host's
  existing signer material. Remote owners are out of scope here (see non-goals);
  fleet-level ownership belongs to mvmd.
- **Grant.** The signed `ExecutionPlan` carries an access declaration: the
  operation names the application exposes, the owner principal(s) allowed each,
  size and rate ceilings, and whether an operation may stream. A plan with no
  declaration admits no owner messages. Declaration is by the package author;
  admission is by the host; neither alone suffices.
- **Precedence.** Deny wins. Order of evaluation, first refusal ends it: sealed
  profile (never admits a terminal, shell or DevOnly verb) → signed plan
  declaration → local host policy (can only narrow) → revocation list → per-call
  limits. Local policy can remove an operation the plan permits; it can never add
  one the plan lacks.

#### Envelope (host to guest)

Fields, all covered by the host's authentication of the frame:

- `instance_id` and `bundle_digest` (the admitted package and entrypoint
  identity from the signed plan). A frame naming a different instance or digest
  is refused on the host and again by the guest agent.
- `request_id` (unique per owner session) and a monotonically increasing
  `sequence`, so replay and reordering are refused.
- `operation` (a name from the declared set) and `payload` (bounded JSON or
  bytes, per operation schema).
- `deadline`, after which the host cancels and reports a timeout.
- `owner` (principal id), carried for audit only; the guest makes no
  authorization decision from it.

Replies carry `request_id`, `status` (`ok`, `refused`, `timeout`, `cancelled`,
`error`), bounded `payload`, and an exit status where the operation has one.
Unknown fields are rejected (`deny_unknown_fields`, as on every host-guest type).

#### Limits and lifecycle

- Per-operation maximum request and reply size, maximum in-flight requests per
  instance (default 1), per-owner rate, and a hard deadline.
- Cancellation is a host-originated frame for a `request_id`. Signals, resize
  and detach/reattach apply only to a declared application terminal and so only
  in dev mode; message sessions have no PTY semantics.
- Owner disconnect cancels in-flight requests unless the operation is declared
  detachable, in which case the reply is retained in the stream store until
  collected or expired.
- Instance stop or restore invalidates all sessions and sequence state. A
  warm-claimed child does not inherit a parent's sessions.

#### Secrets

Payloads in both directions pass the existing stream redaction and the
claim-17 style fingerprint scan before leaving the host; a match refuses the
frame and is audited. The scan is a length-and-hash match and is not a
guarantee, which this ADR does not hide. Credentials are never placed in an
envelope; the host substitutes at the egress endpoint as today (claims 10, 13).

#### Audit and revocation

Chain-signed records in the tenant's audit chain (claim 8 path):
`access.granted`, `access.request`, `access.refused` (with a reason code, never
payload bytes), `access.completed`, `access.revoked`. Records carry digests and
sizes, not content, mirroring the stream plane's payload-freedom.

Revocation is a signed entry that the host checks before every forward. Lag is
bounded by the next forward on that instance, plus, for streaming operations, a
host-side re-check per frame. A revocation takes effect for in-flight requests
by cancelling them. Denial diagnostics name the failed layer from the precedence
list and nothing about the guest.

#### Production-safe guest surface

Only what is needed: a dispatcher in the universal guest agent for the declared
operations, gated by the same runtime profile and signed `VerbGrant` boundary as
today. No new listener, no PTY, no `exec`, no file verbs. The set of agent verbs
a sealed profile accepts grows by exactly one (deliver-declared-operation), and
`prod_safe_grant_refuses_all_dev_only_requests` continues to hold.

### Threat model

| Threat | Mitigation | Residual |
| --- | --- | --- |
| Confused deputy: a message makes the application act with its own authority | Operations are declared and typed; the application chooses its handlers; no free-form program or path argument | An application that turns a message into a shell is its author's bug; the plan declaration is the audit trail |
| Replay | `request_id` plus `sequence`, host and guest check; deadline | Replay across instance restart is prevented by session invalidation |
| Cross-instance use | `instance_id` and `bundle_digest` in the signed envelope, checked twice | None known |
| Escalation to a shell | Sealed profile precedence; no PTY, `exec` or file verbs added; dispatcher only reaches declared handlers | An operation declared as "run this string" defeats the design; admission should refuse operation schemas that are an unbounded string to an interpreter |
| Secret exfiltration through replies | Redaction and fingerprint scan on host; payload size caps; audit carries no bytes | Encoded or split secrets defeat the scan (as claim 17) |
| Revocation lag | Check before every forward; cancel in-flight | A request already delivered to the application may complete |
| Audit evasion | Chain-signed records; refusal is itself recorded | Tail truncation limits are those of claim 8 |
| Resource exhaustion | In-flight, size, rate and deadline bounds; counted against the instance's admitted resources | Application-internal cost of a legitimate operation |
| Dev path used as a fallback | Dev access is selected explicitly and labelled; a sealed package never falls back | Operator error in choosing a dev profile |

### Non-goals

- Any shell, PTY, `exec`, file transfer or console on a sealed image.
- Lifting the `SealedProd` refusal of `InteractiveTerminal`.
- Remote or multi-user owner authentication; fleet policy (mvmd).
- Guest-initiated outbound requests to the owner; the guest has no new network
  path.
- A new numbered claim, or promotion of claim 17.
- Changing the demo, which uses the labelled dev path.

### Test and witness plan

Unit and integration (on every PR):

- Unauthorized caller refused; wrong application, wrong instance and wrong
  `bundle_digest` refused on host and guest.
- Replayed `request_id` and out-of-order `sequence` refused.
- Operation not in the declaration, or removed by local policy, refused with the
  layer named.
- Oversize request or reply, rate excess and deadline expiry bounded and audited.
- A secret in a reply is refused; no envelope or audit record contains a
  credential.
- Revocation mid-request cancels it.
- Precedence: local policy cannot add an operation; sealed profile overrides a
  plan that declares a terminal.
- Fuzz the envelope parser alongside the existing vsock framing targets.

Witness (required before any claim language, per the issue): on a real sealed
image, with a plan that declares one operation, the owner (a) completes that
operation and receives its reply, (b) is refused for an undeclared operation, a
foreign instance and a replayed request, (c) cannot obtain a shell, PTY or
DevOnly verb, with `console_refused_on_sealed_image` and the
`guest-agent-runtime-boundary` job still green, and (d) leaves a verifiable
chain-signed trail via `mvmctl trust audit verify`. Development-only tests do not
satisfy this.

### Open questions for the owner

1. Is typed host-mediated messaging wanted at all, or is "no owner access to a
   sealed workload" the permanent answer?
2. Who is the owner: the host user only, the plan signer, or a delegated
   principal? How is a second owner added and removed?
3. Where does the operation declaration live: the package bundle, the plan, or
   both with the plan narrowing?
4. Is stdin framing (option C as transport) acceptable, or should the channel be
   a new typed flow?
5. Should detachable operations and retained replies exist in the first version?
6. What default limits (size, in-flight, rate, deadline) ship?
7. Does this belong in `mvm`, or only as a local primitive with fleet behaviour
   left to mvmd?
8. Should claim-bearing language wait for the sealed-image witness, as proposed
   here, or for something stronger?

### Consequences

Because it is accepted: a new plan-level declaration, one new agent verb, one gate module
beside the input gate, five audit event kinds, and the tests above. Until it is implemented,
sealed images stay owner-inaccessible and dev mode stays the only interactive
path.

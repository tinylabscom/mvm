# Firecracker persistent lifecycle owner

Status: **Preparatory contract and test model; no process host, positive
factory, protocol version or native mechanism is enabled.** The owner chose
the persistent invoking-user per-VM direction for detached production on
2026-12-04, then approved a separately monitored per-VM watchdog, a
separate invoking-user key-holder under the trusted-host threat model, and
conditional unsupported-host refusal
([#6234](https://github.com/tinylabscom/mvm/issues/6234)).
ADR-061 §"Decision record 022" records the process-model amendment; this
contract's executable test model exists at
`crates/mvm-client/tests/fc_owner_contract.rs`, but the production owner
remains unimplemented and the model does not qualify an exact-VM
audit-failure stop. The earlier deferral and closure of
[#5522](https://github.com/tinylabscom/mvm/issues/5522) remain historical.

Scope: [PS-06 #3716](https://github.com/tinylabscom/mvm/issues/3716), coordinated
with [#4414](https://github.com/tinylabscom/mvm/issues/4414) and
[#4839](https://github.com/tinylabscom/mvm/issues/4839).
[ADR-061 §"Decision record 022"](../adrs/061-crate-layout-by-where-code-runs.md#3-host-process-model--separate-role-binaries-across-three-tiers)
describes the current direct-drive path and the selected future owner.
HVF owner approval does not qualify Firecracker's implementation.

## Proposed boundary

One invoking-user Linux owner process would host one typed client lifecycle
and create the original Firecracker process. One separate, invoking-user
watchdog per VM would confirm its owner-death observer and generation-scoped
cgroup termination authority **before Firecracker is created**. CLI and Studio
would use the same library service, not execute mvmctl or replay CLI arguments.
No new crate, privileged service, generic backend framework or
broker/host-agent role reuse is proposed. Both role executables' packaging
and identities must be reviewed before launch wiring.

An independently authenticated, invoking-user host-tier key-holder retains
admission and tenant-audit keys across frontend detach; neither owner nor
watchdog receives a key. It reuses the existing policy and signing authority
through closed, operation-scoped requests, not a second admission decision
or unrestricted sign-bytes. Its executable identity, service lifetime and
one-use handoff must be reviewed alongside the owner and watchdog roles.
The intended adversary is a compromised workload on a trusted host; this
model does not claim protection from another malicious same-UID host process.

The holder retains the key-bearing admission context, emitter and one-shot
dispatch authority. At the existing final host gate it issues a reviewed,
operation-bound, one-use launch authorization; the keyless owner retains that
authorization, final configuration, original frozen boot inputs, volume/runtime
leases, output and independent errors through uncertainty. A serialized plan
does not create or replenish launch authority. Neither an owner nor native
completion is serialized. PID markers, endpoint paths, persisted generations
and audit metadata cannot restore original custody.
FC terminal Exec, same-session Sync, original-process exit, cleanup and audit
outcome remain separate requirements for successful execution; HVF `ConfirmedExit`
is not an FC proof. Safe abort instead requires original child-free preparation
or confirmed original-process exit, plus cleanup and a canonical audit outcome.
It must not fabricate Exec/Sync success or a successful execution receipt.

## Operation semantics

| Event | Required behavior |
| --- | --- |
| Start | Register the operation and exact request binding before native effects. An identical retry observes it; conflicting reuse refuses. Never redispatch to resolve a lost response. |
| Activate | Require durable quarantine, current admission and qualified native enforcement before birth. Returning start acceptance alone does not prove activation. |
| Observe | Authenticate the same controlling principal and connection-bound operation. Missing owner means unknown, not “never started.” |
| Detach | Commit explicitly after actual activation/readiness/accounting. Losing its response does not undo commitment; query the same operation. EOF cannot commit detach. |
| Disconnect | Before detach commitment, request bounded cancellation. After commitment, disconnect does not implicitly cancel detached execution. |
| Cancel/stop | Serialize with activation/dispatch and remain serviceable under slow output or guest I/O. Use the original owner; pre-execution or uncertain cleanup uses abort, never successful completion. |
| Result ACK | Acknowledge delivery of the exact terminal revision only. Early/stale ACK refuses; repeated delivery cannot repeat cleanup or audit sealing. |
| Owner death | The already armed watchdog requests cgroup-wide cessation for only that generation. Keep quarantine until cessation and holder cleanup are independently established. No original-owner reconstruction, automatic restart, generation replacement or numeric-PID cleanup. |
| Watchdog loss | Before birth, refuse. After birth, the live owner makes a bounded stop attempt through the original handle and closes effect holders; failure to confirm cessation or cleanup remains unknown and quarantined. A lost watchdog cannot be replaced by a persisted PID or silently ignored. |

Record quarantine durably before native effects. All volume reuse, image deletion,
generation replacement and automatic restart must honor it. The holder first
checks operation-bound native and cleanup evidence, records the canonical
audit outcome durably and returns its closure result. Only then may the
original live owner durably retire the matching quarantine. A lost or ambiguous
closure reply permits a bound query, not another seal or quarantine release.
Failed or interrupted retirement refuses reuse. Administrative reconciliation
after owner loss is outside this API.

## Authentication and key custody prerequisites

Same UID, a private socket and knowledge of the generation are insufficient.
At each operation's Start, bind the existing controlling principal's public key
under independently authorized policy; Start is not credential installation.
Later control requires fresh proof by that same principal over the actual
connection, challenge, tenant, operation/request digest, plan/configuration,
owner incarnation, native generation, verb and sequence. No delegated recovery,
socket forwarding or plaintext bearer state is proposed.

For Linux, the approved control-purpose credential is a separate,
per-installation Ed25519 key explicitly enrolled by the invoking user and
stored in invoking-user private storage (mode 0600, beneath owner-only
directories). This is **not** a fallback from the existing macOS
`caller_identity` implementation, a plan signer, an audit signer or a key
the owner/watchdog may receive. Explicit first-time installation enrollment
may create the credential once; a second enrollment with a conflicting key
refuses rather than replacing it. Each Start and reconnect must use the
existing credential and must not create, repair, rotate or re-enroll it.
A missing, unreadable, symlinked or insecurely owned credential at Start
refuses a new production birth. The Linux storage component
`mvm_hostd::fc_control_credential` puts one dedicated credential in an existing
owner-only MVM installation directory. It validates trusted ancestry and
publishes without replacement through the verified directory descriptor,
syncing and re-reading there before returning a public key. Loading is
read-only and requires an independently pinned public key. A failed or
ambiguous publication is not an enrollment acknowledgement; never recover by
overwriting the record. This component exposes no proof, CLI enrollment, or
launch authority and does not update any existing operation pin.
CLI and Studio must prove possession through fresh, purpose-separated signatures
over the actual connection challenge; the key-holder verifies the enrolled
public key and phase-appropriate binding, not a bare UID or socket path.
The credential remains usable across frontend exit and later control, but
loss or ambiguity refuses later control without changing the operation's
public-key pin. The trusted host keeps the credential outside workload-visible
storage and services; owner-only directories and mode 0600 restrict host
filesystem access, not malicious same-UID processes.

Bindings are phase-appropriate: before admission/birth, Observe and cancellation
bind the original request and owner incarnation, without inventing an admitted
plan, effective configuration or native generation. Add each actual binding when
established; every subsequent request must bind the applicable retained values.

The reviewed admission context contains a key-bearing audit emitter. It cannot
simply move into a new parser process. Narrow independently authorized key-holder
operations are required for admission, canonical audit closure and lifecycle
authentication/control. Existing plan/telemetry or caller-registration signing
purposes are not implicitly reusable. No raw key, unrestricted sign-bytes oracle
or local-key fallback is permitted. Missing reviewed services refuse activation.
The holder retains an operation ID, canonical request digest, enrolled principal,
admitted plan/configuration/epoch, original owner incarnation and native
generation as those facts become available. It must preserve the existing
one-shot admission and final host gates; a serialized plan cannot recreate
spent launch authority. Its closed requests register/admit, bind the original
generation once, record legal lifecycle transitions, close success or safe
abort from independently checked evidence, and query an existing result after
a lost reply. Duplicate requests are idempotent; conflicting retries refuse.
The owner has no general signing or policy-authoring verb. Same-UID paths do
not authenticate later principal control: use fresh connection-bound proof
by the enrolled principal over phase-appropriate binding, verb and sequence.
Until these exact operations and role identities are reviewed and witnessed,
the existing signer-helper protocol is not a qualifying substitute.

## Native containment prerequisites

The owner, watchdog and FC must be bounded from birth under the invoking UID. No
sudo, shell, setpriv, systemd-run, post-spawn cgroup move or privilege escalation
qualifies. Missing delegated cgroup/controller/kernel support refuses before birth.

Linux `clone3` with `CLONE_INTO_CGROUP` and `CLONE_PIDFD` is a candidate for
review, not an existing factory. It would retain an original pidfd and reap
responsibility, not reconstruct a `std::process::Child`. Native boundary safety,
descriptor lifetime and actual permission/controller support require review.

The watchdog must be confirmed armed before Firecracker is created, retain a
pre-opened generation-bound cgroup kill authority, and monitor the original
owner's death without a saved-PID lookup. An already-born idle or preloaded
warm VM cannot gain qualifying custody from a later claim. The owner must
monitor watchdog death and keep stop intake serviceable under slow guest I/O.
After native birth, watchdog loss requires a bounded stop attempt through the
original handle and effect-holder cleanup. Their creation-to-arming and
simultaneous-death races, descendants, effect holders outside the VM cgroup,
watchdog authority loss and bounded cessation require a reviewed failure
policy and Linux witness. Parent-death signaling alone is not qualified
containment. Frontend death must not kill a deliberately detached owner.
Quarantine is a refusal record, not execution containment or terminal evidence.
The [running-guest Linux witness](../../crates/mvm-vmm/tests/fc-birth-process-witness.md#running-guest-isolation-witness)
checks one owner-death case on delegated cgroup v2: the exact leaf becomes
empty while a sibling guest continues writing. It does not supply original
reap evidence after owner death or qualify a production owner.
The [dual-loss counterexample](../../crates/mvm-vmm/tests/fc-birth-process-witness.md#last-check-and-dual-loss-counterexample)
shows why an arm acknowledgement and a final liveness check are insufficient:
the watchdog can die before `clone3`, and Firecracker can outlive both roles.
Do not connect the two-role mechanism by itself. A qualifying design needs
containment that survives those two losses and prevents late birth after
retirement, with closure of external effect holders witnessed separately.
The [kernel lifetime prototype](../../crates/mvm-vmm/tests/fc-birth-process-witness.md#kernel-lifetime-prototype)
uses a per-generation PID namespace with the owner as PID 1. On the tested
Linux host, the kernel ended an already-running Firecracker when PID 1 died
with its watchdog already gone, without terminating a sibling. This is a
candidate for independent containment, not authority to activate or release
quarantine. Production role placement, the spawn/mapping handoff, refusal
on unsupported hosts, and external effect-holder closure still require review.
Once the proposed owner path is implemented, new production launches will
refuse before birth if these prerequisites cannot be established. Today's
direct-drive production path remains unchanged and does not establish the
audit-failure stop; development also remains best-effort.

The following qualification ceilings are proposals, not approved defaults or
measurements. Signed policy/operator ceilings can only narrow them.

| Surface | Proposed maximum |
| --- | --- |
| Bootstrap / included stdin | 256 KiB / 64 KiB |
| Control frame / whole control exchange | 4 KiB / 2 seconds monotonic |
| Connections / mutating operations | 4 including handshakes / 1, no waiting mutation queue |
| Combined captured output / chunk | 16 MiB / 16 KiB |
| Startup / guest execution / one stop attempt | 30 / 300 / 15 seconds |
| Owner | 256 MiB memory, no swap, 32 tasks, 128 FDs, 60 CPU seconds |
| FC | 4 vCPUs, 2 GiB guest RAM, 2560 MiB host memory, no swap, 64 tasks, 256 FDs, 1200 CPU seconds |

Cancellation intent must have independently reserved/coalesced intake and cannot
wait for the active mutation or output queue to drain. This is a required scheduler
property, not something established by the synchronous test model.

Guest RAM is not host RSS; CPU time is not a share quota; per-UID limits are not
per-VM limits. Supporting processes need their own reviewed bounds and closed
role inventory. No caller-authored “limits verified” flag can replace enforcement.
Until each mechanism and profile is approved and qualified, no positive factory
may be connected.

## Evidence boundary

`crates/mvm-client/tests/fc_owner_contract.rs` is an executable **test-only
model** of sequencing/refusal rules. Its integer identity labels and simulated
persistence/terminal facts are not authentication, durable storage, native proof
or an implementation of the proposed service. It intentionally imports no runtime
or production owner and cannot enable execution.

Its binding fixture prepopulates synthetic plan/configuration/generation labels;
it does not model their phase-dependent acquisition. Comparison of those labels
is not connection/challenge/sequence authentication. Other unmodeled requirements
include admission count/refusal, native enforcement, readiness/accounting, frame
parsing, real I/O backpressure and concurrent cancellation scheduling.

Next stages require independently reviewed keyless services and native placement/
death containment, then actual library/CLI persistent wiring and failure injection.
The original-member metadata checks, producer A/B releases, authenticated A hash H,
current independent revocations, signatures/attestations, consumer lifecycle and
resource census remain separate PS-06 acceptance. H and protected-observer
authorization remain closed. Model tests, source review and compilation cannot
check those acceptance boxes.

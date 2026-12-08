# Mailbox V3 sandbox contract

Backing: preview
Validation: none — nothing here is implemented, accepted or wire-visible, and no claim changes.

Status: Proposed, 2026-12-05. Split out of `specs/contracts/mailbox-v3.md`
(section 7 there) so that the critical-pair core can be reviewed and frozen
without waiting for the sandbox material. ADR-065 cites this contract only as
proposed. This contract depends on the core; the core does not depend on it.
The core's byte contract still reserves the record types, roles, classes and
rights values the sandbox uses (the roster, owner recovery, cancellation,
recovery effective and approval answer records, role device, classes 3 to 5);
their layouts stay there so one document holds every wire layout, and this
contract gives their meaning.

Marks used below: **Decided** items are the maintainer's. **Call** items were
settled while writing and are open to correction. **Gate** items must be
resolved by the named review or measurement before the format is frozen.

## 1. Requirements and design

| Requirement | Design |
| --- | --- |
| S1 enrollment without a topology | The box pins an owner key; the roster it signs is the only list of readers. A hosted service carries it |
| S2 device keys | One principal and key pair per device, rights per device, at most 16; removal is a higher roster version and cannot retract earlier locks |
| S3 large results | Manifest and numbered parts; capacity reserved for the whole; nothing visible until every part verifies; expiry reclaims |
| S4 waiting questions | Question is box state keyed by operation ID, and the authority returns the original receipt for a resent question with the same message ID and core digest, and refuses one with the same ID and a different core; no keeper by default; sender re-locks after a box restart; permissions must outlast the wait; resent as a new message only after a definite refusal, keeping the first deadline |
| S5 one answer | One durable compare-and-commit by the authority after checking the device's current right |
| S6 free text | `task` only, sandbox mode only, under the five conditions in the application-access contract |

## 2. Devices

A device is a principal with role device whose enrollment is its roster entry.
A device has no directory entry and no plan, and the destination derives the reader slots for its calls' replies from its roster entry, the device itself: its plan identity field is the roster
digest, its boot is a random per-session value bound by the session challenge, and
its epoch is the roster version when the session started, which a later roster
version does not change; the sender enrollment digest is the roster digest. A device's
keys change only by a new roster. Rights are rechecked against the current roster
separately. A
device's own send or task core uses the roster digest as capability ID, with its
rights taken from the roster and its limits from the box's mailbox grant. Send
maps to class sandbox command (3) calls and casts, task to class sandbox task (4)
casts, answer to replies to a question (class 5), read to being a reader of
results, and approve to the approval answer record. A device core's expiry is at
most 24 hours after its creation, its epoch range is its session's roster version,
and it carries no revocation ID; a core made under an earlier roster digest stays
valid while the device is still listed. Removing a device does not cancel tasks
already running. a reply
uses the permit digest like any reply. The authority enforces rights by class:
task needs the task right, a reply to a question needs answer. Rights are
checked again against the current roster when a permit is issued, and a message
from a removed device finishes permission stopped.

## 3. Approvals

An approval request is composed by the host, not by the box. A sandbox plan names
one host supervision principal as the box's sandbox supervisor, which makes
supervision class acceptable on V3 for that box without a signed topology. The
host composes a typed request: an action code (2) and a target, at most 256 bytes
of printable ASCII (0x20 to 0x7e), a target outside its grammar or length is
denied unasked rather than truncated. The sandbox
supervisor signs a supervision-class core, content type `mvm.approval`, whose
body is the typed request bytes: action code (2), target length (2), target,
operation ID (32). The typed request digest is the SHA-256 of
`"mvm.approval.request"` followed by those bytes. A target contains no double quote or backslash. An action code is any 2-byte value except 0, which is refused, and a device refuses an approval whose code it does not know. The action codes are
fixed by the sandbox work and the box cannot add one; none exists until that
registry does, so no approval can be sent before then. The registry gives each code
a grammar for its target. A device renders the approval itself from the typed
fields with its own template, shows the target quoted in a marked region, and
never shows free text from the body. A leaked authority working key can forge
approvals until it expires or is retired. An approval question that
expires unanswered is denied. Before it shows an approval frame a device holds a generation statement for a nonce it chose after receiving the core and before the core's expiry, naming a generation not below the approval core's certificate generation and the roster version it holds. A device shows the approval frame only for a
supervision-class core whose sender is the roster's sandbox supervisor principal,
signed by the destination authority's working key under a valid certificate
naming that mailbox and chaining to one of the roster's authority keys; the authority has already accepted the roster only if its supervisor equals the plan's, so a device checks the roster's supervisor and not the plan. Every other core, including every sandbox-question and task
core, gets the fixed frame "the agent's own words", and the content type
`mvm.approval` is refused in any other class. Devices are added by the owner's signed roster, which is the owner's
act and not delegation by the box.

Host-originated approvals are the only kind in the first registry. The host
component that holds the request an action asks about (for example the per-VM
network endpoint holding a flow) composes the typed request from what it holds,
never from a box message, and hands it to the sandbox supervisor; the guest is
never told. The supervisor checks it against the plan's approvable actions and
the approval rate and issues one approval core per operation ID while none is
live, naming the devices as readers. The operation ID is the SHA-256 of `"mvm.approval.operation" || box identity || the host component's approval identifier`, where the identifier is 32 bytes holding a durable monotonic counter, so it is unique per box across restarts of that component. The authority keys the one-answer commit and the live-approval check by the sender principal, the class and the operation ID together, so a guest cannot claim an approval's ID with a question or any core of its own, and the authority refuses a core from any sender but the supervisor in class supervision. If the authority stops
after committing an answer and before returning it, the component pulls the
committed answer by operation ID (core frame kind 14), and checks the answer's approval core digest (which the supervisor returns to the component when it issues the core), operation ID and mailbox against its own request. The pull and the answer record are served only to the component that requested the approval, which the supervisor names to the authority when it issues the core. The component acts on the first answer it receives, denies at the core's expiry and ignores any later answer. The approval core's expiry is the plan's approval expiry, and an approval answered after it is refused. The supervisor's capability must have a handling time per attempt not below the approval expiry, and the authority refuses a plan whose supervisor capability has less; the permit deadline is then the core's expiry. The typed request digest is computed from the core's body, whose operation ID must equal the core's own operation ID field, and each device computes it again from what it shows, and a
device refuses and does not show a target that fails its code's grammar, so the
approval expires denied. The supervisor fills the core's sender boot and epoch
with its own current service boot and epoch, its sequence from a per-authority counter that carries no ordering meaning (approvals take no part in ordering), the scope `approval`, and the plan's supervisor capability.

A device answers with an approval answer (record 23), signed by its own key over
the box call digest (all zero for a host-originated approval), the approval core
digest, the operation ID, the typed request digest and its decision. Answering an
approval needs the approve right (rights bit 4), separate from answer, which only
answers the box's questions. Before committing the authority checks that the
approval core is live, that the device holds a live permit for it and holds the
approve right in the current roster, and then commits one answer per operation
ID. The approval core is a cast of class supervision, safe to repeat, and finishes
answered (disposition 9, no reply core digest). The authority returns the committed
answer to the host component that requested the approval, which verifies the
device's signature against the roster and the typed request digest against its
own request and enforces the decision; the supervisor never re-signs a device's
consent. A supervision-class core whose sender is the supervisor principal is
verified under the destination authority's working key and its certificate. No
core from that principal is verified under the directory.

Box-originated approvals are reserved for a later code whose enforcer is inside
the guest but outside the agent, and no code uses them. The box would send a call
of class sandbox question (5), content type `mvm.approval-request`, whose body is
the typed request; the supervisor would issue the approval core as above; the
answer record would carry the call's digest; the authority would reply to the
box's call with a reply core, signed as the supervisor, whose sealed body holds
the approval answer; and the box would check the device's signature against the
roster. If the authority stops between the two commits, recovery completes the
reply from the committed answer. That supervisor-signed reply needs a
verification rule of its own before this is built: only a supervision-class core
of the supervisor verifies under the working key, and no core of the supervisor
verifies under a directory.

An approval's permit deadline is the approval core's expiry, so the plan's approval
expiry is the time a human has to answer. A hostile relay can drop permits, and
after a device's two permits it is not offered the approval again, which fails
safe by expiry. The first answer from any device holding the approve right ends the approval, a deny included. Approve is the most dangerous right: a stolen device holding it can approve or deny any host-originated request until the owner publishes a roster without it, and a plan cannot yet require two approvers. A roster with no approve-right device makes the supervisor refuse to issue, and the component denies at once.

A question is a call from the box whose readers are every roster device holding the
answer right, and an approval's readers are every device holding the approve
right; the destination derives the set from the roster and refuses a core that
lists fewer. A
message whose readers are devices is not leased: the authority issues each device
its own permit, at most two per device per message, without blocking the others,
and the message stays pending until it is answered or expires. "One answer" is
the one-reply commit.

## 4. Versions

The roster's waiting period is in milliseconds. The authority accepts a roster only
when its supervisor equals the plan's, its authority keys equal the plan's, its
waiting period is at least the plan's floor, it lists at most 16 devices, and it is
signed by the current owner key; a roster may rotate the owner key voluntarily
only through this same path.

Versions: a working key's directory versions restart at 1 under each new
certificate generation, so holders order directory records by (generation,
version), and a leaked working key can exhaust only its own generation. The
authority accepts a roster, revocation snapshot or generation only at the next
version after the one it holds, or the one it holds again, so a stolen owner or
domain key cannot exhaust a counter. A holder accepts a roster at one more than
the version it holds. The authority and a holder accept again the roster they
already hold, the same version and digest, under the owner key it was accepted
under, and refuse another at that version. The authority still applies the
current plan's checks to its held roster and fails closed when one no longer
holds. A
holder that missed versions, or has none, accepts a roster only when the current
generation statement, which the authority signs for a nonce the holder chose,
names that roster's version and digest. A new domain key starts its own snapshot sequence at
1, tracked by (domain, key).

## 5. Owner recovery

Owner recovery: the roster carries the recovery public key, shown to work during
setup. The waiting period has a plan-set floor that a roster cannot lower, and
only one recovery per owner key is pending, whatever roster versions follow: a second is refused, and a cancelled recovery blocks a new one for the waiting period counted from the time the authority accepted the cancellation, so
resubmission is limited to one per waiting period; the owner ends it by naming a new
recovery key in a roster. Naming a new recovery key in a roster voids every recovery signed by
the old one. A recovery replaces only the owner key it names, whatever rosters that
owner publishes meanwhile. The authority's current owner changes atomically when it signs the recovery-effective record, and a cancellation counts only if the authority accepted it before then. The effective record is the authority's signed statement that it accepted no cancellation first: a device or guest that holds the effective record ignores any cancellation for that recovery, and one that holds a cancellation and no effective record keeps waiting for the authority's word, which it never treats as the owner changing. A recovery is accepted only when its issued time is not after the host's time and not more than 24 hours before it. The host authority starts the waiting period by its
trustworthy clock when it first accepts the recovery, and tells the devices. A
cancellation signed by that owner voids the recovery digest for good. When the
period ends uncancelled, the authority signs a recovery-effective record with a
working key; the new
owner then signs a roster at the highest version plus one, learned from the
generation statement, which guests and devices accept only together with that
record and the owner-recovery record it names. A verifier checks that the
recovery's signature verifies under the recovery key of the roster it holds, that
the replaced key is the current owner, that the effective record is present (so no cancellation was accepted first), and that effective minus started is at least the waiting period of the roster it holds; the authority refuses any roster that lowers the waiting period while a recovery is pending, so the period cannot shrink during the wait. A stolen owner key can cancel a legitimate recovery, so recovery covers a lost
owner key, not a stolen one; a stolen recovery key is the case the waiting
period answers. The notice to devices travels through a carrier the threat model
treats as hostile, so it can be suppressed and the waiting period then protects
nothing; a device accepts the new owner's roster only if it holds a notice, signed by the authority's working key under a valid certificate and naming the recovery digest, that reached it at least the waiting period before it sees the effective record; otherwise it treats the recovery as unconfirmed and fails closed. A device that was offline for the whole period refuses and waits for the owner to re-enroll it; that is the cost of failing closed. The roster carries the host's long-term authority keys for devices, which hold no
plan; the authority accepts a roster only if that list equals the keys its plan
pins, in order, and guests take authority keys from the plan alone. When the
plan replaces a key, devices learn it from a new owner-signed roster; with the
owner offline they fail closed. The highest roster
version, the current owner and cancelled digests are host-held box state, and no party accepts a lower version
than it has seen. A carrying service can neither replay nor forge these; a
rolled-back or compromised host can.

## 6. Core guarantees it depends on

- Enrollment, directory, certificates and working keys, and the certificate
  judging rule (core section 3 and the byte contract).
- The envelope, core, locks, permits, receive requests, channel frames and the
  delivery state table, including the one-reply commit and large-result units
  (core sections 4 and 5).
- The audit event rows, reserved capacity and refusal aggregates, including the
  per-device and per-box additions (core section 6).
- The signed plan fields and host settings the sandbox adds: sandbox supervisor,
  approvable actions, approval rate and expiry, recovery waiting-period floor, and
  the pinned owner key.

## 7. Open points

- The registry of approvable action codes and their target grammars belongs to
  ADR-065; none exists, so no approval can be sent.
- The sandbox material produced most of the late findings in the reviews of the
  combined document and has had fewer rounds since the split.
- Refusals of recovery, roster and approval answers are entries of their own in the audit table; whether they aggregate like other refusals, and the reserved slice for them, belong to the audit session.
- Whether a stronger owner-key or recovery-key protection than the waiting period
  is needed for hosted boxes is not decided.

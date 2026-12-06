# Mailbox V3 design and byte contract

Backing: preview
Validation: none — nothing here is implemented, accepted or wire-visible, and no claim changes.

Status: Proposed, 2026-12-04. The maintainer raised compromised-host
mitigation and the post-quantum requirement and asked for the plan; the text
added for both has not been reviewed by them. Two independent reviews were
answered; the changes answering the second have not been reviewed. ADR-057
("Proposed amendment: the V3 envelope") records the decisions; this document
turns them into a buildable design. Where the two disagree, ADR-057 wins and
the difference is a defect here. Tracks #4622, #5255, #4629 and #5544.

Marks used below: **Decided** items are the maintainer's. **Call** items were
settled while writing and are open to correction. **Gate** items must be
resolved by the named review or measurement before the format is frozen.

## 1. Intent

Mailboxes carry orders and results between workloads that must keep running
when a copy fails, and between an owner and a sandbox. V3 makes message bodies
unreadable to storage, scheduling and relay services, makes every delivery an
explicit and recorded act, and bounds what a failure, restart or full disk can
do.

### Goals

- Endpoint encryption with keys made inside the guest.
- One current copy of a unit, and no delivery after a message is reported
  finished.
- Bounded work and storage, reserved before acceptance.
- An exact format that a second implementation reproduces.
- One format for critical pairs and sandboxes.

### Non-goals

- Confidentiality from a compromised host on ordinary hardware.
- Hidden metadata: who sends to whom, when, and roughly how much stays visible.
- Exactly-once execution, global ordering, or traffic-analysis resistance.
- Post-quantum signatures, hardware keepers, partner-signed time, a published
  library package or bindings for other languages in the first release.

### Anti-goals

V3 has failed, even if it runs, if any of these happens: two copies act as
current; a message reported unavailable or given up is later delivered; a
message is delivered without its record; a refusal falls back to an older
format, a plaintext path or a weaker key holder; or one bad message disables
every replacement in turn.

### Constraints

Guests have no network device. Hosts and relays are not mailbox authority by
transport. The format builds without an operating system and for WebAssembly.
The launch ceiling and the mailbox performance contract of ADR-057 section 15
hold. `mvmd` owns cross-host transport.

## 2. Approaches considered

| Question | Options | Chosen and why |
| --- | --- | --- |
| Where application keys live | Host process per VM; guest mailbox service; hardware only | Guest service: no host process holds them. Hardware cannot be assumed |
| Delivery authority after takeover | Re-accept under the new epoch; standing grant to the standby; permit per delivery | Permit per delivery: the acceptance record stays immutable and revocation stays effective |
| Encoding | Own fixed layout; strict binary object notation; JSON | Own layout: one byte form per record and a small decoder. The strict standard format is better only if outsiders implement it or fields churn |
| Reading by later copies | Sender adds a lock; key keeper for all; keeper on request | Sender adds a lock; a keeper only where the signed plan asks |
| Handover of a failing call | Shared attempt limit; one handover with one attempt; plan-set count | One handover, one attempt: bounds the cascade |

## 3. Parts and authority

| Part | Runs | Holds | May decide |
| --- | --- | --- | --- |
| Guest mailbox service | In each VM, own user | That VM's signing and key-agreement keys | Seal, open, sign cores, locks, acknowledgements |
| Destination authority | One host mailbox service per destination mailbox, outside the process group of any VM it serves | A working signing key; that mailbox's journal | Directory, acceptance, permits, dispositions, answer commits |
| Long-term authority signer | The resident per-tenant signer helper, under a purpose that signs only working-key certificates for mailboxes in admitted plans | Long-term authority key, per host and tenant | Certify and retire working keys |
| Host supervision principal | The destination authority | The host's keys for supervision messages | Send failure reports, read controller orders |
| Scheduler | Host daemon | No mailbox key | Order and wake; nothing else |
| Key keeper (opt-in) | Small host process per durable mailbox, behind a trait | That mailbox's keeper keys | Release one message key to one checked consumer |
| Epoch gate (ADR-064) | Host | Current epoch per unit | Whether an epoch may act |

Call: the authority belongs to the mailbox, not to a VM, so destroying a failed
VM and its helpers leaves it and its journal running. It extends the existing
mailbox service; the build order includes showing that it exists, and survives
the VM, on each backend before pairs are claimed there. The host holds
supervision keys because supervision messages are the host's own, not an
application's, so nothing is hidden from it.

### Authority keys

Decided: guests pin the long-term key at boot; it certifies working keys with a
rising generation; a guest refuses a generation older than one it has seen;
rotation needs no reboot.

Call: a certificate names one host, tenant, authorization domain and mailbox, so
a compromised authority can sign only for that mailbox. Generations count per
host and mailbox. The signed plan or topology lists the long-term keys a guest
pins, at most four: its own host's, the other host's for a cross-host pair, and
the next key during replacement. The operator sets the working-key lifetime,
with no built-in value. Rotation starts at half of it. If the signer is
unavailable when a key expires, delivery stops. The long-term key is replaced by
admitting replacements that pin both old and next keys, then retiring the old
one once no running VM needs it. A leaked long-term key requires replacing every
VM that pins it.

### Enrollment and directory

At boot, and only after fresh randomness is confirmed, the guest mailbox
service starts before the application and makes a signing key and a
key-agreement key. It sends an enrollment request with its key-agreement public
key and a nonce. The authority answers with a challenge, a secret sealed to that
key with the host's time, and the long-term signer answers the same nonce with a
generation statement naming the current working-key generation and time. The
guest opens the challenge and signs an enrollment holding the digest of the
secret, both public keys, plan identity, boot and epoch.

The authority takes principal, boot and epoch from the launch-bound channel the
request arrives on and refuses an enrollment that differs. It accepts one first
enrollment per boot; a later key version must be signed by the previously
enrolled signing key, so an application started afterwards cannot enroll. A
challenge is single use, expires within the operator's handling bound, and only
one is outstanding per slot. A guest refuses a working-key certificate below the
generation in its statement, so a retired key cannot be introduced to a fresh
boot.

Every sender is a principal with a home mailbox and enrolls with that mailbox's
authority. A destination authority obtains the sender's directory record from
that authority, verifies it against a long-term key the destination's signed plan
lists, and hands it to the receiver with the permit.

The authority checks an enrollment against the admitted plan (guests) or the
owner-signed roster (sandbox devices) and publishes it in a directory record
signed with its working key, under a rising directory version. A party learns
another's keys only from a directory record that chains to a pinned long-term
key, delivered before acceptance (readers) or with the permit (sender). A
sandbox box checks device keys against the owner-signed roster, never the
directory alone. Keeper and investigator public keys are named in the signed
plan. On ordinary hardware a compromised host can enroll a false guest key.

Keys are replaced at every boot and after the plan's stated age or message
count: the guest enrolls a new version, keeps the old key until every message
locked to it is finished or has a new lock, then destroys it.

A guest does not trust its own wall clock. Challenges and permits carry the
host's time; the guest keeps the latest one it has seen as a floor, refuses a
certificate that expired before it, and measures permit deadlines with its
monotonic clock. A restored snapshot enrolls again before doing anything.

### A compromised host

On ordinary hardware nothing prevents a host that controls the authority from
publishing a key of its own for a guest: it can also read that guest's memory.
V3 limits and exposes this, and leaves a place for prevention.

| Layer | What it does | What it does not do |
| --- | --- | --- |
| No application keys on the host | Compromised storage, scheduling, relay and hosted coordination services cannot read or add readers | Nothing against control of the host itself |
| Every enrollment, directory and certificate is a chain-signed entry; a critical topology already requires an off-host witness (ADR-064 section 14) | A substitution that was logged and witnessed can be found afterwards, and a rewrite of witnessed history is detected | Detection only: delivery to the witness is not awaited, and a host can omit what it never logged |
| Each guest compares the directory entry published for its slot with its own key and reports a mismatch | Catches a careless or partial substitution | A host that shows each side a different directory defeats it |
| Attested enrollment | The guest key is bound into evidence signed by hardware the host cannot forge, checked by each peer against an approved measurement; this is the only layer that prevents substitution | Needs confidential-computing hardware and the rules of the key-custody contract, section 5 |

Call: V3 builds the first three. The enrollment record carries optional
attestation evidence and the signed plan may require it; no verifier ships in
the first release, so a plan that requires it is refused. Adding a verifier
changes no record. No claim of protection from a compromised host is made until
attested enrollment is built and witnessed on real hardware.

## 4. Byte contract

### Rules

- Integers are unsigned and big-endian. Identifiers and digests are 32 bytes.
- A variable field is a 2-byte length followed by that many bytes; the body
  ciphertext uses a 4-byte length.
- An optional field is one byte, 0 or 1, followed by the field only when 1. Any
  other value is refused.
- A list is a 1-byte count followed by that many entries; the result manifest
  uses a 2-byte count. A record has at most two lists and none is nested.
- Reader and lock lists are strictly ascending by (principal, role, and for
  locks key identifier); device lists by principal; capability, key and suite
  lists by value; the manifest's commitments are in part order. Duplicates and
  other orders are refused.
- A record has exactly one valid byte form. Trailing bytes, unknown versions,
  types, suites, algorithms, reason codes or reserved bits are refused.
- Every length is checked against its bound before allocation.
- Times are milliseconds since the Unix epoch, in 8 bytes.
- A nonce in a request or statement is 32 bytes, like an identifier. Only the
  body's AEAD nonce is 12 bytes.
- A record's maximum in the table of record types covers the whole record: the
  common prefix, every field and the signature.
- A lock list is ordered by (principal, role, key identifier). A required reader
  is covered when a lock names the same principal and the same role; a standby
  lock for a listed active principal names the standby role.
- Bounds on lists: suites 1 to 8; caller readers in a permit 0 to 18; content
  types 1 to 32; revocation IDs 0 to 64, ascending by value; directory entries 1
  to 18; devices 0 to 16; a result manifest holds exactly one commitment per
  part.
- The receipt's readers-present set is 3 bytes: bit 0 is the most significant
  bit of the first byte and stands for the first reader in core list order. Bits
  past the reader count must be zero.
- The padded body size is the smallest power of two from 1 KiB to 2 MiB that
  holds the plaintext. Any other size is refused.
- A reader lock's boot is absent exactly when its role is keeper or
  investigator, and present for every other role.
- Value relations a decoder refuses: a permit's deadline is after its issued
  time; a certificate expires after its not-before time; a revocation snapshot
  expires after it is issued; a recovery takes effect after it started; an owner
  recovery names a new owner different from the old; attempts in a permit and in
  a capability are 1 to 8; a capability's minimum epoch is not above its maximum
  and its expiry is after its not-before time; a capability's maximum padded
  body size is a power of two from 1 KiB to 2 MiB.
- The envelope maximum is 2,202,010 bytes. A manifest carries the common prefix
  (type 12) and is unsigned. The digest of an unsigned record is the SHA-256 of
  all its bytes.
- Directory entries ascend by (principal, role). Content types and revocation
  IDs ascend bytewise.
- In every set of operations, kinds, classes and rights, bit n has the value
  1 << n. Only the receipt's readers-present set numbers from the most
  significant bit.
- The encapsulated key in a lock or a challenge is exactly 1,120 bytes.
- A supported-suites list advertises: unknown values in it are kept. Refusing
  unknown suites applies only to the suite in the common prefix.
- Cross-field rules: result part 0 carries no part-0 digest, and later parts
  carry one; a reply digest is present exactly for the replied outcome; caller
  readers are empty unless a reply is allowed. A decoder does not forbid
  in-reply-to or return mailbox on other kinds; policy checks their meaning.
- Strict signature verification refuses a small-order public key, a small-order
  R and a non-canonical S.
- A decoder looking at a receipt alone cannot check unused readers-present bits;
  the caller holding the core checks them. Content-type bytes are 0x20 to 0x7e.
  Whether a priority fits a class is policy's check, not the decoder's.
- A receipt's standby-absent byte and a permit's handover byte are 0 or 1; any
  other value is refused. A receipt's hosts-holding byte accepts any value, and
  policy checks it against the tier. An enrollment's attestation type is any
  2-byte value, kept opaque and never trusted by the decoder. A result's part
  count is 1 to 256 and counts the data parts only; part 0 is the manifest, so
  a part number runs from 0 to the count, and the manifest holds one commitment
  for each of parts 1 to the count.

### Common prefix and signatures

Every record starts with: magic `MVM3` (4), record type (1), version (2, value
3), suite (2).

Suite 1 is: Ed25519 signatures; message keys sealed by the standard
public-key encryption construction in base mode with key encapsulation
`0x647a` (X25519 with ML-KEM-768), derivation HKDF-SHA256 and cipher
AES-256-GCM; body cipher AES-256-GCM; digest SHA-256. No other suite is
accepted.

A signed record ends with: signature algorithm (2, value 1), signer key
identifier (32, the SHA-256 of the public key), signature (64). The signature
covers `"mvm.mailbox.v3." || record name || 0x00 || the record's bytes from the
magic through the signer key identifier`. Record names are the lower-case names in the table below,
with spaces replaced by `-`. Verification uses the bytes as received and the
strict Ed25519 rules: canonical encodings only, no small-order keys.

A record's **digest** is the SHA-256 of its bytes before the signature
algorithm field, so no change to a signature changes a record's identity.

A reader key identifier is the SHA-256 of the 1,216-byte key-agreement public
key. Every sealed value is a single-shot base-mode seal whose `info` is the
stated context string and whose associated data is as stated, or empty.

Decided: post-quantum protection of message keys is a requirement of V3. There
is no classical-only suite or fallback; if no hybrid specification and library
pass the review, V3 does not ship. A hardware keeper that can hold only
classical keys therefore cannot be used until a suite and hardware that meet
this exist. Signatures remain classical in suite 1, so forgery by a future
quantum computer is not addressed; a topology that requires post-quantum
signatures is refused until a later suite adds them.

Library review, first pass on 2026-12-05 (read from the drafts and a trial
build; not yet an independent review): `0x647a` is one construction. The
independent hybrid draft (revision 11) defines it, and the working-group draft
(revision 05) delegates to the concrete hybrid draft (revision 04), which states
that MLKEM768-X25519 is identical to X-Wing; both give key 1,216, ciphertext
1,120 and shared secret 32 bytes, and combine with SHA3-256 over the ML-KEM
secret, X25519 secret, X25519 ciphertext, X25519 public key and a fixed label.
Suite 1 cites the concrete hybrid draft as normative and pins draft 11's test
vectors.

Candidate: the pure-Rust `x-wing` 0.1.1 with `ml-kem` 0.3.4, both pinned, with
the RNG supplied by the caller. Both declare `no_std`, deny `unsafe`, and built
for `wasm32-unknown-unknown` in the trial. Neither has been independently
audited, and `x-wing` states that it matches draft 06, so its combiner must be
checked against draft 11's vectors. Fallback: assemble the combiner over
`libcrux-ml-kem`, which carries more `unsafe` code.

Checked on 2026-12-05: draft 11 (23 September 2026) is the latest revision. All
three test vectors in the draft's text (seed, encapsulation seed, shared secret,
public key and ciphertext, every byte) equal the vectors in `x-wing` 0.1.1's
test file, and that crate's own known-answer test passes on them. The draft's
full change log since revision 06 holds notation and encoding changes only: it
requests bits instead of bytes from SHAKE-256, adds an ASN.1 module and fixes a
PEM header. The combiner (SHA3-256 over the ML-KEM secret, X25519 secret, X25519
ciphertext, X25519 public key and the 6-byte label `5c2e2f2f5e5c`) is
unchanged. The comparison used a script over the draft's text and the draft
repository's vector file as fetched on that date.

Implicit rejection checked on 2026-12-05, natively and on `wasm32-wasip1` under
a wasm runtime: for each of the three vectors, ciphertexts with one bit flipped
at seven positions (both key-agreement parts) decapsulate without an error to a
32-byte secret that is deterministic, differs from the real secret and differs
from every other corruption. In `ml-kem` 0.3.4 the re-encryption comparison and
the choice between the real and the rejection secret use constant-time
operations (`ct_eq`, `ct_select` in `decapsulation_key.rs`). That is a reading
of the source, not a timing measurement, and a wasm engine compiles to native
code that may not keep it.

Gate: adoption still needs a timing check or a cryptographer's statement for
the wasm build, and review by a cryptographer of how the protocol binds the
output. The security posture document must be rewritten when the dependency
lands, or the post-quantum claims check fails.

### Records

| Type | Record name | Signed by | Maximum bytes |
| --- | --- | --- | --- |
| 1 | core | Sender | 4,096 |
| 2 | reader lock | Sender, or keeper | 1,536 |
| 3 | envelope | Not signed; a container | 2.1 MiB |
| 4 | receipt | Authority working key | 512 |
| 5 | permit | Authority working key | 2,048 |
| 6 | acknowledgement | Receiver | 256 |
| 7 | disposition | Authority working key | 512 |
| 8 | working key certificate | Long-term authority key | 512 |
| 9 | enrollment | The enrolling guest or device | 20,480 |
| 10 | roster | Owner key | 24,576 |
| 11 | owner recovery | Recovery key | 512 |
| 12 | manifest (inside a body) | Covered by its core | 8,704 |
| 13 | challenge | Authority working key | 1,536 |
| 14 | directory | Authority working key | 32,768 |
| 15 | capability | Authorization-domain authority named in the grant | 8,192 |
| 16 | recovery cancellation | Owner key | 256 |
| 17 | receive request | Receiver | 512 |
| 18 | enrollment request | Unsigned; bound by its channel | 1,536 |
| 19 | generation statement | Long-term authority key | 256 |
| 20 | revocation snapshot | Authorization-domain authority | 4,096 |
| 21 | recovery effective | Authority working key | 256 |

Widths: host identity, plan identity, box identity and every principal, mailbox,
tenant, domain, boot, message, correlation, capability, operation, group, body
and result identifier are 32 bytes; epochs, versions of directories, rosters,
policies and group membership are 8; generations 4; content version 2.

Values: kind: call 1, cast 2, reply 3. Role: active 1, standby 2, keeper 3,
investigator 4, device 5. Class: application 1, supervision 2, sandbox command
3, sandbox task 4, sandbox question 5, result part 6. Priority: ordinary 0,
critical 1, supervision 2. Receipt outcome: accepted 1, duplicate 2. Tier:
ephemeral 1, local durable 2, witnessed durable 3. Acknowledgement: processed 1,
retry later 2, refused for good 3, still working 4. Disposition: expired 1,
unavailable 2, given up 3, permission stopped 4, dead-lettered 5, late 6,
replied 7, processed 8. Encapsulation: `0x647a` 1. Rights bits: send 0, task 1, answer 2,
read 3. Reason codes: none 0, takeover 1, attempts exhausted 2, revoked 3,
capability expired 4, sender gone 5, no keeper 6, clock unknown 7, handler 8,
lock limit 9. Operations bits: send 0, receive 1, reply 2, monitor 3, administer
4. Kinds bits: call 0, cast 1, reply 2. Classes bits: bit n is class n+1.

**Core**, in order: tenant; authorization domain; sender principal; sender boot;
sender epoch (8); destination mailbox; recipient principal; message ID;
correlation ID (optional); kind (1); in-reply-to core digest (optional,
required for reply); return mailbox (optional, required for call); ordering
scope (variable, at most 64); sequence (8); created (8); expires (8);
capability ID; policy epoch (8); flags (1: bit 0 safe to repeat, bit 1 may be
carried); operation ID (optional); priority (1); group ID and membership
version (optional pair); result part (optional: result ID, part number (2), part
count (2), total bytes (8), part-0 core digest (optional, required for parts
after 0)); class (1); list of required readers (principal,
role; 1 to 18); body ID; message-key fingerprint; padded body size (4, of the
plaintext); body commitment.

Message identity is (sender principal, message ID). The same identity with the
same core digest is a retry and gets the original receipt; with a different
digest it is refused.

**Body.** Plaintext is: content type (variable, at most 128), content version
(2), causation ID (optional), trace context (variable, at most 128), value
length (4), value, zero padding to the padded size. Padded sizes are powers of
two from 1 KiB to 2 MiB; the value is at most 1 MiB. A fresh 32-byte message key
encrypts it once with a random 12-byte nonce; associated data is
`"mvm.mailbox.v3.body" || 0x00 || sender principal || body ID || record version
(2) || suite (2)`, so the members of a group share one body. The fingerprint is
`SHA-256("mvm.mailbox.v3.key" || 0x00 || key)` and every reader checks it before
using the key. The commitment is the SHA-256 of nonce, ciphertext and tag. A
reader refuses a content type that does not fit the core's class.

**Reader lock**: core digest; reader principal; role (1); reader boot
(optional; absent for keeper and investigator); reader key identifier;
encapsulation algorithm (2); encapsulated key (variable); sealed message key
(48); lock signer (1: sender 1, keeper 2). Sealing uses the context
`"mvm.mailbox.v3.lock" || 0x00 || core digest || reader principal || role` and
the core digest as associated data. A hardware keeper adds an algorithm value;
the record does not change.

A lock is accepted only for a principal the core lists, under a role the core
lists for it (or the standby role of a listed active principal when none was
enrolled at acceptance), from the core's sender or the plan's keeper, for a key
in the current directory, on an unfinished message. Locks are identified by
(principal, reader key identifier): a lock is never replaced while its key is in
the directory, so a promoted standby keeps the lock it was given even though its
directory role is now active and a new standby is added. Only locks for retired
keys are removed. At most 8 locks are added after acceptance; a message that
needs another resolves unavailable.

A reader's role in a lock and in the core records what it was when named.
Directory entries and permits state the current role.

**Envelope**: the common prefix; core (2-byte length and record); lock list
(each 2-byte length and record; at most 18); nonce (12); ciphertext with tag
(4-byte length).

**Receipt:** core digest; outcome (1); tier (1); hosts holding (1); required
readers present (3-byte bit set in core list order); standby absent (1);
observed (8); authority generation (4).

**Permit:** receive request digest; core digest; receipt digest; receiver
principal; role (1); boot; epoch (8); reader key identifier; sender enrollment
digest; directory version (8); capability ID; attempt (1); handover (1); issued
(8); deadline (8); one reply allowed (1); caller readers (list of principal,
role; empty unless a reply is allowed); authority generation (4). The deadline is
the earliest of issued plus the handling time, the core's expiry and the
capability's expiry.

**Receive request:** mailbox; principal; boot; epoch (8); nonce.

**Enrollment request:** mailbox; principal; boot; nonce; key-agreement public key
(1,216).

**Generation statement:** host identity; tenant; mailbox; nonce; current
generation (4); host time (8).

**Revocation snapshot:** authorization domain; version (8); issued (8); expires
(8); list of revocation IDs (at most 64). It is complete, not a change set. An
authority refuses a lower version, and delivers nothing under a domain whose
snapshot has expired. A domain needing more than 64 live revocations rotates its
key.

**Recovery effective:** box identity; recovery digest; started (8); effective
(8); new owner public key (32).

**Acknowledgement:** permit digest; outcome (1); reason code (2).

**Disposition:** core digest; disposition (1); reason code (2); epoch (8);
observed (8); authority generation (4); reply core digest (optional, present
exactly for replied).

**Working key certificate:** host identity; tenant; authorization domain;
mailbox; generation (4); working public key (32); not before (8); expires (8);
retires generations up to (4).

**Challenge:** mailbox; principal; boot; host time (8); encapsulation algorithm
(2); encapsulated key (variable); sealed 32-byte secret (48), with context
`"mvm.mailbox.v3.challenge" || 0x00 || mailbox || principal || boot`.

**Enrollment:** mailbox; principal; plan identity; boot; epoch (8); signing
public key (32); key-agreement public key (1,216); challenge digest; secret
digest; attestation (optional: type (2), evidence (variable, at most 16,384));
list of supported suites (2 each; the record version fixes the format).

**Directory:** mailbox; directory version (8); list of entries (principal, role,
signing public key, key-agreement public key, enrollment digest, boot, epoch),
at most 18.

**Capability:** capability ID; issuer; subject; tenant; authorization domain;
mailbox; recipient principal; operations (2); kinds (1); classes (2); highest
priority (1); content types (list, at most 32, each variable, at most 128);
handling time per attempt in ms (4); attempts (1, 1 to 8); may carry (1); maximum
padded body size (4); messages per minute (4); outstanding calls (4); queue bytes
(8); minimum and maximum epoch (8, 8); policy epoch (8); not before (8); expires
(8); revocation ID. V3 has no delegation. The authority enforces everything it
can see; the receiving guest enforces content types after opening, from the
capability delivered with the permit. Supervision class or priority is accepted
only from a principal the signed topology names as a supervisor.

**Roster:** box identity; roster version (8); owner public key (32); recovery
public key (32); recovery waiting period (8); host long-term authority key (32);
list of devices (principal, signing public key, key-agreement public key, rights
bits (2)), at most 16.

**Owner recovery:** box identity; owner public key it replaces (32); new owner
public key (32); issued (8).

**Recovery cancellation:** box identity; recovery digest.

**Manifest:** result ID; part count (2, 1 to 256); total bytes (8); whole-result
digest; list of part body commitments.

### Replies and results

The authority holding a call is the only place its reply is committed. The
permit for a call lists the caller's reader slots, taken from the caller's
directory record, and the reply core must list exactly those readers. A reply
core names the call's core digest as in-reply-to and the permit's digest as its
capability ID. The replier submits it to the call's authority, which accepts it
while the call is not expired or finished, the replier's epoch is current and the
permit was issued to its boot (or device session), even after the attempt
deadline. It commits "replied", naming the reply core digest, and then forwards
the reply with that signed disposition to the caller's return mailbox, repeating
until it holds that authority's receipt. The caller's authority accepts a reply
only with such a disposition, once per reply core digest. A retry of the
committed reply gets the same disposition; a different reply is refused. A
carried call gets a new permit, which is the fresh permission.

A large result is a manifest message (part 0) then parts 1 to the part count.
Each core states count and total bytes; parts after 0 also name part 0's core
digest. The authority reserves for the whole when it accepts part 0, accepts a
part only from the same sender, boot, epoch and mailbox with an unused number
within the count and total, and permits no delivery until all are accepted. The
result is one unit of delivery state, that of part 0: acknowledging a part means
only that it is held, no part finishes before the result does, and after a
takeover every part is delivered again. All parts expire together. The receiving
guest shows nothing until every commitment and the whole digest match. When the
result answers a call, part 0 is the reply, and the reply commits when the last
part is accepted.

### Order of checks on untrusted input

Length and prefix; full decode; sender signature against enrolled keys;
capability, tenant, epoch, time and revocation; quota and evidence reservation;
body commitment equals the digest of the submitted nonce and ciphertext;
ciphertext length equals the padded size plus the tag; every lock's signature
and core digest; every required reader has a lock. Only an envelope passing all
of these consumes a message identity, so a copy damaged on the way cannot block
the sender's retry. Only then is any key-encapsulation or decryption performed. Expensive operations are never
reachable by an unauthenticated sender.

## 5. Delivery, takeover and restart

### Message states

The authority records, beside the state, the epoch a message was last delivered
to while unsettled. Such a message is **held** by that epoch even after its
attempt deadline passes or the receiver asks for a retry.

| State | Event | Next |
| --- | --- | --- |
| Pending, never delivered | Permit | Leased |
| Pending, never delivered | Takeover | Unchanged |
| Pending, held | Permit to the same epoch | Leased, one more attempt |
| Pending, held | Takeover | Carried if eligible, else finished unavailable |
| Leased | Processed | Finished (processed); a call goes to awaiting reply |
| Leased | Refused for good | Finished (dead-lettered) |
| Leased | Still working, first time | Leased, deadline extended once, within the same caps |
| Leased | Retry later, or deadline | Pending, held; finished (given up) if no attempt remains |
| Leased | Takeover | Carried if eligible, else finished unavailable |
| Leased | Committed reply | Finished (replied) |
| Pending held, or awaiting reply | Committed reply | Finished (replied) |
| Awaiting reply | Takeover | Carried if eligible, else finished unavailable |
| Carried, no permit yet | Permit to the promoted copy | Leased, carried |
| Carried, no permit yet | Takeover | Unchanged |
| Leased, carried | Processed or reply | As for leased |
| Leased, carried | Retry later, refused, deadline or takeover | Finished (given up, or dead-lettered if refused) |
| Any unfinished | Expiry | Finished (expired) |
| Any unfinished | Permission revoked or expired | Finished (permission stopped) |
| Finished | Anything | Unchanged. No permit is ever issued again |

Refusal before acceptance consumes no identity and creates no state. Supervision
messages are the exception to the carry rules: at takeover they stay pending for
the new copy, take no handover, and end only by processing, refusal or expiry;
a newly current controller also reconciles from the host's epoch record.

Acceptance means the destination stored the message. Delivery means a permit was
issued. Acknowledgement means the receiving mailbox service reports the
application's outcome. A reply is a separate message. None implies another.

### Delivery and commit order

A permit answers one signed receive request and names its digest. The guest
counts the permit's duration from when it sent the request, accepts one permit
per request, remembers permit and finished core digests for the boot, and
refuses a permit whose deadline is below its time floor. A permit held back by a
carrier therefore arrives already expired.

For every transition the authority first makes the journal record durable, then
appends the audit entry durably, and only then releases any signed record or acts
on the change. On restart, a journal record without its audit entry gets the
entry before anything else happens. Nothing signed leaves the authority ahead of
both.

### Rules

- A permit is bound to one boot, epoch and key. Attempts follow the capability.
- Takeover: the old VM is destroyed and confirmed gone, or its isolation proven
  as ADR-064 section 5 allows (across hosts, its lease has lapsed), the gate
  moves the epoch, the old permits die, then the promoted copy may receive
  permits.
- Eligibility to be carried, following ADR-064 section 5: a call needs both its
  core and the signed plan to allow it (ADR-057 D4); a cast needs to be marked
  safe to repeat. A message accepted and never delivered is simply owed to the
  promoted standby.
- Anything carried gets one handover and one attempt, recorded durably first.
- A replacement booted later cannot open older messages. The sender keeps an
  unacknowledged message and adds a lock; if the sender is gone and no keeper
  was named, the message resolves unavailable.
- A reply after the caller's epoch ended is delivered to the promoted caller as
  its predecessor's outcome only when the call saved an operation ID; otherwise
  it is recorded and refused.
- A critical message's operation ID is saved in the sender's state cell before
  it is sent.
- Groups: one body, one core per member, independent delivery.
- Two hosts: critical messages and those with an operation ID are accepted once
  both hosts store them, others once one does; the receipt says how many.
  Cross-host delivery waits on the lease protocol of ADR-064 section 15.

### Time and restart

A host establishes message age after reboot only with a clock it can show is
trustworthy, saves the latest time seen before relying on it, refuses an earlier
reading, treats doubt near a deadline as expired and never extends one.

Call: the host's status counts as trustworthy when its time service reports it
synchronized to an authenticated source, or a battery-backed clock reads at or
after the saved time and the platform reports no power loss. The doubt margin
is an operator setting with no built-in value. Gate: each supported host
platform needs a witnessed way to read that status; a platform without one
refuses.

A restarted authority rebuilds pending, leased, carried and finished state from
the journal before issuing any permit. It never grants a second handover or
revives a finished message.

## 6. Records, limits and capacity

### Signed plan fields

A V3 mailbox grant states: format version and suite; durability and retention;
the authorization-domain key that signs capabilities; the long-term authority
keys to pin; whether a standby reads and may be delivered to; carry permission;
guest key age and message count; whether attested enrollment is required;
keeper choice, its public keys and any hardware
requirement; investigator readers and keys; and, for a sandbox, the pinned owner
key. Call: this replaces the
`service_blind` selector on the current grant, which has never admitted a
launch, instead of giving its two commitments a new meaning.

### Host settings

Without built-in values: ceilings for the three capability limits; reserved
journal and audit capacity for supervision and critical traffic; working-key
lifetime; clock doubt margin. A missing setting means the V3 mailbox does not
start, and diagnostics name it.

### Audit events and their bounds

| Event | Identity used to deduplicate | Most per message |
| --- | --- | --- |
| Accepted | core digest | 1 |
| Permit issued | permit digest | 9 (at most 8 attempts, the ninth permit being the single promoted-copy handover permit; the handover record is charged separately below) |
| Acknowledgement, extension or receiver refusal | permit digest and outcome | 18 |
| Handover recorded | core digest | 1 |
| Reader lock added | core digest and reader key | 8 |
| Keeper release or refusal | permit digest | 9 |
| Finished (one disposition) | core digest | 1 |
| Late or duplicate reply | reply core digest | 1, then aggregated |
| Permission stopped, expired, given up, unavailable | the finished entry | 0 extra: each is the one finished disposition |
| Device message, per device reader | permit digest | 2 permits and 2 acknowledgement outcomes |

Not per message: working key issued or retired (generation); enrollment (boot
and key); roster and recovery change (version); clock refusal and ordinary
refusals (aggregated).

Every conditional path is either a row above or a refusal aggregate; none is
uncounted. Reader locks added after acceptance are bounded at 8 whatever the
reader count, and a device message's locks are covered by its acceptance entry.

Decided 2026-12-05: refusals aggregate by sender, mailbox and reason,
with at most 256 live keys per mailbox and the rest in one overflow key. A
window is a count of events or a span of the boot's monotonic clock, never wall
time, so an untrusted clock cannot reshape it. Counters are lower bounds,
stop at the 64-bit maximum, keep a saturated flag and never wrap. A refusal is
returned at once only if the aggregate's reserved space exists; the count
reaches durable storage within one flush interval, so a crash can lose at most
that interval's counts. When a count write fails the mailbox stops accepting and
recovery writes a gap entry. The alternative, a durable aggregate update before
every refusal, costs a write per refusal and is a denial-of-service lever.
The maintainer accepted this recorded loss, with the gap entry, on 2026-12-05.

Every field is length-bounded. The 2,048 byte figure is a candidate for the
complete signed line, including envelope, signature, chain hash and worst-case
escaping; earlier journal lines reached about 16.5 KiB, so it is not accepted
until measured. Reservations use the measured maximum, checked before the
journal append. Entries never hold bodies, keys, plaintext digests
or payload-derived errors. A result's whole digest stays inside the encrypted
manifest.

### Minimum budget

Acceptance reserves, per message: the stored envelope twice (journal and
compaction) plus 48 audit entries and their records at 2,048 bytes each in the
journal and in the audit chain (the per-message rows above sum to at most 48).
For a body padded to 64 KiB with two readers this is about 330 KiB; for 1 KiB,
about 200 KiB. A message to devices adds up to four entries per device reader,
about 450 KiB more for sixteen devices. A manifest reserves for all its parts at once. A plan whose
declared storage cannot hold its outstanding calls, holders and one handover,
plus fixed state, is refused before the mailbox is ready, with the missing
amount named.

Gate (measurement and #4622): these figures are arithmetic on proposed bounds.
The audit and retention work must confirm that entries and checkpoints fit, and
the measurement must show the real sizes, before they are frozen. The existing
journal's attempt reserve is not reused.

## 7. Sandboxes

| Requirement | Design |
| --- | --- |
| S1 enrollment without a topology | The box pins an owner key; the roster it signs is the only list of readers. A hosted service carries it |
| S2 device keys | One principal and key pair per device, rights per device, at most 16; removal is a higher roster version and cannot retract earlier locks |
| S3 large results | Manifest and numbered parts; capacity reserved for the whole; nothing visible until every part verifies; expiry reclaims |
| S4 waiting questions | Question is box state keyed by operation ID; no keeper by default; sender re-locks after a box restart; permissions must outlast the wait; resent as a new message only after a definite refusal, keeping the first deadline |
| S5 one answer | One durable compare-and-commit by the authority after checking the device's current right |
| S6 free text | `task` only, sandbox mode only, under the five conditions in the application-access contract |

A device is a principal with role device whose enrollment is its roster entry.
In receive requests and permits its boot is a random per-session value and its
epoch the roster version; the sender enrollment digest is the roster digest. A
device's own send or task core uses the roster digest as capability ID, with its
rights taken from the roster and its limits from the box's mailbox grant; a reply
uses the permit digest like any reply. The authority enforces rights by class:
task needs the task right, a reply to a question needs answer.

A question is a call from the box listing the permitted devices as readers. A
message whose readers are devices is not leased: the authority issues each device
its own permit, at most two per device per message, without blocking the others,
and the message stays pending until it is answered or expires. "One answer" is
the one-reply commit.

Owner recovery: the roster carries the recovery public key, shown to work during
setup. A recovery replaces only the owner key it names, whatever rosters that
owner publishes meanwhile. The host authority starts the waiting period by its
trustworthy clock when it first accepts the recovery, and tells the devices. A
cancellation signed by that owner voids the recovery digest for good. When the
period ends uncancelled, the authority signs a recovery-effective record; the new
owner then signs a roster at a higher version, which guests and devices accept
only together with that record. The highest roster version, the current owner and
cancelled digests are host-held box state, and no party accepts a lower version
than it has seen. A carrying service can neither replay nor forge these; a
rolled-back or compromised host can.

## 8. Packs, versions and upgrades

Decided: V3 works for every kind of pack; a pack whose software predates V3 is
refused when its plan asks for V3, until republished; nothing adds mailbox
software to a pinned artifact; a replacement states its formats and suites and
is refused if they do not cover the plan.

Call: every guest runtime artifact's signed metadata lists the mailbox formats
and suites it supports, and admission compares that list with the plan for every
launch source, before the VM boots. The running guest's enrollment must match.

| Launch source | Where the runtime comes from today | Left to trace |
| --- | --- | --- |
| OCI image; bare kernel and root filesystem | The running release's guest runtime | None |
| Signed bundle | Overlay and initial ramdisk named by the image set the bundle pins | How a republished set carries a V3 runtime |
| Template and pinned template revision | The running release's guest runtime: the overlay selection falls through to the overlay keyed by the running `mvmctl` version, or a pinned version only when it equals that version (`crates/mvm-client/src/launch/runtime_source.rs:221-281`). The template supplies none | None |
| Registry pack | The pack supplies kernel and root filesystem only; its boot config "lacks authenticated runtime attachments" (`crates/mvm-core/src/registry_pack_boot.rs:515-519`), and the same overlay selection attaches the running release's runtime afterwards | None |
| Wasm module | None; the host runtime holds keys, recorded as weaker and refused where VM isolation is required | None |

Traced on 2026-12-05: template, pinned template and registry-pack launches take
their guest runtime from the running release, as OCI launches do. Only the
signed bundle carries its own runtime, and it is verified against the release
manifest (`attach_cli_runtime`, `crates/mvm-client/src/launch/bundle_runtime.rs:305-391`).
So the list of supported mailbox formats and suites belongs in the signed
release manifest's per-architecture declaration, which already carries
`protocol_version` and `min_supported_protocol_version`
(`crates/mvm-build/src/guest_runtime/evidence.rs:99`). One check there covers
every launch source, and a republished bundle carries a V3 runtime by pinning a
V3 release. A pack's own metadata declares no mailbox formats and need not: the
pack cannot change which runtime attaches.

The declaration struct `RuntimeAssembly` rejects unknown fields
(`crates/mvm-build/src/guest_bins/assembly.rs:28-39`), and a bundle mirrors the
protocol fields and checks them against the signed release
(`crates/mvm-core/src/plan/bundle/declarations.rs:317`;
`crates/mvm-client/src/launch/bundle_runtime.rs:345-354`). So the new field is
added in both places, as an optional list that defaults to empty. A launch
reading a release published before V3 sees an empty list and refuses a plan that
asks for V3, which is the intended result. An older `mvmctl` reading a newer
release refuses it as an unknown field, which is also acceptable because each
`mvmctl` verifies the release it ships with.

Where the service runs: the guest agent already binds the mailbox listener on
vsock when the launch sets `mvm.mailbox=1`
(`crates/mvm-agentd/src/bin/mvm-guest-agent/mailbox.rs`), and that glue does not
depend on the backend. Today's queue and derived keys sit in a host-side
per-VM `mvm-mailbox` process (`crates/mvm-client/src/mailbox.rs`); V3 retires
that holder. Not yet shown: that a V3 service in the guest survives a live
takeover on Firecracker as well as on HVF. That is a per-backend test in the
build plan, not something this trace settles.

Supervision messages stay on the current envelope until a topology is admitted
that names V3. One topology uses one format.

## 9. Threat model

Adversaries: a malicious or compromised sender or receiver application; a
compromised storage, scheduling, relay or hosted coordination service; a
forger or replayer of any record; a stale copy, epoch, key or permission; a
resource exhauster; a stolen device or recovery key; and failures of power,
disk, clock and link.

| Threat | Answer | Limit |
| --- | --- | --- |
| Service reads bodies | Bodies sealed in the guest | Compromised host on ordinary hardware reads guest memory and can enroll a false key |
| Sender shows readers different values | Signed key fingerprint and body commitment | None known |
| Sender omits the standby | Required readers derived by the destination | A pair with no enrolled standby is accepted and the receipt says so |
| Replay, reorder, duplicate | Message identity, byte-identical core, permits, bounded dedup | At-least-once; handlers must be idempotent |
| Stale copy acts | Gate, destroy before promote, permits die | Cross-host needs the lease protocol |
| Poison message cascade | One handover, one attempt | A good message can be lost to two unrelated failures |
| Exhaustion of queue, journal or audit | Reservation before acceptance; separate critical reserve | A critical sender can exhaust its own reserve |
| Leaked working key | Rotation under a rising generation | A guest that has not seen the newer one accepts the old until expiry |
| Compromised application | Cannot read the key | Can misuse the mailbox while it runs |
| Compromised idle standby | Stated limit | Reads everything sent to the pair |
| Investigator key | Only where the signed plan names it | Reads every message it is named for |
| Rolled-back storage | Chain and saved time | Whole-host rollback is not detected |
| Stolen recovery key | Waiting period, notice, cancellation | Unstoppable once the owner key is also lost |
| Recorded traffic and a future quantum computer | Hybrid encapsulation | Signatures stay classical |
| Agent acts on planted text | The five task conditions | It can send data to any allowed destination |

## 9a. Speed and confidentiality requirements

Added at the maintainer's request on 2026-12-05. Items marked "gate" are ideas
that stay unadopted until the section 11 measurement supports them.

### Speed

- The cost of a transition is expected to be dominated by durable writes, not
  cryptography. Critical hosts require flash storage.
- Gate: group commit, several records sharing one flush, while keeping the
  order journal, then audit, then release.
- Gate: a hot supervision pair may hold a short window of pre-issued permits.
  Each permit still binds one boot, epoch and key and dies at takeover.
- A miss against the 300 ms acceptance and 100 ms to 2 s takeover targets
  changes the design, not the targets.

### Confidentiality now

- A guest key-agreement key is replaced after a short, operator-set number of
  messages or minutes with no built-in value, and destroyed once nothing is
  locked to it. This limits what a stolen key reveals.
- Keys stay out of swap, core dumps and snapshots, and are wiped after use.
- Cryptographic code is constant time where the library allows it; the library
  review checks this.
- Stated limits: padding hides body size but not timing, and audit entries show
  who communicates with whom and when.

### Keeping later confidentiality possible

Option B of #5544, sealing routing and permission details, is not built. To keep
it possible: a change in what is visible is a new format version, never a silent
change; admission decisions use a small visible part of the core; and the
destination's verdict on sealed data needs its own design. Attestation evidence
already has a place in the enrollment record.

## 9b. Audit roots and V3 state

Proposed on 2026-12-05 against the audit work's approved generation-scoped,
non-reusable roots, per-root retirement certificates and durable
ever-registered witness (#4622). Their agreement on these points is still
needed.

- Authority key generations and audit root generations are independent
  counters. No record uses one for the other.
- A root's identity binds tenant, authorization domain and signed plan,
  destination workload, mailbox address, execution epoch and the destination's
  enrolled commit key, never a guest or keeper key. The authority's working key
  is not the commit key. Replacing a guest, working or keeper key, at boot, by
  age or count, or at authority rotation, neither starts nor ends a root. Changing
  the commit key needs an authenticated key transition under the same root.
- A handover links the old and new epoch roots under the single epoch gate. A
  root does not retire while a handover, a carried message, a given-up record or
  a result's parts are outstanding for it, nor before every audit completion,
  the receipt and deduplication horizon and expiry plus retention have passed.
  Capacity for the new root is reserved before accepting work owed across a
  fence.
- The ever-registered witness covers tenants, boxes and roots, including
  sandboxes. It is not a device registry: a device's removal and re-registration
  need their own durable, non-reusable generation and revocation record under the
  V3 authority, and the root marker alone is not claimed to stop device replay.
- The saved latest time seen is one high-water per host, shared by all roots,
  persisted before any time-dependent decision and surviving root and key
  rotation. It has one host-level owner outside any mailbox journal, advanced
  by monotonic compare-and-swap with a durable write before any acceptance,
  expiry or retirement uses it. Roots read it and never write it. The audit
  work recommends the policy coordinator's workload-store write lane as owner:
  a small versioned record (time, sequence, clock source or its proof, prior
  digest) with crash-safe two-slot updates and a same-host anchor tied to the
  canonical sequence. A mailbox gets a bounded proof only after the record is
  durable and rechecks it per time-dependent decision. It is not a timestamp in
  the existing ledger rewritten per permit. The coordinator's owner must review
  it, and its cost is measured against the 300 ms and 2 s targets. It is covered by the journal's rollback rules, which do not detect
  rollback of the whole host; a stronger cross-host age claim would need an
  external anchor and a trusted-clock source, and none is claimed. Its storage
  format belongs to #4622, which may own the journal format once this storage
  contract is accepted.
- Neither the existing four-attempt reserve nor the existing audit mapping is
  assumed to cover V3.

## 10. Assurance and tests

| Bar | How it is met |
| --- | --- |
| 1 Threat model | Section 9 |
| 2 Bytes and second implementation | Section 4; vectors for every record and every refusal; a second implementation written from this document alone, in another language, run in CI |
| 3 Library review | The gate in section 4 |
| 4 Fuzzing | One target per record decoder, the envelope, and body decoding after decryption |
| 5 Checked model | Exhaustive exploration of delivery, takeover, handover, reboot and authority restart, proving: one current copy; no permit after a finished state; at most one handover; no delivery without a record. Call: an explicit state-space test in the tree, with no new tool |
| 6 Refusal and takeover tests | Every refusal in this document through the real request path; takeover live on each backend that claims pairs, pairing old and new builds |
| 7 Cost and recovery | Section 11 |
| 8 Adversarial review | An independent reviewer after the service slices, findings closed |
| 9 Claims | None added until its tests pass |

Behaviour tests build on the conformance and scenario harness and cover each
operation and failure path.

## 11. Measurement

Before the format is frozen, a throwaway program measures, on an Apple Silicon
Mac and on a Linux host with rotational and flash storage: sealing and opening
with suite 1; signature work per message; record sizes; durable writes per
accepted and delivered message; and authority restart time with a full journal.
It needs the maintainer's separate approval, since it is code written before
this design is accepted. Results are judged against the 300 ms acceptance
percentile and the 100 ms to 2 s takeover target; a miss changes the design, not
the target.

First results, 2026-12-05, Apple M4 Max, internal flash, from a throwaway
program kept outside the repository. The host was heavily loaded (load average
about 200), so these are not reportable figures. CPU timings were tight and
fsync timings noisy. The `x-wing` crate was used as it stands, with no check
against draft 11 vectors.

| Step | p50 | p99 |
| --- | --- | --- |
| Hybrid encapsulate / decapsulate | 0.12 ms / 0.19 ms | 0.13 ms / 0.38 ms |
| Ed25519 sign / strict verify, 1.4 KiB | 0.023 ms / 0.045 ms | same |
| AES-256-GCM seal 1 KiB / 64 KiB / 1 MiB / 2 MiB | 0.0005 / 0.025 / 0.40 / 0.80 ms | 0.001 / 0.034 / 0.41 / 3.4 ms |
| One 2 KiB append with a full flush | 4.4 ms | 10.9 ms |
| Journal then audit, two flushes | 9.5 ms | 18.2 ms |
| Eight records, one flush per file | 9.7 ms | 25.4 ms |
| Verify a 16 MiB audit suffix (256 lines of 64 KiB) | 27 ms | 34 ms |

Linux, AMD Ryzen 5 3600, rotational disks (the host has no flash), ext4,
kernel 6.1, load average under 1.3 and no CI job running, the same program:

| Step | p50 | p99 | max |
| --- | --- | --- | --- |
| Hybrid encapsulate / decapsulate | 0.13 / 0.22 ms | 0.14 / 0.23 ms | 0.31 / 0.23 ms |
| Ed25519 sign / strict verify | 0.021 / 0.038 ms | 0.024 / 0.040 ms | 0.025 / 0.052 ms |
| AES-256-GCM seal 64 KiB / 1 MiB / 2 MiB | 0.026 / 0.42 / 0.84 ms | 0.030 / 0.72 / 1.2 ms | 0.060 / 0.91 / 1.8 ms |
| One 2 KiB append with fsync | 33 ms | 42 ms | 108 ms |
| Journal then audit, two fsyncs | 67 ms | 75 ms | 159 ms |
| Eight records, one fsync per file | 67 ms | 147 ms | 279 ms |
| Verify a 16 MiB audit suffix | 17.7 ms | 17.7 ms | 17.7 ms |

On this host the two ordered flushes alone use most of a 100 ms takeover
budget, which supports requiring flash for critical hosts. The Mac figures above
are from a loaded host and are indicative only.

Reading: cryptography per message is well under one millisecond; durable writes
dominate, as expected, and batching eight records costs about one record, so the
group-commit gate looks worthwhile. Linux flash, the authority restart and the full admission path are not yet
measured, and no flash host is available on the Linux machine used.

## 12. Build order

1. Library review, measurement, and tracing the two pack rows.
2. Records, codec, vectors, second implementation and fuzz targets.
3. State-space model.
4. Sealing and opening, building for guests and WebAssembly.
5. Authority keys, enrollment, acceptance and capacity, with #4622.
6. Guest mailbox service, permits, acknowledgements, restart.
7. Calls, replies, groups.
8. Takeover and handover, with ADR-064's standby work.
9. Key keeper.
10. Sandbox roster, recovery, devices, large results, answers, then `task`.
11. Two hosts, after the lease protocol; hosted relay, after the #5057 hold.

Application send paths stay refused until their slice and the assurance rows
that apply to it pass. Critical pairs come before sandboxes.

## 13. Left to the builder

Internal module boundaries; the crate that holds sealing code, provided it
meets the portability rule; the on-disk journal layout, owned by #4622; and
command and diagnostic wording.

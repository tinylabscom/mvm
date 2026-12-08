# Mailbox V3 design and byte contract

Backing: preview
Validation: none — nothing here is implemented, accepted or wire-visible, and no claim changes.

Status: Proposed, 2026-12-04. The maintainer raised compromised-host
mitigation and the post-quantum requirement and asked for the plan; the text
added for both has not been reviewed by them. Seven independent reviews were
answered; the changes answering the seventh have not been reviewed. ADR-057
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
| Long-term authority signer | The resident per-tenant signer helper, under a purpose that signs only working-key certificates and generation statements for mailboxes in admitted plans | Long-term authority key, per host and tenant | Certify and retire working keys |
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
enrollment per boot. A rotation is a rotation request in the same boot,
signed by the previously enrolled signing key and answered by a new challenge
for the new keys, so an application started afterwards cannot enroll. A restart of the guest mailbox service does not start a new boot: the boot value
changes only with the VM's own boot, so no further enrollment is accepted for that
boot and the mailbox is unavailable until the VM reboots, which is the price of
keeping an application from enrolling. A principal's
role comes from the plan; an enrollment for a role the plan does not list for that
principal, or from a fenced or superseded epoch, is refused.

An authority records every call it sends with the call's destination mailbox; that
record is how it verifies a forwarded disposition.

A receipt, permit or disposition carries an authority generation that must equal its
certificate's generation; a directory and a challenge are checked under the
certificate presented with them.

Certificates travel with the records they certify: the authority presents its
current working-key certificate with the challenge and with every directory
response, and a verifier holding a record under another key identifier fetches
that key's certificate from the issuing authority by key identifier and
generation. A record under a key with no certificate that chains to a pinned
long-term key is refused. A certificate is judged at the verifier's own time of first
seeing a record, not at a time the record states. A record first seen by the
verifier after its certificate has expired or been retired is refused; a repeat of
a record the verifier already holds durably, such as a retried receipt or a
forwarded disposition, is judged at its first-seen time and still verifies. A
directory is judged at the verifier's current time. A guest or device takes its time
as its floor plus the monotonic time since the floor was set. A forwarder whose
signed disposition has aged past its certificate re-signs the same decision under
its current key, with every field unchanged except the observed time and the authority generation. Routine
rotation never sets retires-up-to. Retiring a leaked key is a
new certificate whose retires-up-to reaches its generation, so records signed
under it and first seen afterwards are refused. Certificates are kept until the
last record under them has expired plus the retention window. A
challenge is single use, expires within the host's challenge lifetime, and only
one is outstanding per slot. A guest never accepts a host time later than the expiry of the working-key certificate
the time is signed under, so one signed far-future time cannot raise its floor. A guest refuses a working-key certificate below the
generation in its statement, so a retired key cannot be introduced to a fresh
boot. The lowest generation a verifier accepts does not apply to a repeat of a
record it already holds durably, except a directory. A working key is certified
under one generation only.

A supervision-class core from a sandbox supervisor is signed by the destination authority's
working key, not by an enrolled sender key, and needs no directory entry; this is
the one exception to the sender-signature rule.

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
  to 36; devices 0 to 16; a result manifest holds exactly one commitment per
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
  recovery names a new owner different from the old; attempts in a capability are 1 to 8, and in a
  permit 1 to 9; a capability's minimum epoch is not above its maximum
  and its expiry is after its not-before time; a capability's maximum padded
  body size is a power of two from 1 KiB to 2 MiB; a core with the may-be-carried
  bit set also has the safe-to-repeat bit set, and so does every supervision-class
  core; a permit has attempt 9 exactly when
  its handover byte is 1. A certificate's retires-up-to is below its own
  generation. Two directory entries for one (principal, role) differ in key
  state, and a lone entry may be either state. A receive request without a core
  digest has no further rule.
- The envelope maximum is 2,202,010 bytes, an upper bound rather than the exact sum of the stated maxima. A manifest carries the common prefix
  (type 12) and is unsigned. The digest of an unsigned record is the SHA-256 of
  all its bytes.
- Directory entries ascend by (principal, role, key identifier), with at most two
  entries for one (principal, role): its current key and one retiring key.
  Content types and revocation IDs ascend bytewise.
- In every set of operations, kinds, classes and rights, bit n has the value
  1 << n. Only the receipt's readers-present set numbers from the most
  significant bit.
- The encapsulated key in a lock or a challenge is exactly 1,120 bytes. A key
  identifier in a directory entry is the SHA-256 of that entry's key-agreement
  public key, as for a reader. In a result, "body" means the body ID, padded
  size and body commitment (the key fingerprint is not one: a part's equals part
  0's), and the part-0 digest in a later
  part equals the digest of part 0's core.
- A generation statement's roster version is 0 exactly when its roster digest is
  all zero; either alone is refused.
- A counter in a receive request or a rotation request is at least 1; the
  check that it exceeds the last one seen needs the authority's state and is not
  a decoder's.
- The first version of a roster, directory or revocation snapshot is 1, and the
  first generation of a working key or generation statement is 1; 0 is refused.
  The authority accepting a roster, revocation snapshot or generation takes only
  the next one after the one it holds, or the one it holds again. Holders order
  directory records by (generation, version) and may skip.
- A supported-suites list advertises: unknown values in it are kept. Refusing
  unknown suites applies only to the suite in the common prefix.
- Cross-field rules: result part 0 carries no part-0 digest, and later parts
  carry one; a reply digest is present exactly for the replied outcome; caller
  readers are empty unless a reply is allowed. A decoder does not forbid
  in-reply-to or return mailbox on other kinds; policy checks their meaning.
- Strict signature verification is the cofactorless equation of RFC 8032, and it
  refuses a small-order public key, a small-order R and a non-canonical S.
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
with spaces replaced by `-`. Verification uses the bytes as received and the strict Ed25519 rules: canonical encodings only, no small-order keys. A signature that breaks several rules is refused for the first of these, in order: the signer key identifier is not the SHA-256 of the key, the key is not on the curve, the key encoding is not canonical, the key is of small order, the same three for the signature's R, S is not below the group order, and last the equation does not hold.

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
audited, and `x-wing` states that it matches draft 06; its vectors were compared
with draft 11's below. Fallback: assemble the combiner over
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

Internal review on 2026-12-06 (one reviewer, not an independent audit; no
external cryptographer has reviewed this): crates read were `x-wing` 0.1.1,
`ml-kem` 0.3.4, `module-lattice` 0.2.4, `ctutils` 0.4.9, `cmov` 0.5.4 and
`sha3` 0.12.0. Source reading found the rejection path constant-time by
construction. A timing experiment on an Apple M4 Max (300,000 samples per
class, host heavily loaded) showed no ciphertext-dependent timing, valid versus
rejected included, but could not separate key-dependent timing in key
generation and decapsulation from a branch-predictor effect, so that is not
established. Not established for x86-64 Linux, aarch64 Linux or wasm; the
wasm build takes the `cmov` software backend, which its own source says cannot
promise branch-free output, so V3 makes no constant-time claim for wasm, and a
secret key is kept out of any wasm module unless that exact engine is
measured. The suite pins these crate versions with the `zeroize` feature on,
any version change re-runs the vectors, and the HPKE suite identifiers are KEM
0x647a, KDF 0x0001 and AEAD 0x0002. Zeroization is shallow (transient hasher
and expansion state are not wiped), so a key lives in a short-lived service and
is never cloned. Non-contributory X25519 input is accepted by the library by
default and is not exploitable because the combiner binds the X25519
ciphertext; a version change must re-check that.

Gate: adoption still needs a cryptographer's statement for the wasm build and the other targets, and a cryptographer's review of how the protocol binds the output. The security posture document must be rewritten when the dependency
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
| 14 | directory | Authority working key | 49,152 |
| 15 | capability | Authorization-domain authority named in the grant | 8,192 |
| 16 | recovery cancellation | Owner key | 256 |
| 17 | receive request | Receiver | 512 |
| 18 | enrollment request | Unsigned; bound by its channel | 1,536 |
| 19 | generation statement | Long-term authority key | 512 |
| 20 | revocation snapshot | Authorization-domain authority | 4,096 |
| 21 | recovery effective | Authority working key | 256 |
| 22 | rotation request | Current enrolled signing key | 1,792 |
| 23 | approval answer | Device signing key | 512 |

Widths: host identity, plan identity, box identity and every principal, mailbox,
tenant, domain, boot, message, correlation, capability, operation, group, body
and result identifier are 32 bytes; epochs, versions of directories, rosters,
policies and group membership are 8; generations 4; content version 2.

Values: kind: call 1, cast 2, reply 3. Role: active 1, standby 2, keeper 3,
investigator 4, device 5. Class: application 1, supervision 2, sandbox command
3, sandbox task 4, sandbox question 5, result part 6. Priority: ordinary 0,
critical 1, supervision 2. Receipt outcome: accepted 1, duplicate 2 (returned only when the original receipt is no longer retained; a retry otherwise gets the original receipt's bytes). Tier:
ephemeral 1, local durable 2, witnessed durable 3. Acknowledgement: processed 1,
retry later 2, refused for good 3, still working 4. Disposition: expired 1,
unavailable 2, given up 3, permission stopped 4, dead-lettered 5, late 6,
replied 7, processed 8, answered 9. Encapsulation: `0x647a` 1. Rights bits: send 0, task 1, answer 2,
read 3, approve 4. Reason codes: none 0, takeover 1, attempts exhausted 2, revoked 3,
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

A core's expiry may not be later than its capability's expiry, or for a reply the
call's expiry; replay evidence
and reservations last until that expiry plus the retention window. Messages with
the same sender and ordering scope get their first permits in sequence order
(not finishing order). A gap blocks later ones until it is filled or the
ordering gap wait passes, a host setting with no built-in value; passing the gap marks its slots skipped, so
the expected number advances, and a message that arrives for a skipped slot is refused. Replies and supervision approvals take no part in ordering.
Sequences start at 1 in each boot and a scope is keyed by (sender, boot, scope); the
next expected is the lowest unfilled; the gap wait starts when the first later message is accepted behind the
gap; a message finished in any way fills its slot. A scope is live while it has an
unfinished message or until retention ends, scopes of an earlier boot do not count,
and a sender has at most 64 live scopes; one more is refused. Result parts after part 0 take no
part in ordering.

Message identity is (sender principal, message ID). The same identity with the
same core digest is a retry and gets the original receipt; with a different
digest it is refused.

**Body.** Plaintext is: content type (variable, at most 128), content version
(2), causation ID (optional), trace context (variable, at most 128), value
length (4), value, zero padding to the padded size. Padded sizes are powers of
two from 1 KiB to 2 MiB; the value is at most 1 MiB. A fresh 32-byte message key
encrypts it once (a result's later parts reuse part 0's key) with a random 12-byte nonce; associated data is
`"mvm.mailbox.v3.body" || 0x00 || sender principal || body ID || record version
(2) || suite (2)`, so the members of a group share one body. The fingerprint is
`SHA-256("mvm.mailbox.v3.key" || 0x00 || key)` and every reader checks it before
using the key. A key commitment, `SHA-256("mvm.mailbox.v3.keycommit" || 0x00 || key || nonce)`, travels with the body, and a reader recomputes it from its key and refuses a mismatch before decrypting: AES-GCM alone does not bind one ciphertext to one key, and without this a sender could craft one ciphertext that two members of a group decrypt to different plaintexts under two keys, each under its own signed core. The commitment is the SHA-256 of nonce, ciphertext, tag and key commitment. A
reader refuses a content type that does not fit the core's class.

**Reader lock**: core digest; reader principal; role (1); reader boot
(optional; absent for keeper and investigator); reader key identifier;
encapsulation algorithm (2); encapsulated key (variable); sealed message key
(48); lock signer (1: sender 1, keeper 2). Sealing uses the context `"mvm.mailbox.v3.hpke.lock" || 0x00 || core digest || reader principal || role || reader key identifier` and the core digest as associated data. A reader refuses a lock whose boot is not its own (keeper and investigator locks have none), or whose key identifier is neither its current nor its retiring key; a lock that fails both is refused for the boot. A hardware keeper adds an algorithm value;
the record does not change.

A signed record from an authority is accepted only under a certificate that names
the mailbox of the authority entitled to issue it, and the tenant and authorization domain of the plan. A
record with a mailbox field (challenge, directory, generation statement) needs a
certificate naming that mailbox. A receipt, permit or disposition names a core
digest, and the verifier finds that core in its own journal (a guest, in the
delivery bundle): the certificate
names the core's destination mailbox, or for a disposition accompanying a
forwarded reply, the mailbox of the call the reply answers. A recovery-effective
record is signed by a working key and chains to a pinned long-term key. Any other certificate is
refused. Acknowledgements are signed by the receiving guest, not an authority.

A lock is accepted only for a principal the core lists (for a reply, or one the
call's permit named), under a role the core
lists for it (or the standby role of a listed active principal when none was
enrolled at acceptance; "listed" here means listed by the core), from the core's sender or the plan's keeper, for a current
key in the directory (or, for a keeper or investigator reader, the plan's key
for it), on an
unfinished message. This holds whoever signed the lock, and for the sender's
own locks at submission: a retiring key gets no new lock, including one the
directory lists as retiring under any role of that principal. Principal and role must both match, for a permit's caller readers too. A lock to a directory key names that entry's boot, which a promoted standby keeps. Keeper and investigator locks have no boot, and a device has no directory entry, so no acceptance rule compares a device lock's boot. Locks are identified by
(principal, reader key identifier): a lock is never replaced while its key is in
the directory, so a promoted standby keeps the lock it was given even though its
directory role is now active and a new standby is added. Only locks for retired
keys are removed. At most 8 locks are added after acceptance; a message that
needs another is finished unavailable.

Rotation: a guest that rotates its key keeps the old key as the one retiring
entry while any message locked to it is unfinished, and the directory lists
both. New locks go to the current key; existing locks stay valid. A second
rotation is refused until the retiring key has no unfinished message or the
plan's key retirement window has passed, after which messages still locked to it
are re-locked by their sender or finish unavailable, never while a permit for the
retiring key is live. A sender gone for that purpose means no live enrolled key
for it in the directory, and the message finishes unavailable at once if no keeper
was named; otherwise it waits for a lock until its expiry. The guest never holds more than two keys per role. A retiring key may sign
acknowledgements and locks for messages issued before the rotation, and nothing
else: not cores, receive requests, enrollments or rotation requests. A signing key
listed as retiring under any role counts as retiring. A mailbox names at most 18 (principal, role) pairs, which is what bounds the directory. A new boot ends any lease held by the old boot, so the message is held and the
redelivery rules apply, and the new boot's enrollment
removes any retiring entry of that principal from the old boot, whose keys are
gone, and the authority removes entries of principals whose enrollment ended.

A reader's role in a lock and in the core records what it was when named.
Directory entries and permits state the current role.

**Envelope**: the common prefix; core (2-byte length and record); lock list
(each 2-byte length and record; at most 18); nonce (12); ciphertext with tag
(4-byte length); key commitment (32).

**Receipt:** core digest; outcome (1); tier (1); hosts holding (1); required
readers present (3-byte bit set in core list order); standby absent (1);
observed (8); authority generation (4).

**Permit:** receive request digest; core digest; receipt digest; receiver
principal; role (1); boot; epoch (8); reader key identifier; sender enrollment
digest; directory version (8); capability ID; attempt (1); handover (1); issued
(8); deadline (8); one reply allowed (1; 1 exactly when the core is a call and its capability's operations include reply, bit 2); caller readers (list of principal,
role; empty unless a reply is allowed); authority generation (4). The deadline is
the earliest of issued plus the handling time, the core's expiry and the
capability's expiry.

**Receive request:** mailbox; principal; boot; epoch (8); counter (8); nonce; core digest
(optional; the core of a message already held, for an extension, or part 0's core
for a result's part); part number (optional, 2; only with a core digest). Without
a core digest the guest asks for the next message.

**Enrollment request:** mailbox; principal; boot; nonce; key-agreement public key
(1,216).

**Rotation request:** mailbox; principal; boot; counter (8); nonce; new signing public key
(32); new key-agreement public key (1,216). The counter, journaled by the authority, must exceed the last one seen for that boot,
so a replayed request is refused; a new valid request replaces the outstanding
challenge. It is signed by the current enrolled signing key for that boot, not by
a retiring one, and answered by a challenge for the new keys. A rotation replaces
both keys; a request that reuses either one is refused.

**Generation statement:** host identity; tenant; mailbox; nonce; current
generation (4); roster version (8; 0 when the mailbox has no roster); roster
digest (32; zero when none); host time (8).

**Revocation snapshot:** authorization domain; version (8); issued (8); expires
(8); list of revocation IDs (at most 64). It is complete, not a change set. An
authority takes only the next version after the one it holds, or the one it holds
again, and permits nothing under a domain whose snapshot has expired: messages stay pending with their expiry still running. A domain needing more than 64 live revocations rotates its
key.

**Recovery effective:** box identity; recovery digest; started (8); effective
(8); new owner public key (32).

**Acknowledgement:** permit digest; outcome (1); reason code (2).

**Disposition:** core digest; disposition (1); reason code (2); epoch (8);
observed (8); authority generation (4); reply core digest (optional, present
exactly for replied).

**Working key certificate:** host identity; tenant; authorization domain;
mailbox; generation (4); working public key (32); not before (8); expires (8);
retires generations up to (4; 0 in the first certificate).

**Challenge:** mailbox; principal; boot; host time (8); encapsulation algorithm
(2); encapsulated key (variable); sealed 32-byte secret (48), with context
`"mvm.mailbox.v3.hpke.challenge" || 0x00 || mailbox || principal || boot`.

**Enrollment:** mailbox; principal; plan identity; boot; epoch (8); signing
public key (32); key-agreement public key (1,216); challenge digest; secret
digest; attestation (optional: type (2), evidence (variable, at most 16,384));
list of supported suites (2 each; the record version fixes the format).

**Directory:** mailbox; directory version (8); list of entries (principal, role,
signing public key, key-agreement public key, enrollment digest, boot, epoch,
key state (1: current 1, retiring 2)),
at most 36 (two per reader). The keeper and investigator keys are named in the
plan, not in the directory. The readers of one message, including those, are at
most 18; a sender whose message would need more refuses it.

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
public key (32); recovery waiting period (8); sandbox supervisor principal (32); list of host long-term authority keys (1 to 4,
32 each, in the plan's order); list of devices (principal, signing public key, key-agreement public key, rights
bits (2)), at most 16.

**Owner recovery:** box identity; owner public key it replaces (32); new owner
public key (32); issued (8).

**Recovery cancellation:** box identity; recovery digest.

**Approval answer:** mailbox; device principal; box call digest (32; all zero for an
approval the host requested without a call from the box); approval core
digest (32); operation ID (32); typed request digest (32); decision (1: approve 1,
deny 2); answered (8).

**Manifest:** result ID; part count (2, 1 to 256); total bytes (8); whole-result
digest; list of part body commitments.

### Replies and results

The authority holding a call is the only place its reply is committed. The
permit for a call lists the caller's reader slots, taken from the caller's
directory record, and the reply core must list exactly those readers; a permit
that allows a reply lists at least one. For a reply the permit's recorded reader
set, which already includes the caller's investigators, replaces the derivation
check, and a
lock for a principal that permit named is accepted even when the reply core does
not list it, so the replier adds locks for any later difference. The caller's authority accepts a
reply whose readers are entries of its own current directory, or of the directory
version in force when the call's permit was issued (it keeps that version while the
call is outstanding), plus the caller's investigators. The permit's caller readers include the caller's investigators and are at most 18 in all, and a plan that could
exceed that is refused. A reply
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
Each core states the count and the total bytes, which is the sum of the padded
sizes of every part, parts 0 to the count (the manifest message included), at least the count plus one times 1 KiB and at most the count
plus one times 2 MiB, and equal to the total in the manifest's own record, which
the caller checks. When it accepts
part 0 the authority reserves for the whole, charging the total to the
capability's queue limit and counting the unit as one outstanding message. It
accepts a part only when every core field equals part 0's except message ID,
created time, sequence, part number, part-0 digest, body ID, padded size and body commitment, with an
unused number from 0 to the count. A part is encrypted under part 0's message
key (its key fingerprint equals part 0's), with its own nonce, and carries no
locks. Nothing is delivered until every part is accepted, and a unit unfinished
at its expiry finishes expired, with its disposition.

The unit is one unit of delivery state, that of part 0. The guest receives one
permit, for part 0, and under that permit fetches each other part from the
authority by part number, at most three times each, counted in volatile state per permit and part (an authority restart resets it, and counters of ended boots are purged after retention). A fetch
returns a part the sender already signed, changes no durable state and is not
audited singly, and a refused fetch counts in a refusal aggregate; each part adds
one audit entry (accepted), reserved with part 0. The permit's handling time
covers the whole fetch; the capability states it within the host ceiling, and a
still-working acknowledgement extends it once. The guest shows nothing until
every commitment and the whole digest match, and only then sends the one
acknowledgement. Retry, deadline and takeover act on the whole unit, and a retry
delivers every part again. Locks added after acceptance are bounded at 8 for the
unit and sit on part 0. Messages to devices work the same way, with the fetch
covered by each device's permit.

When the result answers a call, the call's authority commits the reply once it
has accepted every part, then forwards part 0 with its disposition and the parts
to the caller's authority, which accepts each part under that disposition when
its part-0 digest matches and reserves when part 0 arrives. Forwarding retries
until the unit's expiry. If it never completes, the caller sees the call expire
and a different reply is refused: one answer, possibly undelivered.

### Channel frames

Between a guest or device and its authority, and between authorities, every
exchange is a frame: kind (1), body length (4, at most 2,300,000), body. A frame
that is truncated, has an unknown kind or a length mismatch is refused; one
request gets exactly one frame in answer. The guest holds no journal: it verifies
a delivery from the bundle alone.

| Kind | Name | Body |
| --- | --- | --- |
| 1 | receive request | a receive request record |
| 2 | delivery bundle | permit (2-byte length, record); envelope (4-byte length); sender's directory record (2-byte length, record); certificates (1-byte count, 0 to 4, each 2-byte length and record) |
| 3 | no message | the request's digest (32) |
| 4 | part fetch | permit digest (32); part number (2) |
| 5 | part | the part's envelope (4-byte length) |
| 6 | refusal | the request's digest (32); reason (2) |
| 7 | certificate request | key identifier (32); generation (4) |
| 8 | certificate | a working-key certificate record |
| 9 | session challenge request | mailbox; principal; boot (32 each); for a device also a signature (64) by its signing key over `"mvm.mailbox.v3.session" || 0x00 || those 96 bytes` |
| 10 | session challenge | a challenge record |
| 11 | record submission | a record (4-byte length), submitted by a guest, device or host component; answered by kind 12 or kind 6 |
| 12 | record delivery | a record (4-byte length): a receipt, roster, owner recovery, recovery cancellation, recovery effective, generation statement or approval answer |
| 13 | statement request | a nonce (32) the requester chose; answered by kind 12 holding a generation statement |
| 14 | committed-answer pull | an operation ID (32); answered by kind 12 holding the approval answer, or kind 3 |

A record submission (kind 11) may hold any defined record type; the authority checks the
type against the submitter. Kind 3 answering a committed-answer pull carries the
operation ID in place of a request digest. A session challenge request is 96 bytes
for a guest and 160 for a device; a decoder accepts exactly those two, and the
authority refuses an unsigned one from a device or a signed one from a guest.

Refusal reasons: malformed 1, unauthorized 2, stale counter 3, expired 4, over a
limit 5, unavailable 6, snapshot stale 7, not live 8, wrong epoch 9. A session
challenge is requested by the guest or device, answered once, sealed to its
key-agreement key with a secret independent of the enrollment secret, and counts
as the one outstanding challenge for its slot. The envelope in a part frame (kind 5) is for a core numbered above 0. A part fetch is refused after the
permit's deadline, a takeover, a finish or a permission stop.

### Order of checks on untrusted input

Length and prefix; full decode; sender signature against enrolled keys;
capability, tenant, epoch, time and revocation; quota and evidence reservation;
ciphertext length equals the padded size plus the tag; a result part carries no lock; every lock's signature
and core digest, all locks before the next check; every lock names a listed
principal (else an unlisted reader) in a listed role (else an unlisted role),
each lock for both before the next lock, with lock-list order part of the full
decode; every lock's key is one a new lock may use; every required reader has a lock (a part has none to check), and the core's required readers equal the set the
destination derives from the plan, the standby rule and the investigator list;
body commitment equals the digest of the submitted nonce, ciphertext and key commitment.
Only an envelope passing all
of these consumes a message identity, so a copy damaged on the way cannot block
the sender's retry. Only then is any key-encapsulation or decryption performed. Expensive operations are never
reachable by an unauthenticated sender. A sender submits an envelope in a record
submission frame (kind 11). The wire carries only the numeric refusal reason;
the finer reason names in test vectors are labels, not wire values.

## 5. Delivery, takeover and restart

### Message states

The authority records, beside the state, the epoch a message was last delivered
to while unsettled. Such a message is **held** by that epoch even after the receiver asks for a retry
or, for a repeatable message, its attempt deadline passes.

| State | Event | Next |
| --- | --- | --- |
| Pending, never delivered | Permit | Leased |
| Pending, never delivered | Takeover | Unchanged |
| Pending, held | Permit to the same epoch | Leased, one more attempt |
| Pending, held | Takeover | Carried if eligible, else finished unavailable; supervision class returns to pending, never delivered, attempts kept |
| Leased | The guest's boot ends (reboot or restore) | Pending, held if safe to repeat or supervision class and an attempt remains; otherwise finished (given up) |
| Pending or carried, the new copy holds no lock | Any | Waits for a lock until expiry; finished unavailable at once if the sender is gone and no keeper was named |
| Any reply core | Offered after its call finished | Refused (reason not live), audited as a late reply; no state |
| Any unfinished | Expiry and permission stopped together | Finished (expired) |
| Leased | Processed | A cast, a reply, or a call whose permit allows no reply, finishes (processed); a call whose permit allows a reply goes to awaiting reply, which is unfinished and ends by a committed reply or expiry |
| Leased | Refused for good | Finished (dead-lettered) |
| Leased | Still working, first time | Leased; the guest asks again and gets a second permit, one extension per message |
| Leased | Still working, a second time, or the deadline passes after one with no new request | As for a deadline with no acknowledgement |
| Leased | Retry later (the receiver says it did not process) | Pending, held; finished (given up) if no attempt remains |
| Leased | Deadline plus the doubt margin with no acknowledgement (audited as an acknowledgement outcome; until then a processed acknowledgement wins) | Pending, held if the core is marked safe to repeat, or is supervision class, and an attempt remains; otherwise finished (given up) |
| Leased | Takeover | Carried if eligible, else finished unavailable; supervision class returns to pending, never delivered, attempts kept |
| Leased | Committed reply | Finished (replied) |
| Pending held, or awaiting reply | Committed reply | Finished (replied) |
| Awaiting reply | Takeover | Carried if eligible and no handover is used; else finished unavailable if never carried, finished (given up) if already carried; a supervision message takes no handover and is handled as for leased |
| Carried, no permit yet | Committed reply | Refused (not live): the old epoch's permits died at takeover |
| Leased, a cast or a call whose permit allows no reply | Committed reply | Refused (reply not allowed) |
| Awaiting reply | The replier's boot ends | Unchanged until a committed reply or expiry |
| Carried, no permit yet | Permit to the promoted copy | Leased, carried |
| Carried, no permit yet | Takeover | Unchanged |
| Leased, carried | Processed or reply | As for leased |
| Leased, carried | Still working | Leased, carried; the extension is used once |
| Any unfinished | Permit while the snapshot is stale | None is issued; expiry still applies |
| Pending, never delivered | Permit while an earlier sequence is open | None is issued until the gap is filled or the ordering gap wait passes |
| Pending, readers are devices | Permit to a device | Unchanged: at most two per device, no lease; an answer commit finishes it: replied for a question, answered for an approval |
| Leased, carried | Retry later, refused, deadline, boot end or takeover | Finished (given up, or dead-lettered if refused); a carried message has no attempts remaining, and unavailable applies only to a message never carried |
| Any unfinished | Expiry | Finished (expired) |
| Any unfinished | Permission revoked or expired | Finished (permission stopped); no further permit is issued. A permit already issued stays valid to its deadline, which the handling-time ceiling bounds |
| Finished | Anything | Unchanged and no effect, except a late reply, which is refused and audited, and a late acknowledgement, which is refused and counted. No permit is ever issued again |
| Supervision class, leased with its attempt cap used | Takeover | Finished (given up): no attempt remains to return it to |

For a supervision message, "pending, held" in the table means pending, never delivered, with the held epoch cleared, as stated below. A permit is refused when the host's time is at or after the core's expiry or when its deadline would pass the expiry. A deadline is not due until the host's time reaches the deadline plus the doubt margin; before that an acknowledgement still wins and a deadline event is refused as not due.

An extension is offered only on the lease whose acknowledgement said still working, and an offer ends with that lease. A committed reply, a device answer and a part carry the host's time and are refused at or after the core's expiry, and an answer needs a device permit that is live (neither past its deadline nor retired). A committed reply names the epoch and boot of the permit it answers and is refused for any other. A duplicate acceptance of a message identifier returns the original receipt when the core is the same and is refused otherwise. A late reply writes one chain entry per reply digest and then aggregates; a late acknowledgement and a repeated lock-missing notice write no chain entry and are counted in a refusal aggregate. The receive session, counter and exact-repeat memory belong to one principal and boot, and a boot end or takeover starts a new scope.

A still-working acknowledgement sent again for the same permit is a repeat and
changes nothing; "a second time" means one that names the extension permit. Only
an issued extension permit uses the message's one extension, so an offer that
ends unclaimed does not. An exact repeat of a receive request returns its permit
only while that permit is the current lease of an unfinished message, and
otherwise answers "no message". A reply naming the permit's epoch and boot is
still accepted after that boot ends, in the states the table accepts a reply,
because it may have been signed before the boot ended. Once the epoch has moved,
every record under an older permit (acknowledgement, fetch, extension request or
reply) is refused, whether or not each message's takeover transition has been
applied yet. A reply to a finished call is refused and audited as a late reply
whatever epoch it names; a retry of the committed reply is not a late reply. A recorded boot end
likewise refuses that boot's acknowledgements, fetches and extension requests at
once, though a reply it signed is still accepted as above.

The records of takeovers and boot ends apply in the order they became durable,
live and after a restart alike. From an epoch record until a message's takeover
transition is applied, only expiry and a permission stop act on that message
first: a lapsed deadline or a boot end does not. A boot end often comes before
the takeover it causes, so a message a takeover could still carry (its three
carry gates hold, the handover is unused and a standby is enrolled) is not given
up for want of an attempt: it stays held with no further permit until a takeover
carries it, a new boot enrolls for the same epoch (then given up), or it expires.
This holds at a lapsed deadline, a boot end and a second still working; retry
later from a live receiver follows the table. A message that would begin to wait
after the new boot has already enrolled is given up at once.

Once the extension is used, still working on any later lease is "a second
time". After an extension, a final acknowledgement naming either permit of the
lease is accepted under the extended deadline. A takeover moves the execution
epoch only: a device permit names the roster version, a device request needs no
promotion, and a takeover retires neither. A device permit is retired when its
session is retired or its device leaves the roster. An authority restart between
the audit entry and the release spends that attempt or handover: the same request
sent after the restart does not get the permit back.

Extension: after a still-working acknowledgement the guest sends a new receive
request for the same core, and the authority answers with a second permit for
the same attempt number and a later deadline, within the same caps, once per
message. Its digest differs, so replay and audit checks treat it as a new permit.
A permit's attempt number is 1 to 9: the ninth is the handover permit.

An acknowledgement is accepted only for the message's current lease and before its
permit's deadline plus the doubt margin, and before the core's and the capability's expiry; a later one is refused and counted in a refusal aggregate, and
the first final acknowledgement for a lease wins.

Redelivery without an acknowledgement is allowed only for a core marked safe to
repeat (supervision cores always are). A message returned to pending keeps its
attempts and its next permit carries the next attempt number; a supervision
message's held epoch is cleared durably, and any other message stays held by its
epoch. That applies to calls and casts alike, after a deadline, a guest reboot
or a restore. A reboot, restore or fork starts a new boot with new keys and a new
enrollment; two clones never share a boot, a signing key or a permit.

Refusal before acceptance consumes no identity and creates no state. Supervision
messages are the exception to the carry rules: at takeover they stay pending for
the new copy, take no handover, and end only by processing, refusal, expiry, or the lower of the capability's attempt limit and 3 (a message whose readers are devices is exempt and uses only its per-device bound),
counted cumulatively for the message across permits and takeovers;
a newly current controller also reconciles from the host's epoch record.

Acceptance means the destination stored the message. Delivery means a permit was
issued. Acknowledgement means the receiving mailbox service reports the
application's outcome. A reply is a separate message. None implies another.

### Delivery and commit order

A permit is issued only to the core's recipient principal, in the boot that
holds its active role at the current epoch, or, for a message to devices, to a
device the core lists as a reader. A request from anyone else is refused as
unauthorized and changes no state.

A permit answers one signed receive request and names its digest; the same request
sent again gets the same permit back. The authority refuses a request whose counter does not exceed the highest it has seen
for that principal and boot, except an exact repeat of the latest request, which
returns the original answer, including 'no message'; so a replay never gets a new
permit and the memory is one counter and one answer. A principal's first receive request of a session, and its first after an authority
restart, carries as its nonce the digest of the secret from a challenge the
authority issued for that boot, and the authority refuses any other first
request; so a captured old request cannot start a session or evict one, and cannot
draw a permit after a restart. A guest keeps one request
outstanding at a time and fetches parts one after another. The counter's
high-water is carried in the permit's audit entry, so it survives an authority
restart; a 'no message' answer is not journaled. A device has at most 4
live sessions, a new one retiring the oldest. The guest
counts the permit's duration from its first transmission of the request, accepts one permit
per request, remembers permit and finished core digests for the boot, and
refuses a permit whose deadline is below its time floor. A permit held back by a
carrier therefore arrives already expired. Before starting the application the
guest also drops a permit whose monotonic window has closed, drops every permit
it holds when the host signals a pause, resume or restore, and refuses a permit
for a core digest it is still running, except a second permit for the same core,
attempt and boot (an extension), which replaces the first permit's deadline. A handler already running when its
window closes is not stopped, so the message may be delivered again: exactly-once
processing is not claimed, and a handler relies on the operation ID or is safe to
repeat. A permit already issued, or a handler already running, is an
exception to the goal that nothing is delivered after a message is reported
finished, as is a call acknowledged processed and carried again at takeover (all
three carry gates allow it, which implies it is safe to repeat); twice the handling-time ceiling (with an extension) bounds it.

For every transition the authority first makes the journal record durable, then
appends the audit entry durably, and only then releases any signed record or acts
on the change. On restart, a journal record without its audit entry gets the
entry before anything else happens. Nothing signed leaves the authority ahead of
both.

### Rules

- A permit is bound to one boot, epoch and key. Attempts follow the capability.
- Promotion: the gate tells the promoted guest its new epoch over the launch-bound
  channel; the authority then publishes a new directory version in which that entry
  has role active, the new epoch and the same enrollment digest and keys, and the
  guest refuses a permit whose epoch it has not been told. An epoch is promoted
  once: a repeated confirmation changes nothing, and does not move the active
  boot. A boot whose end is recorded can neither enroll nor be promoted.
- Takeover: the old VM is destroyed and confirmed gone, or its isolation proven
  as ADR-064 section 5 allows (across hosts, its lease has lapsed), the gate
  moves the epoch, the old permits die, then the promoted copy may receive
  permits.
- Eligibility to be carried. For a call this follows ADR-064 section 5; the cast
  rule is this contract's own, scoped to V3, and ADR-064 does not require it: a call needs its core
  (bit 1, which implies safe to repeat), the capability and the signed plan to
  allow it (ADR-057 D4); a cast needs the same three and is safe to repeat. A
  reply or result part is never carried: one leased, held or awaiting at takeover
  finishes unavailable, and the caller then sees its call expire. This covers every unit sent as result parts, whether or not it answers a call. A message accepted and never delivered is simply owed to the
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
reading, treats doubt near a message's or capability's expiry as expired and never extends one. Doubt about a lease keeps it live: the authority
waits until the lease deadline plus the doubt margin before issuing another permit
for that message. A lease never outlives the message's expiry or its capability's
expiry, and doubt about those wins.

Call: the host's status counts as trustworthy when its time service reports it
synchronized to an authenticated source, or a battery-backed clock reads at or
after the saved time and the platform reports no power loss. The doubt margin
is an operator setting with no built-in value. Gate: each supported host
platform needs a witnessed way to read that status; a platform without one
refuses.

A takeover is one durable epoch record, and each message's transition follows from it: a restarted authority completes any transition the epoch record implies and the journal does not yet show, for every message, before it issues any permit, so a crash between the epoch record and the last message leaves no lease from the old epoch live. A restarted authority rebuilds pending, leased, carried and finished state from the journal before issuing any permit. It never grants a second handover or
revives a finished message.

## 6. Records, limits and capacity

### Signed plan fields

A V3 mailbox grant states: format version and suite; durability and retention;
the authorization-domain key that signs capabilities; the long-term authority
keys to pin; whether a standby reads and may be delivered to; carry permission;
guest key age and message count; whether attested enrollment is required;
keeper choice, its public keys and any hardware
requirement; the principals and their roles; investigator readers and keys; supervisor principals; the key
retirement window; and, for a sandbox, the pinned owner key, the sandbox
supervisor, its approvable actions, the approval rate and expiry per box and the floor of the recovery waiting period. Call: this replaces the
`service_blind` selector on the current grant, which has never admitted a
launch, instead of giving its two commitments a new meaning.

### Host settings

Without built-in values: ceilings for the three capability limits and for the handling time per attempt; the ordering gap wait; the audit flush interval; the challenge lifetime; reserved
journal and audit capacity for supervision and critical traffic; working-key
lifetime; clock doubt margin. A missing setting means the V3 mailbox does not
start, and diagnostics name it. The reserve is split into one slice for
supervision traffic, one per critical sender and, for a sandbox, one per box sized
from its approval rate and the approval expiry (a request past the rate is refused
and aggregated); a plan is refused unless the
sum of its capabilities' queue limits fits the slices and the slices of all boxes fit the host reserve. A failed count write stops
acceptance of ordinary traffic but not of supervision messages, which have their own
slice. An expired revocation snapshot pauses every class under its domain, so
critical availability depends on the domain authority refreshing it.

### Audit events and their bounds

| Event | Identity used to deduplicate | Most per message |
| --- | --- | --- |
| Accepted | core digest | 1 |
| Permit issued | permit digest | 10 (at most 8 attempts, one extension, and the single promoted-copy handover permit; the handover record is charged separately below) |
| Acknowledgement, extension, receiver refusal, lease lapse or return to pending | permit digest and outcome (a lapse is an authority-recorded outcome with no wire record) | 20 |
| Handover recorded | core digest | 1 |
| Reader lock added | core digest and reader key | 8 |
| Keeper release or refusal | permit digest | 10 |
| Result part accepted (parts 1 to the count) | core digest | 1 each, up to 256, reserved with part 0 and outside the 52 |
| Finished (one disposition) | core digest | 1 |
| Late or duplicate reply | reply core digest | 1, then aggregated |
| Permission stopped, expired, given up, unavailable | the finished entry | 0 extra: each is the one finished disposition |
| Device message, per device reader | permit digest | 2 permits and 2 acknowledgement outcomes (4) |

Not per message: working key issued or retired (generation); enrollment (boot
and key); roster and recovery change (version; each submitted, cancelled or effective recovery and each accepted roster consumes an identity and is a chain entry of its own, with its line and completion reserved in that operation's budget before it is accepted, and its count bounded by the one pending recovery per owner key, the roster version rule and the approval rate; a refused recovery, roster or approval answer consumes no identity and is an ordinary refusal, aggregated); clock refusal and ordinary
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
that interval's counts. When a count write fails the mailbox stops accepting ordinary traffic and
recovery writes a gap entry. The alternative, a durable aggregate update before
every refusal, costs a write per refusal and is a denial-of-service lever.
The maintainer accepted this recorded loss, with the gap entry, on 2026-12-05.

Every field is length-bounded. The 2,048 byte candidate for the complete signed
line, including envelope, signature, chain hash and worst-case escaping, is
rejected: the audit work's first measurement through its real signer and
serialization, with V3 labels and spellings still assumed, gave 2,262 to 3,732
bytes per event (permit issued the largest at 3,732), every one over 2,048, and
a second base64 copy of the entry is more than half of each line. The budget
below is therefore redone at 3,732 as a placeholder, which is not a typed
maximum and is not to be frozen; the choice between budgeting at a proven typed
maximum and a separately versioned compact encoding for the primary audit chain
belongs to the audit work. Earlier, the audit work measured test-only lines for an earlier layout
at 16,479 bytes (ordinary), 16,481 and 16,477 (actor), and a 64-slot checkpoint
candidate at 23,726; those are not V3 maxima, and neither 2,048 nor 64 KiB is to
be assumed for V3. The bound needs the typed entry layout, the longest escaped
identifiers and a measurement under the real audit signer. Reservations use the
measured maximum, checked before the journal append. Entries never hold bodies, keys, plaintext digests
or payload-derived errors. A result's whole digest stays inside the encrypted
manifest.

### Minimum budget

Acceptance reserves, per message: the stored envelope twice (journal and
compaction), room for 8 added locks of 1,536 bytes twice, plus 52 audit entries and their records at the 3,732-byte placeholder each in the
journal and in the audit chain (the per-message rows above sum to at most 52).
For a body padded to 64 KiB with two readers this is about 540 KiB; for 1 KiB, about 414 KiB. A message to devices adds four entries per device reader, about 467 KiB more for sixteen devices. All of these rest on the placeholder, which is a measurement of an earlier spelling and not a typed maximum, so none of them is a figure to quote. A manifest reserves for all its parts at once. A plan whose
declared storage cannot hold its outstanding calls, holders and one handover,
plus fixed state, is refused before the mailbox is ready, with the missing
amount named.

Gate (measurement and #4622): these figures are arithmetic on proposed bounds.
The audit and retention work must confirm that entries and checkpoints fit, and
the measurement must show the real sizes, before they are frozen. The existing
journal's attempt reserve is not reused.

## 7. Sandboxes

The sandbox design (requirements S1 to S6, devices, approvals, versions and owner
recovery) lives in `specs/contracts/mailbox-v3-sandboxes.md`, which depends on this
document and on which this document does not depend. The byte layouts of the
records it uses stay in section 4 so every wire layout is in one place.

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
that names V3, except that a sandbox plan naming a sandbox supervisor uses V3 for
its own box. One topology uses one format.

## 9. Threat model

Adversaries: a malicious or compromised sender or receiver application; a
compromised storage, scheduling, relay or hosted coordination service; a
forger or replayer of any record; a stale copy, epoch, key or permission; a
resource exhauster; a stolen device or recovery key; and failures of power,
disk, clock and link.

| Threat | Answer | Limit |
| --- | --- | --- |
| Service reads bodies | Bodies sealed in the guest | Compromised host on ordinary hardware reads guest memory and can enroll a false key |
| Sender shows readers different values | Signed key fingerprint, key commitment and body commitment | None known; the key commitment closes the shared-ciphertext attack on groups |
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
- The signed plan alone does not prove the commit verifier: the plan is signed
  before the destination creates its commit key. The audit work proposes a
  launch-owner certificate issued after admission, once the helper proves it holds
  the retained commit key over a private challenge, binding plan, tenant, address,
  destination, epoch and verifier, and checked and pinned by the coordinator. Who
  issues it, how it is pinned and its crash ordering are open decisions of that
  work; V3 enrolls a commit key only through that proof and adds no other path.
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
  work confirmed on 2026-12-05 its recommendation of the policy coordinator's
  workload-store write lane as owner, pending that owner's review of
  concurrency and cost, and noted that local protection cannot detect rollback
  of the whole host:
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
  The core-pinned owner reviewed this on 2026-12-05 and the same coordinator may
  serialize it, with these conditions. The coordinator's existing commit
  obligation cannot be reused: it recovers a single ledger file and may treat a
  valid older sequence as uncommitted. The high-water record and its ledger
  anchor therefore need explicit old and new identities, named crash states and
  a fail-closed unresolved outcome. An advance stays durable even when no permit
  follows. Slow, authenticated clock evidence is obtained before taking the
  lane, and freshness, currentness and expiry are checked inside the ordered
  decision. Calls run journal to coordinator only, and the coordinator never
  waits on a journal or audit lock. Before adoption, measure concurrent permits
  and the quarantine and fence behaviour at the ledger ceiling on the target
  storage, with no per-permit ledger rewrite and no unmeasured flush queue. The
  host clock is not a cross-host lease clock. Until that storage protocol is
  specified and tested, nothing implements the high-water record.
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

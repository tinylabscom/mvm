# Firecracker disk-only capture recovery

**Proposed contract and test model.** This does not enable a CLI command,
native capture path, new security claim, or recovery of an existing direct-drive
VM. Tracked in [#6280](https://github.com/tinylabscom/mvm/issues/6280).
It extends the selected [Firecracker lifecycle owner](fc-lifecycle-owner.md)
design, not `machine pause` or its full-memory restore contract.

## Scope and trust

The first operation creates a crash-consistent copy of **one writable data
disk** of a running, detached Firecracker parent on the same trusted Linux host.
The remaining drives must be immutable and bound to the admitted generation.
The child cold-boots from independently verified boot artifacts with the
captured data disk. No memory, live guest session, mailbox cursor, secret
bindings, or execution authority transfers. Disk bytes can themselves contain
workload data or credentials; the capture remains within the admitted tenant
and key domain. There is no application-consistency, malicious-host or
physical-erasure claim.

The existing policy owner must authorize the source mutation, the protected
capture and the destination separately. Pin the enrolled principal and tenant,
operation ID and canonical request digest, parent plan and effective
configuration, source generation and owner incarnation, and original open
disk description and its write lease. Bind the observed drive set and cache/I/O
mode to the same native instance. Use the retained handles of the original
owner, not reopened names, saved PIDs, or paths supplied by the caller. The
controller that reconnects must authenticate the same bound operation; it
cannot attach that operation to a replacement generation.

Refuse before pause if the owner or watchdog is unavailable, source custody is
absent, the drive graph or storage protection is unqualified, or safe staging
and recovery cannot be established. Start with an admitted single regular-file
writable disk on supported encrypted backing and a qualified synchronous
Firecracker disk path. Refuse writable roots, additional writable drives,
aliased writable backing, and backing exchanges the owner cannot serialize.
Do not silently switch to RAM capture, unprotected backing, or another backend.

## Capture and recovery

| Phase | Required transition and evidence |
| --- | --- |
| Prepare | Serialize against lifecycle and disk mutation for this generation. Verify the parent is running and eligible, check the watchdog and source lease, and reserve a private protected destination, copy budget and recovery capacity. Persist the operation binding and recovery obligation before sending the pause. Preparation is not permission to publish. |
| Establish the point in time | Qualify the disk-I/O semantics before enabling this path. An acknowledged guest flush is required where the profile promises it; a guest claim is not proof of host durability. The native pause must be confirmed for the original generation, and the owner must prove outstanding writes are drained or cannot change the captured view. A paused CPU alone is not that proof. |
| Copy | Copy from the pinned source into the private destination under the capture deadline; a supported reflink is optional. A dropped or timed-out copy is not an independent image. The bounded writer must actually be quiescent before cleanup or reuse of its destination. Keep hashing, sealing and destination durability out of the interruption window once the copy no longer depends on the live parent. |
| Recover parent | Resume using the original owner even on copy refusal, timeout or cancellation. A missing pause reply means the pause might have taken effect. A missing resume reply means recovery is unconfirmed. Query or reconcile the **same operation and generation**; never retry the entire capture. Establish that the original instance is running from either a native resume acknowledgement or a fresh observation. **In both cases** the owner must independently establish that no earlier pause can still take effect. Acknowledgement scope alone does not establish command order. |
| Commit | Only after confirmed recovery, seal and durably commit the independent image through the existing checkpoint custody and audit path. Record the authenticated lineage, disk identity, integrity and protection evidence. A cancelled capture, partial image, uncertain integrity or failed durability never publishes. Preserve unresolved custody instead of deleting storage that an unconfirmed writer might still touch. |
| Optional child | Admit a new child identity against the exact committed artifact and current policy. Keep a separate bound dispatch result; identical retry observes that operation rather than starting another child. An unknown child launch outcome is not a refusal permitting a second dispatch. A child failure does not undo parent recovery. |

Use a monotonic interruption deadline covering the first possible pause effect
through confirmed recovery, not just the copy call. Reserve recovery time
before starting the copy and refuse capture profiles without a qualified,
policy-bounded budget. Validate the budget against live latency and failure
witnesses; the lab numbers are not production defaults. Copy cancellation and
watchdog intake cannot depend on a blocked writer or the frontend’s socket.
An expired budget cancels publication, not the obligation to recover.

Keep at most one in-flight native mutation. A retained owner that has consumed
the original pause completion can send resume without relying on delivery of a
frontend reply. A broken native exchange is different: closing the socket or
opening a replacement connection does not prove the mutation was cancelled or
ordered. If the original owner cannot establish ordering on the qualified
native path before the recovery deadline, use bounded stop rather than
recognizing an unsequenced observation as recovery.

On controller disconnect the original owner completes the bounded recovery
attempt; it does not publish a cancelled capture. If the recovery deadline
expires or the watchdog is lost while the owner lives, the owner must attempt
bounded stop through the original native handle and close the effect holders.
If the owner dies, the already-armed watchdog must request cgroup-wide
cessation of **only the original generation**. It must not attempt resume or
take over capture. These are the existing owner/watchdog actions, not a
capture-specific termination authority. Confirmed cessation is an abort, not
successful recovery. Do not promise the parent survives controller or host
failure. If the actors cannot make their respective attempts, or cessation,
cleanup or audit cannot be confirmed, retain generation-bound quarantine. A
successor may observe the recorded outcome, but cannot acquire authority from
the record to resume a remembered instance, start a replacement or dispatch a
child.

## Evidence and enablement

The [single-disk KVM trials](https://github.com/tinylabscom/mvm/issues/6280)
are feasibility evidence. They demonstrated disk-only capture, normal parent
resume, child admission and independent writes on the tested fixture, plus one
pre-copy refusal. They did not qualify ownership, native ordering under a lost
reply, hard controller loss, all I/O modes, or production tail latency.

A separate [Firecracker 1.17 ordering trial](https://github.com/tinylabscom/mvm/issues/6280#issuecomment-7468855051)
held back the last byte of a pause request. A second socket reported Running,
then delivery of the byte moved the same instance to Paused. The lab owner
could resume after consuming the native pause completion, including when the
frontend reply was withheld. This witnesses the distinction between an
unsequenced observation and a retained native acknowledgement; it does not
qualify recovery after losing the native acknowledgement itself.

`crates/mvm-client/tests/fc_disk_capture_contract.rs` is a **test-only**
sequencing model. It witnesses fail-closed state transitions, not real
authentication, I/O, persistence or native lifecycle custody. Before enabling a
positive path, qualify the owner/watchdog on Linux and inject failures before
and after pause, during copy, on resume with a lost reply, across owner loss,
and around durable publication and child dispatch. Exercise stale generation
and unsupported disk shapes against the real backend. Measure parent
interruption, durable capture and admitted child command latency separately.

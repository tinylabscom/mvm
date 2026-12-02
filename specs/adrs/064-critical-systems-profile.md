# ADR-064 — Critical-systems profile: sealed topology, core placement, standby pairs and host-held state cells

Backing: preview
Validation: none — sections 1 to 3 and 9 are implemented and tested in the
host; one production command, `mvmctl topology admit`, admits a topology the
host signs, and no managed-mode signer exists; the rest is a proposed design
that no code implements.

**Status:** Accepted in part — 2026-11-19. Sections 1, 2, 3 and 9 are
Accepted. On a single host they are reached only through
`mvmctl topology admit`. Sections 4 to 8 and 10 to 14 remain Proposed, each
until its evidence item at the end is met.

**Folded in 2026-12-02** (#4839): decision record 059, "Immutable read leases
for warm boot inputs" (Accepted direction; its own status says no backend or
launch path consumes the lease), as the section 'Decision record 059' below.

**Date:** 2026-11-17
**Owner:** `mvm` maintainers
**Extends, if accepted:** ADR-062 (workload actors: epochs, residency,
supervision, cryptographic agility) and the
[host interface contract](../contracts/host-interface-distributed-execution.md).
**Complements:** ADR-001, ADR-014, ADR-061 §"Decision record 022", ADR-004, ADR-023 §"Decision record 003",
ADR-057 and decision record 059 (below).
**Related issues:** #5097 (host interface), #5544 (workload actors), #4622
(shared mailbox scheduler), #5510 (density), #5676 (disconnected host
authority, open), tinylabscom/mvmd#256 and tinylabscom/mvmd#260.
**Tracked in:** #5686. Nothing here may be described as shipped, and no
ADR-001 claim changes, until the evidence listed at the end exists.

## Context

MVM is being evaluated for safety-critical and resource-constrained systems:
vehicles, medical devices, industrial controllers. Those systems make demands
the product does not meet today:

- A supervisory controller and each critical function are bound to named
  processor cores, and the binding is part of the reviewed configuration.
- Every critical function has a standby that takes over within a known time,
  and the standby is itself replaced.
- Exactly one unit may write a given piece of shared state. Others may read it.
- Nothing about a running system changes after it is admitted.
- The same model must hold on an 8-core device and a 64-core host, on Linux
  with KVM, on a hypervisor MVM does not own, and on a microcontroller that
  cannot host a VM at all.
- The cost of running MVM itself must be published as measurements, and idle
  power draw must be low.

What exists (2026-11-17):

- ADR-062 (proposed) already decides host-applied restart policy from the
  signed plan, one execution epoch per VM lifetime, residency as a condition,
  and the order of post-quantum work. This ADR does not restate them.
- The host interface contract (#5097, proposed) already decides that a launch
  fails closed, that local and remote implementations share one contract, and
  that a disconnected node runs only under a signed, preloaded lease.
- Warm standbys exist on Firecracker and HVF as a launch-speed mechanism. No
  code restarts a failed VM except one HVF health probe.
- No code binds a VM to a core. No memory is shared between VMs, and several
  ADRs make vsock the only guest data path.
- The plan envelope names no signature algorithm. Only x86_64 and aarch64 are
  guest architectures.
- `mvmd` runs one controller with no failover and places work on a host by
  node or label, never on a core.

## Decision

### 1. A profile is a set of signed requirements, not a mode

There is no "critical mode" switch. A deployment states requirements, each
optional and independent: core placement, standby class, recovery bound, state
cells, minimum isolation tier, cryptographic suite. A deployment that states
none behaves as it does today.

Every requirement is enforced or refused. Under this profile a backend may not
record a requirement as merely declared (the tier claim 18 uses for a CPU grant
the host cannot enforce). A backend states, in the resource-controls matrix,
what it enforces for each requirement; admission compares the two and refuses
with the unmet requirement named.

### 2. The topology is one signed document

Standby pairs, core maps and write authority span several workloads, so a plan
per VM cannot express them. A **topology** names the whole system:

| Element | Content |
| --- | --- |
| Units | Workload ID, role (controller or worker), recipe hash (the image or bundle digest, never a plan ID), resources, and which of sleep, wake, pause and checkpoint it permits (none by default), and an optional liveness period |
| Placement | A set of host core IDs with an exclusive flag, or floating |
| Standby | Class (resident, warm, cold or none), its placement, recovery bound |
| State cells | ID, size, the one writer unit, the reader units |
| Edges | Every mailbox route, stream edge and egress destination |
| Supervision | The ADR-062 restart policy, plus the controller succession order |
| Suite | Signature and key-establishment algorithms |

Each unit still boots from its own signed plan, as claim 8 requires. The plan
carries the topology digest and the unit's name in it; admission refuses a plan
whose topology is absent, differs, or does not name that unit. Locally the host
signs the topology: `mvmctl topology admit` has the tenant's resident signer
helper sign the document with the host key, and the command process never
signs it. In managed mode `mvmd` is to sign it, with a key pinned as a plan
signer, and carry it to each node inside the signed placement lease it already
uses for plans; that path does not exist yet.

Admission is refused, naming the machines, while a machine of the tenant runs
that the new generation would not admit: under the admission lock, each
running machine's persisted plan must be bound to the generation admitted
before and boot, with the same image, size, placement and isolation, a unit
the new generation still declares. A first admission therefore refuses every
running machine of the tenant. A running machine of any tenant whose plan
cannot be read counts against admission, unless its placement owner record
names another tenant, or it has no plan file and no owner record and is one
of: a builder VM (a builder-reserved name and the marker only the builder
launch path writes; plan admission refuses a workload under such a name), an
idle warm standby (the pool's own record names it, at this process, and it is
not claimed; a Firecracker preloaded child runs under a random name, and its
reservation file names the standby whose idle record names the child back), or the process of another listed machine that has a plan (a
warm parent after its claim, judged by its child's plan); so does a
machine list that cannot be read at all, and a machine whose owner record
names another unit than its plan. There is no override and no withdrawal:
once admitted, a tenant stays under the profile, and a change is a new
generation.

Every check that looks at running machines reads one classification of the
machines that run no tenant's workload, made when the machines are listed:
the running-units check above, and the exclusive-core check, which refuses a
core any running machine may use. The exclusive-core check lets an idle
standby and a second entry for a planned machine's process through, since
neither executes on its own account, and still counts a builder VM, which
executes builds on any core. An idle standby executes nothing: a Firecracker
preloaded child is restored paused, and the pool records it only after that.
It stays paused: a launch placed on host cores (every Firecracker launch
while any core is held exclusively) never claims a warm standby and boots
cold on its granted cores, and no standby is prepared while any core is held
exclusively. A placed unnamed launch that had already reserved a preloaded
child releases it, child and standby, as any launch that boots cold under a
reserved child's name does; with no refill while cores are held, the pool
empties. Exclusive cores are admitted only where a throwaway scope asked for
one core (the last the user manager may use; `cat` found by absolute path
only) is confined to it: a host whose user manager does not apply
`AllowedCPUs=` refuses them ("this host cannot confine a workload to
exclusive cores"), and `mvmctl doctor` reports the probe. A pass shows the
manager applies `AllowedCPUs=` to its scopes, not that every requested core
is reachable or exclusive; the binding check is the exact read-back of each
placed launch's effective set. A child that was idle when cores were admitted therefore sits
paused on every core until the pool retires it; it costs memory, not
isolation. A floating unit that was running before any core was held is
unconfined, so it blocks a generation that adds an exclusive core until it
is stopped and relaunched.

Launches started by `mvmctl` run as the local tenant (`local`): a topology
admitted for another tenant (`--tenant`, `MVM_TENANT`) binds the launches
that carry that tenant in their signed plan, such as a fleet controller's;
tenants are bound by the signed plan, not by an environment variable. Its
exclusive cores are held host-wide either way.

A unit left running across a new generation keeps running, but its plan is
bound to the earlier digest, so the seal gate refuses every change it guards
for that unit, including the transitions the unit permits, until it is
relaunched under the new generation.

A launch that races a first admission is closed by the post-start recheck.
Plan admission reads the admitted topology without the admission lock, so a
launch can be admitted unbound just before a topology. After the VM starts,
the launch's existing recheck (cold start, warm claim and fork restore) takes
the admission lock shared (rechecks do not exclude each other, only an
admission excludes them), waiting at most five seconds and refusing if it
cannot, verifies its own tenant's record again, reads the cores every tenant
holds from a cache of the records, and refuses a plan its tenant's topology
does not bind, or a launch that may use cores any topology now holds
exclusively (unconfined, or confined to cores that overlap). The refusal stops
the VM and records `plan.failed`.

The other tenants' cores come from a cache, `topologies-held-cores.json`
beside the store. It is a staleness guard, not tamper evidence: an unsigned
input to an isolation decision, trusted to the operator's uid exactly as the
records are. Every reader falls back to the records when a binding fails; a
cache whose bindings hold is believed, so a cache that same uid wrote with
valid bindings and fewer cores would let launches onto cores the records
hold. It is trusted only as far as the operator's uid, which can read the
host signing key and sign records itself, so it adds no capability that uid
lacked. Each
entry is bound to the inode, size and change time of the tenant's record
directory (a record added or removed changes them) and of its last record (a
record rewritten or replaced in place changes them). A reader uses the cache
only when it has an entry for exactly the tenant directories in the store
and every binding holds; otherwise it verifies the records, and it never
writes the cache. Only an admission writes it, holding the exclusive lock: it
removes the cache before writing a record and rebuilds it from every verified
record only after the new generation is in force, so a generation that never
came into force never reaches it. `mvmctl doctor` reports the cores
the cache says are held. If a trusted signer is removed, the records stop
verifying (every launch is refused) while a still-valid cache keeps holding
that tenant's cores, until the next admission's rebuild fails and the records
decide; both paths keep the cores held.

No generation is in force without its audit entry, across a crash too. An
admission reserves the new generation's state cells, writes it under a
pending name that readers never match, syncs it and its directory, writes
`topology.admitted`, renames the record to its active name, and syncs the
directory again; only then does it remove what the previous generation
declared and the new one dropped.

- A failure before `topology.admitted` is written removes the pending record
  and releases the cells it reserved; the previous generation stays in force.
- Once `topology.admitted` may be written, the pending record and its cells
  stay, and the generation is reserved for that digest: admitting the same
  document again completes it (and writes a second `topology.admitted`),
  another document for that generation or a lower one is refused, and a
  higher generation first records `topology.admission_abandoned` for it, then
  removes it. A pending record a crash left behind is treated the same way,
  whether or not its entry was written, and `mvmctl doctor` lists it. It
  never blocks launches. The way out: admit the same document again while
  it is valid (the same signed document as the pending record holds, byte
  for byte; the same topology signed by another key is refused), or sign a
  higher generation. A host that loses confinement refuses repeats, so a
  generation that is not yet durable cannot be completed there. A pending record that cannot be
  parsed refuses every admission for its tenant until it is deleted by hand
  (`topologies/<tenant>/generation-<N>.json.pending`; `doctor` names it).
- A rename whose directory sync fails is reported as not durable (one
  attempt: a failed fsync can clear its error, so a later success would
  prove nothing): the record is in force on disk, the cells stay reserved,
  and nothing the previous generation declared is removed. Admitting the
  same document again writes the record afresh (a new inode, synced, renamed
  over it, the directory synced once; every repeat does this, so the
  record's modification time changes even when nothing else does), then completes the admission and
  sends the witness its root; a write that fails again removes nothing.
- A higher generation abandons a pending one only after every check of its
  own, its cells' limits and sizes included, and only once the generation in
  force is written durably afresh (else it is refused and nothing is
  removed); the abandonment then removes every cell the generation in force
  does not declare, before the new generation's cells are reserved. Every
  new generation does the same, so a cell an interrupted abandonment left
  never blocks a later one. A removed cell keeps its empty lock file, since
  removing it would let two holders lock different inodes; a cell declared
  again under the same name reuses it, so lock files grow only with the
  distinct cell names a tenant ever declared.
- An abandonment entry does not end a generation for good: if the higher
  generation then fails, or the pending record outlives a failed removal,
  the abandoned generation can still be admitted, and the chain reads
  `topology.admitted`, `topology.admission_abandoned`, `topology.admitted`
  for it. The last entry for a generation is what holds.

Admission releases the lock before it
contacts the witness, and an HTTP witness gets ten seconds per POST. Either that
recheck sees the new record, or the admission, which reads the running
machines under the same lock afterwards, sees the VM. This holds where the
VM's live marker is on disk before the start returns: Firecracker writes
`fc.pid` when it spawns the VMM (cold start, idle-pool claim, and fork
restore, which starts its VMM through the same daemon path), libkrun and HVF
wait for their supervisor's marker, an HVF warm claim links the child's
marker to the live parent's before resuming it, apple-container starts
through the HVF supervisor, and the QEMU driver waits for QEMU's `-pidfile`
(`qemu.pid`) before the start returns.
It is not closed for Wasm: a Wasm module leaves no live marker and has
already run to completion when the recheck fires, so a Wasm launch admitted
just before a tenant's first topology runs unbound. Wasm holds no cores and
is opt-in.

Limit: the persisted plan beside a machine is not bound to its boot's pid, as
the placement owner record is. Firecracker, libkrun, HVF and apple-container
write it before the start and stop the launch if the write fails, so a stale
plan is overwritten before the new marker exists. QEMU, which is dev and test
only, writes it after the boot and tolerates a failed write; there a plan
left by an earlier boot of the same machine name is read as the running
one's.

While any tenant on a host holds cores exclusively, every launch there on a
backend other than Firecracker (libkrun, QEMU, HVF, apple-container, Wasm) is
refused, for every tenant,
since only Firecracker's spawn scope keeps a launch off the held cores.
Firecracker launches of floating units run on the cores left over. Scoping
this to the tenant that holds the cores is open. A host on which no admitted
topology holds a core does not read its machine list to place a launch.

The topology is a new signed format, so it names its algorithms from its first
version (section 12).

### 3. Sealed after admission

Admission is the signing stage. After it, a unit's configuration does not
change. Under this profile the host refuses, and audits the refusal of:

- balloon target changes and any other change to configured memory;
- volume mount or unmount after boot, and any refresh of an attached volume;
- idle-timeout updates;
- sleep, wake, pause and checkpoint, unless that unit's entry in the topology
  declares them;
- any grant or verb-grant change;
- policy rollover onto a running unit, should live rollover be built. Today a
  policy generation activates only on an idle host.

The refusal is made by the host. Several of these requests are ordinary
production verbs of the guest agent, so the agent's own request classes do
not stop them.

Stopping a unit is not reconfiguring it. Revocation, quarantine, termination
and the wall-clock kill act on a sealed unit exactly as they do today, and a
sealed unit never becomes harder to stop.

A critical unit is not parked for being idle. ADR-062's residency rules apply
to it only if the topology declares a residency policy for that unit.

A change to anything in the topology is a new topology generation: a new
signature, a new admission, and new epochs for the units it touches. The
topology carries its generation number and a validity window; a host refuses a
topology outside its window and a generation lower than the last one it
admitted. Promotion of a standby is not a change. The standby, its plan and its
authority were admitted with the topology; promotion selects among admitted
alternatives.

A warm standby is created before it has an identity: today its verb grant,
seccomp tier and volumes are delivered when it is claimed. Under this profile
that delivery is part of admission. Every value handed to the standby at claim
time comes from its plan, which was signed with the topology before the
standby existed. Nothing is chosen at claim time, and a claim that would
deliver anything else is refused.

### 4. Core placement

A unit's placement is a set of host core IDs. The core that hosts the
controller is a value in the topology, not a constant in the code; core 0 is a
convention the deployment may follow.

- **Exclusive** placement gives the unit's vCPU threads those cores and admits
  no other unit to them. A failover standby may share its active unit's cores,
  because only one of the pair runs. While a topology with exclusive cores is
  admitted, the host confines every floating unit and MVM's own host processes
  to the remaining cores. Processes MVM does not start are the host's
  configuration, covered by the isolation check below.
- **Floating** placement leaves scheduling to the host. This is today's
  behaviour and the default.

Enforcement, by host:

| Host | Mechanism | Read back |
| --- | --- | --- |
| Linux, Firecracker | Allowed-CPU set on the spawn scope that already carries the CPU, memory and task bounds | Effective cpuset of the scope |
| Linux, in-house VMM (does not exist yet; section 8) | The same scope, plus per-vCPU thread affinity | Thread affinity |
| macOS, HVF | None exists | Refused |
| Third-party hypervisor | The hypervisor's own partition schedule | What it reports |
| Microcontroller | One task per core as the runtime allows | What it reports |

The spawn scope exists only on a host with a systemd user session, and the
cpuset controller must be delegated to it. Without either, the other bounds
fall back to declared; a placement requirement is refused instead. `mvmctl
doctor` reports both conditions.

The achieved placement is read back and recorded in the same audit entry as
the other enforced bounds. MVM does not reconfigure the host kernel. Whether
the named cores are isolated from the general scheduler is a host property.
`mvmctl doctor` reports it. A unit may also require it, through the optional
`require_isolated_cores` field, which is valid only with exclusive placement and
is left out of the encoding when false. Topology admission reads the host's
isolated-CPU list only for a unit that sets the field. It refuses the topology
if the list names fewer than all of the unit's cores, and names the cores that
are missing. It also refuses it if the host publishes no isolated-CPU list.

### 5. Standby pairs and failover

A unit declares a standby class and a recovery bound in milliseconds. "Standby"
here means a failover standby for one named unit. It reuses the warm-start
machinery but is not the anonymous launch-speed pool of ADR-004.

| Class | What exists while the active unit runs | Typical use |
| --- | --- | --- |
| Resident | A booted, admitted standby under its own epoch, idle | The controller; functions with the tightest bound |
| Warm | A preloaded or snapshot standby, not running | Most critical workers |
| Cold | Nothing; rebuilt from the recipe | Functions that tolerate a restart |

A resident standby runs beside its active unit, which ADR-062 does not allow
for: it has one current epoch per workload and every broker refuses the rest.
This ADR adds a **standby epoch**: admitted with the topology, accepted by
brokers for cell reads only, and refused for writes, mailbox receipt and
egress. Promotion makes it the current epoch. That is an amendment to
ADR-062 section 3.

A standby epoch is numbered above its unit's active epoch when it is admitted,
so promotion never moves an epoch number backwards and ADR-057's rule that a
new owner holds a strictly greater epoch still holds. Until promotion, every
capability's epoch bounds exclude it; promotion re-checks each capability
against those bounds.

Epoch authority is decided in one place. A single gate answers whether an
epoch may perform an operation, and every host service calls it: the mailbox,
the egress gate, the cell service and the host-service broker. No service
compares epochs itself, and a build check fails if one does. The gate's rule
is one table with a default of refusal: a current epoch may do what its plan
grants, a standby epoch may read its unit's cells, and every other epoch is
refused. Fencing a failed epoch and promoting its standby are therefore one
update to the gate's input, not a message to each service.

The gate is keyed by unit. One epoch covers a unit's mailbox, its egress and
its cells, so a failover fences all three with one change. ADR-057 speaks of
the epoch of a mailbox owner; for a unit in a topology that owner is the unit.

Two epoch types exist today, the mailbox contract's and the host interface's,
and about thirty production sites compare epochs inline, most of them in
mailbox code. They become one type, owned by the gate: the mailbox
contract's, which has no zero value. The host interface's type, which admits
zero and saturates when advanced, is deleted, and its callers treat zero and
overflow as errors. The gate extends the host interface's existing command
gate, which already checks an epoch and a sequence number, and does not sit
beside it. That work lands with the state cells of section 6, which are the
gate's first new caller.

Failure is detected by the host, never by the guest, in two layers.

The first is always on and costs nothing while a unit is healthy. The host
process that owns a unit learns from the operating system when the unit's
process exits or a vCPU faults, and the wall-clock bound fires from the same
process. No message, timer or wakeup is involved, and nothing waits for a
missed beat.

The second detects a unit that is alive but stuck, and is opt-in. A unit may
declare a liveness period in the topology. The host holds one deadline for
that unit and resets it on any traffic the epoch gate accepts from the unit's
current epoch: a cell write, a mailbox send, or an explicit liveness signal.
Cell writes and the explicit signal are built first. A mailbox send resets the
deadline only once ADR-057's call and cast send path exists, which waits on
that ADR's open decisions.
A unit sends the explicit signal only when it has had nothing else to say for
a period, so a busy unit pays nothing extra. When the deadline passes, the
host applies the same failover sequence as for a crash. A unit that declares
no period has the first layer only.

The rules that keep this safe:

- Only traffic on the unit's own vsock channel, under its current epoch,
  resets its deadline. A standby epoch, another unit and the controller
  cannot.
- The deadline is held by the host process that owns the unit, not by the
  controller, so a failed controller does not blind detection. Detecting a
  failed host is the fleet's job, through the host lease.
- The period is part of the sealed topology and cannot change after
  admission.
- The deadline is an absolute time on the wall clock, kept on disk, so it
  survives a restart of the process that holds it. A host that can suspend
  does not refuse a liveness period, and a suspend does not extend one: a
  deadline that passed while the host slept fences as soon as the supervisor
  runs again, which fails in the safe direction, as an early expiry does. The
  supervisor's wait detects the suspend (the wall clock running more than two
  seconds ahead of the monotonic one) and records its length on the expiry
  entry under the `HOST_SUSPENDED_MS_LABEL` label, so an operator can tell a
  unit fenced on wake from one that hung. Every unit with a deadline on a host
  that slept past it is fenced on wake; a deployment that cannot accept that
  keeps the host awake.
- An early expiry on a loaded host fails in the safe direction: the old epoch
  is fenced before the standby is promoted, so there are never two writers.
- Expiry and promotion are audited. Individual liveness signals are not.
- An expiry is reported as ADR-057's epoch-replaced observation
  (`LIVENESS_EPOCH_REPLACED_EVENT`), after the fence, so a supervisor sees a
  terminal fact and not an uncertain one.
- A recovery bound shorter than the liveness period plus the measured
  promotion time is refused at admission.

Liveness here means the unit can still send. Whether what it sends is correct
is the application's concern. On the microcontroller tier the deadline maps to
the hardware or task watchdog, and on a third-party partition hypervisor to
its health monitor. This is separate from the host interface's per-node
heartbeat.

As built, a liveness period is admitted where the unit's guest has a per-VM
supervisor of ours for its whole life, because that process holds the
deadline and fences the unit when it passes:

| Backend | Liveness period | Why |
| --- | --- | --- |
| libkrun | Admitted | `mvm-libkrun-supervisor` runs the unit timer |
| HVF, and the `apple-container` runner over it | Admitted | `mvm-hvf-supervisor` runs the unit timer |
| Firecracker, QEMU | Refused | The VMM detaches from the launch, so no process of ours stays beside the guest |
| Wasm, browser-hosted | Refused | No unit timer exists on the tier |

The backend is checked twice. Topology admission checks the one it is asked
about. The sealed topology names no backend, so plan admission checks the one
the launch boots on, and refuses a unit with a period on a backend that does
not hold one, or on a launch admitted before its backend is known, as stage
`liveness_owner` and before the plan's nonce is spent.

Every way a unit comes to run either starts the timer under the launching
plan's unit and epoch or is refused:

- A cold boot on libkrun or HVF: the supervisor starts it before the guest
  runs, and refuses to boot a unit whose expiry it could not record.
- A checkpoint fork on HVF: the child has its own admitted plan and its own
  supervisor, which starts it from that plan after verifying it.
- A warm claim of a resident HVF standby: the standby's supervisor, which
  booted with no plan, starts it from the claiming plan carried in the signed
  handoff, before the claim commits; a timer it cannot start fails the claim.
- A same-identity restore of a checkpoint: refused for a unit with a period,
  because the restored supervisor is handed no plan.
- A pause on HVF leaves the supervisor running, so a paused unit that misses
  its deadline is fenced like any other silent unit.

Expiry fences and reports, and that is all it does. The expired epoch is
replaced in the workload ledger, every gate refuses it from then on, and one
`liveness.epoch_replaced` entry is written. The fenced guest is left running
with nothing it sends accepted. No standby is promoted and no successor is
started: failover does not exist yet.

The admitted period is 1.5 seconds to one hour, for at most 64 units of a
topology. The floor is measured, not chosen. The pass that fences a unit makes
the fence durable before any gate refuses the epoch, so the fence lands after
the deadline by a time the host's storage sets, whatever the period:

| Host | From the deadline to the fence, p50 / p95 / p99 / max | To the audit entry, p99 |
| --- | --- | --- |
| Apple Silicon, internal flash | 52 / 83 / 104 / 128 ms | 130 ms |
| x86_64 Linux, ext4 on a rotational disk | 154 / 268 / 318 / 377 ms | 420 ms |

Each row is the worse of two runs. The other run's p99 was 90 ms on the Mac,
taken with the machine nearly idle where the first was under heavy build
load, and 209 ms on the Linux host. Waking the timer thread is the small
part: a bare 100 ms wait returns 0.09 ms late at p99 on the Linux host and 10
to 21 ms late on macOS. The rest is the durable writes of the fence, which is
why load moves the figure little and the disk moves it a lot. The floor is
the round figure at which the slower host's p99 is under a quarter of the
period. A shorter period needs a cheaper fence or a figure measured on the
host at admission, as a recovery bound needs a measured failover.
`liveness::lateness_tests` in `mvm-hostd` reproduces the figures.

Failover is one host-applied sequence, each step a host-witnessed event:

1. Fence the failed epoch. Every broker, cell and mailbox refuses it from this
   point. The fence is a durable record of the unit's current epoch, written
   before step 2. It is not the mailbox journal's store fence, which closes a
   store to every later writer and exists for store migration; using that here
   would lock the promoted standby out of the unit's own journal.
2. Promote the standby: its epoch becomes the unit's current epoch, the
   unit's mailbox is delivered to it under ADR-057's epoch fencing, and it
   gains write authority over the unit's cells. No resolver is involved; a
   unit has one mailbox address before and after.
3. Provision the next standby of the declared class.

Under ADR-057 as it stands, a call still waiting for its reply when the epoch
ends resolves as unavailable, so a failover would lose every such call.
Failover does not ship until ADR-057 decides what happens to those calls.

The crashed guest's memory is never resumed (ADR-062 section 4). A failover
that cannot complete step 3 leaves the unit running without a standby; that is
a reported condition that goes to the escalation mailbox, not a silent state.

The recovery bound is checked twice. Admission refuses a bound when the
performance budget registry holds no measured failover figure for that host,
backend and standby class, and a bound tighter than the figure it holds. At
run time, a failover that exceeds its bound is recorded as exceeded.

MVM does not claim that a unit never fails. It claims that failure is detected
by the host, that recovery is bounded by a measured figure, and that an
exhausted standby chain is reported.

### 6. State cells: one writer, held by the host

No memory page is mapped into more than one VM, and no memory is shared
between a guest and anything else outside vsock. "Only the leader writes"
is built on the host:

- The topology declares each cell: an ID, a fixed size, one writer unit and
  its reader units.
- At admission the host reserves and locks the cell's memory. If it cannot,
  admission fails.
- The writer updates the cell through a host service on its vsock channel.
  The host accepts a write only from the current epoch of the declared writer
  unit, and only with a version greater than the stored one.
- Readers read the cell through the same service. They cannot write.
- A failover standby reads the cell once, when it is promoted. Nothing is
  delivered to it before that, so a standby costs no cell traffic and no
  wakeups, and resident and warm standbys behave alike. The read is part of
  the recovery bound.
- A unit whose standby must track state to be useful at once may declare
  **follow**. The host then signals that the cell changed and the standby
  reads the latest value when it next runs. Signals coalesce: a slow standby
  skips intermediate values, and there is no queue to fall behind on.
- On failover, write authority moves in step 2 of section 5.

The controller's cell follows the same rule. A backup controller gains write
authority only by promotion; there is no separate recovery-mode write path.

Authority changes are always audited. Per-write audit is a topology setting.
The default is a periodic signed digest of the cell. A topology may ask for an
entry per write, and admission refuses it when the declared write rate exceeds
what the host's measured audit budget sustains. A cell costs one copy per
update, and its update latency is part of the published report (section 9).

As built, the per-VM supervisor that owns a writer unit digests that unit's
cells once a minute, on the same thread as its liveness deadline: one
`state_cell.digest` entry per cell that changed since its last digest, with
the version before and after and a SHA-256 of the value, never the value. An
unchanged cell writes nothing. What was last digested is kept beside the cell,
so a restarted supervisor neither repeats nor skips a change. A topology that
asks for an entry per write is still refused on every backend, because no host
has a measured audit budget yet. Firecracker has no per-VM supervisor, so its
cells are not digested.

This uses the host-service broker, so claim 12's rule applies unchanged: a
cell is reachable only through a binding in the signed plan. Three things are
new. The plan's binding names only the service, so the cell ID and the
writer or reader role come from the topology. The broker's call context
carries no epoch today and gains one. And the existing key-value service
stores per workload, so a cell, which several units address, needs its own
store.

A topology belongs to one tenant, and so does every cell in it. A cell is a
fourth state class beside the three of ADR-062 section 2: it survives an epoch
because the host holds it, and it does not move between hosts.

### 7. The controller is a role, not a privilege level

A controller is the unit whose job is to decide when to start, stop and fail
over other units. It may be a small host process or a VM. In both forms:

- Its only authority is a mailbox capability to send launch, stop and promote
  requests for units the sealed topology names.
- The host interface admits each request through the fail-closed preflight. A
  controller cannot introduce a unit, alter a plan, or reach a hypervisor.
- Requests for units on another host travel over `mvmd`'s transport, which
  ADR-057 makes the owner of cross-host delivery.
- A controller VM is as isolated as any guest. Compromising it yields the
  ability to request admitted transitions, which the host audits.

The topology lists the controller succession in order. For a deployment with
core-bound units there is no election: the backup is resident, and it takes
over by the failover sequence of section 5. Election is permitted only when
every affected unit is floating and the topology asks for it; the commit
authority is then `mvmd`'s replicated store, never gossip.

If every controller in the succession is gone, the host applies the topology's
static restart policy itself. Supervision does not depend on a controller
being alive.

### 8. One profile, several isolation mechanisms

A **unit** is what the topology names. What isolates it depends on the host:

| Tier | Isolation | Hosts |
| --- | --- | --- |
| VM | Hardware virtualization | Linux/KVM through Firecracker; the in-house VMM on HVF, on KVM, and later on bare metal |
| Partition | A hypervisor MVM does not own | A driver that maps a unit to that hypervisor's partition |
| Task | Memory protection without virtualization | Microcontrollers |

All three verify the same signed topology and plans, apply the same admission,
use the same mailbox and cell semantics, and emit the same evidence. For the
task tier that requires the plan and topology verifiers to live in
`mvm-contract`, which is free of the standard library. Today it holds the
audit-log and Merkle verifiers; plan verification is in `mvm-core`, and the
32-bit microcontroller build of `mvm-contract` is compiled but never run
(ADR-061 §"Decision record 022"). A topology may require
a minimum tier, and the tier a unit actually ran under is recorded.

A microcontroller does not host a VM and this ADR does not pretend it does.
Its driver maps a unit to a task and reports the task tier.

Guest architectures become x86_64, aarch64 and riscv64. The in-house VMM's
device tree, interrupt controller and boot header code is arm64-only today and
splits by architecture. On Linux the in-house VMM needs a KVM implementation
of the hypervisor traits that only HVF implements; that implementation is the
shared step toward both RISC-V and bare metal.

Order of work: Linux/KVM through Firecracker, then the in-house VMM on KVM,
then a third-party hypervisor driver and the task tier.

### 9. Published resource report

`mvmctl` produces a measured report, per backend and architecture, of what MVM
itself costs:

- fixed host cost with no units: memory, idle CPU, wakeups per second, disk;
- per-unit cost by residency (running, idle, parked) and by standby class;
- cold launch, warm launch and failover latency, with percentiles;
- state-cell update latency and mailbox round-trip latency.

It extends the existing launch benchmark and footprint measurement instead of
adding a second harness. Its figures feed the performance budget registry, and
a fit check compares a topology with a host inventory and answers whether the
topology fits, naming the first resource that does not.

The report is the first deliverable, because sections 4 to 6 each admit
against a measured figure.

### 10. Power

Idle wakeups are the proxy MVM can measure everywhere; energy is reported
where the host exposes a counter.

- No host component of an idle unit polls on a timer. Today the HVF supervisor
  wakes every 5 ms and several host loops wake every 500 ms; under this
  profile they become event-driven or are refused.
- Guests boot with tickless idle.
- A warm standby holds no vCPU and no timer. A resident standby is the
  expensive class and is chosen per unit for that reason.
- The report of section 9 includes wakeups per second per unit.

No power figure is claimed until it is measured on the target class of
hardware.

### 11. A static, derivable data path

The topology lists every edge. The complete data-flow graph of a deployment
is therefore computable from one signed document, before boot:

- an edge absent from the topology is refused at the host;
- queues on every edge are bounded, with the bound in the topology;
- `explain` renders the graph and marks each edge with its observed traffic.

This adds no path. It is the existing single vsock flow path (ADR-023 §"Decision record 003") with its allowed endpoints fixed in advance.

### 12. Cryptographic suite

ADR-062 section 7 sets the order: algorithm-explicit formats, then hybrid key
establishment, then hybrid signatures on long-lived artifacts. This ADR adds:

- The topology names its signature algorithm from version one.
- A topology selects a suite. A CNSA 2.0 suite uses ML-KEM-1024 and ML-DSA-87
  with AES-256 and SHA-384 or SHA-512, always in hybrid with the existing
  classical algorithms; a suite without the classical half is refused. ADR-062 proposes ML-KEM-768 and ML-DSA-65 as
  the general default; both parameter sets must be selectable, and admission
  refuses a suite the build does not implement.
- An algorithm identifier provides no protection by itself. None of this is
  implemented, and the build gate that fails when a post-quantum dependency
  appears before the claims are updated stays in force.

### 13. `mvmd`

- Carries the fleet-signed topology and binds its digest into each placement
  lease.
- Treats a unit's core set as a hard placement constraint on a named node.
- Runs a fixed primary and backup controller for deployments that forbid
  election (tinylabscom/mvmd#256, tinylabscom/mvmd#260).
- Relocates a unit to another host only when it is floating, with the fencing
  the host interface already requires. A core-bound unit fails over on its own
  host only.

### 14. An off-host witness sink is required at admission

Proposed (owner decision, 2026-11-30); `admit_topology` enforces it, so every
caller of it does. Without a witness, every published audit root is signed by
the host that wrote the log and stored beside it, so a rewrite by that host is
undetectable.

- **Required.** Topology admission (`admit_topology`) refuses when
  `configured_sink` returns no sink, that is when the audit witness variable is
  unset or empty. The refusal runs before anything is persisted, is written to
  the tenant's chain as a `TOPOLOGY_ADMISSION_REFUSED_EVENT` entry like every
  other stage, and reads: "topology admission refused at witness: the
  critical-systems profile requires an off-host audit witness; set
  MVM_AUDIT_WITNESS to an http(s) URL or a path the host cannot rewrite".
  After an admission, a root covering `topology.admitted` is published and
  sent to the sink once, fail-open.
- **Still fail-open.** Delivery of roots does not change. An unreachable
  sink costs delay, not evidence: unsent roots stay above the per-sink mark
  and go out on the next flush. A mark past the newest root, or one naming
  a root the chain does not hold at that tree size, is never sent past: every
  admission and flush reports it until an operator resolves the mark, since
  it may be the only sign of a rewritten log. A running unit never depends on
  the sink.
- **Not checked.** Whether the sink is really off-host. A
  `FileWitnessSink` on the host's own disk passes the check and witnesses
  nothing. Delivery reads only the host's own mark, never the witness file;
  `mvmctl trust audit verify` compares the witness file's roots with the
  chain and prints any disagreement. A file witness detects nothing a host
  that can rewrite both files can do. `HttpWitnessSink` is an unauthenticated POST that follows no
  redirects.
- **Limits.** A witness detects a host that rewrites the log after a root
  reached the sink, nothing more. Everything before the first witnessed root
  is unprotected. Entries appended and removed between two witnessed roots
  leave no trace. Someone must compare what the host claims against what the
  witness recorded. Truncating the tail past the newest witnessed root is
  undetectable.
- **Later, optional.** Refuse new admissions, never running units, while
  the unwitnessed backlog exceeds a stated bound.
- **Other profiles.** Witnessing stays opt-in.

`mvmd` is the natural sink, and has none yet.

## Consequences

- The plan gains a topology binding, and a new signed topology format exists.
  Both are schema changes that old verifiers refuse.
- The resource-controls matrix gains a core-placement answer for every
  backend, and the gate that requires an explicit answer applies to it.
- The host-service broker gains a cell service. The vsock-only rule and its
  build gates are unchanged. The broker holds no key, so it records the
  service's refusals on the tenant's chain through the signer it already
  uses, which accepts only those refusal events.
- Under this profile, balloon-based reclaim is unavailable, so a critical unit
  is charged its configured memory for its whole life. Density comes from the
  floating units that share the remaining cores.
- ADR-062's restart policy gains failover to an admitted standby as a
  strategy, its section 3 gains the standby epoch, and its section 2 gains
  host-held cells as a state class.
- Plan and topology verification move into `mvm-contract`.
- HVF on macOS cannot satisfy exclusive core placement and will refuse it.

## Alternatives rejected

- **A memory region mapped writable into one VM and read-only into others.**
  It is faster, and it ends the property that vsock is a guest's only data
  path. Isolation between VMs is the product.
- **A region mapped into the writer VM only, served to readers by the host.**
  No page is shared between VMs, but it is still a host–guest memory surface
  outside vsock, with its own device and its own audit story.
- **The controller as a privileged VM that drives the hypervisor.** A guest
  with hypervisor authority is a second trusted computing base.
- **A periodic heartbeat from every unit.** It costs a wakeup per unit per
  period whether or not anything is wrong, which works against section 10,
  and it detects a crash only after a missed beat. Exit events detect a crash
  at once for nothing, and a deadline reset by ordinary traffic covers hangs.
- **Election among core-bound units.** A unit that cannot move cannot be
  elected elsewhere, and a partitioned device must not produce two writers.
- **A single "critical" switch.** Deployments differ in which requirements
  they need, and an all-or-nothing switch would force refusals on hosts that
  could meet the subset asked for.
- **Claiming zero downtime.** It cannot be witnessed. A measured bound can.

## Open decisions

- What a failover does with a call that is still waiting for its reply. This
  is ADR-057's to decide, and section 5's failover waits on it. State cells
  and the explicit liveness signal do not.
- Whether a promoted standby inherits its unit's mailbox quota or starts with
  a fresh one, and whether a call ended by a failover gets its own audit
  entry. Both follow from ADR-057's open decisions.
- Whether the liveness floor becomes a figure each host measures for itself.
  It is one constant today, 1.5 seconds, set by the slowest host measured
  (section 5), and a host with faster storage could hold a shorter period.
  The shortest period that causes no false failover under load is a separate
  question and needs the failover measurements.
- The partition driver's contract with a third-party hypervisor, which needs a
  concrete target before it can be written.
- When, if ever, the CNSA 2.0 suite may run without the classical algorithm.
  It is hybrid-only until that is decided.

## Evidence before acceptance

Each item needs a test or CI lane named in the implementing issue. A section
is Accepted once its items are met; the first two and the resource report are,
and the rest are open.

- Met (#5722): a plan whose topology digest is absent, differs, or omits the
  unit is refused. Its witnesses admit their topologies in test code;
  `mvmctl topology admit` is the production path that now reaches the check.
- Met (#5723): each refused post-admission mutation in section 3 is refused
  and audited, against topologies admitted by test code. Volume, grant, sleep
  and wake have no production caller to refuse.
- A unit admitted with exclusive cores runs only on them, and a second unit is
  refused those cores; a backend with no mechanism refuses the requirement.
- A write to a cell from a fenced epoch, from a reader, from a standby epoch,
  or with a stale version is refused; after failover the promoted standby
  reads the last committed value and can write.
- No host service other than the epoch gate compares epochs, enforced by a
  build check.
- Killing an active unit promotes its standby within the declared bound, and a
  next standby is provisioned; an exceeded bound is recorded as exceeded.
- With every controller killed, the host applies the static restart policy.
- A controller's request for a unit the topology does not name is refused.
- An edge absent from the topology is refused.
- Met for cold units (#5733): the resource report reproduces within a stated
  tolerance on a second run, on at least one x86_64 and one aarch64 Linux
  host. Launch latency (#5746), standby memory and CPU, and the fit check are
  not yet in the report.
- An idle unit under the profile produces no periodic host wakeups.
- Met: topology admission with no witness sink configured is refused and the
  refusal audited, through `mvmctl topology admit` (a CLI integration test in
  `tests/topology_admit_cli.rs` runs the binary).

## Decision record 059: Immutable read leases for warm boot inputs (folded 2026-12-02)

Backing: preview
Validation: none — this is an accepted design direction, not a shipped warm read lease

### Status

Accepted direction. The owner approved one typed publication/claim API with
bounded sealed memfds, inode-pinned fs-verity where supported, and fail-closed
warm claims. A resident service can publish and claim a canonical signed
kernel in a sealed, explicitly budgeted Linux memfd. Its claim exposes no
descriptor and is not a complete boot closure or a VMM-lifetime lease. No
backend or launch path consumes it; enabling warm claims still requires an
owner/descriptor API review and live witnesses.

### Context

ADR-001 trusts the host, not a compromised guest or another local process.
ADR-004 permits fresh children of a clean, authority-free parent but refuses
reuse of a dirty guest. The composable-pack contract requires fresh admission
and <300 ms cold / <50 ms warm launch including admission. Today
`TrustedSnapshotBackend::materialize` returns a writable destination, the
named path disables its warm pool, and PR runtime and kernel descriptor
custody refuse standby. None is an immutable VMM read lease.

On a Raspberry Pi 4 Linux/KVM host, a test-only direct Firecracker probe
sealed an 8.5 MB kernel and 71.3 MB ext4 rootfs in memfds. A write after
`F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL` failed; inherited
`/proc/self/fd/N` paths were accepted by pinned Firecracker, and the guest
mounted the root ext4 read-only and ran `/bin/sh` as init. The probe had no
admission, scoped launcher, runtime overlay or parent claim. The Pi kernel
does not advertise fs-verity. The ordinary named start on that host still
took 53 s, including fresh admission; the probe is not evidence for a speed target.

### Decision

Extend the existing `TrustedSnapshotBackend` and `TrustedSnapshotService`.
The owner accepts an authenticated, exact boot closure (selected kernel,
rootfs, full runtime, parent device shape and publisher/revocation evidence),
reserves its memory and descriptor budget, then publishes and seals its bytes.
A successful publication issues a generation-bound, nonserializable handle;
a claim yields an **owned read lease**, never an arbitrary source path or a
writable materialization. A handle or cache hit grants no plan authority.

On Linux, sealed memfds serve small boot inputs and explicitly budgeted
resident parents. A separately validated fs-verity provider may pin open
inodes for large rootfs files; its measured verity identity must be bound
to the authenticated byte digest at publication. No permission bit, reflink
or sidecar signature stands in for kernel-backed immutability. A requested
warm guarantee refuses before execution when the selected provider lacks
support, sealing fails, or the byte/FD/parent budget is exhausted. A normal
cold start can proceed through its own full verification and admission, but
must not be reported as a warm claim. The provider is fixed at publication;
claim does not silently switch mechanisms.

The lease owns its descriptors and publication generation through the actual
VMM's last child, not only until a copy or launch call returns. Reuse the
Firecracker launcher descriptor handoff and verify the VMM's opened objects,
not the diagnostic pathname. The scoped launcher, device layout, guest
no-NIC/vsock-only network path and host budget remain mandatory. APFS must
provide an independently witnessed read-only mount lease before enabling
this claim on macOS; unsupported platforms refuse it.

A parent is clean: no tenant plan, secret, writable volume, egress destination
or previous child's guest memory. Each child gets fresh signed-plan,
revocation, policy, grant and one-use admission before any admitted effect or
readiness claim. A changed closure, stale handle, lost owner or expired proof
refuses a claim. Owner restart loses memfds and must rebuild from newly
authenticated inputs; no persisted filename recovers a lease. A VMM that
retains its own original descriptors cannot become a new parent after owner
loss; existing children remain subject to their original admitted bounds
or are stopped when those bounds cannot be enforced.

The owner moves an ID through reserved, sealed, leased, removing and
quarantined states. Failed staging or cleanup keeps it unclaimable. Removal
waits for every active child and VMM descriptor; cancellation and process
death release reservations without reassigning stale generations. Claim-time
checks inspect sealed objects and current authority, not payload hashes.

### Alternatives

- Unlimited memfds are simple and work on the Pi, but one copy per distinct
  parent shape can exhaust RAM or swap; no 1,000-workload capacity claim
  follows without sharing and an enforced host budget.
- fs-verity-only storage avoids the shmem copy but is unavailable on the Pi
  and some hosts. It still needs an inode-pinned descriptor and a signed
  identity binding rather than trusting a replaceable path.
- Reflinks, read-only modes and host-signed cache sidecars do not seal the
  bytes a VMM opens. They cannot satisfy a warm read lease.

### Evidence required before enabling

Exercise seal/mutate refusal, manifest/signer mismatch, stale generations,
concurrent publish/claim/remove, memory and FD exhaustion, cancellation,
owner crash/restart, pathname replacement and actual VMM descriptor identity.
Run normal scoped Firecracker launches on Linux x86_64 and arm64 with fresh
admission, verified guest output and no guest NIC. Witness APFS mount custody
separately. Measure first-use publication apart from cold and warm readiness;
the latter include admission and must meet the stated thresholds on named
hosts. Tests or a direct-VMM probe cannot substitute for those live claims.

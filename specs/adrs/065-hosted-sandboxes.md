# ADR-065 — Sandboxes: one definition, local first, shipped to a hosted box, driven by mailbox messages

Backing: preview
Validation: none — nothing in this record is implemented by it. It reuses
existing code where it says so.

**Status:** Proposed — 2026-12-04. The owner approved this record as the
design on 2026-12-04. It stays Proposed until the message path it depends on
(V3, and the verified audit and retention behavior of #4622) exists.
**Owner:** `mvm` maintainers for the box; `mvmd` maintainers for hosting.
**Complements:** ADR-001, ADR-014, ADR-057 (and its contract
[owner-mediated application access](../contracts/owner-mediated-application-access.md)),
ADR-064.
**Related issues:** #5024, #5056, #4460, #4622, tinylabscom/mvmd#242,
tinylabscom/mvmd#254, tinylabscom/mvmd#256, tinylabscom/mvmd#257,
tinylabscom/mvmd#259, tinylabscom/mvmd#260.

## Context

A developer should be able to build their own projects in a microVM, on their
machine and on a hosted one, and hand work to an agent in either. The
critical-systems profile (ADR-064) is deliberately strict. Sandboxes inherit
none of it: no core pinning and no sealed topology.

## Decisions

### 1. Tenancy

Every API, record, stored object and isolation boundary is designed for
customers sharing hosts. At launch each host serves one organization. Sharing
stays off until every item in §7 has a passing test.

### 2. Two tracks

- **The box** (mostly `mvm`): definition, volumes, apply, messages, view.
- **Tenancy foundations** (mostly `mvmd`): accounts, ownership, keys, limits.

They meet at **ship**. The same definition describes a local and a hosted box;
nothing is configured only in the hosted service. A local box needs no account.
The hosting side signs its own plan and applies its own ceilings; it never
honors a plan signed on the developer's machine.

### 3. The sandbox definition

A sandbox is a plain `mvm.toml`; there is no new profile keyword. The keys
`packages` and `volumes` below are proposed.

```toml
cpus = 4
mem = "8G"
packages = ["git", "ripgrep", "rustup"]
volumes = ["work:/work:20G", "data:/data:10G"]

[network]
allow_hosts = ["github.com:443"]
```

- `mvm.toml` is builder-neutral configuration that build tools compile down to:
  Nix first, then others such as Yocto and Buildroot. Each translator refuses by
  name anything it cannot express, including an unknown package, and records a
  lock of exact versions. At first, `packages` with an explicit `flake` or
  `image` is refused.
- A persistent machine may boot from a build of this definition. Today only
  image-based projects can create one.
- Volumes are named, encrypted block volumes with one attachment at a time.
  Mount points stay at or under `/data` and `/work`; standard system paths are
  never mountable. They replace `[dev].volumes` and `data_disk`.
- The system disk is replaced on rebuild. Volumes survive, are never deleted
  without an explicit command, and cannot shrink. Their contents do not ship.
- Local boxes default to the `dev` run profile, with a console. Hosted boxes
  run `standard`, with no shell, exec or console.
- Egress is denied unless listed (claim 10 and its limits).

### 4. Applying a changed definition

Build; show the changes, new network destinations and new commands, and warn
that the system disk is replaced; trial-boot without the real volumes while the
old box runs; then swap. A failure at any stage leaves, or restores, the old
box and reports the stage, error and logs. Writes a new version already made to
a volume are not undone. A host without room for both refuses the apply.

### 5. Interacting with the workload

Two concerns stay separate: the machine's configuration changes only by apply;
messages never change it. An agent may propose a definition change for the
owner to review.

Interaction is by mailbox messages, the same for local and hosted boxes:

- To the box: `task`, `cancel`, `answer`, declared commands, `status`, `logs`,
  `diff`. Declared commands are fixed argument lists with typed inputs. There is
  no operation that runs an arbitrary command.
- From the box: progress, `question`, result, patch.
- Questions and tasks must be saved state that survives a closed laptop, a
  restart and long absence. Each carries an explicit signed expiry, and the
  signed plan a signed retention window, within a maximum the host operator
  configures separately. As ADR-057 requires, there is no permissive default:
  a missing value or a request above the maximum is refused. A new sandbox
  definition is scaffolded with 30 days. Delivery attempts are bounded too, so
  a long window does not promise unlimited redelivery. An expired question
  stops the task; nothing is guessed. The first valid answer wins.
- Sandbox messaging claims no chain-signed acceptance, recovery or 30-day
  persistence until the audited production mailbox path and its retention
  behavior (#4622) are implemented and verified.
- A duplicate message never runs an operation twice. An operation interrupted
  by a restart is reported unknown and is not rerun.
- Code returns as a patch the owner reviews and applies.
- A question is not a permission. Host approvals (`ask`) stay invisible to and
  unanswerable by the guest: the host composes each approval from the request
  it holds, sends it to the owner's devices, and enforces the answer. Only the
  codes in "Approvals" below can be asked; the box cannot add one. Box-authored
  text is untrusted and sanitized.
- Agent packs must support tasks, questions, resumption and an owner-set
  request budget. A definition names a pack once and each host selects its
  architecture. A pack descriptor names one architecture today, so publishing
  and selection are work to do.

The interface is one conversation view per box, not a verb per message, with an
inbox that lists unanswered questions first. Front ends, in order: terminal with
notifications, editor and local-agent integration, web and phone. An agent
integration key may send and answer, never apply, approve or delete. Command
names are not chosen.

### 6. Shipping to a hosted box

Sign in; confirm what leaves the machine (definition, lock file, source with
uncommitted edits), where it goes, and the box's size and network access;
bundle and sign, leaving out ignored files and secrets and stopping on a
detected secret; authenticate, record the owner, apply limits; build on the
hosting side for its architecture; run as in §4; relay messages. Nothing is
deployed without confirmation. A re-ship stops while the box holds unfetched
changes. Stopping keeps volumes; deleting is separate and confirmed. Idle
sleep is not in the first version. A self-hosted `mvmd` takes the same steps.

### 7. Tenancy foundations

Needed for the first hosted box: organizations, members and service accounts;
an owner on every object, derived from the authenticated principal; scoped,
expiring, revocable keys with separate send, answer, read, apply and delete
rights; per-organization ceilings at admission; a scheduler that refuses a
second organization on a host; usage records; self-hosting without a vendor
account. mvmd#259 owns the account contract.

Needed before sharing a host, each with a passing test, and not switchable by
configuration:

1. A compromised VM process cannot reach another organization's VMs or files.
2. Builds cannot read or poison another organization's builds or caches.
3. Volumes, uploads and secrets are separated, with per-organization keys.
4. Standbys, snapshots and forks never cross organizations.
5. One box cannot starve others of CPU, memory, disk or network (claim 18 is
   Preview).
6. Network policy and mailbox queues are enforced per organization.
7. The control plane refuses cross-organization requests and replays,
   including at the database level.

### 8. Message dependencies

- ADR-057 D1, accepted 2026-12-04 in an amendment that lands separately, holds
  application send paths until the V3 envelope exists; only
  host and controller supervision messages may use the current one. The owner
  decided on 2026-12-04 to wait: there is no sandbox exception, so slice A3's
  send path waits for V3. A1, A2, C1 and C2 proceed first, then J1, with local
  development through the `dev` console meanwhile.
- V3 does not yet cover remote owners or their keys, owner devices as
  endpoints, multi-part payloads, free-text task authority or box-initiated
  questions.
- V3's cross-host keys rest on a signed topology. A sandbox has none, so it
  needs its own enrollment trust anchor. It requires an owner-held signature,
  which `mvmd` only carries: a coordinator-signed anchor would let the
  coordinator add a recipient. Not designed.
- S1 to S6 below are accepted as requirements into the V3 design, whose
  critical-pair core comes first and sandbox extensions second, in one
  envelope. ADR-057 owns V3 and the assurance it needs before acceptance.
- V3 needs two changes for sandbox approvals: an approval the host requests
  without a call from the box, answered back to the host; and an approve right
  separate from answer.
- Under V3, a message whose age cannot be established after a reboot is
  refused. The owner decided on 2026-12-04 that a host may establish age only
  with a clock it can show is trustworthy, subject to V3's own review:
  authenticated time synchronisation or a checked battery-backed clock, unknown
  status refusing; the latest time seen is saved and an earlier reading refuses;
  doubt near the deadline counts as expired; the original deadline is never
  extended; the host's clock is used, never the guest's. A device without such a
  clock still refuses. Rolling back the host's whole storage could roll back the
  saved time; a malicious host is already out of scope.
- A pending question is box state with a stable question ID, carried as the V3
  operation ID. It is sent again as a new message only after a definite refusal
  of the old one, never on an unknown outcome, keeping the original deadline.
- Sandbox hosts hold no core exclusively: where one does, every launch must use
  Firecracker and none claims a warm standby (ADR-064).

## What sandboxes need from V3

These are requirements. How V3 meets them is designed with V3 in ADR-057, not
here.

| ID | Requirement |
| --- | --- |
| S1 | A box with no signed topology gets its mailbox keys enrolled under an owner-signed anchor a self-hosted deployment can also run; a relay or coordinator alone cannot add a recipient or read a body |
| S2 | An owner and each of their devices is a principal and endpoint with its own key and rights, added and revoked without rebuilding the box; losing one device does not expose the others. Revocation cannot retract what was already locked to a device, and readers per message are bounded |
| S3 | Results larger than one body, such as patches and logs, travel as separate messages under a signed manifest with a total bound and whole-result digest; nothing is visible until every part verifies, and expiry reclaims partial parts |
| S4 | A question or task stays answerable for days across restarts and an offline device, with a stated rule for message age after reboot |
| S5 | One question accepts one answer, from any device allowed to answer: one durable atomic compare-and-commit of question state, with current per-device authorization and revocation, before success, and a signed audit disposition. Per-sender journal deduplication does not provide this. Replays and late answers are refused and reported |
| S6 | Free text reaches only the declared agent and conveys no authority beyond the signed plan |

## Proposed sandbox mode for the application-access contract

Draft for review by the ADR-057 maintainers; it changes nothing until accepted
there. A third mode beside dev and sealed production, selected by the signed
plan and refused for sealed packages.

| Topic | Sandbox mode |
| --- | --- |
| Owners | Plan-declared principals, local or remote, each with its own key and rights among send, answer and read |
| Transport | V3 mailbox messages |
| Operations | Declared commands with typed inputs; `status`, `logs`, `diff`; `task`, `cancel` where an agent is declared |
| `task` | Free text to the declared agent only, never to a shell or a program chosen by the message |
| Box-initiated | `question` to a plan-declared owner; one accepted answer per question ID; an answer grants no capability and settles no host approval |
| Lifetime | Signed expiry within the retention window and host maximum; owner disconnect cancels nothing |
| Payloads | Bounded per message; larger results are numbered parts with a total size bound and a digest over the whole |
| Authority | Deny wins, as today; revocation checked before each delivery; a message never widens the plan |
| Audit | The existing `access.*` entries plus question and answer; ciphertext commitments and sizes only |

## Release conditions for free-text `task`

The owner accepted free-text `task` for sandboxes on 2026-12-04, with sealed
production unchanged, only if all of these hold when it ships. Safety comes from
limiting what the box can do, not from inspecting the text.

1. Network rules limit method and path, and writes `ask` the owner by default.
2. Approvals reach the owner's devices as signed host messages; with no answer
   they are denied.
3. Each task has host-enforced limits on time, requests and model spend, and a
   stop that works even if the agent ignores it.
4. `task` is its own right on each device key, separate from `answer`.
5. The agent is treated as untrusted, including instructions planted in content
   or persisted on a volume, and volume snapshot and reset are offered.

With all five, an agent can still send data to any allowed destination.

## Approvals

The owner accepted this design on 2026-12-06. An approval turns one host `ask`
into one allowed request. It never adds a destination, route, secret binding,
device or right.

| Code | Name | Authorizes | Target |
| --- | --- | --- | --- |
| 1 | `egress` | One held HTTP request an endpoint rule answered `ask` | method, host:port, canonical path without query, route, rule |
| 2 | `secret_use` | Substituting one `ask` secret into one held request | secret name, host:port |

The host composes the target from what it holds. A target that does not fit its
grammar or 256 bytes is denied unasked, never truncated. Devices render the
target from their own template and refuse one that does not parse. Approvals
are once only; a standing yes is a definition change. Unanswered means denied.
The approver does not see a request's query string or body.

Never approvable by message: applying a definition or a patch, widening network
access, releasing or binding a secret, deleting or resetting a volume or the
box, changing devices, rights or recovery, raising task limits, and running any
command. Each is an explicit owner act.

The signed plan carries, with no default and refused when missing or above the
host's maximum: the sandbox supervisor (filled in by the admitting host), the
approvable codes, the approval rate (1 to 60 a minute) and expiry (30 seconds
to 15 minutes), and the recovery waiting-period floor (72 hours to 90 days).
New definitions are scaffolded with both codes, 10 a minute, 5 minutes and 7
days. A plan with an `ask` it cannot send is refused. A plan declaring `task` is
refused without a supervisor, without `egress`, or with an allowed destination
the endpoint cannot hold to method and path; such a destination with no rules
gets writes that ask. The sandbox supervisor's capability must allow a
handling time per attempt no shorter than the approval expiry; a plan whose
supervisor capability allows less is refused.

## Devices and owner recovery

A box has at most 16 devices, each with its own keys and rights: send
(declared commands, status, logs, diff, cancel), task, answer, approve and
read. Apply and delete are never device rights. Only the owner's signed roster
adds or removes a device or changes a right; removing one stops its later
answers and approvals but cannot retract what was already sent to it.

The roster names a recovery key. Recovery replaces a lost owner key after a
waiting period no shorter than the plan's floor, announced to the devices and
cancellable by the current owner key. It does not help against a stolen owner
key. When both keys are lost, nothing in the box helps; the owner's hosted
account may re-attach the volumes to a new box with a new owner key, after the
owner re-authenticates, recorded in the audit and never by message. An attacker
holding one device can do what its rights allow until it is removed, so approve
belongs only on devices the owner keeps with them.

## Claims and limits

No ADR-001 claim changes. Multi-tenant claims belong in `mvmd`'s catalog.
Proposed, none a claim until witnessed on the real request path:

| Proposed promise | Limit |
| --- | --- |
| A hosted box offers no shell or exec, only declared messages | An agent still runs commands asked for through `task` |
| A message cannot widen what the box may do | Everything already allowed can be used |
| A failed apply keeps the running box | Volume writes by the new version remain |
| Volumes are never deleted implicitly | Not a backup |
| Upload stops on detected secrets | Detection is incomplete |

A sandbox is not sealed production, so claim 15 does not cover it. An agent can
send data to any allowed destination. Limits on claims 10, 13, 16, 17 and 18
carry over. Behaviour tests cover every operation and failure path; live runs
cover HVF and Firecracker; hosted tests cover disconnect, duplicate, restart and
overnight questions. The 300 ms launch ceiling holds and no second launch path
is added.

## Changes needed in other records

- The application-access contract needs a sandbox mode: remote owners, mailbox
  transport, box-initiated questions, long tasks that survive disconnect,
  larger or multi-part payloads, and a free-text `task`. Its sealed-production
  mode is unchanged. Today it has host-local owners, a direct vsock channel,
  cancel on disconnect, a 5-minute deadline and 64 KiB payloads, and refuses an
  unbounded string to an interpreter.
- ADR-057's application-access section needs the matching amendment, and
  hosted delivery needs keys for mailbox pairs across hosts.
- The V3 sandbox contract needs the approval registry above, a host-originated
  approval and an approve right.
- tinylabscom/mvmd#260 records boundaries on mailbox use and transport that
  must be reconciled before the relay or `task` is built.

## Delivery

| Slice | Content | Depends on |
| --- | --- | --- |
| A1 | `packages`, named volumes | |
| A2 | Apply with trial boot | A1 |
| A3 | Sandbox mode, local messages, long-lived questions | Contract and ADR-057 changes; V3 envelope; verified mailbox audit and retention (#4622) |
| A4 | Conversation view, notifications, interactive agent pack | A3 |
| C1 | Accounts, keys, ownership | mvmd#259, mvmd#256 |
| C2 | Limits, one organization per host, usage | C1, mvmd#242 |
| J1 | Per-architecture packs, then upload, hosted build, run | A2, C1, #5024 |
| J2 | Hosted mailbox relay | A3, J1, V3 envelope, sandbox enrollment anchor |
| J3 | Editor integration, then web and phone | A4, J2 |
| Gate | The §7 sharing tests | |

The tracks run in parallel. First milestone: develop in a local box with an
agent (A1–A4). Second: the same in a hosted box (J1–J2). A box is not assumed
to boot microVMs inside itself, so developing `mvm` still needs real hosts for
live backend tests.

## Not decided

Command names; pricing and host provisioning (hosts are set up by hand at
first); idle sleep; shipping volume contents; mapping of #5056's recovery work
to these slices; whether an agent session can resume after a restart; locking
packages across architectures; approvals that outlive a held request; a
`tool_call` approval enforced inside the guest.

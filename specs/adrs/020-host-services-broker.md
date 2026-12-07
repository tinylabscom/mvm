# ADR-020: Host services broker over vsock

Backing: shipped-source
Validation: unbound_service_returns_not_bound

## Status

Accepted

## Context

A running microVM's only host-facing channels are its boot-time content (an
image and any explicitly declared read-only volumes) and the fixed vsock RPC
the guest agent speaks for host-initiated lifecycle control. Neither gives a
workload a way to call back into the host for a service the host holds (its
own audit trail, the wall clock, durable storage, shared state) and have that
call land on the same tamper-evident record its admission writes to (claim
8's chain-signed audit log).

Any such channel is guest-reachable, so it is untrusted-input surface: a
hostile or merely buggy guest must not be able to forge which workload a
call came from, address another workload's audit chain or storage, or reach
a host service its signed plan never bound. And it has to fit how mvm
actually runs — many microVMs per host, belonging to relatively few tenants
— so a channel that costs a process (or several) per VM does not fit. The
isolation this needs is per *role* (the part that parses untrusted frames
vs. the part that holds a signing key), not per VM.

## Decision

```
guest workload
  │ vsock BROKER_PORT (5300)           [crates/mvm-agentd/src/broker_client.rs]
  ▼
per-VM Unix socket                     (bound on Register, one per VM)
  │
mvm-host-agent — per tenant, keyless   [crates/mvm-hostd/src/broker/daemon.rs]
  │ per-VM Registry: dispatch, or NotBound
  │ UDS (already-gated append requests only)
  ▼
mvm-signer-helper — per tenant, holds the chain-signing key
  │ appends
  ▼
workload_audit_path(tenant, vm)        [mvm_core::config::workload_audit_path]
  JCS-canonical, hash-chained, Ed25519-signed
```

### Wire envelope and identity

A workload reaches the host over one small typed envelope:
`ServiceCall { service, verb, correlation_id, payload, capability }` out,
`ServiceResponse::Ok { correlation_id, payload }` or
`::Err { correlation_id, code, message }` back — JSON via `serde_json`,
`deny_unknown_fields` on the envelope, with the handler's own typed parse of
`payload` as the real schema gate on the part that varies per service
(`crates/mvm-contract/src/protocol/broker.rs`). `service` is a reverse-DNS
identifier with a mandatory version segment (`host.audit.v1`), validated at
construction so a malformed id never reaches dispatch. The optional
`capability` field carries a typed capability invocation, dispatched only
against a capability binding the host signed into the registration.

The guest's own `correlation_id` is never trusted. The host mints a fresh
one (`brk-<pid>-<counter>`, `crates/mvm-hostd/src/broker/server.rs`) the
instant a frame is read and uses only that value in the call context, the
audit entry and the response, so a workload cannot choose an id that
collides with or impersonates another chain entry.

Identity is a property of the channel, not of anything the guest presents.
A workload dials the broker on its own vsock port (`BROKER_PORT`, 5300),
which the backend relays to a Unix socket bound for that one VM; the host
already knows which workload is calling from which socket accepted the
connection, before it parses a single byte of the frame. Every handler reads
`workload_id`, `tenant_id`, `session_id` and the execution epoch from that
server-built `ServiceCallCtx`, never from the payload. The channel itself
carries no per-frame signature and asks the guest to hold no key
(`crates/mvm-agentd/src/broker_client.rs`) — a compromised guest can write
raw frames to the port, but every gate that matters (which service is
reachable, what category an audit entry lands under, the size and rate
caps) is enforced host-side regardless of what the guest sends.

### Two per-tenant roles, never a process per VM

Host services run behind exactly two long-lived roles per tenant:

- **`mvm-host-agent`** (`crates/mvm-hostd/src/bin/mvm-host-agent.rs`) binds a
  control Unix socket (mode 0700) and, per registered VM, a guest-facing
  broker socket. It parses every untrusted `ServiceCall` frame and
  dispatches it through that VM's own handler `Registry` — and holds no
  signing key anywhere in its address space. It runs as a self-supervising
  wrapper/worker pair: the wrapper restarts the worker on crash without
  losing any registration.
- **`mvm-signer-helper`** (`crates/mvm-hostd/src/bin/mvm-signer-helper.rs`)
  holds the tenant's chain-signing key. It never parses a guest frame
  directly; it only accepts already-gated append requests from the
  host-agent over a local UDS, opens each registered VM's audit chain, and
  appends a JCS-canonical, hash-chained, Ed25519-signed entry per call.
  It also appends one narrow kind of entry to the tenant's own lifecycle
  chain, `<tenant>.jsonl`, for a registered VM: a refused state-cell
  operation or a refused liveness signal, from a closed set of events and
  label keys with bounded values, under the same lock every other writer
  of that chain takes. The per-VM `mvm-audit-signer` accepts the same
  request for its own tenant.

Ten workloads for one tenant cost the same two roles as one — the
untrusted-parser/key-holder split scales with tenant count, not VM count.

### VM lifecycle is registration, not process spawn

Starting a VM does not spawn a host-services process. After boot the
workload runner reads the admitted plan's `services` list
(`admitted_broker_bindings`,
`crates/mvm-runtime/src/workload_runner/runner/broker.rs`). An empty list,
or a VM with no tenant from an admitted plan, registers nothing and binds no
broker socket, so a stray guest dial is refused at connect. Otherwise
`register_host_agent_services_if_admitted`
(`crates/mvm-vmm/src/host/host_agent_spawn.rs`) lazily ensures the tenant's
daemon is running, then signs and sends a `RegisterVm` control message
(`crates/mvm-contract/src/protocol/broker_control.rs`) carrying the VM's id,
its broker socket path, its workload audit-chain path, the plan's service
bindings, its host-signed capability bindings, any controller-backed service
proxies, and the plan's workload unit and execution epoch. The message is
signed — Ed25519 over its JCS canonical bytes, by the host signer key — so a
guest, which holds neither that key nor the control socket, cannot register
itself, widen its own bindings, redirect another VM's chain, or unbind a
sibling's socket (`mvm_core::protocol::broker_control::verify`, exercised by
`tampered_request_fails_verification`, `wrong_key_fails_verification` and
`malformed_signature_encoding_fails_closed`).

On `Register`, the daemon refuses a registration for another tenant, a
retired `host.tool.v1` binding, and any controller-backed proxy or
capability absent from the signed bindings; it then binds a fresh listener
at that VM's broker socket and builds a `Registry` scoped to that one
connection, holding only the handlers the bindings name. On `Deregister` it
drops the listener and closes out the VM's chain. Restart is not data loss:
the daemon journals its live registrations to disk and replays every one —
reopening chains, rebinding sockets — the moment it or its signer helper
comes back up (`worker_restart_restores_journaled_registration_and_chain`,
`helper_restart_rebinds_live_registration_and_preserves_chain`). A tenant
with no registered VMs for a configured idle window (five minutes by
default, `MVM_HOST_AGENT_IDLE_TIMEOUT`) exits rather than staying resident
forever; the next `Register` re-spawns it. `per_tenant_daemon_paths_are_isolated`
(`crates/mvm-hostd/tests/per_tenant_isolation.rs`) is the end-to-end check
that two tenants' daemons never share a control socket, a broker socket, or
a chain.

An opt-out (`MVM_HOST_AGENT_DAEMON=0`) falls back to a per-VM `mvm-broker`
plus `mvm-audit-signer` pair (`crates/mvm-vmm/src/host/broker_services_spawn.rs`,
`crates/mvm-hostd/src/bin/mvm-broker.rs`) built from the same `Registry` and
handlers. It refuses controller-backed services, carries its own test
coverage, and is not the default.

### Dispatch is bound to the signed plan

The binding gate is the registry itself: a VM's `Registry` holds a handler
only for a service its signed plan bound, so a call for anything else
returns `NotBound` before any handler-specific logic runs — the same refusal
whether the service exists nowhere or simply was not bound for this VM
(`unbound_service_returns_not_bound`). No service is registered by default;
`host.audit.v1` is reachable only when the plan names it
(`host_time_binding_serves_time_without_widening_to_host_audit`). This is
the binding-gated dispatch ADR-001 tracks as claim 12.

Two more host-side gates sit in front of the handler. A registration that
names a workload unit and execution epoch gets an epoch gate, and a call made
after that epoch stops being admitted is answered `SessionRevoked`
(`crates/mvm-hostd/src/broker/epoch.rs`). A service registered as
capability-only refuses an untyped call with `CapabilityDenied`, and a typed
invocation must match a capability binding the host signed into the
registration.

### The services

`register_bound_handlers` (`crates/mvm-hostd/src/broker/handlers/mod.rs`)
wires the built-in handlers; the daemon and the per-VM broker add
`host.audit.v1` and the controller-backed proxies beside it.

| Service | Verbs | Registered when | What it does | What lands on a chain |
| --- | --- | --- | --- | --- |
| `host.audit.v1` | `emit`, `emit_batch` | bound, and a signer is reachable | Appends workload-asserted entries: 4 KiB per record, up to 100 entries / 256 KiB per batch, 20 emits/s per workload | One `workload_audit` entry per accepted record, durable before the call returns |
| `host.time.v1` | `now` | bound | Returns the host's wall clock | Nothing |
| `host.kv.v1` | `get`, `put`, `delete`, `list` | bound | A per-workload store under `mvm_kv_dir`; the namespace is a digest of the context's `workload_id`, so one workload cannot read or list another's (`one_workload_cannot_read_or_list_another_namespace`) | Nothing |
| `host.cell.v1` | `write`, `read`, `signal` | bound, the registration names a unit and epoch, and a refusal signer is reachable | Host-held state cells and the liveness signal; the admitted topology decides who writes or reads a cell, the epoch gate decides whether the epoch may act | Refused operations, on the tenant's lifecycle chain, at a bounded rate per registration |
| `host.assurance.v1` | `probe` | bound | Runs a declared campaign probe by label, with no command, path, host or port from the guest; answers `NoSession` until a session is opened host-side from an admitted plan | Probe records through the assurance ledger |
| `host.beacon.v1` | `report` | per-VM `mvm-broker` only, whenever its audit signer is configured; not gated by the plan | The guest agent's one-per-boot liveness report, 1 call/s | One `lifecycle.beacon_reported` entry |

Typed capability calls add their own entries, whichever service they
reach (`host.audit.v1`, `host.assurance.v1`, the controller-backed
proxies). Both the daemon and the per-VM broker build their `Registry` with
a `ChainCapabilityAudit` sink; `Registry::new` takes that sink and no
other, so a production registry cannot record nothing
(`crates/mvm-hostd/src/broker/capability_audit.rs`). Every entry is a
digest-only `host` entry on the workload chain, written through the same
signer and fsynced before the broker goes on:

- one `capability.registration` entry per registration, listing every
  admission and registration; until it is written the registration fails
  and every typed call is refused;
- `capability.invoked` before the handler runs and `capability.completed`
  before the output is returned, both carrying the call's invocation id as
  correlation id;
- `capability.refused`, `capability.failed`, `capability.timed_out` and
  `capability.canceled` at most once per kind (capability, event, code) per
  10 s, however many calls arrive at once, with a `suppressed` count of the
  ones left out;
- `capability.refused` for a call nothing serves, typed or not, carrying the
  digest of the guest's service and verb instead of the text. The first of
  each of 8 distinct names is written at once and later names share one
  window, so a guest choosing names gets at most 9 such entries, or failed
  attempts at one, per 10 s. A failed write is counted in `suppressed` and not
  retried before its window ends. One call is left out: an unbound untyped
  `host.beacon.v1` `report`, which the platform's guest agent sends at every
  boot and the resident daemon does not serve.

Every typed call to a registered capability spends one token of a per-registration budget of 20
calls/s. Only the lookup of the named capability and the check that the
registration entry is on the chain come first, and a registered capability
writes nothing at either; a call over budget is refused `RateLimitExceeded` before it is
recorded or dispatched. The number matches `host.audit.v1`'s own limit, but
a token is not one write: an admitted call writes `invoked` and
`completed`, so a typed `host.audit.v1` emit costs up to three fsynced
entries per token (those two plus its `workload_audit` entry), against one
for an untyped emit.

A call whose `capability.invoked` cannot be written never reaches its
handler and is refused `Unavailable`, which is safe to retry. A call whose
handler ran but whose `capability.completed` cannot be written is refused
`InternalError` with "not safe to retry", and its output is withheld: the
effect may have happened. Delivery is therefore at least once from the
guest's side. An `invoked` entry with no terminal entry for the same
invocation id is how an operator finds a call whose outcome is unknown; it
can also mean the handler never ran, for example when the broker stopped in
between. A `completed` entry proves the handler finished and its output was
recorded, not that the guest received it.

A call without a typed invocation, including every `host.time.v1` and
`host.kv.v1` call, takes the untyped path and adds no entry.

Controller-backed services (`host.actor.v1` and other `ServiceProxyBinding`
entries) are forwarded to a host controller rather than handled in-process;
each must appear in the signed service bindings and its capabilities in the
signed capability bindings, and only the resident daemon serves them.

`host.cost.v1` has a typed guest-side client (`crates/mvm-agentd/src/host_cost.rs`)
and no host handler; a call returns `NotBound`, the same as an unbound or
made-up service.

### Adding a service costs one handler

A new service is one `ServiceHandler` impl
(`crates/mvm-core/src/protocol/handler.rs`: `id`, `profiles`,
`audit_durability`, `idempotency`, `call_timeout`, `dispatch`, with a 64 KiB
response cap by default) registered by `register_bound_handlers` when the
plan binds it — the envelope, the daemon, the registration control plane, and
the correlation-id and audit substrate are shared and untouched by adding
one. Whether a call writes a chain entry is the handler's decision.

### `RunEntrypoint` is the production call-and-return verb

The broker carries calls from a workload to the host. The opposite
direction, the host running the workload's own code, has one
production-safe guest-agent verb: `GuestRequest::RunEntrypoint`. The host
sends stdin bytes, a timeout and the environment its launch path injects
(the egress proxy and secret placeholders); the agent runs the one program
the image names and streams `EntrypointEvent`s back (`Stdout`, `Stderr`,
`Control`, ending in `Exit` or `Error`). There is no argv, no shell and no
program selection. Arbitrary commands (`Exec`) and process control are
DevOnly verbs, admitted only for a runtime profile and signed grant that
authorize them (claim 4 in ADR-001).

The program is named by `/etc/mvm/entrypoint`, read and validated once at
boot (`crates/mvm-agentd/src/entrypoint.rs`): the resolved path must sit
under `/usr/lib/mvm/wrappers/` on the root filesystem, owned by root, mode
0555. An image that bakes the entrypoint as a script in the marker file
itself passes the same ownership, mode and same-filesystem checks with only
the prefix relaxed. A missing or invalid entrypoint fails every later call
closed rather than falling back to another program.

The agent enforces the limits itself, not the wrapper: stdin over the cap is
refused before the wrapper starts, a call past its timeout has its process
group killed, and each output stream is bounded in guest memory, past which
the oldest chunks are dropped and reported as a gap. Each call gets
a fresh agent-owned `TMPDIR` under `/tmp`, removed when the call ends, and
the agent sets `RLIMIT_CORE=0` so no wrapper crash writes payload memory to
disk. Without a warm pool, one call runs at a time and a concurrent caller
gets `Busy` at once; with a pool configured in `/etc/mvm/runtime.json`, calls
bind to warm workers over a length-prefixed JSON pipe and queue FIFO up to
the configured depth, then get `Busy`.

`mkFunctionService` (`nix/lib/factories/`) bakes the wrapper for a
`language` from its registry (Python and Node today), and
`mkFunctionWorkload` composes it with `mkGuest` from a workload IR file.
IR validation refuses `network.mode = "host"` for a function entrypoint
(`crates/mvm-contract/src/ir/validate.rs`).

Open: the in-tree wrappers emit no `Control` records yet, so that variant
round-trips but is empty on real calls; Wasm has no registry entry.

### Protocol versions

The guest-agent vsock protocol and the builder daemon protocol keep
separate version constants, because each joins a different pair of
processes. The unused `mvm-core` hostd request/response envelope and its
own version constant were removed (#6029).

## Validation

- Binding gate: `unbound_service_returns_not_bound`,
  `host_time_binding_serves_time_without_widening_to_host_audit`,
  `legacy_tool_service_binding_cannot_register_a_vm`.
- Envelope: `service_call_rejects_unknown_envelope_fields`.
- Signed registration: `tampered_request_fails_verification`,
  `wrong_key_fails_verification`,
  `the_workload_and_epoch_are_covered_by_the_host_signature`.
- Audit path end to end: `host_audit_v1_round_trip_signs_a_verifiable_workload_chain`.
- Typed capability events on the chain, digest-only, through the daemon and
  the `mvm-broker` binary:
  `typed_capability_calls_reach_the_chain_without_argument_values`,
  `mvm_broker_records_typed_capability_events_on_the_chain`; fail-closed
  when they cannot be recorded:
  `an_unrecorded_invocation_never_runs_and_is_safe_to_retry`,
  `an_unrecorded_outcome_is_withheld_and_marked_not_retry_safe`,
  `an_unrecorded_registration_refuses_every_typed_call`; bounded:
  `a_looping_guest_cannot_turn_the_chain_into_an_fsync_loop`.
- Tenant isolation and restart: `per_tenant_daemon_paths_are_isolated`,
  `worker_restart_restores_journaled_registration_and_chain`.
- Trust gradient: `check-trust-gradient` over the ledger below.

## Consequences

Positive:

- One daemon pair per tenant, not one process set per VM — host process
  count is `O(active tenants)`, and adding another workload to a tenant
  costs a socket bind, not a spawn/probe cycle.
- A guest has nothing worth forging: workload identity is derived from
  which socket accepted the connection, never from the frame, so no field
  in a `ServiceCall` carries any authority.
- The set of reachable services is exactly what the signed plan bound; the
  guest cannot widen it, and an unbound name fails closed.
- The parser/key-holder split survives the per-tenant consolidation:
  `mvm-host-agent` never holds a key, `mvm-signer-helper` never parses a
  guest frame.
- Restart is cheap: the registration journal plus the persisted chain head
  let a daemon or its signer helper come back and resume exactly where it
  left off, without the backend re-registering anything it didn't already
  know.

Negative:

- Per-call audit covers typed capability calls only. A served
  `host.time.v1` or `host.kv.v1` call goes through the untyped dispatch and
  leaves no chain entry: the binding that admitted it is on the chain through
  the signed plan, the individual call is not. A call nothing serves (an
  unbound service, an untyped call to a capability-only service, an
  unregistered or malformed capability) is recorded as `capability.refused`
  with the digest of the guest's service and verb, at a bounded rate, not once
  per call; the refusal stands even if the entry cannot be written. ADR-001
  claim 12 therefore promises a per-call entry for typed capability calls only:
  the workload sets the rate of served calls and the chain is never deleted, so
  these two services are not recorded per call (decided 2026-12-07, #6068).
- Registration writes its entry synchronously while the daemon holds its
  lock, on the launch path, and a daemon restart writes it again for every
  restored VM (#6111). A VM that cannot be restored while others can is
  skipped, unserved until a later restart retries it from the journal. The
  skip is a `registration.restore_failed` `host` entry on that VM's chain,
  written if the chain can still be written; nothing else reports it, because
  the daemon's output is discarded.
- `host.beacon.v1` is registered only by the per-VM `mvm-broker`; on the
  default resident-daemon path the guest agent's report returns `NotBound`
  and is dropped.
- The default launch registration sends no assurance session and no
  audit-signer socket, so the daemon opens no assurance session from it and a
  bound `host.assurance.v1` answers `NoSession`.
- `host.cost.v1` is guest-visible but host-unimplemented and fails like an
  unbound service — a completeness gap, not a security one, since it fails
  closed.
- Neither `mvm-host-agent` nor `mvm-signer-helper` runs under a dedicated
  uid, seccomp filter, or cgroup/namespace yet. The only isolation beyond
  the process boundary itself is a parent-death watchdog that exits an
  orphaned signer helper rather than letting it leak — privilege separation
  for these two roles is not built, not merely undocumented.
- The broker channel carries no per-frame cryptographic authentication; a
  bug that let one VM's traffic reach another VM's socket would defeat the
  identity guarantee, which rests entirely on process/socket topology, not
  on a signature.
- The per-VM fallback (`MVM_HOST_AGENT_DAEMON=0`) keeps a second,
  less-scalable code path alive and tested; retiring it is unfinished
  cleanup, not a decision made here.

## Trust gradient ledger

The broker's parser/key-holder split is one instance of a wider invariant
that governs every long-lived mvm daemon — host, builder, and workload —
machine-checked by `xtask check-trust-gradient` below.

<!-- trust-gradient:begin -->
---
claim: trust-gradient
status: Shipped
gated_phrases: []
exempt_paths: []
---

# Trust gradient ledger

Machine-checked by `xtask check-trust-gradient`. Authority and resident weight
decrease monotonically host → builder → workload. No daemon may hold authority
below its tier; `signing-key`, `plan-admission`, and `audit-writer` never exist
below the host. All three daemon tiers are covered: the builder row joined once the
`mvm-builderd` binary existed.

| Tier | Layer | Daemon | Forbidden authorities | Witnesses |
| --- | --- | --- | --- | --- |
| 2 | host | control-daemon | (none — holds all authority) | fn:per_tenant_daemon_paths_are_isolated |
| 1 | builder | mvm-builderd | signing-key, plan-admission, audit-writer | ci:builderd-no-authority |
| 0 | workload | guest-agent | signing-key, plan-admission, audit-writer, DevOnly verbs, console | ci:prod-agent-no-authority, ci:guest-agent-runtime-boundary |
<!-- trust-gradient:end -->

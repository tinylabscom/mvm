# ADR-050: Local front-ends — `mvm capture` and the MvmClient-backed MCP server

Backing: shipped-source
Validation: `cargo test -p mvm-cli capture` and capture CLI integration tests

## Status

Accepted — initial slice implemented.

**Folded in 2026-12-01** (#4839): decision record 048, "MvmClient-backed
local MCP server" (Accepted, 2026-08-19), as the section 'Decision record
048' below.

## Context

`mvm` already compiles SDK-authored or manually-written workload definitions
into a canonical IR and renders them through the existing Nix pipeline. Users
frequently need to move an existing Linux project into that pipeline: they
know the project builds and runs on a given host, but they do not yet have an
MVM definition. We need a frontend that inspects the project and host,
produces a reviewable artifact, and lowers it into the same IR the rest of
`mvm` already consumes.

This is intentionally **not** whole-machine cloning. The goal is to capture
the environment required to build and run a project, not to reproduce every
file, user, service, or hardware detail of the source machine.

## Decision

Add a new `mvm capture` capability to the CLI and a new `mvm-capture` crate
that implements the isolated host-inspection component. The crate has since
folded into `mvm-cli` as the `mvm_cli::capture` module, its only consumer.

### Architecture

```text
Linux project and selected commands
                ↓
        raw Capture Report IR   (mvm_cli::capture)
                ↓
 deterministic resolution and policy (mvm_cli::capture)
                ↓
       existing MVM environment IR   (mvm_contract::ir)
                ↓
         existing Nix renderer       (mvm_compiler)
                ↓
 clean build, boot, and command verification
```

The host-inspection logic lives in `crates/mvm-cli/src/capture/`. It is gated by
platform so the module compiles on macOS and Windows as a safe stub, while
Linux-specific collectors run only on Linux. The CLI group in
`crates/mvm-cli/src/commands/capture/` orchestrates the three user-facing
commands: `capture project`, `capture resolve`, and `capture verify`.

### Two representations

1. **Capture Report (`CaptureReportV1`)**: a versioned, evidence-oriented
   JSON document that records what was observed. It contains observations,
   platform facts, unresolved items, and warnings. It deliberately separates
   observations from policy decisions.

2. **Canonical MVM IR (`mvm_contract::ir::Workload`)**: produced by
   deterministic resolution from the report. This is the same IR used by the
   SDK and the Nix renderer; no second environment model is introduced.

### Why not part of `mvmd`

Capture is a build-time, user-driven developer tool. It runs on the host,
reads arbitrary project directories, and performs no admission decisions.
`mvmd` is the production launch/runtime authority; capture does not belong on
that path and must not affect microVM startup time or security posture.

### Why raw observations and canonical IR are separate

Observations are untrusted host input. Keeping them separate from the desired-
state IR lets reviewers inspect the evidence before trusting the resolved
workload, and lets resolution be deterministic, auditable, and replayable from
a stored report.

### Why project-scoped capture precedes whole-host capture

Project-scoped capture bounds the blast radius: it inspects only the named
directory, respects ignore files, and refuses to execute discovered scripts.
Whole-host capture would require broader privileges and a larger security
review; project capture is the smallest unit that delivers end-to-end value.

### Why verification is required before claiming reproducibility

A resolved workload is only a declaration. The rendered Nix must build, the
microVM must boot, and the explicit verification command must replay
successfully before `mvm capture verify` can report success. This first slice
renders the Nix artifacts and records the verification command; full
boot-and-replay verification runs in environments with the required builder VM
backend.

## Consequences

- Capture adds a small dependency surface: it reuses `mvm-contract`,
  `serde`, `sha2`, and a few workspace utilities.
- Linux-specific collectors (`dpkg`, `which`, executable metadata) are
  isolated; non-Linux builds remain green.
- Secret values are never serialized: `.env` files are classified as secret
  and their content hashes and paths are redacted from the report.
- Native package names (e.g. Debian packages) are kept as unresolved items
  rather than guessed into `nixpkgs` attributes.

## Related

- `crates/mvm-cli/src/capture/`
- `crates/mvm-cli/src/commands/capture/`
- `tests/fixtures/capture/rust-hello/`

## Decision record 048: MvmClient-backed local MCP server (folded 2026-12-01)

Backing: shipped-source
Validation: `cargo test -p mvm-cli --lib mcp::`

**Status:** Accepted
**Date:** 2026-08-19
**Supersedes:** the withdrawn first MCP server (`mvmctl ops mcp stdio`, 2026-07-31)

### Context

The first MCP server was withdrawn because it duplicated lifecycle and
session authority, exposed a bespoke `run` environment abstraction, and had no
named consumer. The later `MvmClient` facade now provides the missing single
surface: local, remote, and test backends already express machine intent through
one object-safe trait. Issue #2647 asks for MCP to be revived only if it adapts
that facade rather than becoming another control plane.

The current [MCP protocol](https://modelcontextprotocol.io/specification/2026-07-28)
is the 2026-07-28 stateless model. Requests carry
their protocol version and client capabilities in `_meta`, `server/discover`
is mandatory, and stdio messages are newline-delimited JSON-RPC. Older clients
still in use perform the `initialize` handshake, at 2025-11-25 or 2025-06-18.

### Decision

`mvm-cli::mcp` is a private JSON-RPC adapter over `Arc<dyn MvmClient>`.
It contains no backend selection, admission, lifecycle, session, credential,
or audit policy. Every machine tool translates strict JSON arguments into an
existing facade DTO and invokes exactly one facade operation.

The adapter is a module, not a separate package: the CLI is its only production
consumer and already needs its dependency closure. This preserves the protocol
boundary without a public Rust API or another workspace crate. The stdio command
binds any signed-plan-backed drive grant. Issue #5115 retired the authored
per-tool gate; startup rejects legacy policy rather than serving MCP calls
with its former restrictions silently discarded.

The catalog is derived from `BackendCapabilityReport.operations`. Those
operation capabilities are a serialized deny-all-by-default field, distinct
from hypervisor capabilities because two transports can expose different
methods against the same VMM. Local, gateway, and mock clients attach the
methods they actually implement. An operation that is not reported is not
advertised or callable. In particular, local and gateway clients do not
advertise `exec` while their facade implementations return unsupported.

The process transport is only `mvmctl ops mcp stdio`. There is no listener,
HTTP transport, authentication subsystem, or orchestration service. The server
implements current `server/discover`, `tools/list`, and `tools/call`, plus the
legacy initialize response. That response echoes a requested 2025-11-25 or
2025-06-18 and answers any other requested version with 2025-11-25, as the MCP
lifecycle prescribes, rather than refusing it; the server keeps no session, and
every response it emits is valid under each of those versions. A request in a
handshake session may carry `_meta` without a protocol version, such as a
progress token, and that metadata is ignored. Current requests are independently validated; no
authority or capability state is inherited from a prior request.

Frames are bounded before allocation, output is bounded before emission,
unknown fields fail closed, tool-originated failures use `isError`, and
protocol/tool-lookup failures use JSON-RPC errors. stdout is protocol-only.

`scripts/test-mcp-roundtrip.sh` is the named consumer. It drives discovery,
catalog listing, and the read-only backend-capability tool without booting a
VM. Protocol and dispatch coverage lives in ordinary workspace tests against
`MockBackend`; there is no dedicated CI lane to become an unowned second gate.

### Consequences

Agents and humans can use one long-lived structured process while local CLI,
SDK, gateway, and MCP calls retain the same authority boundary. Adding a facade
method does not silently add a tool: the client must report the operation and
the adapter must define and test its strict mapping. MCP version changes remain
an audited in-house maintenance responsibility, but add no third-party protocol
dependency to the supply chain.

### Protocol regression coverage

The tests live beside the adapter in `crates/mvm-cli/src/mcp/`. The advertised
tool names, descriptions, schemas, and gating operations are pinned in
`fixtures/tool-contract.json`. An intentional contract change requires reviewing
the fixture diff after:

```sh
MVM_UPDATE_MCP_TOOL_CONTRACT=1 cargo test -p mvm-cli --lib mcp::protocol::tool_surface_matches_the_pinned_contract
```

Tool failures retain the client's stable `code` and `retryable` classification in
`_meta`; capability failures use JSON-RPC error `data`. Protocol errors retain
their JSON-RPC codes. Frame/output limits, malformed inputs, discovery, drive
grants, and policy refusal are tested without booting a VM.

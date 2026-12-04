---
title: "A coordinator decides each failover and the host only enforces it, so one gate can never let two copies be active"
author: Ari
date: 2026-12-04
branch: docs/critical-profile-supervision-design
id: l-6400b6c1
scope: repo
status: active
src: agent
touches:
  - specs/adrs/064-critical-systems-profile.md
  - specs/adrs/057-mailbox-semantics-and-threat-model.md
  - crates/mvm-core/src/host_interface/epoch_gate.rs
---

## Decided
- A coordinator VM orders promotion of a standby; the host detects, fences and enforces, and never stands in for a workload. Host supervision of the coordinator pair is a per-topology choice.
- Messages to a pair: body encrypted once, the message key locked separately for the active copy and the standby, keys made in the guest at each boot.
- Strict requirements are opt-in. Sandbox use declares no topology.
- Unanswered calls report unavailable unless both the conversation and the signed plan opted into carrying them.

## Tried and ruled out
- The host deciding every worker failover: rejected, it makes the host the supervisor of the application.
- The fleet daemon as the on-device coordinator: it has no health check, automatic restart or core placement.
- Carrying state across a failure by snapshot: needs a pause and a full memory copy, and can restore the fault.
- Standby reading by sender re-send (fails if the sender is gone) or by one shared pair key (one compromised copy exposes everything).

## Watch out
- Core placement was already built for Firecracker, while hang detection exists only where a per-VM supervisor does; no backend had both. Read the critical-systems record before designing anything in this area.
- Apple Silicon macOS refuses a thread affinity request with "service not supported", so pinning cannot be offered there.
- A copy that was fenced must not count as promoting the standby: replacing a unit's epoch past a waiting standby would discard it.

In the code:
- specs/adrs/064-critical-systems-profile.md sections 4, 5, 7, 15, 16
- specs/adrs/057-mailbox-semantics-and-threat-model.md D4 and the V3 envelope section
- crates/mvm-core/src/host_interface/epoch_gate.rs

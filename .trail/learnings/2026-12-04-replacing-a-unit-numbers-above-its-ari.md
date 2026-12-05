---
title: "Replacing a unit numbers above its standby and clears quarantine, so every caller must reuse the ledger rule and re-check containment"
author: Ari
date: 2026-12-04
branch: feat/standby-epoch-gate
cost: { minutes: 21, tokens: 36233 }
id: l-c257f444
scope: repo
status: active
src: agent
touches:
  - specs/adrs/064-critical-systems-profile.md
  - crates/mvm-core/src/host_interface/epoch_gate.rs
  - crates/mvm-hostd/src/containment.rs
  - crates/mvm-hostd/src/liveness.rs
  - crates/mvm-hostd/src/liveness/tests.rs
  - crates/mvm-hostd/src/state_cells.rs
  - crates/mvm-hostd/src/state_cells/tests.rs
  - crates/mvm-hostd/src/policy_generation/workload_store.rs
  - crates/mvm-hostd/src/policy_generation/workload_store/tests.rs
  - crates/mvm-core/src/host_interface/workload.rs
---

## Decided
- Callers that need the next epoch number take it from the ledger's own replace on a copy, because adding one to the current epoch is wrong once a standby holds that number: the audit then names the wrong epoch and a debug assert panics.
- Standby and fence commits are held below the quarantine byte reserve, because letting them grow existing entries could leave a quarantine unwritable; expiry replaces instead when a fence is refused, so a silent unit never stays current.

## Watch out
- A ledger replace clears quarantine, so an expiry racing a new quarantine can undo containment, because the store does not check it.
- Replace is conditional only on the current epoch, so a standby admitted between read and commit is dropped unaudited, because admission leaves that epoch unchanged.
- A fence leaves the epoch unchanged, so after any fence error re-read the ledger before falling back, otherwise a lost reply discards a good standby.

In the code:
- crates/mvm-core/src/host_interface/workload.rs
- crates/mvm-hostd/src/policy_generation/workload_store.rs
- crates/mvm-hostd/src/containment.rs, crates/mvm-hostd/src/liveness.rs

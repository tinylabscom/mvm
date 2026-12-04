---
title: "Every mvmctl command appends to the audit chain, so a published Merkle root is stale as soon as publish-root exits"
author: Ari
date: 2026-12-04
branch: chore/test-audit-commands
cost: { minutes: 35, tokens: 797647 }
id: l-c47528fc
scope: repo
status: active
src: agent
touches:
  - crates/mvm-cli/src/commands/ops/audit.rs
  - crates/mvm-cli/src/commands/cmd_audit.rs
  - AGENTS.md
---

## Decided
An inclusion proof is built over exactly the entries the published root signed, after checking that prefix still hashes to the root. A newer entry is refused with advice to publish again.

## Tried and ruled out
Building the proof over the live chain and pairing it with the published root: it can never verify, because the command wrapper adds entries before and after every command, including publish-root and prove themselves. The existing unit round trip missed it by calling the library directly.

## Watch out
Tests of audit commands that call functions directly skip the wrapper. Drive the real binary when the chain length matters.

In the code: covered_leaves in crates/mvm-cli/src/commands/ops/audit.rs; wrapper in crates/mvm-cli/src/commands/cmd_audit.rs; tests/audit_merkle_decisions_cli.rs.

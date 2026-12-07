---
title: "A full coverage run shows failures that are artifacts of measuring, and reports only the root package unless every package is named"
author: Ari
date: 2026-12-04
branch: fix/audit-prove-published-root
cost: { minutes: 10, tokens: 25432 }
id: l-20dd5f1e
scope: repo
status: active
src: agent
touches:
  - crates/mvm-cli/src/commands/ops/audit.rs
  - public/src/content/docs/reference/cli-commands.md
  - tests/audit_merkle_decisions_cli.rs
  - crates/mvm-agentd/tests/crng_reseed_helper.rs
---

## Decided
Treat a failure that appears only in an instrumented run as unproven until the test passes or fails without instrumentation. The changed-line coverage gate stays out of CI until the cost of a coverage run there is known.

## Tried and ruled out
Reading the seccomp-confined reseed helper's kill on x86_64 Linux as a missing allowlist entry: the same test passes uninstrumented on the same host. Running the coverage report without naming packages: it silently reports only the tiny root package and looks excellent. Getting line numbers from syn in the gate: needs a proc-macro2 feature that compiles syn twice and fails the single-syn gate.

## Watch out
Inline test modules count as covered lines and inflate totals by several points. Code run inside a guest reports nothing back. Dependency-graph tests fail in a fresh cargo home that cannot download other platforms' crates.

In the code: just check diff-coverage; xtask/src/check_diff_coverage.rs; cargo llvm-cov report -p <each package>; crates/mvm-agentd/tests/crng_reseed_helper.rs.

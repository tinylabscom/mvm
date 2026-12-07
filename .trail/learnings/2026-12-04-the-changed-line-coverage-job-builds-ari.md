---
title: "The changed-line coverage job builds cold on purpose: the shared build cache has no room for an instrumented entry"
author: Ari
date: 2026-12-04
branch: ci/diff-coverage-report
cost: { minutes: 29, tokens: 61411 }
id: l-e025a49b
scope: repo
status: active
src: agent
touches:
  - ".github/workflows/coverage.yml"
  - public/src/content/docs/contributing/development.md
  - xtask/src/check_all.rs
  - Justfile
  - xtask/data/diff-coverage-excuses.toml
  - xtask/src/check_diff_coverage.rs
  - xtask/src/main.rs
  - xtask/src/rust_source.rs
  - crates/mvm-cli/src/commands/ops/audit.rs
  - crates/mvm-cli/src/commands/ops/audit/consistency.rs
---

## Decided
No trusted-main warm job for the coverage build. Measured on its first hosted run the job takes about 21 minutes, most of it instrumented compilation, and it blocks nothing.

## Tried and ruled out
Warming a coverage cache entry from main. The repository cache was already at about 9 GB of its 10 GB cap, so another large entry would evict the ones required lanes restore, and an earlier warm-job trial recorded in the warm workflow saved no wall clock.

## Watch out
Cutting the job's cost should come from compiling and testing less, and needs a wall-clock comparison before it is kept.

In the code: .github/workflows/coverage.yml; .github/workflows/cache-warm.yml; gh api repos/<owner>/<repo>/actions/cache/usage.

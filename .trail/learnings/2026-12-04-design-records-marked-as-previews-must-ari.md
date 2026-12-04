---
title: "Design records marked as previews must avoid assertive words, and the usual all-gates command does not check it"
author: Ari
date: 2026-12-04
branch: docs/critical-profile-supervision-design
id: l-9b5718c5
scope: repo
status: active
src: agent
touches:
  - specs/adrs/057-mailbox-semantics-and-threat-model.md
  - specs/adrs/064-critical-systems-profile.md
  - xtask/src/check_declared_backing.rs
---

## Decided
- Run the backing check by itself before pushing any edit to a design record, because the all-gates command leaves it out and the pull request's Invariant lane fails with "declares preview but uses".

## Watch out
- Search for the whole banned list at once, because the check stops at the first word per file: proves, proven, proof that, guarantees, establishes, demonstrates that, shows that, confirms.
- Set pipefail before chaining gates into a commit, otherwise a pipe into tail reports success and the push runs on a failed check.

In the code:
- cargo run -p xtask -- check-declared-backing
- xtask/src/check_declared_backing.rs

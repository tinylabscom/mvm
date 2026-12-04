---
title: "Three tests fail in a checkout that borrows git objects from another clone, and pass in a self-contained one"
author: Ari
date: 2026-12-04
branch: chore/diff-coverage-gate
cost: { minutes: 27, tokens: 358321 }
id: l-c32a1787
scope: repo
status: active
src: agent
---

## Decided
Run the full test suite in a self-contained clone when the working checkout uses git alternates.

## Tried and ruled out
Treating the failures as caused by the change under test: they were identical on two unrelated branches, and all pass in a clone made without a shared object store.

## Watch out
The error says "unsupported repository feature: alternate object stores". The in-tree git reader used for checkout identity does not follow alternates.

In the code: git clone --no-local; mvm-build the_compiled_from_checkout_yields_a_probeable_identity and the_producer_records_the_producing_tree_and_every_member; mvm-client preparing_the_guest_runtime_cold_never_runs_the_toolchain.
